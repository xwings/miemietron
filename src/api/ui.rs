//! The dashboards: `/ui` shows them, and one can be downloaded.

use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use axum::{
    body::Body,
    extract::{Request, State},
    http::{header::LOCATION, uri::PathAndQuery, HeaderValue, StatusCode, Uri},
    response::{IntoResponse, Redirect, Response},
    routing::get,
    Json, Router,
};
use flate2::read::GzDecoder;
use serde_json::json;
use tar::EntryType;
use tokio::sync::Mutex;
use tower::ServiceExt;
use tower_http::services::ServeDir;
use tracing::{error, info, warn};

use super::{not_found, refusal, ApiState};
use crate::config::MiemieConfig;
use crate::resource::http::HttpClient;
use crate::resource::{local_path, safe_dirs, safe_path};
use crate::AppState;

const DEFAULT_URL: &str = "https://github.com/MetaCubeX/metacubexd/archive/refs/heads/gh-pages.zip";

/// mihomo compat: component/updater/utils.go defaultHttpTimeout.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(90);

/// Where a dashboard is unpacked, in the directory it is for: from there its
/// files can be moved.
const UNPACKED: &str = "downloadUI.tmp";

/// Held while a dashboard is replaced.
static UPDATING: Mutex<()> = Mutex::const_new(());

fn is_set(setting: &Option<String>) -> Option<&str> {
    setting.as_deref().filter(|value| !value.is_empty())
}

/// What `/ui` shows: the directory of `external-ui`.
fn shown_dir(config: &MiemieConfig, home_dir: &Path) -> Result<Option<PathBuf>> {
    let dir = is_set(&config.external_ui);
    dir.map(|dir| safe_path(home_dir, dir)).transpose()
}

/// Where a dashboard is downloaded to: `external-ui-name` in `external-ui`.
///
/// mihomo compat: config.go parseController, update_ui.go NewUiUpdater.
pub fn download_dir(config: &MiemieConfig, home_dir: &Path) -> Result<PathBuf> {
    let dir = shown_dir(config, home_dir)?.unwrap_or_else(|| home_dir.join("ui"));
    let Some(name) = is_set(&config.external_ui_name) else {
        return Ok(dir);
    };
    match local_path(Path::new(name)) {
        Some(name) => Ok(dir.join(name)),
        None => bail!("external UI name is not local: {name}"),
    }
}

/// Whether there is more in `dir` than a dashboard, since it is one of
/// `safe_dirs` or has one in it. An update would delete the config, the lists or
/// OpenClash, as it does in mihomo.
fn is_shared(dir: &Path, safe_dirs: &[PathBuf]) -> bool {
    // What is not there yet has nothing in it.
    let Ok(dir) = dir.canonicalize() else {
        return false;
    };
    let mut safe_dirs = safe_dirs.iter().filter_map(|dir| dir.canonicalize().ok());
    safe_dirs.any(|safe| safe.starts_with(&dir))
}

/// mihomo compat: hub/route/server.go router. `/ui` follows the config where
/// mihomo's stays the one of the start.
pub fn router() -> Router<ApiState> {
    let to_root = || async { Redirect::temporary("/ui/") };
    Router::new()
        .route("/ui", get(to_root))
        .route("/ui/", get(get_file))
        .route("/ui/{*path}", get(get_file))
}

/// GET /ui/… — a file of a dashboard.
async fn get_file(State(state): State<ApiState>, mut request: Request) -> Response {
    let dir = shown_dir(&state.app.config(), &state.app.home_dir);
    let Ok(Some(dir)) = dir else {
        return not_found();
    };
    let path = request.uri().path_and_query();
    let path = path.and_then(|path| path.as_str().strip_prefix("/ui"));
    let Some(path) = path.and_then(|path| path.parse::<PathAndQuery>().ok()) else {
        return not_found();
    };
    *request.uri_mut() = Uri::from(path);
    let Ok(mut response) = ServeDir::new(dir).oneshot(request).await;
    // A directory without the slash at its end is sent there, but without the
    // `/ui` that was taken away above.
    if let Some(location) = response.headers_mut().get_mut(LOCATION) {
        if let Ok(path) = HeaderValue::from_bytes(&[b"/ui", location.as_bytes()].concat()) {
            *location = path;
        }
    }
    response.map(Body::new)
}

/// POST /upgrade/ui — download the dashboard anew.
///
/// mihomo compat: hub/route/upgrade.go updateUI.
pub async fn post_upgrade_ui(State(state): State<ApiState>) -> Response {
    match update(&state.app, &state.http(), false).await {
        Ok(()) => Json(json!({ "status": "ok" })).into_response(),
        Err(e) => {
            warn!("{e:#}");
            refusal(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}"))
        }
    }
}

/// Download the dashboard the config wants if it is not there.
///
/// mihomo compat: update_ui.go AutoDownloadUI.
pub async fn download_if_missing(app: Arc<AppState>, http: HttpClient) {
    let config = app.config();
    if is_set(&config.external_ui).is_none() && is_set(&config.external_ui_name).is_none() {
        return;
    }
    if let Err(e) = update(&app, &http, true).await {
        error!("Error downloading UI: {e:#}");
    }
}

/// Download the dashboard, unless only a missing one is wanted and there is
/// something in its directory.
async fn update(app: &AppState, http: &HttpClient, only_if_missing: bool) -> Result<()> {
    let updating = UPDATING.lock().await;
    let config = app.config();
    let dir = download_dir(&config, &app.home_dir)?;
    if is_shared(&dir, &safe_dirs(&app.home_dir)) {
        bail!(
            "external UI needs a directory of its own: {}",
            dir.display()
        );
    }
    // What is left of an update the core did not live to finish.
    let _ = fs::remove_dir_all(dir.join(UNPACKED));
    if only_if_missing {
        if fs::read_dir(&dir).is_ok_and(|mut files| files.next().is_some()) {
            info!("UI already exists, skip downloading");
            return Ok(());
        }
        info!("External UI downloading ...");
    }
    let url = is_set(&config.external_ui_url).unwrap_or(DEFAULT_URL);
    let archive = http.get(url, DOWNLOAD_TIMEOUT).await;
    let archive = archive.context("can't download file")?;
    // This goes on to its end even if nobody waits for it any more.
    let installing = tokio::task::spawn_blocking(move || {
        let _updating = updating;
        let installed = install(&archive, &dir);
        let _ = fs::remove_dir_all(dir.join(UNPACKED));
        installed
    });
    installing.await?
}

/// Replace what is in `dir` by what is in `archive`. That is nearly always in
/// one directory, which does not count.
///
/// mihomo compat: update_ui.go downloadUI and moveDir.
fn install(archive: &[u8], dir: &Path) -> Result<()> {
    let mut unpacked = dir.join(UNPACKED);
    fs::create_dir_all(&unpacked).context("prepare UI path failed")?;
    extract(archive, &unpacked).context("can't extract compressed file")?;

    let cleanup = "cleanup exist file error";
    for old in fs::read_dir(dir).context(cleanup)? {
        let old = old.context(cleanup)?;
        if old.file_name() == UNPACKED {
            continue;
        }
        let removed = match old.file_type() {
            Ok(kind) if kind.is_dir() => fs::remove_dir_all(old.path()),
            _ => fs::remove_file(old.path()),
        };
        removed.context(cleanup)?;
    }

    let list = |dir: &Path| fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>();
    let mut files = list(&unpacked)?;
    if let [only] = &files[..] {
        if only.file_type()?.is_dir() {
            unpacked = only.path();
            files = list(&unpacked)?;
        }
    }
    for file in files {
        fs::rename(file.path(), dir.join(file.file_name())).context("move UI folder failed")?;
    }
    Ok(())
}

/// Unpack a zip or tar.gz archive into `dir`. One that has files for other
/// places is refused, and links are left out.
///
/// mihomo compat: update_ui.go extract.
fn extract(archive: &[u8], dir: &Path) -> Result<()> {
    let place = |name: &Path| match local_path(name) {
        Some(path) => Ok(dir.join(path)),
        None => bail!("invalid file path: {}", name.display()),
    };
    if archive.starts_with(b"PK\x03\x04") {
        let mut archive = zip::ZipArchive::new(Cursor::new(archive))?;
        for index in 0..archive.len() {
            let mut file = archive.by_index(index)?;
            let path = place(Path::new(file.name()))?;
            if file.is_dir() {
                fs::create_dir_all(path)?;
            } else if file.is_file() {
                write(&path, &mut file)?;
            }
        }
    } else if archive.starts_with(&[0x1f, 0x8b]) {
        for file in tar::Archive::new(GzDecoder::new(archive)).entries()? {
            let mut file = file?;
            let path = place(&file.path()?)?;
            match file.header().entry_type() {
                EntryType::Directory => fs::create_dir_all(path)?,
                EntryType::Regular => write(&path, &mut file)?,
                _ => {}
            }
        }
    } else {
        bail!("unknown or unsupported file type");
    }
    Ok(())
}

fn write(path: &Path, content: &mut impl Read) -> Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    std::io::copy(content, &mut fs::File::create(path)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::test_support::{ask, request, state};
    use super::*;
    use crate::resource::http::test_support::Server;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    /// An archive with files of these names, or links for names that end in
    /// `@`. The content of a file is its name.
    fn zip(names: &[&str]) -> Vec<u8> {
        let mut archive = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for name in names {
            let options = SimpleFileOptions::default();
            if let Some(link) = name.strip_suffix('@') {
                archive.add_symlink(link, "/etc", options).unwrap();
                continue;
            }
            archive.start_file(*name, options).unwrap();
            archive.write_all(name.as_bytes()).unwrap();
        }
        archive.finish().unwrap().into_inner()
    }

    fn tar_gz(names: &[&str]) -> Vec<u8> {
        let gzip = flate2::write::GzEncoder::new(Vec::new(), Default::default());
        let mut archive = tar::Builder::new(gzip);
        for name in names {
            let mut header = tar::Header::new_gnu();
            let link = name.strip_suffix('@');
            let path = link.unwrap_or(name).as_bytes();
            header.as_old_mut().name[..path.len()].copy_from_slice(path);
            if link.is_some() {
                header.set_entry_type(EntryType::Symlink);
                header.set_link_name("/etc").unwrap();
            }
            header.set_size(if link.is_some() { 0 } else { name.len() as u64 });
            header.set_cksum();
            let content = if link.is_some() { "" } else { name };
            archive.append(&header, content.as_bytes()).unwrap();
        }
        archive.into_inner().unwrap().finish().unwrap()
    }

    /// What a path of Windows would be elsewhere.
    fn as_on_unix(path: &Path) -> String {
        let path = path.display().to_string();
        match cfg!(windows) {
            true => path.replace('\\', "/").replace("C:", ""),
            false => path,
        }
    }

    /// The files below `dir`, by their paths.
    fn files(dir: &Path) -> Vec<String> {
        fn visit(dir: &Path, top: &Path, files: &mut Vec<String>) {
            for file in fs::read_dir(dir).unwrap() {
                let path = file.unwrap().path();
                match path.symlink_metadata().unwrap().is_dir() {
                    true => visit(&path, top, files),
                    false => files.push(as_on_unix(path.strip_prefix(top).unwrap())),
                }
            }
        }
        let mut found = Vec::new();
        visit(dir, dir, &mut found);
        found.sort();
        found
    }

    /// Regression: files of the dashboard before stayed among the new ones, and
    /// a tar.gz was no archive.
    #[test]
    fn a_dashboard_replaces_the_one_before() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join("ui/board");
        for (archive, expected) in [
            (
                zip(&["b-1/index.html", "b-1/js/a.js"]),
                &["index.html", "js/a.js"][..],
            ),
            (zip(&["index.html", "js/b.js"]), &["index.html", "js/b.js"]),
            (
                tar_gz(&["b-2/index.html", "b-2/c.js"]),
                &["c.js", "index.html"],
            ),
            (tar_gz(&["./index.html"]), &["index.html"]),
            (zip(&["index.html", "etc@"]), &["index.html"]),
            (tar_gz(&["index.html", "etc@"]), &["index.html"]),
        ] {
            install(&archive, &dir).unwrap();
            let _ = fs::remove_dir(dir.join(UNPACKED));
            assert_eq!(files(&dir), expected);
        }
    }

    /// Regression: an entry `a/../b` was fine, and with the `a/` that all have
    /// in common taken away it was `../b`.
    #[test]
    fn a_dashboard_stays_in_its_directory() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join("ui");
        install(&zip(&["a/index.html"]), &dir).unwrap();
        for name in ["../evil", "a/../../evil", "/evil", "a/b/../../../evil"] {
            for archive in [
                zip(&["a/index.html", name]),
                tar_gz(&["a/index.html", name]),
            ] {
                let error = format!("{:#}", install(&archive, &dir).unwrap_err());
                assert!(error.contains("invalid file path"), "{name}: {error}");
                let _ = fs::remove_dir_all(dir.join(UNPACKED));
                assert_eq!(files(home.path()), ["ui/index.html"], "{name}");
            }
        }
        install(&zip(&["a/index.html", "a/../evil"]), &dir).unwrap();
        assert!(!home.path().join("evil").exists());
        for page in [&b"<html>404</html>"[..], b"PK", b""] {
            assert!(install(page, &dir).is_err());
        }
    }

    /// Regression: `/ui` was not found, a dashboard next to others was looked
    /// for at `/board/`, and all of it was missing if there was none when the
    /// core started.
    ///
    /// mihomo compat: hub/route/server.go router.
    #[tokio::test]
    async fn dashboards_are_found_below_ui() {
        let home = tempfile::tempdir().unwrap();
        let state = state(home.path(), "external-ui: ui").await;
        let api = super::super::router(Some("secret".into()), state.clone());
        let get = |path: &str| {
            let (api, request) = (api.clone(), request("GET", path, ""));
            async move {
                let Ok(response) = api.oneshot(request).await;
                let location = response.headers().get(LOCATION);
                let location = location.map_or("", |path| path.to_str().unwrap());
                (response.status().as_u16(), location.to_string())
            }
        };
        assert_eq!(get("/ui/board/").await.0, 404);
        install(
            &zip(&["b/index.html", "b/a b.js"]),
            &home.path().join("ui/board"),
        )
        .unwrap();
        for (path, status, location) in [
            ("/ui", 307, "/ui/"),
            ("/ui/board", 307, "/ui/board/"),
            ("/ui/board?a=b", 307, "/ui/board/?a=b"),
            ("/ui/board/", 200, ""),
            ("/ui/board/a%20b.js?v=1", 200, ""),
            ("/ui/board/gone", 404, ""),
            ("/ui/../config.yaml", 404, ""),
            ("/ui/%2e%2e/config.yaml", 404, ""),
        ] {
            assert_eq!(get(path).await, (status, location.to_string()), "{path}");
        }
        let (_, page) = ask(&state, "GET", "/ui/board/", "").await;
        assert_eq!(page, "b/index.html");

        let http = HttpClient::default();
        state.app.reload_from_str("{}", &http, true).await.unwrap();
        assert_eq!(get("/ui/board/").await.0, 404);
    }

    /// mihomo compat: component/updater/update_ui.go.
    #[tokio::test]
    async fn a_dashboard_is_downloaded_if_it_is_missing_or_wanted() {
        let home = tempfile::tempdir().unwrap();
        let server = Server::start(zip(&["b/index.html"])).await;
        let yaml = format!(
            "{{external-ui-name: board, external-ui-url: '{}'}}",
            server.url("/")
        );
        let state = state(home.path(), &yaml).await;
        let board = home.path().join("ui/board");
        let start = || download_if_missing(state.app.clone(), HttpClient::default());
        // What a core that was stopped in the middle left is no dashboard.
        fs::create_dir_all(board.join(UNPACKED)).unwrap();
        fs::write(board.join(UNPACKED).join("x"), "").unwrap();
        start().await;
        assert_eq!(files(&board), ["index.html"]);
        start().await;
        assert_eq!(server.requests().len(), 1);

        server.answer(zip(&["b/new.html"]));
        let updated = ask(&state, "POST", "/upgrade/ui", "").await;
        assert_eq!(updated, (StatusCode::OK, r#"{"status":"ok"}"#.to_string()));
        assert_eq!(files(&board), ["new.html"]);
        server.answer("<html>");
        let failed = ask(&state, "POST", "/upgrade/ui", "").await;
        let message = "can't extract compressed file: unknown or unsupported file type";
        let message = json!({ "message": message }).to_string();
        assert_eq!(failed, (StatusCode::INTERNAL_SERVER_ERROR, message));
        assert_eq!(files(&board), ["new.html"]);
    }

    /// Regression: with `external-ui: .` an update deleted the config, the
    /// lists and the databases.
    #[tokio::test]
    async fn a_dashboard_does_not_replace_the_home_directory() {
        let server = Server::start(zip(&["b/index.html"])).await;
        // It takes a privilege to make a link on Windows.
        let link = cfg!(unix).then_some("link");
        for dir in [".", "ui/.."].into_iter().chain(link) {
            let home = tempfile::tempdir().unwrap();
            fs::create_dir(home.path().join("ui")).unwrap();
            #[cfg(unix)]
            std::os::unix::fs::symlink(".", home.path().join("link")).unwrap();
            fs::write(home.path().join("config.yaml"), "").unwrap();
            let yaml = format!(
                "{{external-ui: '{dir}', external-ui-url: '{}'}}",
                server.url("/")
            );
            let state = state(home.path(), &yaml).await;
            let (status, answer) = ask(&state, "POST", "/upgrade/ui", "").await;
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{dir}");
            assert!(answer.contains("a directory of its own"), "{answer}");
            assert!(home.path().join("config.yaml").exists(), "{dir}");
        }

        let top = tempfile::tempdir().unwrap();
        let [ui, safe] = ["safe/ui", "safe"].map(|name| top.path().join(name));
        fs::create_dir_all(&ui).unwrap();
        for (dir, expected) in [(&*ui, false), (&*safe, true), (top.path(), true)] {
            assert_eq!(is_shared(dir, &[safe.clone()]), expected, "{dir:?}");
        }
    }

    /// Regression: an update deletes what is in the directory, wherever a
    /// config from someone else said that is.
    ///
    /// mihomo compat: config.go parseController.
    #[test]
    fn dashboards_are_kept_in_safe_places() {
        let home = Path::new(if cfg!(windows) {
            "C:/etc/core"
        } else {
            "/etc/core"
        });
        let dir = |yaml: &str| {
            let config = MiemieConfig::parse_str(yaml).unwrap();
            as_on_unix(&match download_dir(&config, home) {
                Ok(dir) => dir,
                Err(e) => e.to_string().lines().next().unwrap().into(),
            })
        };
        for (yaml, expected) in [
            ("{}", "/etc/core/ui"),
            ("external-ui: ''", "/etc/core/ui"),
            ("external-ui: pages", "/etc/core/pages"),
            (
                "{external-ui: pages, external-ui-name: a/b}",
                "/etc/core/pages/a/b",
            ),
            ("external-ui-name: board", "/etc/core/ui/board"),
            (
                "external-ui: /etc",
                "path is not subpath of home directory or SAFE_PATHS: /etc ",
            ),
            (
                "external-ui: ../x",
                "path is not subpath of home directory or SAFE_PATHS: /etc/core/../x ",
            ),
            (
                "{external-ui: pages, external-ui-name: ../..}",
                "external UI name is not local: ../..",
            ),
            (
                "external-ui-name: /etc",
                "external UI name is not local: /etc",
            ),
        ] {
            assert_eq!(dir(yaml), expected, "{yaml}");
        }
    }
}
