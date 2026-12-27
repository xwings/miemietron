//! Files the core looks after for the config: the lists of rule and proxy
//! providers, downloaded when they are due and kept on disk.

pub mod http;

use std::collections::HashMap;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use anyhow::{anyhow, Context, Result};
use md5::{Digest, Md5};
use parking_lot::Mutex;
use tracing::{debug, error, info, warn};

use self::http::{Download, HttpClient};

/// mihomo compat: component/resource/vehicle.go DefaultHttpTimeout.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(20);

/// The first step of the wait between failed updates, which doubles each time.
const RETRY_STEP: Duration = Duration::from_secs(10);

/// The file behind a provider.
///
/// mihomo compat: component/resource/fetcher.go `Fetcher` with the vehicles of
/// vehicle.go. A local file is read again on request only; mihomo watches it.
#[derive(Debug)]
pub struct Resource {
    name: String,
    path: PathBuf,
    /// Where the file comes from; `None` if the user looks after it.
    remote: Option<Remote>,
    state: Mutex<State>,
    /// Held during an update: one asked for through the controller may meet a
    /// scheduled one.
    updating: tokio::sync::Mutex<()>,
}

/// How to download a [`Resource`].
#[derive(Debug, Clone, Default)]
pub struct Remote {
    pub url: String,
    /// How long a copy is good for; zero for ever.
    pub interval: Duration,
    /// See [`Download`] for these.
    pub proxy: Option<String>,
    pub headers: HashMap<String, Vec<String>>,
    pub size_limit: usize,
}

#[derive(Debug, Default)]
struct State {
    /// Digest of the content in use.
    digest: Option<[u8; 16]>,
    updated_at: Option<SystemTime>,
    /// Failed updates since the last good one.
    failures: u32,
}

impl Resource {
    /// A file the user keeps at `path`.
    pub fn file(name: &str, path: &str, home_dir: &Path) -> Result<Self> {
        Ok(Self::new(name, safe_path(home_dir, path)?, None))
    }

    /// A file to download, with a copy at `path`. Without one, the copy goes
    /// to a file in `<home>/<kind>/` named after the URL.
    ///
    /// mihomo compat: constant/path.go GetPathByHash.
    pub fn remote(
        name: &str,
        path: Option<&str>,
        remote: Remote,
        home_dir: &Path,
        kind: &str,
    ) -> Result<Self> {
        let path = match path.filter(|path| !path.is_empty()) {
            Some(path) => safe_path(home_dir, path)?,
            None => {
                let digest = hex::encode(Md5::digest(&remote.url));
                home_dir.join(kind).join(digest)
            }
        };
        Ok(Self::new(name, path, Some(remote)))
    }

    fn new(name: &str, path: PathBuf, remote: Option<Remote>) -> Self {
        Self {
            name: name.to_string(),
            path,
            remote,
            state: Mutex::default(),
            updating: tokio::sync::Mutex::default(),
        }
    }

    /// mihomo compat: constant/provider/interface.go VehicleType.String.
    pub fn vehicle_type(&self) -> &'static str {
        match self.remote {
            Some(_) => "HTTP",
            None => "File",
        }
    }

    /// When the content in use was last known to be current.
    pub fn updated_at(&self) -> Option<SystemTime> {
        self.state.lock().updated_at
    }

    /// Hand the file on disk to `load`. False if there is none yet and it is
    /// to be downloaded.
    ///
    /// mihomo compat: fetcher.go Initial, which dates the content by the file.
    pub fn load_copy(&self, load: impl FnOnce(&[u8]) -> Result<()>) -> Result<bool> {
        let content = match std::fs::read(&self.path) {
            Ok(content) => content,
            Err(e) if e.kind() == ErrorKind::NotFound && self.remote.is_some() => return Ok(false),
            Err(e) => return Err(e).with_context(|| self.path.display().to_string()),
        };
        load(&content)?;
        let modified = std::fs::metadata(&self.path).and_then(|m| m.modified());
        *self.state.lock() = State {
            digest: Some(Md5::digest(&content).into()),
            updated_at: Some(modified.unwrap_or_else(|_| SystemTime::now())),
            failures: 0,
        };
        Ok(true)
    }

    /// Whether the first attempt to download what the disk has no copy of is
    /// still to come.
    pub fn is_pending(&self) -> bool {
        let state = self.state.lock();
        self.remote.is_some() && state.digest.is_none() && state.failures == 0
    }

    /// Get the content anew and hand it to `load` if it changed, which is
    /// returned. What `load` refuses does not get to the disk.
    ///
    /// mihomo compat: fetcher.go Update and loadBuf. If only the copy cannot
    /// be written the content is used all the same, where mihomo drops it.
    pub async fn update(
        &self,
        http: &HttpClient,
        load: impl FnOnce(&[u8]) -> Result<()>,
    ) -> Result<bool> {
        let _updating = self.updating.lock().await;
        let updated = self.pull(http, load).await;
        if updated.is_err() {
            self.state.lock().failures += 1;
        }
        updated
    }

    async fn pull(
        &self,
        http: &HttpClient,
        load: impl FnOnce(&[u8]) -> Result<()>,
    ) -> Result<bool> {
        let content = match &self.remote {
            Some(remote) => {
                http.download(&Download {
                    url: &remote.url,
                    proxy: remote.proxy.as_deref(),
                    headers: &remote.headers,
                    size_limit: remote.size_limit,
                    timeout: DOWNLOAD_TIMEOUT,
                })
                .await?
            }
            None => tokio::fs::read(&self.path).await?,
        };
        let digest: [u8; 16] = Md5::digest(&content).into();
        let changed = self.state.lock().digest != Some(digest);
        if changed {
            load(&content)?;
        }
        // The next start tells the age of the copy by the file's date.
        if self.remote.is_some() && (changed || touch(&self.path).is_err()) {
            if let Err(e) = write_file(&self.path, &content).await {
                warn!("[Provider] {}: {}: {e}", self.name, self.path.display());
            }
        }
        *self.state.lock() = State {
            digest: Some(digest),
            updated_at: Some(SystemTime::now()),
            failures: 0,
        };
        Ok(changed)
    }

    /// Wait until the content is due for an update and [`update`] it. `None`
    /// if it never will be, else whether it changed.
    ///
    /// mihomo compat: fetcher.go pullLoop and updateWithLog.
    ///
    /// [`update`]: Self::update
    pub async fn next_update(
        &self,
        http: &HttpClient,
        load: impl FnOnce(&[u8]) -> Result<()>,
    ) -> Option<bool> {
        let wait = self.due_in()?;
        let name = &self.name;
        if wait.is_zero() && self.updated_at().is_some() {
            warn!("[Provider] {name} not updated for a long time, force refresh");
        }
        tokio::time::sleep(wait).await;
        let updated = self.update(http, load).await;
        match &updated {
            Ok(true) => info!("[Provider] {name}'s content update"),
            Ok(false) => debug!("[Provider] {name}'s content doesn't change"),
            Err(e) => error!("[Provider] {name} pull error: {e:#}"),
        }
        Some(updated.unwrap_or(false))
    }

    /// How long until the content is to be downloaded; `None` for never.
    fn due_in(&self) -> Option<Duration> {
        let interval = self.remote.as_ref()?.interval;
        if self.is_pending() {
            return Some(Duration::ZERO);
        }
        if interval.is_zero() {
            return None;
        }
        let state = self.state.lock();
        // mihomo compat: slowdown.Backoff.ForAttempt as fetcher.go sets it up.
        if state.failures > 0 {
            let factor = 2u32.checked_pow(state.failures).unwrap_or(u32::MAX);
            return Some(RETRY_STEP.saturating_mul(factor).min(interval));
        }
        // A date in the future says nothing about the age.
        let age = state.updated_at.and_then(|at| at.elapsed().ok());
        Some(interval.saturating_sub(age.unwrap_or_default()))
    }
}

/// Where a link leads to in the end, also if there is nothing yet: OpenClash
/// keeps files in memory on routers with little flash, and those are gone after
/// a restart.
fn follow_links(path: &Path) -> PathBuf {
    let mut path = path.to_path_buf();
    // The kernel gives up after as many.
    for _ in 0..40 {
        let Ok(target) = std::fs::read_link(&path) else {
            break;
        };
        path = path.parent().unwrap_or(Path::new("")).join(target);
    }
    path
}

/// Replace a file in one step, so that no one sees half of it. A link to a file
/// stays one.
pub async fn write_file(path: &Path, content: &[u8]) -> std::io::Result<()> {
    // Two may be at it at the same time, one of them for the config before.
    static WRITES: AtomicUsize = AtomicUsize::new(0);

    if let Some(dir) = path.parent() {
        tokio::fs::create_dir_all(dir).await?;
    }
    let path = follow_links(path);
    let mut partial = path.clone().into_os_string();
    partial.push(format!(".tmp-{}", WRITES.fetch_add(1, Ordering::Relaxed)));
    let written = match tokio::fs::write(&partial, content).await {
        Ok(()) => tokio::fs::rename(&partial, &path).await,
        Err(e) => Err(e),
    };
    if written.is_err() {
        // On a full disk every bit counts.
        let _ = tokio::fs::remove_file(&partial).await;
    }
    written
}

/// Date a file now.
pub fn touch(path: &Path) -> std::io::Result<()> {
    let file = std::fs::File::options().write(true).open(path)?;
    file.set_modified(SystemTime::now())
}

/// Where a path of the config is. The core writes downloads there, so a config
/// from someone else must not get to name just any file: only those in the
/// home directory and in the directories of `SAFE_PATHS`.
///
/// mihomo compat: constant/path.go Resolve and IsSafePath.
pub fn safe_path(home_dir: &Path, path: &str) -> Result<PathBuf> {
    let path = home_dir.join(path);
    let is_true = |v: String| matches!(&v[..], "1" | "t" | "T" | "true" | "TRUE" | "True");
    if std::env::var("SKIP_SAFE_PATH_CHECK").is_ok_and(is_true) {
        return Ok(path);
    }
    let safe = safe_dirs(home_dir);
    if safe.iter().any(|dir| is_inside(&path, dir)) {
        return Ok(path);
    }
    let allowed: Vec<_> = safe.iter().map(|dir| dir.to_string_lossy()).collect();
    Err(anyhow!(
        "path is not subpath of home directory or SAFE_PATHS: {} \n allowed paths: [{}]",
        path.display(),
        allowed.join(" ")
    ))
}

/// The home directory and those of `SAFE_PATHS`.
pub fn safe_dirs(home_dir: &Path) -> Vec<PathBuf> {
    with_listed(home_dir, &std::env::var("SAFE_PATHS").unwrap_or_default())
}

/// `listed` as the PATH of the system is.
fn with_listed(home_dir: &Path, listed: &str) -> Vec<PathBuf> {
    let separator = if cfg!(windows) { ';' } else { ':' };
    let listed = listed.split(separator).map(str::trim);
    let listed = listed.filter(|dir| !dir.is_empty()).map(PathBuf::from);
    std::iter::once(home_dir.to_path_buf())
        .chain(listed)
        .collect()
}

fn is_inside(path: &Path, dir: &Path) -> bool {
    dir.is_absolute() && without_dots(path).starts_with(without_dots(dir))
}

/// `path` without detours, unless it leads out of the directory it starts in.
///
/// mihomo compat: Go's filepath.IsLocal.
pub fn local_path(path: &Path) -> Option<PathBuf> {
    let path = without_dots(path);
    let is_local = path.components().all(|c| matches!(c, Component::Normal(_)));
    is_local.then_some(path)
}

/// `path` with its `.` and `..` worked out on paper.
fn without_dots(path: &Path) -> PathBuf {
    let mut clean = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir
                if matches!(clean.components().next_back(), Some(Component::Normal(_))) =>
            {
                clean.pop();
            }
            Component::ParentDir if clean.has_root() => {}
            other => clean.push(other),
        }
    }
    clean
}

#[cfg(test)]
mod tests {
    use super::http::test_support::Server;
    use super::*;

    const HOUR: Duration = Duration::from_secs(3600);

    /// A file at `/list` of `server`, to be kept in `<home>/list`.
    fn list(server: &Server, home: &Path, interval: Duration) -> Resource {
        let remote = Remote {
            url: server.url("/list"),
            interval,
            ..Default::default()
        };
        Resource::remote("list", Some("list"), remote, home, "rules").unwrap()
    }

    fn set_modified(path: &Path, at: SystemTime) {
        let file = std::fs::File::options().write(true).open(path).unwrap();
        file.set_modified(at).unwrap();
    }

    /// Regression: on routers with little flash OpenClash keeps the large files
    /// in memory and links to them. An update put the file on the flash. And
    /// two at a time wrote to the same temporary file.
    #[tokio::test]
    async fn files_are_replaced_in_one_step_where_they_are() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("memory/file");
        std::fs::create_dir(dir.path().join("memory")).unwrap();
        // The memory is empty at first, as it is after a restart.
        #[cfg(unix)]
        for content in [b"old", b"new"] {
            let [link, other] = ["link", "other"].map(|name| dir.path().join(name));
            let _ = std::os::unix::fs::symlink("memory/file", &link);
            let _ = std::os::unix::fs::symlink(&link, &other);
            write_file(&other, content).await.unwrap();
            assert_eq!(std::fs::read(&real).unwrap(), content);
            for link in [&link, &other] {
                assert!(link.symlink_metadata().unwrap().is_symlink());
            }
        }

        let contents: Vec<_> = (0..20u8).map(|byte| vec![byte; 300_000]).collect();
        let writes = contents.iter().map(|content| write_file(&real, content));
        for written in futures_util::future::join_all(writes).await {
            written.unwrap();
        }
        assert!(contents.contains(&std::fs::read(&real).unwrap()));
        // Nothing else stays, also if it cannot be put in place.
        std::fs::create_dir(dir.path().join("memory/dir")).unwrap();
        let failed = write_file(&dir.path().join("memory/dir"), b"x").await;
        assert!(failed.is_err());
        assert_eq!(
            std::fs::read_dir(dir.path().join("memory"))
                .unwrap()
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn an_update_keeps_a_copy_and_loads_only_what_changed() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("list");
        let server = Server::start("one").await;
        let list = list(&server, home.path(), HOUR);
        let http = HttpClient::default();

        assert!(!list.load_copy(|_| panic!("there is none")).unwrap());
        assert!(list.is_pending() && list.due_in() == Some(Duration::ZERO));
        assert_eq!(list.updated_at(), None);

        let mut loaded = Vec::new();
        let changed = list.update(&http, |content| {
            loaded = content.to_vec();
            Ok(())
        });
        assert!(changed.await.unwrap());
        assert_eq!(loaded, b"one");
        assert_eq!(std::fs::read(&path).unwrap(), b"one");
        assert!(!list.is_pending());

        // The same again is not loaded; the copy counts as new, though.
        set_modified(&path, SystemTime::now() - 5 * HOUR);
        let same = list.update(&http, |_| panic!("loaded the same again"));
        assert!(!same.await.unwrap());
        let age = std::fs::metadata(&path).unwrap().modified().unwrap();
        assert!(age.elapsed().unwrap() < HOUR);

        server.answer("two");
        assert!(list.update(&http, |_| Ok(())).await.unwrap());
        assert_eq!(std::fs::read(&path).unwrap(), b"two");
    }

    /// Regression: whatever a server sent, an error page included, replaced
    /// the good copy.
    #[tokio::test]
    async fn what_is_refused_does_not_replace_the_copy() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("list");
        std::fs::write(&path, "good").unwrap();
        let server = Server::start("bad").await;
        let list = list(&server, home.path(), HOUR);
        assert!(list.load_copy(|_| Ok(())).unwrap());

        let http = HttpClient::default();
        let refused = list.update(&http, |_| Err(anyhow!("no list")));
        assert_eq!(refused.await.unwrap_err().to_string(), "no list");
        server.answer_with(500, "error");
        let failed = list.update(&http, |_| panic!("loaded an error page"));
        assert!(failed.await.is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"good");
    }

    /// A router's disk may be full. That is no reason to go without the list.
    #[tokio::test]
    async fn content_that_cannot_be_kept_is_used_all_the_same() {
        let home = tempfile::tempdir().unwrap();
        std::fs::write(home.path().join("dir"), "a file").unwrap();
        let server = Server::start("one").await;
        let remote = Remote {
            url: server.url("/list"),
            ..Default::default()
        };
        let path = Some("dir/list");
        let list = Resource::remote("list", path, remote, home.path(), "rules").unwrap();
        let http = HttpClient::default();
        let mut loaded = false;
        let update = list.update(&http, |_| {
            loaded = true;
            Ok(())
        });
        assert!(update.await.unwrap());
        assert!(loaded && !list.is_pending());
    }

    /// mihomo compat: fetcher.go startPullLoop, pullLoop.
    #[tokio::test]
    async fn updates_are_due_by_the_age_of_the_copy() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("list");
        std::fs::write(&path, "one").unwrap();
        let server = Server::start("one").await;
        let due_after = |interval: Duration, modified: SystemTime| {
            set_modified(&path, modified);
            let list = list(&server, home.path(), interval);
            assert!(list.load_copy(|_| Ok(())).unwrap());
            assert_eq!(list.updated_at(), Some(modified));
            list.due_in()
        };
        let now = SystemTime::now();
        let around = |due: Option<Duration>, expected: Duration| {
            let due = due.unwrap();
            assert!(due <= expected && due + Duration::from_secs(30) > expected);
        };
        around(due_after(3 * HOUR, now - HOUR), 2 * HOUR);
        // Regression: a list was never downloaded again.
        assert_eq!(due_after(HOUR, now - 2 * HOUR), Some(Duration::ZERO));
        around(due_after(HOUR, now + 5 * HOUR), HOUR);
        assert_eq!(due_after(Duration::ZERO, now - 9 * HOUR), None);
    }

    /// mihomo compat: slowdown.Backoff{Factor: 2, Min: 10s, Max: interval}.
    #[tokio::test]
    async fn failed_updates_are_tried_again_ever_more_slowly() {
        let home = tempfile::tempdir().unwrap();
        let server = Server::start("one").await;
        server.answer_with(404, "gone");
        let http = HttpClient::default();
        let interval = Duration::from_secs(100);
        let list = list(&server, home.path(), interval);
        for wait in [20, 40, 80, 100, 100] {
            assert!(list.update(&http, |_| Ok(())).await.is_err());
            assert_eq!(list.due_in(), Some(Duration::from_secs(wait)));
            assert!(!list.is_pending());
        }
        server.answer("one");
        assert!(list.update(&http, |_| Ok(())).await.unwrap());
        assert!(list.due_in() > Some(Duration::from_secs(90)));
    }

    #[tokio::test]
    async fn next_update_ends_when_there_is_nothing_more_to_come() {
        let home = tempfile::tempdir().unwrap();
        let server = Server::start("one").await;
        let http = HttpClient::default();
        let list = list(&server, home.path(), Duration::ZERO);
        assert_eq!(list.next_update(&http, |_| Ok(())).await, Some(true));
        assert_eq!(list.next_update(&http, |_| Ok(())).await, None);

        std::fs::write(home.path().join("own"), "one").unwrap();
        let own = Resource::file("own", "own", home.path()).unwrap();
        assert!(own.load_copy(|_| Ok(())).unwrap());
        assert_eq!(own.next_update(&http, |_| Ok(())).await, None);
    }

    /// mihomo compat: constant/path.go GetPathByHash, IsSafePath.
    #[test]
    fn copies_stay_in_the_directories_meant_for_them() {
        let (home, separator) = match cfg!(windows) {
            true => (Path::new("C:/etc/openclash"), ";"),
            false => (Path::new("/etc/openclash"), ":"),
        };
        let remote = Remote {
            url: "https://example.com/list".to_string(),
            ..Default::default()
        };
        let unnamed = Resource::remote("list", None, remote, home, "rules").unwrap();
        assert_eq!(
            unnamed.path,
            home.join("rules/13aeab97c165e766fbdea4ce50dc25eb")
        );

        for path in ["list", "./rules/list", "/etc/openclash/list", "a/../list"] {
            assert!(safe_path(home, path).is_ok(), "{path}");
        }
        for path in [
            "../list",
            "/etc/passwd",
            "a/../../list",
            "/etc/openclash2/a",
        ] {
            assert!(safe_path(home, path).is_err(), "{path}");
        }
        #[cfg(windows)]
        for path in [
            r"..\list",
            "C:list",
            r"D:\list",
            r"\\server\etc\openclash\list",
        ] {
            assert!(safe_path(home, path).is_err(), "{path}");
        }
        // A home directory that is not absolute vouches for nothing.
        assert!(!is_inside(Path::new("list"), Path::new("")));

        for (listed, expected) in [
            ("", &[home][..]),
            (
                "/usr/share: /b ::",
                &[home, Path::new("/usr/share"), Path::new("/b")],
            ),
        ] {
            let listed = listed.replace(':', separator);
            assert_eq!(with_listed(home, &listed), expected);
        }
    }
}
