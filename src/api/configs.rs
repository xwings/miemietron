use axum::{
    body::Bytes,
    extract::{Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use ipnet::IpNet;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use tracing::{error, info};

use super::{bad_request, decode_body, refusal, ApiState};
use crate::config::TunConfig;
use crate::logging;
use crate::resource::safe_path;
use crate::rules::geodata;
use crate::transport::tcp;

pub async fn get_configs(State(state): State<ApiState>) -> Json<Value> {
    let config = state.app.config();
    let rt = state.app.runtime_config.read();

    // mihomo compat: GeoXUrl serializes as `geo-ip` / `geo-site` / `mmdb` /
    // `asn` (config.go:94-99), with the MetaCubeX default URLs when unset
    // (config.go:571-576).
    let geox_url = json!({
        "geo-ip": geodata::url(&config, "geoip"),
        "mmdb": geodata::url(&config, "mmdb"),
        "asn": geodata::url(&config, "asn"),
        "geo-site": geodata::url(&config, "geosite"),
    });

    Json(json!({
        "port": config.port,
        "socks-port": config.socks_port,
        "redir-port": config.redir_port,
        "tproxy-port": config.tproxy_port,
        "mixed-port": config.mixed_port,
        "skip-auth-prefixes": config.skip_auth_prefixes,
        "lan-allowed-ips": config.lan_allowed_ips,
        "lan-disallowed-ips": config.lan_disallowed_ips,
        "allow-lan": config.allow_lan,
        "bind-address": config.bind_address,
        "mode": rt.mode,
        "log-level": rt.log_level,
        "ipv6": state.app.dns_resolver().ipv6(),
        "unified-delay": config.unified_delay,
        "routing-mark": config.routing_mark.unwrap_or(0),
        "tun": {
            "enable": config.tun.enable,
            "device": config.tun.device,
            "stack": config.tun.stack,
            "dns-hijack": config.tun.dns_hijack,
            "auto-route": config.tun.auto_route,
            "auto-detect-interface": config.tun.auto_detect_interface,
            "mtu": config.tun.mtu,
        },
        "interface-name": tcp::configured_interface().unwrap_or_default(),
        "geodata-mode": config.geodata_mode,
        "geox-url": geox_url,
        "geo-auto-update": config.geo_auto_update,
        "geo-update-interval": config.geo_update_interval,
        "tcp-concurrent": tcp::tcp_concurrent(),
        "find-process-mode": rt.find_process_mode,
        "sniffing": rt.sniffing,
    }))
}

#[derive(Deserialize, Default)]
pub struct PutConfigsQuery {
    force: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct PutConfigsBody {
    path: String,
    payload: String,
}

/// PUT /configs — full config reload.
///
/// mihomo compat: hub/route/configs.go `updateConfigs`. A non-empty `payload`
/// is the config itself; otherwise `path` names it, and an empty `path` means
/// the file the core was started with — which is what both dashboards send
/// for "reload config" (`{"path": "", "payload": ""}`). The body is decoded
/// whatever its Content-Type says.
pub async fn put_configs(
    State(state): State<ApiState>,
    Query(query): Query<PutConfigsQuery>,
    body: Bytes,
) -> Response {
    let Some(body) = decode_body::<PutConfigsBody>(&body) else {
        return bad_request();
    };
    let force = query.force.as_deref() == Some("true");
    let (app, http) = (&state.app, state.http());

    let result = if !body.payload.is_empty() {
        info!(
            "PUT /configs: reloading from payload ({} bytes, force={})",
            body.payload.len(),
            force
        );
        app.reload_from_str(&body.payload, &http, force).await
    } else {
        let path = if body.path.is_empty() {
            app.config_path.read().clone()
        } else {
            if !std::path::Path::new(&body.path).is_absolute() {
                return refusal(StatusCode::BAD_REQUEST, "path is not a absolute path");
            }
            match safe_path(&app.home_dir, &body.path) {
                Ok(path) => path,
                Err(e) => return refusal(StatusCode::BAD_REQUEST, &e.to_string()),
            }
        };
        info!(
            "PUT /configs: reloading from path: {} (force={})",
            path.display(),
            force
        );
        app.reload_from_path(&path, &http, force).await
    };

    match result {
        Ok(()) => {
            info!("PUT /configs: reload successful");
            // mihomo compat: 204 with an EMPTY body. OpenClash's live-config
            // reload (`PUT /configs?force=true`) treats any non-empty response
            // as "Switch Failed".
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => {
            error!("PUT /configs: reload failed: {}", e);
            refusal(StatusCode::BAD_REQUEST, &e.to_string())
        }
    }
}

/// What PATCH /configs can change.
///
/// mihomo compat: hub/route/configs.go configSchema.
#[derive(Deserialize, Default)]
#[serde(default, rename_all = "kebab-case")]
struct ConfigPatch {
    port: Option<u16>,
    socks_port: Option<u16>,
    redir_port: Option<u16>,
    tproxy_port: Option<u16>,
    mixed_port: Option<u16>,
    tun: Option<Map<String, Value>>,
    allow_lan: Option<bool>,
    skip_auth_prefixes: Option<Vec<IpNet>>,
    lan_allowed_ips: Option<Vec<IpNet>>,
    lan_disallowed_ips: Option<Vec<IpNet>>,
    bind_address: Option<String>,
    mode: Option<String>,
    log_level: Option<String>,
    ipv6: Option<bool>,
    sniffing: Option<bool>,
    tcp_concurrent: Option<bool>,
    find_process_mode: Option<String>,
    interface_name: Option<String>,
}

/// The TUN settings after a patch. One that does not say `enable` turns it off.
///
/// mihomo compat: configs.go pointerOrDefaultTun.
fn patched_tun(tun: &TunConfig, patch: &Map<String, Value>) -> serde_json::Result<TunConfig> {
    let mut patched = serde_json::to_value(tun)?;
    patched["enable"] = false.into();
    for (name, value) in patch {
        if !value.is_null() {
            patched[name] = value.clone();
        }
    }
    serde_json::from_value(patched)
}

/// PATCH /configs — change settings until the next reload. If one of them is
/// not valid, none is changed.
///
/// mihomo compat: hub/route/configs.go patchConfigs.
pub async fn patch_configs(State(state): State<ApiState>, body: Bytes) -> Response {
    let Some(mut patch) = decode_body::<ConfigPatch>(&body) else {
        return bad_request();
    };
    let is_one_of = |setting: &mut Option<String>, known: fn(&str) -> bool| match setting {
        Some(value) => {
            value.make_ascii_lowercase();
            known(value)
        }
        None => true,
    };
    let is_valid = is_one_of(&mut patch.mode, |mode| {
        matches!(mode, "rule" | "global" | "direct")
    }) && is_one_of(&mut patch.log_level, |level| {
        logging::parse_level(level).is_some()
    }) && is_one_of(&mut patch.find_process_mode, |mode| {
        matches!(mode, "always" | "strict" | "off")
    }) && patch
        .tun
        .iter()
        .all(|tun| patched_tun(&state.app.config().tun, tun).is_ok());
    if !is_valid {
        return bad_request();
    }

    if let Some(sniffing) = patch.sniffing {
        info!("sniffing changed to {sniffing}");
        state.app.runtime_config.write().sniffing = sniffing;
    }
    if let Some(tcp_concurrent) = patch.tcp_concurrent {
        info!("tcp-concurrent changed to {tcp_concurrent}");
        tcp::set_tcp_concurrent(tcp_concurrent);
    }
    if let Some(name) = &patch.interface_name {
        info!("interface-name changed to {name}");
        tcp::set_configured_interface(name);
    }
    if let Some(mode) = patch.mode.take() {
        let mut settings = state.app.runtime_config.write();
        if settings.mode != mode {
            info!("Tunnel mode changed: {} -> {mode}", settings.mode);
            settings.mode = mode;
        }
    }
    if let Some(mode) = patch.find_process_mode.take() {
        info!("find-process-mode changed to {mode}");
        state.app.runtime_config.write().find_process_mode = mode;
    }
    if let Some(level) = patch.log_level.take() {
        let mut settings = state.app.runtime_config.write();
        if settings.log_level != level {
            info!("Log level changed: {} -> {level}", settings.log_level);
            logging::set_level(&level);
            settings.log_level = level;
        }
    }
    if let Some(ipv6) = patch.ipv6 {
        info!("ipv6 changed to {ipv6}");
        state.app.dns_resolver().set_ipv6(ipv6);
    }

    let ports = [
        patch.port,
        patch.socks_port,
        patch.redir_port,
        patch.tproxy_port,
        patch.mixed_port,
    ];
    let lists = [
        &patch.skip_auth_prefixes,
        &patch.lan_allowed_ips,
        &patch.lan_disallowed_ips,
    ];
    if ports.iter().any(Option::is_some)
        || lists.iter().any(|list| list.is_some())
        || patch.allow_lan.is_some()
        || patch.bind_address.is_some()
        || patch.tun.is_some()
    {
        let change = |config: &mut crate::MiemieConfig| {
            fn set<T>(setting: &mut T, value: Option<T>) {
                if let Some(value) = value {
                    *setting = value;
                }
            }
            set(&mut config.port, patch.port);
            set(&mut config.socks_port, patch.socks_port);
            set(&mut config.redir_port, patch.redir_port);
            set(&mut config.tproxy_port, patch.tproxy_port);
            set(&mut config.mixed_port, patch.mixed_port);
            set(&mut config.allow_lan, patch.allow_lan);
            set(&mut config.bind_address, patch.bind_address);
            set(&mut config.skip_auth_prefixes, patch.skip_auth_prefixes);
            set(&mut config.lan_allowed_ips, patch.lan_allowed_ips);
            set(&mut config.lan_disallowed_ips, patch.lan_disallowed_ips);
            // On top of what a reload has made of them in the meantime.
            let tun = patch
                .tun
                .and_then(|tun| patched_tun(&config.tun, &tun).ok());
            set(&mut config.tun, tun);
        };
        info!("PATCH /configs: listeners changed");
        state.app.change_inbound(&state.conn_manager, change).await;
    }

    StatusCode::NO_CONTENT.into_response()
}

/// POST /configs/geo (and /upgrade/geo) — download the geo databases in use
/// anew.
///
/// mihomo compat: hub/route/configs.go updateGeoDatabases.
pub async fn post_configs_geo(State(state): State<ApiState>) -> Response {
    let rule_engine = state.app.rule_engine();
    match rule_engine.geodata().update(&state.http()).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => refusal(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_support::{ask, state};
    use super::*;
    use crate::common::listen::{self, test_support::free_addr};
    use crate::resource::http::test_support::Server;
    use crate::rules::test_support::geosite;
    use std::net::Ipv4Addr;
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpSocket};
    use tokio::time::{sleep, timeout};

    async fn shown(state: &ApiState) -> Value {
        let Json(shown) = get_configs(State(state.clone())).await;
        shown
    }

    async fn patch(state: &ApiState, body: Value) -> StatusCode {
        ask(state, "PATCH", "/configs", &body.to_string()).await.0
    }

    /// Regression: `sniffing` and `find-process-mode` were shown as changed,
    /// also after a reload, and changed nothing.
    ///
    /// mihomo compat: hub/route/configs.go patchConfigs.
    #[tokio::test]
    async fn patched_settings_last_until_the_next_reload() {
        let home = tempfile::tempdir().unwrap();
        let state = state(home.path(), "mode: rule").await;
        let settings = || async {
            let shown = shown(&state).await;
            let names = ["mode", "find-process-mode", "sniffing", "allow-lan"];
            names.map(|name| shown[name].clone())
        };
        let initial = [json!("rule"), json!("strict"), json!(false), json!(false)];
        assert_eq!(settings().await, initial);

        let body = json!({"mode": "Global", "find-process-mode": "Off", "sniffing": true, "allow-lan": true});
        assert_eq!(patch(&state, body).await, StatusCode::NO_CONTENT);
        let patched = [json!("global"), json!("off"), json!(true), json!(true)];
        assert_eq!(settings().await, patched);

        let reload = r#"{"payload": "mode: rule\n"}"#;
        let (status, _) = ask(&state, "PUT", "/configs?force=true", reload).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(settings().await, initial);
    }

    /// Regression: a value of the wrong type was ignored, and so was what else
    /// the request asked for. An unknown name was refused after half of it.
    #[tokio::test]
    async fn a_patch_with_a_mistake_changes_nothing() {
        let home = tempfile::tempdir().unwrap();
        let state = state(home.path(), "mode: rule").await;
        let before = shown(&state).await;
        for mistake in [
            json!({"mode": 5}),
            json!({"mode": "script"}),
            json!({"log-level": "loud"}),
            json!({"find-process-mode": "sometimes"}),
            json!({"allow-lan": "yes"}),
            json!({"mixed-port": 70000}),
            json!({"lan-allowed-ips": ["home"]}),
            json!({"tun": true}),
            json!({"tun": {"mtu": "large"}}),
        ] {
            let mut body = json!({"mode": "global", "sniffing": true, "bind-address": "::1"});
            let (name, value) = mistake.as_object().unwrap().iter().next().unwrap();
            body[name] = value.clone();
            assert_eq!(patch(&state, body).await, StatusCode::BAD_REQUEST, "{name}");
            assert_eq!(shown(&state).await, before, "{name}");
        }
        for body in ["", "[]", "null", "mode"] {
            let refused = ask(&state, "PATCH", "/configs", body).await;
            let expected = r#"{"message":"Body invalid"}"#.to_string();
            assert_eq!(refused, (StatusCode::BAD_REQUEST, expected), "{body}");
        }
    }

    /// Regression: ports, `bind-address` and the lists of who may connect took
    /// a restart, and `allow-lan` was only shown as changed.
    #[tokio::test]
    async fn listeners_follow_a_patch() {
        let home = tempfile::tempdir().unwrap();
        let state = state(home.path(), "mode: rule").await;
        let addr = free_addr();
        let port = addr.port();
        // Whether a client from `ip` is served that asks for a proxy there.
        let is_served = |ip: Ipv4Addr| async move {
            let client = TcpSocket::new_v4()?;
            client.bind((ip, 0).into())?;
            let mut client = client.connect((ip, port).into()).await?;
            client.write_all(b"\x05\x01\x00").await?;
            client.read_exact(&mut [0; 2]).await
        };
        for (body, served) in [
            (json!({"mixed-port": port}), [true, false]),
            (json!({"allow-lan": true}), [true, true]),
            (json!({"bind-address": "127.0.0.2"}), [false, true]),
            (json!({"bind-address": "*"}), [true, true]),
            // The other one is in the list of those who may not.
            (
                json!({"lan-disallowed-ips": ["127.0.0.2/32"]}),
                [true, false],
            ),
            (json!({"lan-allowed-ips": ["192.0.2.0/24"]}), [false, false]),
        ] {
            assert_eq!(patch(&state, body.clone()).await, StatusCode::NO_CONTENT);
            let shown = shown(&state).await;
            for (name, value) in body.as_object().unwrap() {
                assert_eq!(&shown[name], value);
            }
            let as_expected = async {
                for (last, expected) in [1, 2].into_iter().zip(served) {
                    while is_served([127, 0, 0, last].into()).await.is_ok() != expected {
                        sleep(Duration::from_millis(5)).await;
                    }
                }
            };
            let as_expected = timeout(Duration::from_secs(5), as_expected).await;
            assert!(as_expected.is_ok(), "{body}");
        }

        let off = json!({"mixed-port": 0});
        assert_eq!(patch(&state, off).await, StatusCode::NO_CONTENT);
        assert!(listen::tcp(addr).is_ok());
    }

    /// Regression: a patch of the TUN that came in while a reload was under way
    /// brought back what the config before had for the rest of it.
    #[tokio::test]
    async fn a_patch_comes_on_top_of_a_reload() {
        let home = tempfile::tempdir().unwrap();
        let state = state(home.path(), "tun: {device: old}").await;
        // The reload has to wait for a database.
        let source = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let yaml = format!(
            "tun: {{device: new}}\ngeox-url: {{geosite: 'http://{}/'}}\nrules: ['GEOSITE,a,REJECT']\n",
            source.local_addr().unwrap()
        );
        let reload = async {
            let http = state.http();
            state.app.reload_from_str(&yaml, &http, true).await.unwrap();
        };
        let patched = async {
            let (mut download, _) = source.accept().await.unwrap();
            let body = json!({"tun": {"mtu": 1400}});
            let sent = patch(&state, body);
            let answer = async {
                sleep(Duration::from_millis(100)).await;
                assert_eq!(state.app.config().tun.device, "old");
                let sites = geosite(&[("a", "a.example")]);
                let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", sites.len());
                let answer = [head.as_bytes(), &sites].concat();
                download.write_all(&answer).await.unwrap();
            };
            assert_eq!(tokio::join!(sent, answer).0, StatusCode::NO_CONTENT);
        };
        tokio::join!(reload, patched);
        let tun = &state.app.config().tun;
        assert_eq!((&tun.device[..], tun.mtu), ("new", 1400));
    }

    /// mihomo compat: configs.go pointerOrDefaultTun.
    #[test]
    fn a_patch_of_the_tun_keeps_what_it_does_not_name() {
        let tun: TunConfig = serde_yaml::from_str(
            "{enable: true, device: utun, mtu: 9000, dns-hijack: ['any:53'], auto-route: true}",
        )
        .unwrap();
        let patched = |patch: Value| match patch {
            Value::Object(patch) => patched_tun(&tun, &patch),
            _ => unreachable!(),
        };
        let mut expected = tun.clone();
        assert_eq!(patched(json!({"enable": true})).unwrap(), expected);
        expected.mtu = 1500;
        expected.dns_hijack = vec![];
        let patch = json!({"enable": true, "mtu": 1500, "dns-hijack": [], "device": null});
        assert_eq!(patched(patch).unwrap(), expected);
        expected = tun.clone();
        expected.enable = false;
        assert_eq!(patched(json!({})).unwrap(), expected);
        assert!(patched(json!({"device": ["utun"]})).is_err());
    }

    /// mihomo compat: hub/route/configs.go updateConfigs.
    #[tokio::test]
    async fn put_configs_reloads_like_mihomo() {
        let home = tempfile::tempdir().unwrap();
        let state = state(home.path(), "mode: rule").await;
        let write = |name: &str, mode: &str| {
            let path = home.path().join(name);
            std::fs::write(&path, format!("mode: {mode}\n")).unwrap();
            path.display().to_string()
        };
        let put = |body: Value| {
            let state = state.clone();
            async move { ask(&state, "PUT", "/configs", &body.to_string()).await }
        };
        let mode = || state.app.runtime_config.read().mode.clone();
        let done = (StatusCode::NO_CONTENT, String::new());

        // What both dashboards send for "reload config": the file the core
        // was started with.
        let on_disk = write("config.yaml", "direct");
        assert_eq!(put(json!({"path": "", "payload": ""})).await, done);
        assert_eq!(mode(), "direct");

        // A payload wins over a path.
        let body = json!({"path": on_disk, "payload": "mode: global\n"});
        assert_eq!(put(body).await, done);
        assert_eq!(mode(), "global");

        // An explicit path is read, and does not become the default one.
        assert_eq!(
            put(json!({"path": write("other.yaml", "rule")})).await,
            done
        );
        assert_eq!(mode(), "rule");
        assert_eq!(*state.app.config_path.read(), Path::new(&on_disk));

        // Without a drive no path of Windows is absolute.
        let drive = if cfg!(windows) { "C:" } else { "" };
        let elsewhere = format!("{drive}/etc/passwd");
        let refused = format!("path is not subpath of home directory or SAFE_PATHS: {elsewhere}");
        for (body, message) in [
            (
                json!({"path": "relative.yaml"}),
                "path is not a absolute path",
            ),
            (json!({"path": elsewhere}), &refused[..]),
            (
                json!({"path": format!("{}/../x", home.path().display())}),
                "path is not subpath",
            ),
            (json!({"payload": 1}), "Body invalid"),
            (json!([]), "Body invalid"),
        ] {
            let (status, answer) = put(body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            let start = format!(r#"{{"message":"{message}"#);
            assert!(answer.starts_with(&start), "{answer}");
        }
    }

    /// Regression: an update of the geo databases reloaded the whole config,
    /// and fetched also those that are not in use.
    ///
    /// mihomo compat: hub/route/configs.go updateGeoDatabases.
    #[tokio::test]
    async fn geo_databases_are_updated_on_request() {
        let server = Server::start(geosite(&[("x", "old.example")])).await;
        let home = tempfile::tempdir().unwrap();
        let config = format!(
            "geox-url: {{geosite: '{}', mmdb: 'http://127.0.0.1:1/'}}\nrules: ['GEOSITE,x,REJECT', 'MATCH,DIRECT']",
            server.url("/")
        );
        let config = crate::MiemieConfig::parse_str(&config).unwrap();
        let (dir, path) = (home.path().to_path_buf(), home.path().join("config.yaml"));
        let (app, mut restarts) = crate::AppState::boot(config, dir, path).await.unwrap();
        let conn_manager = Arc::new(crate::conn::ConnectionManager::new(app.clone()));
        let state = ApiState { app, conn_manager };
        let rules = state.app.rule_engine();
        rules
            .load_geodata(Default::default(), Some(&state.http()))
            .await;
        assert!(rules.geodata().is_in_site("old.example", "x"));

        server.answer(geosite(&[("x", "new.example"), ("y", "y.example")]));
        for uri in ["/configs/geo", "/upgrade/geo"] {
            let answer = ask(&state, "POST", uri, "").await;
            assert_eq!(answer, (StatusCode::NO_CONTENT, String::new()));
        }
        assert!(Arc::ptr_eq(&rules, &state.app.rule_engine()));
        assert!(restarts.try_recv().is_err());
        assert!(rules.geodata().is_in_site("new.example", "x"));

        server.answer("<html>");
        let (status, body) = ask(&state, "POST", "/configs/geo", "").await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        let body: Value = serde_json::from_str(&body).unwrap();
        let message = body["message"].as_str().unwrap();
        assert!(
            message.starts_with("invalid GeoSite database file: "),
            "{message}"
        );
        assert!(rules.geodata().is_in_site("new.example", "x"));
    }
}
