pub mod auth;
pub mod configs;
pub mod connections;
pub mod dns_api;
pub mod logs;
pub mod proxies;
pub mod rules_api;
pub mod traffic;
pub mod ui;
pub mod version;

use anyhow::Result;
use axum::{
    extract::Request,
    http::{
        header::{AUTHORIZATION, CONTENT_TYPE},
        Method, StatusCode,
    },
    middleware::{from_fn, from_fn_with_state, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, patch, post, put},
    Json, Router,
};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::de::DeserializeOwned;
use serde_json::{json, Map, Value};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tower_http::cors::{AllowOrigin, CorsLayer};
use tracing::info;

use crate::common::listen;
use crate::config::MiemieConfig;
use crate::conn::ConnectionManager;
use crate::resource::http::HttpClient;
use crate::AppState;

/// The settings PATCH /configs changes while the core runs. A reload sets them
/// back to what the config says.
#[derive(Clone)]
pub struct RuntimeConfig {
    pub mode: String,
    pub log_level: String,
    pub find_process_mode: String,
    pub sniffing: bool,
}

impl From<&MiemieConfig> for RuntimeConfig {
    fn from(config: &MiemieConfig) -> Self {
        Self {
            mode: config.mode.clone(),
            log_level: config.log_level.clone(),
            find_process_mode: config.find_process_mode.clone(),
            sniffing: config
                .sniffer
                .as_ref()
                .is_some_and(|sniffer| sniffer.enable),
        }
    }
}

/// Shared state for all API handlers.
///
/// Holds a reference to the shared `AppState` (which supports hot-reload)
/// and the connection manager.
#[derive(Clone)]
pub struct ApiState {
    pub app: Arc<AppState>,
    pub conn_manager: Arc<ConnectionManager>,
}

impl ApiState {
    /// For what a request makes the core download.
    fn http(&self) -> HttpClient {
        HttpClient::new(self.conn_manager.clone())
    }
}

/// The `updatedAt` of a provider. mihomo compat: Go's zero time stands for a
/// list that was never read.
fn updated_at(at: Option<SystemTime>) -> String {
    match at {
        Some(at) => DateTime::<Utc>::from(at).to_rfc3339_opts(SecondsFormat::AutoSi, true),
        None => "0001-01-01T00:00:00Z".to_string(),
    }
}

/// Why a request fails, where dashboards and OpenClash look for it.
///
/// mihomo compat: hub/route/errors.go newError.
fn refusal(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "message": message }))).into_response()
}

/// mihomo compat: errors.go ErrNotFound.
fn not_found() -> Response {
    refusal(StatusCode::NOT_FOUND, "Resource not found")
}

/// mihomo compat: errors.go ErrBadRequest.
fn bad_request() -> Response {
    refusal(StatusCode::BAD_REQUEST, "Body invalid")
}

/// What is in the JSON object a request has for a body, whatever its
/// Content-Type says. Dashboards send none at all.
///
/// mihomo compat: render.DecodeJSON.
fn decode_body<T: DeserializeOwned>(body: &[u8]) -> Option<T> {
    // An array would do for a struct, by the order of its fields.
    let object: Map<String, Value> = serde_json::from_slice(body).ok()?;
    serde_json::from_value(object.into()).ok()
}

/// How a `PUT` that makes a provider read its list anew is answered.
///
/// mihomo compat: hub/route/provider.go updateProvider, updateRuleProvider.
fn update_outcome<T>(updated: Result<T>) -> Response {
    match updated {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => refusal(StatusCode::SERVICE_UNAVAILABLE, &format!("{e:#}")),
    }
}

/// If `request` carries a WebSocket `Upgrade` header, extract the upgrader
/// (or the rejection converted to a response). `None` means plain HTTP —
/// mihomo's chi handlers serve both on the same route, so several endpoints
/// share this sniff-and-upgrade dance.
pub(crate) async fn websocket_upgrade(
    request: axum::http::Request<axum::body::Body>,
) -> Option<Result<axum::extract::WebSocketUpgrade, axum::response::Response>> {
    use axum::extract::FromRequestParts;
    use axum::response::IntoResponse;

    let is_ws = request
        .headers()
        .get(axum::http::header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);
    if !is_ws {
        return None;
    }
    let (mut parts, _body) = request.into_parts();
    Some(
        axum::extract::WebSocketUpgrade::from_request_parts(&mut parts, &())
            .await
            .map_err(IntoResponse::into_response),
    )
}

pub async fn start_server(addr: &str, secret: Option<String>, state: ApiState) -> Result<()> {
    let listener = listen::tcp(listen::address(addr)?)?;
    info!("RESTful API listening at: {}", listener.local_addr()?);
    axum::serve(listener, router(secret, state)).await?;

    Ok(())
}

/// Serve the REST API on a unix socket (`external-controller-unix` /
/// `--ext-ctl-unix`).
///
/// mihomo compat: `hub/route/server.go::startUnix` — create the parent
/// directory if missing, unlink a stale socket file before bind, chmod the
/// socket 0666, and serve the router with an EMPTY secret (local socket
/// access is trusted; authentication is skipped).
#[cfg(unix)]
pub async fn start_unix_server(path: &std::path::Path, state: ApiState) -> Result<()> {
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() && !dir.exists() {
            std::fs::create_dir_all(dir)?;
        }
    }
    let _ = std::fs::remove_file(path);
    let listener = tokio::net::UnixListener::bind(path)?;
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666));
    }

    info!("RESTful API unix listening at: {}", path.display());
    axum::serve(listener, router(None, state)).await?;

    Ok(())
}

/// Which pages may use the API: those of a dashboard that is served from
/// somewhere else.
///
/// mihomo compat: hub/route/server.go Cors.Apply. Browsers do not take the
/// wildcard of the headers to include `Authorization`.
fn cors(config: &MiemieConfig) -> CorsLayer {
    let settings = config.external_controller_cors.clone();
    let (origins, allow_private) = settings.map_or((vec![], true), |cors| {
        (cors.allow_origins, cors.allow_private_network)
    });
    let origins: Vec<_> = origins.iter().map(|o| o.to_lowercase()).collect();
    let allowed = if origins.is_empty() || origins.iter().any(|origin| origin == "*") {
        AllowOrigin::any()
    } else {
        AllowOrigin::predicate(move |origin, _| {
            let origin = origin.to_str().unwrap_or_default().to_lowercase();
            origins.iter().any(|allowed| match allowed.split_once('*') {
                Some((start, end)) => origin
                    .strip_prefix(start)
                    .is_some_and(|rest| rest.ends_with(end)),
                None => origin == *allowed,
            })
        })
    };
    CorsLayer::new()
        .allow_origin(allowed)
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
        ])
        .allow_headers([CONTENT_TYPE, AUTHORIZATION])
        // Chrome wants this for a page on the internet that talks to a router.
        .allow_private_network(allow_private)
        .max_age(Duration::from_secs(300))
}

/// Finish what a request asks for even if the client does not wait for it: a
/// reload or an update must not end half-way.
///
/// mihomo compat: Go's handlers run to their end.
async fn run_to_the_end(request: Request, next: Next) -> Response {
    match tokio::spawn(next.run(request)).await {
        Ok(response) => response,
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// The API, for the TCP and the unix-socket server.
fn router(secret: Option<String>, state: ApiState) -> Router {
    let cors = cors(&state.app.config());

    Router::new()
        // Root — mihomo returns {"hello": "mihomo"} at /
        .route("/", get(version::get_hello))
        .route("/version", get(version::get_version))
        // System
        .route("/memory", get(version::get_memory))
        .route("/traffic", get(traffic::get_traffic))
        .route("/logs", get(logs::get_logs))
        // Restart / upgrade
        .route("/restart", post(version::post_restart))
        .route("/upgrade", post(version::post_upgrade_stub))
        .route("/upgrade/ui", post(ui::post_upgrade_ui))
        .route("/upgrade/geo", post(configs::post_configs_geo))
        // Debug
        .route("/debug/gc", put(version::put_debug_gc))
        // Configs
        .route(
            "/configs",
            get(configs::get_configs)
                .put(configs::put_configs)
                .patch(configs::patch_configs),
        )
        .route("/configs/geo", post(configs::post_configs_geo))
        // Proxies
        .route("/proxies", get(proxies::get_proxies))
        .route(
            "/proxies/{name}",
            get(proxies::get_proxy)
                .put(proxies::put_proxy)
                .delete(proxies::delete_proxy),
        )
        .route("/proxies/{name}/delay", get(proxies::get_proxy_delay))
        // Groups — mihomo uses /group (singular), OpenClash also hits /groups
        .route("/group", get(proxies::get_groups))
        .route("/groups", get(proxies::get_groups))
        .route("/group/{name}", get(proxies::get_group))
        .route("/groups/{name}", get(proxies::get_group))
        .route("/group/{name}/delay", get(proxies::get_group_delay))
        .route("/groups/{name}/delay", get(proxies::get_group_delay))
        // Proxy providers
        .route("/providers/proxies", get(proxies::get_providers))
        .route(
            "/providers/proxies/{name}",
            get(proxies::get_provider).put(proxies::put_provider),
        )
        .route(
            "/providers/proxies/{name}/healthcheck",
            get(proxies::get_provider_healthcheck),
        )
        .route(
            "/providers/proxies/{provider}/{name}",
            get(proxies::get_provider_proxy),
        )
        .route(
            "/providers/proxies/{provider}/{name}/healthcheck",
            get(proxies::get_provider_proxy_healthcheck),
        )
        // Rule providers
        .route("/providers/rules", get(rules_api::get_rule_providers))
        .route(
            "/providers/rules/{name}",
            get(rules_api::get_rule_provider).put(rules_api::put_rule_provider),
        )
        // Rules
        .route("/rules", get(rules_api::get_rules))
        .route("/rules/disable", patch(rules_api::patch_rules_disable))
        // Connections
        .route(
            "/connections",
            get(connections::get_connections).delete(connections::delete_connections),
        )
        .route("/connections/{id}", delete(connections::delete_connection))
        // DNS
        .route("/dns/query", get(dns_api::get_dns_query))
        .route("/dns/flush", post(dns_api::post_dns_flush))
        .route("/dns/fakeip/flush", post(dns_api::post_fakeip_flush))
        // Cache
        .route("/cache/fakeip/flush", post(dns_api::post_fakeip_flush))
        .route("/cache/dns/flush", post(dns_api::post_dns_flush))
        .merge(ui::router())
        .layer(from_fn(run_to_the_end))
        .layer(from_fn_with_state(
            secret.unwrap_or_default(),
            auth::auth_middleware,
        ))
        // Outermost, so that a page gets to see any answer.
        .layer(cors)
        .with_state(state)
}

#[cfg(test)]
mod test_support {
    use super::*;
    use crate::conn::test_support::app_state_in;
    use axum::body::{to_bytes, Body};
    use tower::ServiceExt;

    /// The API of a core with its home at `home`.
    pub(super) async fn state(home: &std::path::Path, yaml: &str) -> ApiState {
        let app = app_state_in(home, yaml).await;
        ApiState {
            conn_manager: Arc::new(ConnectionManager::new(app.clone())),
            app,
        }
    }

    pub(super) fn request(method: &str, uri: &str, body: &str) -> Request {
        let request = Request::builder().method(method).uri(uri);
        request.body(Body::from(body.to_string())).unwrap()
    }

    /// What the API without a secret answers.
    pub(super) async fn ask(
        state: &ApiState,
        method: &str,
        uri: &str,
        body: &str,
    ) -> (StatusCode, String) {
        let api = router(None, state.clone());
        let Ok(response) = api.oneshot(request(method, uri, body)).await;
        let (status, body) = (response.status(), response.into_body());
        let body = to_bytes(body, usize::MAX).await.unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{ask, request, state};
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tower::ServiceExt;

    /// Regression: `*` does not stand for `Authorization`, so a dashboard on
    /// another host could not send the secret, and without a header on the 401
    /// not even tell that this was the matter.
    ///
    /// mihomo compat: hub/route/server.go Cors.Apply.
    #[tokio::test]
    async fn a_page_from_elsewhere_can_use_the_api() {
        let home = tempfile::tempdir().unwrap();
        for (yaml, origin, allowed) in [
            ("{}", "https://board.example", Some("*")),
            (
                "external-controller-cors: {allow-origins: ['https://*.example']}",
                "https://board.example",
                Some("https://board.example"),
            ),
            (
                "external-controller-cors: {allow-origins: ['https://*.example']}",
                "https://example.org",
                None,
            ),
        ] {
            let api = router(Some("secret".into()), state(home.path(), yaml).await);
            let ask = |method: &str| {
                let mut request = request(method, "/configs", "");
                for (name, value) in [
                    ("origin", origin),
                    ("access-control-request-method", "PATCH"),
                    ("access-control-request-headers", "authorization"),
                ] {
                    request.headers_mut().insert(name, value.parse().unwrap());
                }
                let api = api.clone();
                async move {
                    let Ok(response) = api.oneshot(request).await;
                    let header = |name: &str| {
                        let value = response.headers().get(name)?;
                        Some(value.to_str().unwrap().to_string())
                    };
                    let origin = header("access-control-allow-origin");
                    let headers = header("access-control-allow-headers").unwrap_or_default();
                    (response.status(), origin, headers)
                }
            };
            let allowed = allowed.map(str::to_string);
            let (status, origin, headers) = ask("OPTIONS").await;
            assert_eq!((status, &origin), (StatusCode::OK, &allowed));
            assert_eq!(headers, "content-type,authorization");
            let (status, origin, _) = ask("GET").await;
            assert_eq!((status, &origin), (StatusCode::UNAUTHORIZED, &allowed));
        }
    }

    /// Regression: when OpenClash had waited its three seconds, or a page was
    /// closed, an update or a reload ended half-way.
    #[tokio::test]
    async fn work_goes_on_without_the_client() {
        let home = tempfile::tempdir().unwrap();
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let yaml = format!("rule-providers: {{names: {{type: http, url: 'http://{addr}/', path: names, behavior: domain}}}}");
        let state = state(home.path(), &yaml).await;
        let update = ask(&state, "PUT", "/providers/rules/names", "");
        let gives_up = tokio::time::timeout(Duration::from_millis(100), update);
        assert!(gives_up.await.is_err());

        let (mut download, _) = server.accept().await.unwrap();
        let _ = download.read(&mut [0; 1024]).await.unwrap();
        let list = "HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\npayload: [+.cn]\n";
        download.write_all(list.as_bytes()).await.unwrap();
        let rules = state.app.rule_engine();
        for _ in 0..500 {
            if rules.provider_domain_match("names", "www.cn") {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the update did not come to its end");
    }
}
