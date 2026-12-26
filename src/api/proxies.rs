use std::collections::HashSet;
use std::time::Duration;

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};

use super::{not_found, update_outcome, updated_at, ApiState};
use crate::proxy::provider::ProxyProvider;
use crate::proxy_group::health::AT_ONCE;
use crate::proxy_group::{parse_expected_status, Probe, ProxyGroup, DEFAULT_TEST_URL};

/// Get delay history JSON array for a proxy from the state store.
/// Returns `[]` if no history exists. Matches mihomo's `Proxy.DelayHistory()`.
fn proxy_history(state: &ApiState, name: &str) -> Vec<Value> {
    let store = state.app.proxy_state_store();
    store
        .delay_history(name)
        .into_iter()
        .map(|h| {
            json!({
                "time": h.time.to_rfc3339(),
                "delay": h.delay,
            })
        })
        .collect()
}

/// Get the alive state for a proxy from the state store.
/// Returns `true` for untested proxies. Matches mihomo's `Proxy.alive.Load()`.
fn proxy_alive(state: &ApiState, name: &str) -> bool {
    let store = state.app.proxy_state_store();
    // Check default state; untested proxies default to alive (mihomo compat)
    store.alive_for_url(name, "")
}

/// Get extra per-URL delay histories for a proxy.
/// Returns `{}` if no extra state exists. Matches mihomo's `Proxy.ExtraDelayHistories()`.
fn proxy_extra(state: &ApiState, name: &str) -> Value {
    let store = state.app.proxy_state_store();
    let extras = store.extra_delay_histories(name);
    if extras.is_empty() {
        return json!({});
    }
    Value::Object(extras.into_iter().collect())
}

/// Group config fields needed by `group_json`.
struct GroupConfigFields {
    hidden: bool,
    icon: String,
    /// mihomo compat: parser.go:123-127 — expected-status is trimmed and
    /// normalized to "*" when unset/empty.
    expected_status: String,
    /// mihomo compat: parser.go:74-76 — empty-fallback defaults to COMPATIBLE.
    empty_fallback: String,
}

fn group_config_fields(state: &ApiState, name: &str) -> GroupConfigFields {
    let config = state.app.config();
    if let Some(g) = config.proxy_groups.iter().find(|g| g.name == name) {
        let expected_status = g
            .expected_status
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("*")
            .to_string();
        let empty_fallback = g.empty_fallback().unwrap_or("COMPATIBLE").to_string();
        GroupConfigFields {
            hidden: g.hidden.unwrap_or(false),
            icon: g.icon.clone().unwrap_or_default(),
            expected_status,
            empty_fallback,
        }
    } else {
        GroupConfigFields {
            hidden: false,
            icon: String::new(),
            expected_status: "*".to_string(),
            empty_fallback: "COMPATIBLE".to_string(),
        }
    }
}

/// Build the full JSON object for a proxy group, matching the fields mihomo's
/// group MarshalJSON + adapter.Proxy wrapper emit that dashboards read.
///
/// mihomo compat, per group type:
/// - Selector (selector.go:52-73): `now` + `testUrl` blanked when it equals
///   DefaultTestURL (so the dashboard follows its own settings); NO
///   `expectedStatus` / `fixed` keys.
/// - URLTest (urltest.go:169-185) / Fallback (fallback.go:79-95): `now`,
///   `testUrl` as configured (not blanked), `expectedStatus` and `fixed`
///   (the force-pinned name).
/// - LoadBalance (loadbalance.go:225-239): NO `now` key, `testUrl`,
///   `expectedStatus`.
fn group_json(state: &ApiState, name: &str, group: &dyn ProxyGroup) -> Value {
    let cfg = group_config_fields(state, name);
    let gtype = group.group_type();
    let test_url = group.base().test_url();

    let udp = state.app.proxy_manager().takes_datagrams(name);

    let mut obj = serde_json::Map::new();
    obj.insert("name".to_string(), json!(name));
    obj.insert("type".to_string(), json!(gtype));
    obj.insert("udp".to_string(), json!(udp.unwrap_or(false)));
    obj.insert("history".to_string(), json!(proxy_history(state, name)));
    obj.insert("extra".to_string(), proxy_extra(state, name));
    obj.insert("all".to_string(), json!(group.all()));
    obj.insert("alive".to_string(), json!(proxy_alive(state, name)));
    obj.insert("hidden".to_string(), json!(cfg.hidden));
    obj.insert("icon".to_string(), json!(cfg.icon));
    obj.insert("emptyFallback".to_string(), json!(cfg.empty_fallback));

    match gtype {
        "LoadBalance" => {
            obj.insert("testUrl".to_string(), json!(test_url));
            obj.insert("expectedStatus".to_string(), json!(cfg.expected_status));
        }
        "URLTest" | "Fallback" => {
            obj.insert("now".to_string(), json!(group.now()));
            obj.insert("testUrl".to_string(), json!(test_url));
            obj.insert("expectedStatus".to_string(), json!(cfg.expected_status));
            obj.insert("fixed".to_string(), json!(group.fixed()));
        }
        // Selector (and unknown types treated as selector)
        _ => {
            obj.insert("now".to_string(), json!(group.now()));
            let is_default = test_url == DEFAULT_TEST_URL;
            let shown = if is_default { "" } else { test_url };
            obj.insert("testUrl".to_string(), json!(shown));
        }
    }

    Value::Object(obj)
}

/// Build the full JSON object for a single (non-group) proxy, matching mihomo's
/// `adapter.Proxy.MarshalJSON` fields that dashboards read.
fn proxy_json(state: &ApiState, name: &str, proxy_type: &str, udp: bool) -> Value {
    json!({
        "name": name,
        "type": proxy_type,
        "udp": udp,
        "history": proxy_history(state, name),
        "extra": proxy_extra(state, name),
        "alive": proxy_alive(state, name),
    })
}

/// The JSON object of the group or proxy called `name`, if there is one.
fn object_json(state: &ApiState, name: &str) -> Option<Value> {
    let proxies = state.app.proxy_manager();
    if let Some(group) = proxies.get_group(name) {
        return Some(group_json(state, name, group.as_ref()));
    }
    let proxy = proxies.get(name)?;
    Some(proxy_json(state, name, proxy.proto(), proxy.supports_udp()))
}

/// Group names in config order, then any live groups not in config
/// (shouldn't happen, but be safe).
fn ordered_group_names(
    config: &crate::config::MiemieConfig,
    live_groups: &std::collections::HashMap<
        String,
        std::sync::Arc<dyn crate::proxy_group::ProxyGroup>,
    >,
) -> Vec<String> {
    let mut group_names: Vec<String> = config.proxy_groups.iter().map(|g| g.name.clone()).collect();
    for (name, _) in live_groups.iter() {
        if !group_names.contains(name) {
            group_names.push(name.clone());
        }
    }
    group_names
}

/// Record what was chosen for `group` — nothing when it was unpinned — in
/// cache.db, when `store-selected` is on (the default).
///
/// mihomo compat: `cachefile.Cache().SetSelected(proxy.Name(), name)` in
/// hub/route/proxies.go and groups.go: only the group that was set is
/// written, never what the other groups happen to be using.
fn persist_selection(state: &ApiState, group: &str, selected: &str) {
    let store_selected = state
        .app
        .config()
        .profile
        .as_ref()
        .map(|p| p.store_selected)
        .unwrap_or(true);
    if !store_selected {
        return;
    }
    let proxies = state.app.proxy_manager();
    let is_selector = |name: &str| {
        proxies
            .get_group(name)
            .is_some_and(|group| group.group_type() == "Selector")
    };
    if let Err(e) = crate::store::set_selected(&state.app.home_dir, group, selected, is_selector) {
        tracing::warn!("Failed to persist the selection of {}: {}", group, e);
    }
}

pub async fn get_proxies(State(state): State<ApiState>) -> Json<Value> {
    // mihomo compat: ordered map — GLOBAL first, then groups (config order),
    // then DIRECT/REJECT, then individual proxies.
    let mut proxies = serde_json::Map::new();
    let pm = state.app.proxy_manager();

    // Collect group info first (need group_names for GLOBAL)
    let live_groups = pm.list_live_groups();
    let config = state.app.config();
    let group_names = ordered_group_names(&config, live_groups);

    // 1. GLOBAL first — a real live selector (see ProxyManager GLOBAL setup).
    if let Some(global) = live_groups.get("GLOBAL") {
        proxies.insert(
            "GLOBAL".to_string(),
            group_json(&state, "GLOBAL", global.as_ref()),
        );
    }

    // 2. Proxy groups in config order (GLOBAL already emitted above)
    for name in &group_names {
        if name == "GLOBAL" {
            continue;
        }
        if let Some(group) = live_groups.get(name) {
            proxies.insert(name.clone(), group_json(&state, name, group.as_ref()));
        }
    }

    // 3. DIRECT and REJECT
    let all_proxies = pm.list_proxies();
    for p in &all_proxies {
        if p.name == "DIRECT" || p.name == "REJECT" || p.name == "REJECT-DROP" {
            proxies.insert(
                p.name.clone(),
                proxy_json(&state, &p.name, &p.proxy_type, p.udp),
            );
        }
    }

    // 4. Individual proxies
    for p in &all_proxies {
        if p.name == "DIRECT" || p.name == "REJECT" || p.name == "REJECT-DROP" {
            continue;
        }
        proxies.insert(
            p.name.clone(),
            proxy_json(&state, &p.name, &p.proxy_type, p.udp),
        );
    }

    Json(json!({ "proxies": Value::Object(proxies) }))
}

pub async fn get_proxy(State(state): State<ApiState>, Path(name): Path<String>) -> Response {
    match object_json(&state, &name) {
        Some(object) => Json(object).into_response(),
        None => not_found(),
    }
}

#[derive(Deserialize)]
pub struct DelayQuery {
    url: Option<String>,
    timeout: Option<String>,
    expected: Option<String>,
    /// Group delay only: `true` keeps a pinned URLTest/Fallback choice.
    #[serde(rename = "keep-fixed")]
    keep_fixed: Option<String>,
}

pub async fn get_proxy_delay(
    State(state): State<ApiState>,
    Path(name): Path<String>,
    Query(query): Query<DelayQuery>,
) -> (StatusCode, Json<Value>) {
    // mihomo compat: proxies.go:108-114 — `timeout` is required and parsed
    // with bitSize 16; missing/invalid returns 400 "Body invalid".
    let timeout_ms = match query.timeout.as_deref().unwrap_or("").parse::<i16>() {
        Ok(t) => t.max(0) as u64,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"message": "Body invalid"})),
            )
        }
    };
    // mihomo compat: proxies.go:116-121 — invalid `expected` returns 400.
    let expected_status = match parse_expected_status(query.expected.as_deref().unwrap_or("")) {
        Ok(v) => v,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"message": "Body invalid"})),
            )
        }
    };

    let pm = state.app.proxy_manager();
    if pm.get(&name).is_none() && pm.get_group(&name).is_none() {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"message": "Resource not found"})),
        );
    }

    let probe = Probe {
        url: query.url.unwrap_or_else(default_delay_url),
        timeout: Duration::from_millis(timeout_ms),
        expected_status,
    };
    let (dns, store) = (state.app.dns_resolver(), state.app.proxy_state_store());
    match probe.test(&name, &pm, &dns, store).await {
        Ok(Ok(delay)) => (StatusCode::OK, Json(json!({ "delay": delay }))),
        // mihomo compat: proxies.go:135-143 — on error delay is always 0,
        // so the body is the fixed delay-test error message.
        Ok(Err(_)) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"message": "An error occurred in the delay test"})),
        ),
        // mihomo compat: proxies.go:129-133 — context deadline exceeded
        // returns 504 "Timeout" (ErrRequestTimeout).
        Err(_) => (
            StatusCode::GATEWAY_TIMEOUT,
            Json(json!({"message": "Timeout"})),
        ),
    }
}

/// What a delay test without a `url` uses.
fn default_delay_url() -> String {
    "http://www.gstatic.com/generate_204".to_string()
}

#[derive(Deserialize)]
pub struct SelectBody {
    name: String,
}

/// mihomo compat: accept JSON body regardless of Content-Type header.
/// Dashboard (ky library) sends body without Content-Type.
pub async fn put_proxy(
    State(state): State<ApiState>,
    Path(group_name): Path<String>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let body: SelectBody = match serde_json::from_slice(&body) {
        Ok(b) => b,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"message": "Body invalid"})),
            )
                .into_response()
        }
    };
    let proxy_manager = state.app.proxy_manager();
    let group = match proxy_manager.get_group(&group_name) {
        Some(g) => g,
        None => {
            // mihomo compat: proxies.go:85-90 — a plain proxy (any adapter
            // that is not SelectAble) gets 400 "Must be a Selector"; an
            // unknown name gets 404 from findProxyByName.
            return if proxy_manager.get(&group_name).is_some() {
                (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"message": "Must be a Selector"})),
                )
                    .into_response()
            } else {
                (
                    StatusCode::NOT_FOUND,
                    Json(json!({"message": "Resource not found"})),
                )
                    .into_response()
            };
        }
    };
    // mihomo compat: LoadBalance has no Set()/ForceSet() — not SelectAble.
    if group.group_type() == "LoadBalance" {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"message": "Must be a Selector"})),
        )
            .into_response();
    }

    // mihomo compat: fallback.go Set — a member that counts as dead is tested
    // at once, as the pin of one that stays dead does not last.
    let base = group.base();
    if group.group_type() == "Fallback" && base.contains(&body.name) && !base.alive(&body.name) {
        let (dns, store) = (state.app.dns_resolver(), state.app.proxy_state_store());
        let probe = Probe {
            timeout: Duration::from_secs(5),
            ..base.probe().clone()
        };
        let _ = probe.test(&body.name, &proxy_manager, &dns, store).await;
    }

    if group.select(&body.name) {
        tracing::info!("Selected proxy '{}' in group '{}'", body.name, group_name);

        persist_selection(&state, &group_name, &body.name);

        StatusCode::NO_CONTENT.into_response()
    } else {
        tracing::warn!(
            "Failed to select proxy '{}' in group '{}' (proxy not in group)",
            body.name,
            group_name
        );
        // mihomo compat: proxies.go:92-95 — Set() error is 400 with the
        // selector.go "proxy not exist" wording.
        (
            StatusCode::BAD_REQUEST,
            Json(json!({"message": "Selector update error: proxy not exist"})),
        )
            .into_response()
    }
}

pub async fn delete_proxy(
    State(state): State<ApiState>,
    Path(name): Path<String>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let proxy_manager = state.app.proxy_manager();

    // mihomo compat: proxies.go:150-160 — DELETE /proxies/{name} unfixes only
    // SelectAble non-Selector groups (URLTest, Fallback); Selector,
    // LoadBalance and plain proxies get 400 "Body invalid"; unknown names 404.
    let group = match proxy_manager.get_group(&name) {
        Some(g) => g,
        None => {
            return if proxy_manager.get(&name).is_some() {
                (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"message": "Body invalid"})),
                )
                    .into_response()
            } else {
                (
                    StatusCode::NOT_FOUND,
                    Json(json!({"message": "Resource not found"})),
                )
                    .into_response()
            };
        }
    };
    if group.group_type() != "URLTest" && group.group_type() != "Fallback" {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"message": "Body invalid"})),
        )
            .into_response();
    }

    group.clear_selection();
    tracing::info!("Cleared forced selection for group '{}'", name);

    persist_selection(&state, &name, "");

    StatusCode::NO_CONTENT.into_response()
}

pub async fn get_groups(State(state): State<ApiState>) -> Json<Value> {
    // mihomo compat: `groups.go:getGroups` returns `{"proxies": [<group>...]}`
    // as an ARRAY (a `[]C.Proxy`), in tunnel-proxy order. Dashboards iterate it
    // as a list — an object map breaks metacubexd's group page.
    let pm = state.app.proxy_manager();
    let live_groups = pm.list_live_groups();
    let config = state.app.config();

    let group_names = ordered_group_names(&config, live_groups);

    let mut groups: Vec<Value> = Vec::with_capacity(group_names.len());
    for name in &group_names {
        if let Some(group) = live_groups.get(name) {
            groups.push(group_json(&state, name, group.as_ref()));
        }
    }

    Json(json!({ "proxies": groups }))
}

pub async fn get_group(State(state): State<ApiState>, Path(name): Path<String>) -> Response {
    match state.app.proxy_manager().get_group(&name) {
        Some(group) => Json(group_json(&state, &name, group.as_ref())).into_response(),
        None => not_found(),
    }
}

pub async fn get_group_delay(
    State(state): State<ApiState>,
    Path(name): Path<String>,
    Query(query): Query<DelayQuery>,
) -> (StatusCode, Json<Value>) {
    let pm = state.app.proxy_manager();

    let group = match pm.get_group(&name) {
        Some(g) => g,
        None => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({"message": "group not found"})),
            )
        }
    };

    // mihomo compat: groups.go getGroupDelay — `timeout` is required and
    // parsed with bitSize 32; missing/invalid returns 400 "Body invalid"; so
    // does an invalid `expected`.
    let timeout_ms = match query.timeout.as_deref().unwrap_or("").parse::<i32>() {
        Ok(t) => t.max(0) as u64,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"message": "Body invalid"})),
            )
        }
    };
    let expected_status = match parse_expected_status(query.expected.as_deref().unwrap_or("")) {
        Ok(v) => v,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"message": "Body invalid"})),
            )
        }
    };

    // mihomo compat: a valid group delay test unpins a SelectAble
    // non-Selector group and records that, unless `keep-fixed=true`.
    // LoadBalance is not SelectAble.
    if query.keep_fixed.as_deref() != Some("true")
        && matches!(group.group_type(), "URLTest" | "Fallback")
    {
        group.clear_selection();
        persist_selection(&state, &name, "");
    }

    // mihomo compat: urltest.go URLTest ignores the passed url and always
    // tests the group's own, so the results refresh the auto-selection state.
    let own_url = Some(group.base().test_url().to_string());
    let probe = Probe {
        url: own_url
            .filter(|_| group.group_type() == "URLTest")
            .or(query.url)
            .unwrap_or_else(default_delay_url),
        timeout: Duration::from_millis(timeout_ms),
        expected_status,
    };
    // mihomo compat: groupbase.go URLTest — all members at once; those that
    // failed are left out, one with an unexpected status is not.
    let (dns, store) = (state.app.dns_resolver(), state.app.proxy_state_store());
    let names = group.all();
    let delays = probe.test_all(&names, names.len(), &pm, &dns, store).await;
    if delays.is_empty() {
        return (
            StatusCode::GATEWAY_TIMEOUT,
            Json(json!({"message": "get delay: all proxies timeout"})),
        );
    }
    let delays = delays.into_iter().map(|(name, delay)| (name, json!(delay)));
    (StatusCode::OK, Json(Value::Object(delays.collect())))
}

pub async fn get_providers(State(state): State<ApiState>) -> Json<Value> {
    let mut providers = serde_json::Map::new();
    providers.insert("default".to_string(), default_provider_json(&state));
    for (name, provider) in state.app.proxy_manager().providers() {
        providers.insert(name.clone(), provider_json(&state, provider));
    }
    Json(json!({ "providers": Value::Object(providers) }))
}

/// mihomo compat: the reserved `default` Compatible provider holds every
/// proxy and group. yacd/metacubexd enumerate them through it (config.go
/// parseProxies, provider.go:35-44).
fn default_provider_json(state: &ApiState) -> Value {
    let proxies = state.app.proxy_manager();
    let members = proxies.listed().iter();
    json!({
        "name": "default",
        "type": "Proxy",
        "vehicleType": "Compatible",
        "proxies": members.filter_map(|name| object_json(state, name)).collect::<Vec<_>>(),
        "testUrl": "",
        "expectedStatus": "*",
        "updatedAt": updated_at(None),
    })
}

/// mihomo compat: adapter/provider/provider.go providerForApi.
fn provider_json(state: &ApiState, provider: &ProxyProvider) -> Value {
    let name = provider.name();
    let members: Vec<Value> = state
        .app
        .proxy_manager()
        .provider_proxy_infos(name)
        .into_iter()
        .map(|p| proxy_json(state, &p.name, &p.proxy_type, p.udp))
        .collect();
    json!({
        "name": name,
        "type": "Proxy",
        "vehicleType": provider.vehicle_type(),
        "proxies": members,
        "testUrl": provider.test_url(),
        "expectedStatus": "*",
        "updatedAt": updated_at(provider.updated_at()),
    })
}

pub async fn get_provider(State(state): State<ApiState>, Path(name): Path<String>) -> Response {
    if name == "default" {
        return Json(default_provider_json(&state)).into_response();
    }
    match state.app.proxy_manager().providers().get(&name) {
        Some(provider) => Json(provider_json(&state, provider)).into_response(),
        None => not_found(),
    }
}

/// `PUT /providers/proxies/:name` — read the list anew. The groups that use
/// it have the new proxies when this is answered.
pub async fn put_provider(State(state): State<ApiState>, Path(name): Path<String>) -> Response {
    let Some(provider) = state.app.proxy_manager().providers().get(&name).cloned() else {
        return not_found();
    };
    let updated = provider.update(&state.http()).await;
    if matches!(updated, Ok(true)) {
        state.app.rebuild_proxies().await;
    }
    update_outcome(updated)
}

/// `GET /providers/proxies/:name/healthcheck` — test all proxies of a provider
/// with the URLs its own health check and the groups using it name.
///
/// mihomo compat: adapter/provider/healthcheck.go check, whose extra URLs come
/// from outboundgroup/parser.go addTestUrlToProviders.
pub async fn get_provider_healthcheck(
    State(state): State<ApiState>,
    Path(name): Path<String>,
) -> Response {
    let proxies = state.app.proxy_manager();
    let provider = proxies.providers().get(&name);
    if name != "default" && provider.is_none() {
        return not_found();
    }
    let own = provider.map(|provider| Probe {
        url: provider.test_url().to_string(),
        timeout: Duration::from_secs(5),
        expected_status: None,
    });
    let config = state.app.config();
    let users = config
        .proxy_groups
        .iter()
        .filter(|group| group.url.is_some() && group.uses_provider(&name))
        .filter_map(|group| proxies.get_group(&group.name));
    let of_groups = users.map(|group| group.base().probe().clone());

    let members = proxies.provider_proxy_infos(&name);
    let names: Vec<String> = members.into_iter().map(|member| member.name).collect();
    let (dns, store) = (state.app.dns_resolver(), state.app.proxy_state_store());
    let mut tested = HashSet::new();
    for probe in own.into_iter().chain(of_groups) {
        if !probe.url.is_empty() && tested.insert(probe.url.clone()) {
            probe.test_all(&names, AT_ONCE, &proxies, &dns, store).await;
        }
    }
    StatusCode::NO_CONTENT.into_response()
}

/// Whether `provider` has a proxy of this name. `default` has all of them.
fn has_member(state: &ApiState, provider: &str, name: &str) -> bool {
    let proxies = state.app.proxy_manager();
    match provider {
        "default" => proxies.get(name).is_some(),
        _ => {
            let members = proxies.provider_proxy_infos(provider);
            members.iter().any(|member| member.name == name)
        }
    }
}

/// `GET /providers/proxies/:provider/:name` — one proxy of a provider.
pub async fn get_provider_proxy(
    State(state): State<ApiState>,
    Path((provider, name)): Path<(String, String)>,
) -> Response {
    match has_member(&state, &provider, &name) {
        true => get_proxy(State(state), Path(name)).await.into_response(),
        false => not_found(),
    }
}

/// `GET /providers/proxies/:provider/:name/healthcheck` — the delay of one
/// proxy of a provider.
pub async fn get_provider_proxy_healthcheck(
    State(state): State<ApiState>,
    Path((provider, name)): Path<(String, String)>,
    query: Query<DelayQuery>,
) -> Response {
    match has_member(&state, &provider, &name) {
        true => get_proxy_delay(State(state), Path(name), query)
            .await
            .into_response(),
        false => not_found(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conn::ConnectionManager;
    use std::sync::Arc;

    /// mihomo compat: hub/route/groups.go getGroupDelay — a valid request
    /// unpins a URLTest group unless `keep-fixed` is exactly `true`; a
    /// rejected one leaves the pin alone.
    #[tokio::test]
    async fn group_delay_unpins_unless_kept_fixed() {
        let app = crate::conn::test_support::app_state(
            "proxies:\n  - {name: a, type: socks5, server: 127.0.0.1, port: 1}\n  - {name: b, type: socks5, server: 127.0.0.1, port: 1}\nproxy-groups:\n  - {name: Auto, type: url-test, proxies: [a, b], url: 'http://127.0.0.1:1/'}\n",
        )
        .await;
        let state = ApiState {
            conn_manager: Arc::new(ConnectionManager::new(app.clone())),
            app,
        };
        let auto = state.app.proxy_manager().get_group("Auto").unwrap();
        let delay = |timeout: &str, keep_fixed: Option<&str>| {
            let query = DelayQuery {
                url: None,
                timeout: Some(timeout.to_string()),
                expected: None,
                keep_fixed: keep_fixed.map(str::to_string),
            };
            get_group_delay(State(state.clone()), Path("Auto".to_string()), Query(query))
        };

        // Both members are unreachable, so every valid test answers 504.
        assert!(auto.select("b"));
        assert_eq!(delay("bad", None).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(auto.fixed(), "b");
        assert_eq!(
            delay("50", Some("true")).await.0,
            StatusCode::GATEWAY_TIMEOUT
        );
        assert_eq!(auto.fixed(), "b");
        assert_eq!(
            delay("50", Some("TRUE")).await.0,
            StatusCode::GATEWAY_TIMEOUT
        );
        assert_eq!(auto.fixed(), "");

        assert!(auto.select("b"));
        assert_eq!(delay("50", None).await.0, StatusCode::GATEWAY_TIMEOUT);
        assert_eq!(auto.fixed(), "");
    }

    /// yacd takes whatever has an `all` for a group.
    #[tokio::test]
    async fn a_proxy_is_not_shown_as_a_group() {
        let app = crate::conn::test_support::app_state(
            "proxies: [{name: node, type: direct}]\nproxy-groups: [{name: Pick, type: select, proxies: [node]}]\n",
        )
        .await;
        let state = ApiState {
            conn_manager: Arc::new(ConnectionManager::new(app.clone())),
            app,
        };
        let Json(shown) = get_proxies(State(state.clone())).await;
        assert_eq!(shown["proxies"]["Pick"]["all"], json!(["node"]));
        for proxy in ["node", "DIRECT"] {
            assert_eq!(shown["proxies"][proxy].get("all"), None);
        }

        let default = default_provider_json(&state);
        let members = default["proxies"].as_array().unwrap().iter();
        let names: Vec<_> = members.map(|member| &member["name"]).collect();
        assert_eq!(names, ["DIRECT", "REJECT", "node", "Pick"]);
        let missing = get_proxy(State(state), Path("none".to_string())).await;
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    }

    /// Regression: the pin of a member that counted as dead was gone before
    /// the test it led to was done, and that one was of all members.
    ///
    /// mihomo compat: fallback.go Set.
    #[tokio::test]
    async fn a_dead_member_is_tested_before_it_is_pinned() {
        use crate::resource::http::test_support::Server;

        let target = Server::start("").await;
        let url = target.url("/alive");
        let app = crate::conn::test_support::app_state(&format!(
            "proxies: [{{name: first, type: direct}}, {{name: back, type: direct}}, {{name: gone, type: reject}}]\nproxy-groups: [{{name: Safe, type: fallback, proxies: [first, back, gone], url: '{url}'}}]\n"
        ))
        .await;
        let state = ApiState {
            conn_manager: Arc::new(ConnectionManager::new(app.clone())),
            app,
        };
        let store = state.app.proxy_state_store();
        for dead in ["back", "gone"] {
            store.record_result(dead, &url, None);
        }
        let safe = state.app.proxy_manager().get_group("Safe").unwrap();
        for (name, now, tests) in [
            ("back", "back", 1),
            ("back", "back", 1),
            ("gone", "first", 1),
        ] {
            let body = json!({ "name": name }).to_string().into();
            let group = Path("Safe".to_string());
            let answer = put_proxy(State(state.clone()), group, body).await;
            assert_eq!(answer.status(), StatusCode::NO_CONTENT);
            assert_eq!(safe.now(), now, "{name}");
            assert_eq!(target.requests().len(), tests, "{name}");
        }
    }

    /// Regression: such a group used the default URL.
    #[tokio::test]
    async fn a_group_without_a_url_has_that_of_its_provider() {
        let provider = |name: &str, url: &str| {
            format!("{name}: {{type: inline, payload: [{{name: of-{name}, type: direct}}], health-check: {{url: '{url}'}}}}")
        };
        let app = crate::conn::test_support::app_state(&format!(
            "proxy-providers: {{{}, {}, {}}}\nproxy-groups:\n- {{name: Used, type: url-test, use: [none, z, a]}}\n- {{name: All, type: url-test, include-all: true}}\n- {{name: Own, type: url-test, use: [a], url: 'http://own.example/'}}\n- {{name: None, type: url-test, use: [none], url: ''}}\n",
            provider("a", "http://a.example/"),
            provider("z", "http://z.example/"),
            provider("none", ""),
        ))
        .await;
        let state = ApiState {
            conn_manager: Arc::new(ConnectionManager::new(app.clone())),
            app,
        };
        for (group, url) in [
            ("Used", "http://z.example/"),
            ("All", "http://a.example/"),
            ("Own", "http://own.example/"),
            ("None", DEFAULT_TEST_URL),
        ] {
            assert_eq!(object_json(&state, group).unwrap()["testUrl"], url);
        }
    }

    /// Regression: `PUT` took effect only at the next reload, and the other
    /// endpoints of a provider did nothing.
    #[tokio::test]
    async fn a_proxy_provider_can_be_updated_and_tested() {
        use crate::resource::http::test_support::Server;

        let list = Server::start("proxies: [{name: a, type: direct}]").await;
        let target = Server::start("").await;
        let home = tempfile::tempdir().unwrap();
        let app = crate::conn::test_support::app_state_in(
            home.path(),
            &format!(
                "proxy-providers: {{nodes: {{type: http, url: '{}', path: nodes, health-check: {{url: '{}'}}}}}}\nproxy-groups: [{{name: Pick, type: select, use: [nodes], url: '{}'}}]\nrules: ['MATCH,DIRECT']\n",
                list.url("/"),
                target.url("/provider"),
                target.url("/group"),
            ),
        )
        .await;
        let state = ApiState {
            conn_manager: Arc::new(ConnectionManager::new(app.clone())),
            app,
        };
        let nodes = || Path("nodes".to_string());
        let shown = || async {
            let shown = get_provider(State(state.clone()), nodes()).await;
            let body = axum::body::to_bytes(shown.into_body(), 1 << 16).await;
            serde_json::from_slice::<Value>(&body.unwrap()).unwrap()
        };
        let before = shown().await;
        assert_eq!(before["vehicleType"], "HTTP");
        assert_eq!(before["updatedAt"], "0001-01-01T00:00:00Z");
        assert_eq!(before["proxies"], json!([]));

        let updated = put_provider(State(state.clone()), nodes()).await;
        assert_eq!(updated.status(), StatusCode::NO_CONTENT);
        let pick = state.app.proxy_manager().get_group("Pick").unwrap();
        assert_eq!(pick.all(), ["a"]);
        let after = shown().await;
        assert_eq!(after["proxies"][0]["name"], "a");
        assert_eq!(after["testUrl"], target.url("/provider"));
        assert_ne!(after["updatedAt"], before["updatedAt"]);

        // A list that is no good is reported and changes nothing.
        list.answer("<html></html>");
        let updated = put_provider(State(state.clone()), nodes()).await;
        assert_eq!(updated.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(shown().await["proxies"][0]["name"], "a");

        let tested = get_provider_healthcheck(State(state.clone()), nodes()).await;
        assert_eq!(tested.status(), StatusCode::NO_CONTENT);
        let mut paths: Vec<_> = target
            .requests()
            .iter()
            .map(|r| r.uri.to_string())
            .collect();
        paths.sort();
        assert_eq!(paths, ["/group", "/provider"]);

        for (provider, name, status) in [
            ("nodes", "a", StatusCode::OK),
            ("default", "DIRECT", StatusCode::OK),
            ("nodes", "DIRECT", StatusCode::NOT_FOUND),
            ("gone", "a", StatusCode::NOT_FOUND),
        ] {
            let path = || Path((provider.to_string(), name.to_string()));
            let shown = get_provider_proxy(State(state.clone()), path()).await;
            assert_eq!(shown.status(), status, "{provider}/{name}");
        }
        let query = Query(DelayQuery {
            url: Some(target.url("/delay")),
            timeout: Some("5000".to_string()),
            expected: None,
            keep_fixed: None,
        });
        let path = Path(("nodes".to_string(), "a".to_string()));
        let delay = get_provider_proxy_healthcheck(State(state.clone()), path, query).await;
        assert_eq!(delay.status(), StatusCode::OK);
        assert_eq!(target.requests().last().unwrap().uri.path(), "/delay");

        let gone = || Path("gone".to_string());
        for answer in [
            get_provider(State(state.clone()), gone()).await,
            put_provider(State(state.clone()), gone()).await,
            get_provider_healthcheck(State(state.clone()), gone()).await,
        ] {
            assert_eq!(answer.status(), StatusCode::NOT_FOUND);
        }
    }
}
