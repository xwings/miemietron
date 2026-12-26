use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

use axum::{
    body::Bytes,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde_json::{json, Value};
use tracing::info;

use super::{bad_request, decode_body, not_found, update_outcome, updated_at, ApiState};
use crate::rules::provider::RuleProvider;

pub async fn get_rules(State(state): State<ApiState>) -> Json<Value> {
    let rule_engine = state.app.rule_engine();
    let stats = rule_engine.rule_stats();
    let rules: Vec<Value> = rule_engine
        .rules()
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let (hit_count, disabled) = stats
                .get(i)
                .map(|s| {
                    (
                        s.hit_count.load(Ordering::Relaxed),
                        s.disabled.load(Ordering::Relaxed),
                    )
                })
                .unwrap_or((0, false));
            json!({
                "index": i,
                "type": crate::rules::rule_type_display(&r.rule_type),
                "payload": r.payload,
                "proxy": r.target,
                "size": rule_engine.rule_size(r),
                "extra": {
                    "hitCount": hit_count,
                    "disabled": disabled
                }
            })
        })
        .collect();

    Json(json!({ "rules": rules }))
}

/// `GET /providers/rules` — every rule provider of the config.
pub async fn get_rule_providers(State(state): State<ApiState>) -> Json<Value> {
    let engine = state.app.rule_engine();
    let providers: BTreeMap<&str, Value> = engine
        .providers()
        .values()
        .map(|provider| (provider.name(), provider_json(provider)))
        .collect();
    Json(json!({ "providers": providers }))
}

/// `GET /providers/rules/:name` — one of them. mihomo has no such route.
pub async fn get_rule_provider(
    State(state): State<ApiState>,
    Path(name): Path<String>,
) -> Response {
    match state.app.rule_engine().providers().get(&name) {
        Some(provider) => Json(provider_json(provider)).into_response(),
        None => not_found(),
    }
}

/// `PUT /providers/rules/:name` — read the list anew, from its URL or its
/// file. The rules stay as they are if that fails.
///
/// mihomo compat: hub/route/provider.go updateRuleProvider.
pub async fn put_rule_provider(
    State(state): State<ApiState>,
    Path(name): Path<String>,
) -> Response {
    let rule_engine = state.app.rule_engine();
    let Some(provider) = rule_engine.providers().get(&name) else {
        return not_found();
    };
    let http = state.http();
    let updated = provider.update(&http).await;
    if updated.is_ok() {
        // There may be new rules about countries.
        rule_engine
            .load_geodata(Default::default(), Some(&http))
            .await;
    }
    update_outcome(updated)
}

/// mihomo compat: rules/provider/provider.go providerForApi.
fn provider_json(provider: &RuleProvider) -> Value {
    json!({
        "name": provider.name(),
        "type": "Rule",
        "vehicleType": provider.vehicle_type(),
        "behavior": provider.behavior().as_str(),
        "format": provider.format().unwrap_or_default(),
        "ruleCount": provider.rule_count(),
        "updatedAt": updated_at(provider.updated_at()),
    })
}

/// PATCH /rules/disable — turn rules off and on until the next reload. The body
/// has true or false for the index of each; one that does not exist is ignored.
///
/// mihomo compat: hub/route/rules.go disableRules.
pub async fn patch_rules_disable(State(state): State<ApiState>, body: Bytes) -> Response {
    let Some(changes) = decode_body::<BTreeMap<i64, bool>>(&body) else {
        return bad_request();
    };
    let rule_engine = state.app.rule_engine();
    let stats = rule_engine.rule_stats();
    for (index, disabled) in changes {
        let rule = usize::try_from(index).ok().and_then(|at| stats.get(at));
        if let Some(rule) = rule {
            rule.disabled.store(disabled, Ordering::Relaxed);
            info!("Rule[{index}] disabled={disabled}");
        }
    }
    StatusCode::NO_CONTENT.into_response()
}

#[cfg(test)]
mod tests {
    use super::super::test_support::{ask, state};
    use super::*;
    use crate::rules::test_support::geosite;

    /// Regression: the switches of the dashboards did nothing, as their
    /// requests were refused for what they look like.
    ///
    /// mihomo compat: hub/route/rules.go disableRules.
    #[tokio::test]
    async fn rules_can_be_turned_off_and_on() {
        let home = tempfile::tempdir().unwrap();
        let state = state(home.path(), "rules: ['DOMAIN,a,DIRECT', 'MATCH,DIRECT']").await;
        let disabled = || async {
            let (_, rules) = ask(&state, "GET", "/rules", "").await;
            let rules: Value = serde_json::from_str(&rules).unwrap();
            [0, 1].map(|index| {
                rules["rules"][index]["extra"]["disabled"]
                    .as_bool()
                    .unwrap()
            })
        };
        for (body, status, expected) in [
            (r#"{"0": true}"#, 204, [true, false]),
            (
                r#"{"0": false, "1": true, "7": true, "-1": true}"#,
                204,
                [false, true],
            ),
            (r#"{"1": "no"}"#, 400, [false, true]),
            (r#"{"first": true}"#, 400, [false, true]),
            ("[true]", 400, [false, true]),
        ] {
            let answer = ask(&state, "PATCH", "/rules/disable", body).await;
            assert_eq!(answer.0, status, "{body}");
            assert_eq!(disabled().await, expected, "{body}");
        }
    }

    /// mihomo compat: hub/route/rules.go getRules — only GEOIP and GEOSITE
    /// have a size, and an MMDB does not tell how many entries it has.
    #[tokio::test]
    async fn rules_tell_the_size_of_their_lists() {
        let home = tempfile::tempdir().unwrap();
        let sites = [("x", "a.example"), ("y", "b.example")];
        std::fs::write(home.path().join("GeoSite.dat"), geosite(&sites)).unwrap();
        let rules = "rules: ['GEOSITE,x,DIRECT', 'GEOSITE,gone,DIRECT', 'GEOIP,lan,DIRECT', 'SRC-GEOIP,lan,DIRECT', 'MATCH,DIRECT']";
        let state = state(home.path(), rules).await;
        let (_, rules) = ask(&state, "GET", "/rules", "").await;
        let rules: Value = serde_json::from_str(&rules).unwrap();
        let sizes = rules["rules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|rule| &rule["size"]);
        assert_eq!(sizes.collect::<Vec<_>>(), [1, 0, 0, -1, -1]);
    }
}
