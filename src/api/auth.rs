use axum::{
    body::Body,
    extract::State,
    http::{Request, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};

/// Authentication middleware — checks Bearer token or ?token= query param.
pub async fn auth_middleware(
    State(secret): State<String>,
    request: Request<Body>,
    next: Next,
) -> Response {
    // Skip auth for UI static files (mihomo compat)
    if request.uri().path().starts_with("/ui") {
        return next.run(request).await;
    }

    // If no secret configured, allow all
    if secret.is_empty() {
        return next.run(request).await;
    }

    // mihomo compat: hub/route/server.go authentication — a websocket upgrade
    // carrying a non-empty `?token=` is authenticated by the token ALONE (a
    // wrong token 401s even with a valid Bearer header); everything else must
    // send `Authorization: Bearer`. Plain requests never accept `?token=`.
    let is_websocket = request
        .headers()
        .get("Upgrade")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    if is_websocket {
        if let Some(token) = query_param(request.uri().query(), "token") {
            if !token.is_empty() {
                if constant_time_eq(token.as_bytes(), secret.as_bytes()) {
                    return next.run(request).await;
                }
                return unauthorized();
            }
        }
    }

    // Check Authorization header
    if let Some(auth) = request.headers().get("Authorization") {
        if let Ok(auth_str) = auth.to_str() {
            let expected = format!("Bearer {secret}");
            if constant_time_eq(auth_str.as_bytes(), expected.as_bytes()) {
                return next.run(request).await;
            }
        }
    }

    unauthorized()
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        axum::Json(serde_json::json!({"message": "Unauthorized"})),
    )
        .into_response()
}

/// Extract the first value of a query parameter with percent-decoding
/// (mihomo uses r.URL.Query().Get, which decodes).
fn query_param(query: Option<&str>, name: &str) -> Option<String> {
    let query = query?;
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut result = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        result |= x ^ y;
    }
    result == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{middleware::from_fn_with_state, Router};
    use tower::ServiceExt;

    /// mihomo compat: hub/route/server.go authentication. Only a websocket may
    /// have the secret as a token, and is let in or not by that alone.
    #[tokio::test]
    async fn the_api_is_for_those_who_know_the_secret() {
        const BEARER: (&str, &str) = ("authorization", "Bearer a&secret");
        const SOCKET: (&str, &str) = ("upgrade", "websocket");
        let api = Router::new()
            .fallback(|| async {})
            .layer(from_fn_with_state("a&secret".to_string(), auth_middleware));
        for (uri, headers, status) in [
            ("/", &[BEARER][..], 200),
            ("/", &[], 401),
            ("/", &[("authorization", "a&secret")], 401),
            ("/", &[("authorization", "Bearer A&secret")], 401),
            ("/", &[("authorization", "Bearer a&secreT")], 401),
            ("/", &[("authorization", "Bearer a&secre")], 401),
            ("/", &[("authorization", "Bearer a&secret!")], 401),
            ("/?token=a%26secret", &[], 401),
            ("/?token=a%26secret", &[SOCKET], 200),
            ("/?token=b", &[SOCKET, BEARER], 401),
            ("/?token=", &[SOCKET, BEARER], 200),
        ] {
            let mut request = Request::builder().uri(uri);
            for (name, value) in headers {
                request = request.header(*name, *value);
            }
            let request = request.body(Body::empty()).unwrap();
            let Ok(response) = api.clone().oneshot(request).await;
            assert_eq!(response.status(), status, "{uri} {headers:?}");
        }
    }
}
