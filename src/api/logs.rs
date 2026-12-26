use axum::{
    body::Body,
    extract::{ws, Query, Request},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use futures_util::stream;
use serde::Deserialize;
use serde_json::json;
use std::convert::Infallible;

use crate::logging::{self, Message, Reader};

#[derive(Deserialize)]
pub struct LogsQuery {
    #[serde(default)]
    level: String,
    #[serde(default)]
    format: String,
}

/// GET /logs: the messages of the core as they come, one JSON object each, over
/// a WebSocket or as the lines of an endless response.
pub async fn get_logs(Query(query): Query<LogsQuery>, request: Request) -> Response {
    // mihomo compat: hub/route/server.go getLogs — an unknown level is an error.
    let level = Some(query.level.as_str()).filter(|level| !level.is_empty());
    let Some(level) = logging::parse_level(level.unwrap_or("info")) else {
        let error = Json(json!({ "message": "Body invalid" }));
        return (StatusCode::BAD_REQUEST, error).into_response();
    };
    let structured = query.format == "structured";

    match super::websocket_upgrade(request).await {
        Some(Ok(ws)) => ws.on_upgrade(move |mut socket| async move {
            let mut reader = Reader::new(level);
            while let Some(message) = reader.next().await {
                let text = to_json(&message, structured);
                if socket.send(ws::Message::Text(text.into())).await.is_err() {
                    break;
                }
            }
        }),
        Some(Err(response)) => response,
        None => {
            let lines = stream::unfold(Reader::new(level), move |mut reader| async move {
                let message = reader.next().await?;
                let line = to_json(&message, structured) + "\n";
                Some((Ok::<_, Infallible>(line), reader))
            });
            let headers = [(header::CONTENT_TYPE, "application/json")];
            (headers, Body::from_stream(lines)).into_response()
        }
    }
}

/// mihomo compat: the structs `Log` and `LogStructured` of hub/route/server.go.
fn to_json(message: &Message, structured: bool) -> String {
    let (level, text) = (message.level_name(), &message.text);
    if !structured {
        return json!({ "type": level, "payload": text }).to_string();
    }
    let level = if level == "warning" { "warn" } else { level };
    let time = chrono::Local::now().format("%H:%M:%S").to_string();
    json!({ "time": time, "level": level, "message": text, "fields": [] }).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[tokio::test]
    async fn an_unknown_level_is_an_error() {
        let query = Query(LogsQuery {
            level: "loud".to_string(),
            format: String::new(),
        });
        let response = get_logs(query, Request::new(Body::empty())).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn messages_look_like_those_of_mihomo() {
        let message = Message {
            level: tracing::Level::WARN,
            text: "a \"b\"".to_string(),
        };
        let parsed = |json: String| serde_json::from_str::<Value>(&json).unwrap();

        let plain = parsed(to_json(&message, false));
        assert_eq!(plain, json!({ "type": "warning", "payload": "a \"b\"" }));

        let structured = parsed(to_json(&message, true));
        assert_eq!(structured["level"], "warn");
        assert_eq!(structured["message"], "a \"b\"");
        assert_eq!(structured["fields"], json!([]));
        assert_eq!(structured["time"].as_str().unwrap().len(), 8);
    }
}
