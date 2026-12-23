//! Check each route in the protocol fixtures against the running router.
use crate::test_server::TestServer;
use axum::http::StatusCode;
use koinon_pylon_protocol::rest::{HEALTH_PATH, SESSION_PATH, WELL_KNOWN_PATH};
use serde_json::Value;

const EXCHANGES: &str = include_str!("../../../../protocol/src/rest/exchanges.jsonl");

fn answer_without_credential_or_body(path: &str) -> (StatusCode, Option<&'static str>) {
    match path {
        WELL_KNOWN_PATH | HEALTH_PATH => (StatusCode::OK, None),
        SESSION_PATH => (StatusCode::BAD_REQUEST, Some("bad_request")),
        _ => (StatusCode::UNAUTHORIZED, Some("no_credential")),
    }
}

#[tokio::test]
async fn registered_routes_handle_unauthenticated_requests() {
    let server = TestServer::start().await;
    for line in EXCHANGES.lines() {
        let exchange: Value = serde_json::from_str(line).unwrap();
        let (method, path) = (exchange["method"].as_str().unwrap(), exchange["path"].as_str().unwrap());

        let (status, answer) = server.request(method.parse().unwrap(), path, None, None).await;

        assert_eq!((status, answer["code"].as_str()), answer_without_credential_or_body(path), "{method} {path}: {answer}");
    }
}
