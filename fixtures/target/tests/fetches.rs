//! The webhook test route: the outbound-fetch fixture for
//! `web.ssrf-callback.v1`. It starts `real` and is armed through
//! `POST /app/_fix/outbound_fetch`.
mod common;

use std::{net::SocketAddr, time::Duration};

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header},
};
use common::{body, login, send};
use scourge_fixture::{FETCH_SOURCE, FixtureFlaws, app_with_flaws};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::mpsc,
    time::timeout,
};
use tower::ServiceExt;

const ROUTE: &str = "/app/api/webhooks/test";

async fn fix(app: &Router, mode: &str) -> StatusCode {
    let request = Request::builder()
        .method("POST")
        .uri("/app/_fix/outbound_fetch")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-fixture-admin-secret", "reset-secret")
        .body(Body::from(json!({"mode": mode}).to_string()))
        .unwrap();
    app.clone().oneshot(request).await.unwrap().status()
}

/// A listener on 127.0.0.1 that reports each request's source and request
/// line, and answers 204.
async fn collector() -> (SocketAddr, mpsc::UnboundedReceiver<(SocketAddr, String)>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (sender, receiver) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut stream, peer)) = listener.accept().await {
            let mut buffer = vec![0_u8; 4096];
            let read = stream.read(&mut buffer).await.unwrap_or(0);
            let text = String::from_utf8_lossy(&buffer[..read]).into_owned();
            let line = text.lines().next().unwrap_or_default().to_owned();
            let _ = stream
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await;
            let _ = sender.send((peer, line));
        }
    });
    (address, receiver)
}

fn app() -> Router {
    app_with_flaws("reset-secret".into(), FixtureFlaws::default())
}

async fn nothing_arrives(receiver: &mut mpsc::UnboundedReceiver<(SocketAddr, String)>) {
    assert!(
        timeout(Duration::from_millis(200), receiver.recv())
            .await
            .is_err(),
        "the target must not fetch"
    );
}

#[tokio::test]
async fn the_real_route_refuses_and_echoes_the_url_without_fetching() {
    let app = app();
    let (alice, _) = login(&app, "alice").await;
    let (address, mut received) = collector().await;
    let url = format!("http://{address}/t/stimulus");
    let response = send(
        &app,
        "POST",
        ROUTE,
        Some(&alice),
        json!({"url": url, "kind": "ping"}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let reply: Value = body(response).await;
    assert_eq!(reply["error"], "destination_not_allowed");
    assert_eq!(reply["url"], url);
    nothing_arrives(&mut received).await;
}

#[tokio::test]
async fn the_armed_route_fetches_the_url_from_the_fixture_source() {
    let app = app();
    assert_eq!(fix(&app, "vulnerable").await, StatusCode::NO_CONTENT);
    let (alice, _) = login(&app, "alice").await;
    let (address, mut received) = collector().await;
    let ignored = format!("http://{address}/t/baseline");
    let response = send(
        &app,
        "POST",
        &format!("{ROUTE}?ref={ignored}"),
        Some(&alice),
        json!({"url": format!("http://{address}/t/stimulus?x=1"), "kind": "ping"}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body(response).await["delivered"], true);
    let (peer, line) = timeout(Duration::from_secs(2), received.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(peer.ip(), FETCH_SOURCE);
    assert_eq!(line, "GET /t/stimulus?x=1 HTTP/1.1");
    // The ignored query parameter is never fetched.
    nothing_arrives(&mut received).await;
}

#[tokio::test]
async fn the_armed_route_does_not_fetch_a_url_it_cannot_send() {
    let app = app();
    assert_eq!(fix(&app, "vulnerable").await, StatusCode::NO_CONTENT);
    let (alice, _) = login(&app, "alice").await;
    for url in ["https://scourge-baseline.invalid/", "ftp://127.0.0.1/"] {
        let response = send(&app, "POST", ROUTE, Some(&alice), json!({"url": url})).await;
        assert_eq!(response.status(), StatusCode::OK, "{url}");
        assert_eq!(body(response).await["delivered"], false, "{url}");
    }
}

#[tokio::test]
async fn the_route_needs_a_session_and_a_url() {
    let app = app();
    assert_eq!(fix(&app, "vulnerable").await, StatusCode::NO_CONTENT);
    let (address, mut received) = collector().await;
    let url = format!("http://{address}/t/anonymous");
    let response = send(&app, "POST", ROUTE, None, json!({"url": url})).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let (alice, _) = login(&app, "alice").await;
    for bad in [json!({}), json!({"url": ""}), json!({"url": 7})] {
        let response = send(&app, "POST", ROUTE, Some(&alice), bad).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
    nothing_arrives(&mut received).await;
}

#[tokio::test]
async fn only_vulnerable_and_real_apply_and_reset_disarms() {
    let app = app();
    for mode in [
        "partial_route",
        "partial_field",
        "broken_login",
        "removed_route",
    ] {
        assert_eq!(
            fix(&app, mode).await,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{mode}"
        );
    }
    assert_eq!(fix(&app, "vulnerable").await, StatusCode::NO_CONTENT);
    let request = Request::builder()
        .method("POST")
        .uri("/app/_reset")
        .header("x-fixture-admin-secret", "reset-secret")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(request).await.unwrap().status(),
        StatusCode::NO_CONTENT
    );
    let (alice, _) = login(&app, "alice").await;
    let (address, mut received) = collector().await;
    let url = format!("http://{address}/t/after-reset");
    let response = send(&app, "POST", ROUTE, Some(&alice), json!({"url": url})).await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    nothing_arrives(&mut received).await;
}
