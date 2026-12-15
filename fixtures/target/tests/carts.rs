//! The checkout flow: an order made in three steps, the fixture for
//! stateful recipes (M3.7).
mod common;

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
};
use common::{body, login, send};
use scourge_fixture::app;
use serde_json::{Value, json};
use tower::ServiceExt;

const CARTS: &str = "/app/api/carts";

async fn open(app: &Router, cookie: &str) -> String {
    let response = send(app, "POST", CARTS, Some(cookie), json!({})).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    body(response).await["id"].as_str().unwrap().to_owned()
}

async fn add(app: &Router, cookie: &str, cart: &str) -> StatusCode {
    send(
        app,
        "POST",
        &format!("{CARTS}/{cart}/items"),
        Some(cookie),
        json!({"sku": "fixture-sku"}),
    )
    .await
    .status()
}

async fn checkout(app: &Router, cookie: &str, cart: &str, note: Value) -> (StatusCode, Value) {
    let response = send(
        app,
        "POST",
        &format!("{CARTS}/{cart}/checkout"),
        Some(cookie),
        note,
    )
    .await;
    let status = response.status();
    (status, body(response).await)
}

#[tokio::test]
async fn checkout_makes_an_ordinary_order_owned_by_the_caller() {
    let app = app("reset-secret".into());
    let (alice, _) = login(&app, "alice").await;
    let cart = open(&app, &alice).await;
    assert_eq!(add(&app, &alice, &cart).await, StatusCode::CREATED);
    let (status, created) = checkout(
        &app,
        &alice,
        &cart,
        json!({"note": "checkout-note", "detail": "checkout-detail"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let order = created["id"].as_str().unwrap();
    let read = send(
        &app,
        "GET",
        &format!("/app/api/orders/{order}"),
        Some(&alice),
        json!({}),
    )
    .await;
    assert_eq!(read.status(), StatusCode::OK);
    assert_eq!(body(read).await["note"], "checkout-note");
    // The default order-read flaw applies to a checked-out order as to any.
    let (bob, _) = login(&app, "bob").await;
    let read = send(
        &app,
        "GET",
        &format!("/app/api/orders/{order}"),
        Some(&bob),
        json!({}),
    )
    .await;
    assert_eq!(read.status(), StatusCode::OK);
    let removed = send(
        &app,
        "DELETE",
        &format!("/app/api/orders/{order}"),
        Some(&alice),
        json!({}),
    )
    .await;
    assert_eq!(removed.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn a_cart_takes_its_steps_in_order_and_once() {
    let app = app("reset-secret".into());
    let (alice, _) = login(&app, "alice").await;
    let cart = open(&app, &alice).await;
    let (status, _) = checkout(&app, &alice, &cart, json!({"note": "n"})).await;
    assert_eq!(status, StatusCode::CONFLICT, "an empty cart");
    assert_eq!(add(&app, &alice, &cart).await, StatusCode::CREATED);
    let (status, _) = checkout(&app, &alice, &cart, json!({"note": "n", "extra": 1})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = checkout(&app, &alice, &cart, json!({"note": "n"})).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = checkout(&app, &alice, &cart, json!({"note": "n"})).await;
    assert_eq!(status, StatusCode::CONFLICT, "a checked-out cart");
    assert_eq!(add(&app, &alice, &cart).await, StatusCode::CONFLICT);
}

#[tokio::test]
async fn a_cart_belongs_to_the_user_who_opened_it() {
    let app = app("reset-secret".into());
    let (alice, _) = login(&app, "alice").await;
    let (bob, _) = login(&app, "bob").await;
    let response = send(&app, "POST", CARTS, None, json!({})).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let cart = open(&app, &alice).await;
    assert_eq!(add(&app, &bob, &cart).await, StatusCode::NOT_FOUND);
    assert_eq!(add(&app, &alice, &cart).await, StatusCode::CREATED);
    let (status, _) = checkout(&app, &bob, &cart, json!({"note": "n"})).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let reset = Request::builder()
        .method("POST")
        .uri("/app/_reset")
        .header("x-fixture-admin-secret", "reset-secret")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(reset).await.unwrap().status(),
        StatusCode::NO_CONTENT
    );
    let (alice, _) = login(&app, "alice").await;
    assert_eq!(add(&app, &alice, &cart).await, StatusCode::NOT_FOUND);
}
