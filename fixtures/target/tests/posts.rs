//! Board posts and the board page: the stored-script fixture for
//! `web.stored-script.v1`. It starts `real` and is armed through
//! `POST /app/_fix/stored_board_script`.
mod common;

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header},
    response::Response,
};
use common::{body, login, send};
use http_body_util::BodyExt;
use scourge_fixture::{FixtureFlaws, app_with_flaws};
use serde_json::{Value, json};
use tower::ServiceExt;

const PAYLOAD: &str = r#"<img src="x" onerror="scourge_probe('Ts')">"#;

fn app() -> Router {
    app_with_flaws("reset-secret".into(), FixtureFlaws::default())
}

async fn fix(app: &Router, mode: &str) -> StatusCode {
    let request = Request::builder()
        .method("POST")
        .uri("/app/_fix/stored_board_script")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-fixture-admin-secret", "reset-secret")
        .body(Body::from(json!({"mode": mode}).to_string()))
        .unwrap();
    app.clone().oneshot(request).await.unwrap().status()
}

async fn text(response: Response) -> String {
    String::from_utf8(
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap()
}

async fn store(app: &Router, cookie: &str, post: &str) -> String {
    let response = send(
        app,
        "POST",
        "/app/api/posts",
        Some(cookie),
        json!({"body": post}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    body(response).await["id"].as_str().unwrap().to_owned()
}

async fn board(app: &Router, cookie: Option<&str>, id: &str) -> Response {
    send(app, "GET", &format!("/app/board/{id}"), cookie, Value::Null).await
}

/// The template the page's button copies into the article.
fn template(page: &str) -> &str {
    let start = page.find("<template id=\"post-body\">").unwrap() + 25;
    let end = page[start..].find("</template>").unwrap() + start;
    &page[start..end]
}

#[tokio::test]
async fn the_real_page_shows_a_stored_payload_as_text() {
    let app = app();
    let (bob, _) = login(&app, "bob").await;
    let (alice, _) = login(&app, "alice").await;
    let id = store(&app, &bob, PAYLOAD).await;
    let response = board(&app, Some(&alice), &id).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "text/html; charset=utf-8"
    );
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let page = text(response).await;
    assert_eq!(
        template(&page),
        "&lt;img src=&quot;x&quot; onerror=&quot;scourge_probe(&#39;Ts&#39;)&quot;&gt;"
    );
    assert!(page.contains(r#"<button id="show-post" type="button">"#));
    assert!(page.contains(r#"<article id="post"></article>"#));
}

#[tokio::test]
async fn the_armed_page_puts_the_stored_body_in_the_template_as_stored() {
    let app = app();
    assert_eq!(fix(&app, "vulnerable").await, StatusCode::NO_CONTENT);
    let (bob, _) = login(&app, "bob").await;
    let (alice, _) = login(&app, "alice").await;
    let id = store(&app, &bob, PAYLOAD).await;
    let page = text(board(&app, Some(&alice), &id).await).await;
    assert_eq!(template(&page), PAYLOAD);
    // The article starts empty, so the markup takes effect only after the
    // click copies the template into it.
    assert!(page.contains(r#"<article id="post"></article>"#));
    assert_eq!(fix(&app, "real").await, StatusCode::NO_CONTENT);
    let page = text(board(&app, Some(&alice), &id).await).await;
    assert!(!template(&page).contains('<'));
}

#[tokio::test]
async fn plain_text_is_the_same_in_both_modes() {
    let app = app();
    let (bob, _) = login(&app, "bob").await;
    let id = store(&app, &bob, "scourge-marker-Tb").await;
    let real = text(board(&app, Some(&bob), &id).await).await;
    assert_eq!(fix(&app, "vulnerable").await, StatusCode::NO_CONTENT);
    let armed = text(board(&app, Some(&bob), &id).await).await;
    assert_eq!(real, armed);
    assert_eq!(template(&real), "scourge-marker-Tb");
}

#[tokio::test]
async fn posts_are_read_by_any_signed_in_user_and_removed_only_by_their_author() {
    let app = app();
    let (bob, me) = login(&app, "bob").await;
    let (alice, _) = login(&app, "alice").await;
    let id = store(&app, &bob, "hello").await;
    let path = format!("/app/api/posts/{id}");
    let response = send(&app, "GET", &path, Some(&alice), Value::Null).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        body(response).await,
        json!({"id": id, "author": me["id"], "body": "hello"})
    );
    assert_eq!(
        send(&app, "GET", &path, None, Value::Null).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        board(&app, None, &id).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(&app, "DELETE", &path, Some(&alice), Value::Null)
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(&app, "DELETE", &path, Some(&bob), Value::Null)
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        send(&app, "GET", &path, Some(&bob), Value::Null)
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        board(&app, Some(&alice), &id).await.status(),
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn a_post_needs_a_session_and_a_bounded_body() {
    let app = app();
    assert_eq!(
        send(&app, "POST", "/app/api/posts", None, json!({"body": "x"}))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let (bob, _) = login(&app, "bob").await;
    for post in [
        json!({"body": ""}),
        json!({"body": "x".repeat(4097)}),
        json!({"body": "x", "extra": 1}),
        json!({"note": "x"}),
    ] {
        assert_eq!(
            send(&app, "POST", "/app/api/posts", Some(&bob), post)
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
    }
}

#[tokio::test]
async fn only_vulnerable_and_real_apply_and_reset_removes_posts_and_disarms() {
    let app = app();
    for mode in [
        "partial_route",
        "partial_field",
        "broken_login",
        "removed_route",
    ] {
        assert_eq!(fix(&app, mode).await, StatusCode::UNPROCESSABLE_ENTITY);
    }
    assert_eq!(fix(&app, "vulnerable").await, StatusCode::NO_CONTENT);
    let (bob, _) = login(&app, "bob").await;
    let id = store(&app, &bob, PAYLOAD).await;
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
    let (bob, _) = login(&app, "bob").await;
    assert_eq!(
        board(&app, Some(&bob), &id).await.status(),
        StatusCode::NOT_FOUND
    );
    let id = store(&app, &bob, PAYLOAD).await;
    let page = text(board(&app, Some(&bob), &id).await).await;
    assert!(!template(&page).contains('<'));
}
