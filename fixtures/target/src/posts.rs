//! Board posts rendered in an HTML page: the fixture for the browser oracle
//! `web.stored-script.v1`.
//!
//! - `POST /app/api/posts` with `{"body": TEXT}` stores a post by the caller
//!   and answers `201 {"id": POST}`.
//! - `GET /app/api/posts/{id}` answers `{"id", "author", "body"}` to any
//!   signed-in user.
//! - `DELETE /app/api/posts/{id}` removes the post for its author (204).
//! - `GET /app/board/{id}` is the HTML page where another user looks at the
//!   post. The body is held in a `<template>`; the page's own button
//!   `#show-post` copies it into `<article id="post">`, so markup in the body
//!   takes effect only after the click.
//!
//! The selectable flaw `stored_board_script` starts `real`: the page escapes
//! the body, so a payload shows as text and runs nothing. Armed
//! (`vulnerable`), the page puts the body in the template as it was stored,
//! so markup a user stored runs in the session of whoever views the page.
//! Reset removes every post and disarms the flaw.

use std::collections::hash_map::Entry;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::{AppState, CreatedObject, FixMode, error, no_store};

/// The selectable flaws this module owns. Each starts `real`.
pub(super) const SELECTABLE_FLAWS: [&str; 1] = ["stored_board_script"];

const MAX_BODY: usize = 4096;

pub(super) struct Post {
    author_id: String,
    body: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewPost {
    body: String,
}

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/app/api/posts", post(create))
        .route("/app/api/posts/{id}", get(read).delete(remove))
        .route("/app/board/{id}", get(board))
        .layer(middleware::map_response(no_store))
}

/// Whether the fix control accepts `mode` for this module's flaws.
pub(super) fn applicable(mode: FixMode) -> bool {
    matches!(mode, FixMode::Vulnerable | FixMode::Real)
}

fn unauthenticated() -> Response {
    error(StatusCode::UNAUTHORIZED, "authentication_required")
}

async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Json<NewPost>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let mut target = state.target.write().expect("target state lock poisoned");
    let Some(author_id) = target
        .identity(&headers)
        .map(|identity| identity.id.clone())
    else {
        return unauthenticated();
    };
    let Ok(Json(NewPost { body })) = body else {
        return error(StatusCode::BAD_REQUEST, "invalid_post");
    };
    if body.is_empty() || body.len() > MAX_BODY {
        return error(StatusCode::BAD_REQUEST, "invalid_post");
    }
    let id = loop {
        let Entry::Vacant(slot) = target.posts.entry(Uuid::new_v4().to_string()) else {
            continue;
        };
        let id = slot.key().clone();
        slot.insert(Post { author_id, body });
        break id;
    };
    (StatusCode::CREATED, Json(CreatedObject { id })).into_response()
}

async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let target = state.target.read().expect("target state lock poisoned");
    if target.identity(&headers).is_none() {
        return unauthenticated();
    }
    match target.posts.get(&id) {
        Some(post) => {
            Json(json!({"id": id, "author": post.author_id, "body": post.body})).into_response()
        }
        None => error(StatusCode::NOT_FOUND, "post_not_found"),
    }
}

async fn remove(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let mut target = state.target.write().expect("target state lock poisoned");
    let Some(caller) = target
        .identity(&headers)
        .map(|identity| identity.id.clone())
    else {
        return unauthenticated();
    };
    match target.posts.get(&id) {
        None => error(StatusCode::NOT_FOUND, "post_not_found"),
        Some(post) if post.author_id != caller => error(StatusCode::FORBIDDEN, "not_author"),
        Some(_) => {
            target.posts.remove(&id);
            StatusCode::NO_CONTENT.into_response()
        }
    }
}

async fn board(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let target = state.target.read().expect("target state lock poisoned");
    if target.identity(&headers).is_none() {
        return unauthenticated();
    }
    let Some(post) = target.posts.get(&id) else {
        return error(StatusCode::NOT_FOUND, "post_not_found");
    };
    let body = if target.mode("stored_board_script") == FixMode::Vulnerable {
        post.body.clone()
    } else {
        escape(&post.body)
    };
    let mut response = page(&escape(&id), &body).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    response
}

/// The board page around a body that is already escaped or deliberately raw.
fn page(id: &str, body: &str) -> String {
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head><meta charset=\"utf-8\"><title>Board post {id}</title></head>\n<body>\n<h1>Board post</h1>\n<button id=\"show-post\" type=\"button\">Show post</button>\n<article id=\"post\"></article>\n<template id=\"post-body\">{body}</template>\n<script>\ndocument.getElementById(\"show-post\").addEventListener(\"click\", () => {{\n  const body = document.getElementById(\"post-body\").content.cloneNode(true);\n  document.getElementById(\"post\").replaceChildren(body);\n}});\n</script>\n</body>\n</html>\n"
    )
}

/// HTML-escape text for an element's content or a quoted attribute.
pub(super) fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::escape;

    #[test]
    fn escape_leaves_no_markup() {
        assert_eq!(
            escape(r#"<img src=x onerror="a('b')">&"#),
            "&lt;img src=x onerror=&quot;a(&#39;b&#39;)&quot;&gt;&amp;"
        );
    }
}
