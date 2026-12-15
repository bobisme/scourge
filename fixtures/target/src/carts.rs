//! A checkout flow: the fixture for stateful recipes (M3.7).
//!
//! An order can also be made in three steps, each by the same signed-in user:
//!
//! 1. `POST /app/api/carts` opens a cart and answers `201 {"id": CART}`.
//! 2. `POST /app/api/carts/{cart}/items` with `{"sku": TEXT}` adds an item
//!    and answers `201 {"items": COUNT}`.
//! 3. `POST /app/api/carts/{cart}/checkout` with the order body
//!    (`{"note": TEXT, "detail"?: TEXT}`) makes an order owned by the caller
//!    and answers `201 {"id": ORDER}`. A cart with no item, or one already
//!    checked out, answers 409.
//!
//! The order is an ordinary order: it is read, written and removed through
//! the order routes, and every order flaw applies to it. A cart belongs to
//! the user who opened it; anyone else gets 404. Reset removes every cart.

use std::collections::hash_map::Entry;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    middleware,
    response::{IntoResponse, Response},
    routing::post,
};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::{AppState, CreatedObject, Note, Ownership, TargetState, error, no_store, orders};

const MAX_ITEMS: usize = 16;
const MAX_SKU: usize = 64;

pub(super) struct Cart {
    owner_id: String,
    items: Vec<String>,
    checked_out: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Item {
    sku: String,
}

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/app/api/carts", post(open))
        .route("/app/api/carts/{cart}/items", post(add_item))
        .route("/app/api/carts/{cart}/checkout", post(checkout))
        .layer(middleware::map_response(no_store))
}

fn unauthenticated() -> Response {
    error(StatusCode::UNAUTHORIZED, "authentication_required")
}

/// A refused cart step: the status and the error code it answers with.
type Refusal = (StatusCode, &'static str);

/// The caller's own open cart, or the response that refuses it.
fn own_cart<'a>(
    target: &'a mut TargetState,
    headers: &HeaderMap,
    cart: &str,
) -> Result<&'a mut Cart, Refusal> {
    let identity = target
        .identity(headers)
        .map(|identity| identity.id.clone())
        .ok_or((StatusCode::UNAUTHORIZED, "authentication_required"))?;
    let cart = target
        .carts
        .get_mut(cart)
        .filter(|cart| cart.owner_id == identity)
        .ok_or((StatusCode::NOT_FOUND, "cart_not_found"))?;
    if cart.checked_out {
        return Err((StatusCode::CONFLICT, "cart_checked_out"));
    }
    Ok(cart)
}

async fn open(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let mut target = state.target.write().expect("target state lock poisoned");
    let Some(owner_id) = target
        .identity(&headers)
        .map(|identity| identity.id.clone())
    else {
        return unauthenticated();
    };
    let id = loop {
        let Entry::Vacant(slot) = target.carts.entry(Uuid::new_v4().to_string()) else {
            continue;
        };
        let id = slot.key().clone();
        slot.insert(Cart {
            owner_id,
            items: Vec::new(),
            checked_out: false,
        });
        break id;
    };
    (StatusCode::CREATED, Json(CreatedObject { id })).into_response()
}

async fn add_item(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(cart): Path<String>,
    body: Result<Json<Item>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let mut target = state.target.write().expect("target state lock poisoned");
    let cart = match own_cart(&mut target, &headers, &cart) {
        Ok(cart) => cart,
        Err((status, code)) => return error(status, code),
    };
    let Ok(Json(item)) = body else {
        return error(StatusCode::BAD_REQUEST, "invalid_item");
    };
    if item.sku.is_empty() || item.sku.len() > MAX_SKU {
        return error(StatusCode::BAD_REQUEST, "invalid_item");
    }
    if cart.items.len() >= MAX_ITEMS {
        return error(StatusCode::CONFLICT, "cart_full");
    }
    cart.items.push(item.sku);
    (
        StatusCode::CREATED,
        Json(json!({"items": cart.items.len()})),
    )
        .into_response()
}

async fn checkout(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(cart): Path<String>,
    body: Result<Json<Note>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let mut target = state.target.write().expect("target state lock poisoned");
    let open = match own_cart(&mut target, &headers, &cart) {
        Ok(cart) => cart,
        Err((status, code)) => return error(status, code),
    };
    let Ok(Json(note)) = body else {
        return error(StatusCode::BAD_REQUEST, "invalid_order");
    };
    if open.items.is_empty() {
        return error(StatusCode::CONFLICT, "cart_empty");
    }
    open.checked_out = true;
    let ownership = {
        let account = target
            .account(&headers)
            .expect("the cart owner is signed in");
        Ownership::from_account(account)
    };
    let id = orders::insert_order(&mut target, ownership, note);
    (StatusCode::CREATED, Json(CreatedObject { id })).into_response()
}
