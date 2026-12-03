//! Selectable order write flaws for the state-change oracle and the intermittent
//! profile. Each starts disarmed and is armed through `POST /app/_fix/{issue}`.
mod common;

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header},
};
use common::{body, login, send};
use scourge_fixture::{FixtureFlaws, app_with_flaws};
use serde_json::{Value, json};
use tower::ServiceExt;

const ORDERS: &str = "/app/api/orders";
const LOOKUP: &str = "/app/api/order-lookup";

async fn admin(app: &Router, path: &str, body: Value) -> StatusCode {
    let request = Request::builder()
        .method("POST")
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-fixture-admin-secret", "reset-secret")
        .body(Body::from(body.to_string()))
        .unwrap();
    app.clone().oneshot(request).await.unwrap().status()
}

async fn fix(app: &Router, issue: &str, body: Value) -> StatusCode {
    admin(app, &format!("/app/_fix/{issue}"), body).await
}

async fn arm(app: &Router, issue: &str, mode: &str) {
    assert_eq!(
        fix(app, issue, json!({"mode": mode})).await,
        StatusCode::NO_CONTENT
    );
}

struct Actors {
    app: Router,
    alice: String,
    bob: String,
}

impl Actors {
    async fn new(app: Router) -> Self {
        let (alice, _) = login(&app, "alice").await;
        let (bob, _) = login(&app, "bob").await;
        Self { app, alice, bob }
    }

    /// Plant an order and run the owner's control write and read (P, W2, R2).
    async fn plant(&self) -> String {
        let created = send(
            &self.app,
            "POST",
            ORDERS,
            Some(&self.alice),
            json!({"note": "v0", "detail": "d0"}),
        )
        .await;
        assert_eq!(created.status(), StatusCode::CREATED);
        let id = body(created).await["id"].as_str().unwrap().to_owned();
        assert_eq!(
            self.write(&id, ORDERS, Some(&self.alice), "v2").await,
            StatusCode::NO_CONTENT
        );
        assert_eq!(self.owner_view(&id).await, (StatusCode::OK, note("v2")));
        id
    }

    async fn write(&self, id: &str, route: &str, cookie: Option<&str>, value: &str) -> StatusCode {
        send(
            &self.app,
            "PATCH",
            &format!("{route}/{id}"),
            cookie,
            note(value),
        )
        .await
        .status()
    }

    async fn view(&self, id: &str, cookie: Option<&str>) -> (StatusCode, Value) {
        let response = send(
            &self.app,
            "GET",
            &format!("{ORDERS}/{id}"),
            cookie,
            Value::Null,
        )
        .await;
        (response.status(), body(response).await)
    }

    async fn owner_view(&self, id: &str) -> (StatusCode, Value) {
        self.view(id, Some(&self.alice)).await
    }
}

/// Each write carries the same fresh value in both fields.
fn note(value: &str) -> Value {
    json!({"note": value, "detail": value})
}

#[tokio::test]
async fn selectable_write_flaws_are_disarmed_in_the_default_fixture() {
    let actors = Actors::new(scourge_fixture::app("reset-secret".into())).await;
    let id = actors.plant().await;
    for route in [ORDERS, LOOKUP] {
        assert_eq!(
            actors.write(&id, route, None, "v3").await,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(actors.owner_view(&id).await, (StatusCode::OK, note("v2")));
    // The default cross-user write flaw is unchanged: every attempt succeeds.
    for value in ["v1", "v1-again"] {
        assert_eq!(
            actors.write(&id, ORDERS, Some(&actors.bob), value).await,
            StatusCode::NO_CONTENT
        );
        assert_eq!(actors.owner_view(&id).await, (StatusCode::OK, note(value)));
    }
}

#[tokio::test]
async fn anonymous_field_write_has_real_and_partial_fix_variants() {
    let actors = Actors::new(scourge_fixture::app("reset-secret".into())).await;
    let bob = Some(actors.bob.as_str());
    // (mode, primary accepts, alternate accepts, fields written)
    for (mode, primary, alternate, field_only) in [
        ("vulnerable", true, true, false),
        ("real", false, false, false),
        ("partial_route", false, true, false),
        ("partial_field", true, true, true),
    ] {
        arm(&actors.app, "anonymous_order_patch", mode).await;
        // Keep the other write flaw out of the observation.
        arm(&actors.app, "cross_user_order_patch", "real").await;
        for (route, accepts) in [(ORDERS, primary), (LOOKUP, alternate)] {
            let id = actors.plant().await;
            let status = actors.write(&id, route, None, "v3").await;
            assert_eq!(
                status,
                if accepts {
                    StatusCode::NO_CONTENT
                } else {
                    StatusCode::UNAUTHORIZED
                },
                "{mode} {route}"
            );
            let expected = match (accepts, field_only) {
                (false, _) => note("v2"),
                (true, false) => note("v3"),
                (true, true) => json!({"note": "v2", "detail": "v3"}),
            };
            assert_eq!(
                actors.owner_view(&id).await,
                (StatusCode::OK, expected),
                "{mode} {route}"
            );
            assert_eq!(
                actors.write(&id, route, bob, "v1").await,
                StatusCode::NOT_FOUND
            );
        }
    }
    arm(&actors.app, "anonymous_order_patch", "removed_route").await;
    let id = actors.plant_with_alternate_control().await;
    assert_eq!(
        actors.write(&id, ORDERS, Some(&actors.alice), "v2").await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        actors.write(&id, LOOKUP, None, "v3").await,
        StatusCode::NO_CONTENT
    );
    // Anonymous writes still need an existing order.
    assert_eq!(
        actors.write("missing", LOOKUP, None, "v3").await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        admin(&actors.app, "/app/_reset", Value::Null).await,
        StatusCode::NO_CONTENT
    );
    let actors = Actors::new(actors.app).await;
    let id = actors.plant().await;
    assert_eq!(
        actors.write(&id, ORDERS, None, "v3").await,
        StatusCode::UNAUTHORIZED
    );
}

impl Actors {
    /// The control for a mode that removes the primary write route.
    async fn plant_with_alternate_control(&self) -> String {
        let created = send(&self.app, "POST", ORDERS, Some(&self.alice), note("v0")).await;
        let id = body(created).await["id"].as_str().unwrap().to_owned();
        assert_eq!(
            self.write(&id, LOOKUP, Some(&self.alice), "v2").await,
            StatusCode::NO_CONTENT
        );
        id
    }
}

#[tokio::test]
async fn cross_user_field_write_has_a_partial_field_fix() {
    let actors = Actors::new(scourge_fixture::app("reset-secret".into())).await;
    for (mode, status, expected) in [
        (
            "partial_field",
            StatusCode::NO_CONTENT,
            json!({"note": "v2", "detail": "v1"}),
        ),
        ("real", StatusCode::NOT_FOUND, note("v2")),
    ] {
        arm(&actors.app, "cross_user_order_patch", mode).await;
        for route in [ORDERS, LOOKUP] {
            let id = actors.plant().await;
            assert_eq!(
                actors.write(&id, route, Some(&actors.bob), "v1").await,
                status
            );
            assert_eq!(
                actors.owner_view(&id).await,
                (StatusCode::OK, expected.clone())
            );
        }
    }
}

#[tokio::test]
async fn owner_view_loss_locks_transfers_or_deletes_after_the_owner_control() {
    let actors = Actors::new(scourge_fixture::app("reset-secret".into())).await;
    let bob = Some(actors.bob.as_str());
    // Without the cross-user read flaw the former owner cannot read a transfer.
    arm(&actors.app, "cross_user_order_read", "real").await;
    assert_eq!(
        fix(
            &actors.app,
            "owner_view_loss",
            json!({"mode": "partial_field"})
        )
        .await,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    for (effect, owner_status) in [
        (None, StatusCode::LOCKED),
        (Some("lock"), StatusCode::LOCKED),
        (Some("transfer"), StatusCode::NOT_FOUND),
        (Some("delete"), StatusCode::NOT_FOUND),
    ] {
        let mut request = json!({"mode": "vulnerable"});
        if let Some(effect) = effect {
            request["effect"] = json!(effect);
        }
        assert_eq!(
            fix(&actors.app, "owner_view_loss", request).await,
            StatusCode::NO_CONTENT
        );
        for route in [ORDERS, LOOKUP] {
            let id = actors.plant().await;
            assert_eq!(
                actors.write(&id, route, bob, "v1").await,
                StatusCode::NO_CONTENT
            );
            // R1: neither V1 nor V2 is visible to the owner.
            let (status, view) = actors.owner_view(&id).await;
            assert_eq!(status, owner_status, "{effect:?} {route}");
            assert!(!view.to_string().contains("v1") && !view.to_string().contains("v2"));
            let (other_status, other_view) = actors.view(&id, bob).await;
            // A former owner's write would itself be an armed cross-user write.
            let owner_write = if effect.is_none() {
                Some(actors.write(&id, ORDERS, Some(&actors.alice), "v4").await)
            } else {
                None
            };
            let cleanup = send(
                &actors.app,
                "DELETE",
                &format!("{ORDERS}/{id}"),
                Some(&actors.alice),
                Value::Null,
            )
            .await
            .status();
            match effect.unwrap_or("lock") {
                "lock" => {
                    // The writer gained nothing it can read back.
                    assert_eq!(other_status, StatusCode::NOT_FOUND);
                    if let Some(status) = owner_write {
                        assert_eq!(status, StatusCode::LOCKED);
                    }
                    assert_eq!(cleanup, StatusCode::NO_CONTENT);
                }
                "transfer" => {
                    assert_eq!((other_status, other_view), (StatusCode::OK, note("v1")));
                    assert_eq!(cleanup, StatusCode::NOT_FOUND);
                }
                _ => {
                    assert_eq!(other_status, StatusCode::NOT_FOUND);
                    assert_eq!(cleanup, StatusCode::NOT_FOUND);
                }
            }
        }
    }
    // The fix variants deny the treatment instead of losing the view.
    for (mode, primary, alternate) in [("real", false, false), ("partial_route", false, true)] {
        arm(&actors.app, "owner_view_loss", mode).await;
        for (route, loses) in [(ORDERS, primary), (LOOKUP, alternate)] {
            let id = actors.plant().await;
            let status = actors.write(&id, route, bob, "v1").await;
            if loses {
                assert_eq!(status, StatusCode::NO_CONTENT);
                assert_eq!(actors.owner_view(&id).await.0, StatusCode::LOCKED);
            } else {
                // Only a fully disarmed variant falls back to the default
                // `cross_user_order_patch` flaw; a route fix denies.
                let expected = if mode == "real" {
                    StatusCode::NO_CONTENT
                } else {
                    StatusCode::NOT_FOUND
                };
                assert_eq!(status, expected, "{mode} {route}");
            }
        }
    }
}

/// Run `rounds` fresh rounds of W1 and report which ones changed the owner's view.
async fn accepted_rounds(actors: &Actors, rounds: usize) -> Vec<usize> {
    let mut accepted = Vec::new();
    for round in 0..rounds {
        let id = actors.plant().await;
        let status = actors.write(&id, ORDERS, Some(&actors.bob), "v1").await;
        let (_, view) = actors.owner_view(&id).await;
        // Status and readback agree: an accepted write is visible to the owner.
        assert_eq!(status == StatusCode::NO_CONTENT, view == note("v1"));
        assert!(view == note("v1") || view == note("v2"));
        assert_eq!(
            actors.write(&id, ORDERS, None, "v3").await,
            StatusCode::UNAUTHORIZED
        );
        if status == StatusCode::NO_CONTENT {
            accepted.push(round);
        }
    }
    accepted
}

#[tokio::test]
async fn intermittent_write_succeeds_in_a_seeded_two_of_ten_rounds() {
    let actors = Actors::new(scourge_fixture::app("reset-secret".into())).await;
    arm(&actors.app, "intermittent_order_patch", "vulnerable").await;
    // The default seed 0 accepts rounds 1 and 5 of the first block of ten and
    // rounds 8 and 9 of the second, counting from zero.
    let first = accepted_rounds(&actors, 20).await;
    assert_eq!(first, [1, 5, 18, 19]);
    // Re-arming with the same seed restarts the count and reproduces the run.
    arm(&actors.app, "intermittent_order_patch", "vulnerable").await;
    assert_eq!(accepted_rounds(&actors, 20).await, first);
    // Over a longer run the rate is exact: two in every block of ten.
    arm(&actors.app, "intermittent_order_patch", "vulnerable").await;
    let long = accepted_rounds(&actors, 100).await;
    assert_eq!(long.len(), 20);
    for block in 0..10 {
        assert_eq!(long.iter().filter(|round| **round / 10 == block).count(), 2);
    }
    // Another seed selects other rounds; reset restores the default seed.
    assert_eq!(
        fix(
            &actors.app,
            "intermittent_order_patch",
            json!({"mode": "vulnerable", "seed": 7})
        )
        .await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(accepted_rounds(&actors, 10).await, [0, 7]);
    assert_eq!(
        fix(
            &actors.app,
            "intermittent_order_patch",
            json!({"mode": "vulnerable", "seed": 7, "successes": 3, "rounds": 4})
        )
        .await,
        StatusCode::NO_CONTENT
    );
    let custom = accepted_rounds(&actors, 8).await;
    assert_eq!(custom.iter().filter(|round| **round < 4).count(), 3);
    assert_eq!(custom.len(), 6);
    // The real fix accepts no round.
    arm(&actors.app, "intermittent_order_patch", "real").await;
    arm(&actors.app, "cross_user_order_patch", "real").await;
    assert!(accepted_rounds(&actors, 10).await.is_empty());
    assert_eq!(
        admin(&actors.app, "/app/_reset", Value::Null).await,
        StatusCode::NO_CONTENT
    );
    let actors = Actors::new(actors.app).await;
    arm(&actors.app, "intermittent_order_patch", "vulnerable").await;
    assert_eq!(accepted_rounds(&actors, 10).await, [1, 5]);
}

#[tokio::test]
async fn intermittent_write_has_route_fixes_and_overrides_the_default_flaw() {
    // Arming takes precedence over the default always-succeeding write flaw.
    let actors = Actors::new(scourge_fixture::app("reset-secret".into())).await;
    arm(&actors.app, "intermittent_order_patch", "partial_route").await;
    let mut alternate = Vec::new();
    for round in 0..10 {
        let id = actors.plant().await;
        assert_eq!(
            actors.write(&id, ORDERS, Some(&actors.bob), "v1").await,
            StatusCode::NOT_FOUND
        );
        if actors.write(&id, LOOKUP, Some(&actors.bob), "v1").await == StatusCode::NO_CONTENT {
            alternate.push(round);
        }
    }
    assert_eq!(alternate, [1, 5]);
    // The selectable flaws need no harness switch; the default switch only
    // governs the always-succeeding write.
    let secure = Actors::new(app_with_flaws(
        "reset-secret".into(),
        FixtureFlaws {
            cross_user_order_read: false,
            cross_user_order_patch: false,
            anonymous_private_read: false,
            shared_private_cache: false,
        },
    ))
    .await;
    assert!(accepted_rounds(&secure, 10).await.is_empty());
    arm(&secure.app, "intermittent_order_patch", "vulnerable").await;
    assert_eq!(accepted_rounds(&secure, 10).await, [1, 5]);
}

#[tokio::test]
async fn write_flaw_parameters_are_validated_per_issue() {
    let app = scourge_fixture::app("reset-secret".into());
    for (issue, request) in [
        ("intermittent_order_patch", json!({"mode": "partial_field"})),
        (
            "intermittent_order_patch",
            json!({"mode": "vulnerable", "successes": 11}),
        ),
        (
            "intermittent_order_patch",
            json!({"mode": "vulnerable", "rounds": 0}),
        ),
        (
            "intermittent_order_patch",
            json!({"mode": "vulnerable", "effect": "lock"}),
        ),
        ("owner_view_loss", json!({"mode": "vulnerable", "seed": 1})),
        (
            "cross_user_order_patch",
            json!({"mode": "vulnerable", "seed": 1}),
        ),
        (
            "anonymous_order_patch",
            json!({"mode": "vulnerable", "effect": "delete"}),
        ),
    ] {
        assert_eq!(
            fix(&app, issue, request.clone()).await,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{issue} {request}"
        );
    }
    for request in [
        json!({"mode": "vulnerable", "effect": "melt"}),
        json!({"mode": "vulnerable", "seed": -1}),
        json!({"mode": "vulnerable", "unknown": 1}),
    ] {
        assert_eq!(
            fix(&app, "owner_view_loss", request).await,
            StatusCode::BAD_REQUEST
        );
    }
}
