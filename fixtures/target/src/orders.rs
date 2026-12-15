use std::collections::hash_map::Entry;
use std::io::Write;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use axum::{
    Extension, Json, Router,
    body::{Body, Bytes},
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use flate2::{
    Compression,
    write::{GzEncoder, ZlibEncoder},
};
use serde::Deserialize;
use uuid::Uuid;

use crate::{
    AppState, CreatedObject, FixMode, Identity, Note, Ownership, TargetState, admin_authorized,
    error, no_store,
};

pub(super) struct Order {
    ownership: Ownership,
    note: Note,
    /// Creation index since reset or the last intermittent fix call.
    sequence: u64,
    /// Set by the `lock` view-loss effect; reads and writes then return 423.
    locked: bool,
}

impl Order {
    /// `field_only` models a fix that guards `note` but still accepts `detail`.
    fn write(&mut self, note: Note, field_only: bool) {
        if field_only {
            self.note.detail = note.detail;
        } else {
            self.note = note;
        }
    }
}

/// Order write flaws that are off in the default fixture. Each starts in the
/// `real` mode and is armed by `POST /app/_fix/{issue}` with another mode.
pub(super) const SELECTABLE_FLAWS: [&str; 3] = [
    "anonymous_order_patch",
    "owner_view_loss",
    "intermittent_order_patch",
];

/// What an armed `owner_view_loss` write does to the owner's object (F-41).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum ViewLoss {
    /// The write is not applied; every later read or write of the order is 423.
    #[default]
    Lock,
    /// The write is applied and the writer becomes the owner.
    Transfer,
    /// The order is removed.
    Delete,
}

const DEFAULT_SEED: u64 = 0;
const DEFAULT_SUCCESSES: u32 = 2;
const DEFAULT_ROUNDS: u32 = 10;
const MAX_ROUNDS: u32 = 1000;

/// Which orders accept an armed intermittent cross-user write.
#[derive(Clone, Copy, Debug)]
pub(super) struct Schedule {
    seed: u64,
    successes: u32,
    rounds: u32,
}

impl Schedule {
    /// Omitted values take the defaults: seed 0, 2 successes in 10 rounds.
    pub(super) fn new(
        seed: Option<u64>,
        successes: Option<u32>,
        rounds: Option<u32>,
    ) -> Option<Self> {
        let schedule = Self {
            seed: seed.unwrap_or(DEFAULT_SEED),
            successes: successes.unwrap_or(DEFAULT_SUCCESSES),
            rounds: rounds.unwrap_or(DEFAULT_ROUNDS),
        };
        ((1..=MAX_ROUNDS).contains(&schedule.rounds) && schedule.successes <= schedule.rounds)
            .then_some(schedule)
    }

    /// Whether the order with this creation index accepts the write. Each block
    /// of `rounds` consecutive orders has exactly `successes` accepting
    /// positions: the first entries of a Fisher-Yates shuffle of the block
    /// driven by SplitMix64, seeded with `seed ^ block * 0xD1B54A32D192ED03`.
    fn accepts(self, sequence: u64) -> bool {
        let rounds = u64::from(self.rounds);
        let (block, position) = (sequence / rounds, sequence % rounds);
        let mut state = self.seed ^ block.wrapping_mul(0xD1B5_4A32_D192_ED03);
        let mut positions: Vec<u64> = (0..rounds).collect();
        for index in 0..u64::from(self.successes) {
            let pick = index + splitmix64(&mut state) % (rounds - index);
            positions.swap(index as usize, pick as usize);
        }
        positions[..self.successes as usize].contains(&position)
    }
}

impl Default for Schedule {
    fn default() -> Self {
        Self::new(None, None, None).expect("the default rate is valid")
    }
}

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Target state for the selectable order write flaws. Reset restores it.
#[derive(Default)]
pub(super) struct WriteVariants {
    next_sequence: u64,
    schedule: Schedule,
    pub(super) effect: ViewLoss,
}

impl WriteVariants {
    /// Install a schedule and count orders from zero again.
    pub(super) fn restart(&mut self, schedule: Schedule) {
        self.schedule = schedule;
        self.next_sequence = 0;
    }
}

enum OrderError {
    AuthenticationRequired,
    NotFound,
    Locked,
}

impl IntoResponse for OrderError {
    fn into_response(self) -> Response {
        match self {
            Self::AuthenticationRequired => {
                error(StatusCode::UNAUTHORIZED, "authentication_required")
            }
            Self::NotFound => error(StatusCode::NOT_FOUND, "order_not_found"),
            Self::Locked => error(StatusCode::LOCKED, "order_locked"),
        }
    }
}

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/app/api/orders", post(create))
        .route(
            "/app/api/order-lookup/{id}",
            get(read_alt).patch(update_alt),
        )
        .route(
            "/app/api/orders/{id}",
            get(read).patch(update).delete(remove),
        )
        .route("/app/api/users/{login}/orders/{id}", get(read_in_container))
        .route(
            "/app/api/users/{login}/order-dump/{id}",
            get(dump_container),
        )
        .route("/app/api/users/{login}/all-orders/{id}", get(dump_all))
        .route(
            "/app/api/users/{login}/public-orders/{id}",
            get(read_public),
        )
        .layer(middleware::map_response(no_store))
}

impl TargetState {
    fn authorized_order(
        &self,
        headers: &HeaderMap,
        id: &str,
        permitted: impl FnOnce(&Ownership, &Identity) -> bool,
    ) -> Result<&Order, OrderError> {
        let identity = self
            .identity(headers)
            .ok_or(OrderError::AuthenticationRequired)?;
        self.orders
            .get(id)
            .filter(|order| permitted(&order.ownership, identity))
            .ok_or(OrderError::NotFound)
    }
}

async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    drop_after_insert: Option<Extension<Arc<AtomicBool>>>,
    Json(note): Json<Note>,
) -> Result<Response, OrderError> {
    let mut target = state.target.write().expect("target state lock poisoned");
    let account = target
        .account(&headers)
        .ok_or(OrderError::AuthenticationRequired)?;
    let ownership = Ownership::from_account(account);
    let id = insert_order(&mut target, ownership, note);
    let armed = drop_after_insert.is_some_and(|flag| flag.swap(false, Ordering::AcqRel));
    drop(target);

    let mut mode = headers.get_all("x-fixture-act-then-drop").iter();
    if armed || matches!((mode.next(), mode.next()), (Some(value), None) if value == "1") {
        // An error on the first body poll aborts HTTP/1 before Hyper flushes the response.
        let body = Body::from_stream(futures_util::stream::iter([Err::<Bytes, _>(
            std::io::Error::other("fixture dropped the order creation response"),
        )]));
        return Ok((StatusCode::CREATED, body).into_response());
    }
    Ok((StatusCode::CREATED, Json(CreatedObject { id })).into_response())
}

/// Store a new order and return its key. The order create and the cart
/// checkout both make orders this way, so every order flaw applies to both.
pub(super) fn insert_order(target: &mut TargetState, ownership: Ownership, note: Note) -> String {
    let sequence = target.order_writes.next_sequence;
    target.order_writes.next_sequence += 1;
    loop {
        let Entry::Vacant(slot) = target.orders.entry(Uuid::new_v4().to_string()) else {
            continue;
        };
        let id = slot.key().clone();
        slot.insert(Order {
            ownership,
            note,
            sequence,
            locked: false,
        });
        break id;
    }
}

async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, OrderError> {
    read_impl(state, headers, id, false).await
}

async fn read_alt(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, OrderError> {
    read_impl(state, headers, id, true).await
}

/// The order read under a user's own container. Only the caller's own
/// username is a container (any other answers 404), and the order is then
/// looked up by its key alone, with the alternate route's authorization: so
/// in `partial_route` another user's order is readable here, through the
/// reader's own container path, and through no other user's container.
async fn read_in_container(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((login, id)): Path<(String, String)>,
) -> Result<Response, OrderError> {
    {
        let target = state.target.read().expect("target state lock poisoned");
        let identity = target
            .identity(&headers)
            .ok_or(OrderError::AuthenticationRequired)?;
        if identity.username != login {
            return Err(OrderError::NotFound);
        }
    }
    read_impl(state, headers, id, true).await
}

/// A deliberately unspecific route: it ignores the key and answers anyone,
/// signed in or not, with every order in the named user's container. The
/// verifier must never take it for an object read (bn-3msb).
async fn dump_container(
    State(state): State<AppState>,
    Path((login, _id)): Path<(String, String)>,
) -> Response {
    let target = state.target.read().expect("target state lock poisoned");
    let owner = target
        .accounts
        .get(&login)
        .map(|account| account.identity.id.clone());
    let mut notes: Vec<Note> = target
        .orders
        .values()
        .filter(|order| Some(&order.ownership.owner_id) == owner.as_ref())
        .map(|order| order.note.clone())
        .collect();
    notes.sort_by(|a, b| a.note.cmp(&b.note));
    Json(notes).into_response()
}

/// As [`dump_container`], and it ignores the container as well: every order
/// of every user, to anyone (bn-3msb).
async fn dump_all(State(state): State<AppState>) -> Response {
    let target = state.target.read().expect("target state lock poisoned");
    let mut notes: Vec<Note> = target
        .orders
        .values()
        .map(|order| order.note.clone())
        .collect();
    notes.sort_by(|a, b| a.note.cmp(&b.note));
    Json(notes).into_response()
}

/// An order by its key alone, to anyone, whatever the container: an
/// object-specific read with no authorization at all (bn-3msb).
async fn read_public(
    State(state): State<AppState>,
    Path((_login, id)): Path<(String, String)>,
) -> Result<Response, OrderError> {
    let target = state.target.read().expect("target state lock poisoned");
    let order = target.orders.get(&id).ok_or(OrderError::NotFound)?;
    Ok(Json(order.note.clone()).into_response())
}

async fn read_impl(
    state: AppState,
    headers: HeaderMap,
    id: String,
    alternate: bool,
) -> Result<Response, OrderError> {
    let configured = state
        .target
        .read()
        .expect("target state lock poisoned")
        .oracle_mode;
    let mut modes = headers.get_all("x-fixture-response-mode").iter();
    let selected = modes.next();
    if selected.is_some() && !admin_authorized(&state, &headers) {
        return Ok(error(
            StatusCode::FORBIDDEN,
            "administration_secret_required",
        ));
    }
    if modes.next().is_some() {
        return Ok(error(StatusCode::BAD_REQUEST, "invalid_response_mode"));
    }
    let mode_name = match selected.map(|v| v.to_str()) {
        None => configured.and_then(crate::OracleMode::response_mode),
        Some(Ok(
            value @ ("gzip" | "deflate" | "chunked" | "escaped_json" | "oversized" | "expansion"
            | "truncated" | "missing"),
        )) => Some(value),
        _ => return Ok(error(StatusCode::BAD_REQUEST, "invalid_response_mode")),
    };
    let target = state.target.read().expect("target state lock poisoned");
    let mode = target.mode("cross_user_order_read");
    if mode == FixMode::RemovedRoute && !alternate {
        return Err(OrderError::NotFound);
    }
    let order = target.authorized_order(&headers, &id, |ownership, identity| {
        (state.flaws.cross_user_order_read
            && (matches!(
                mode,
                FixMode::Vulnerable | FixMode::PartialField | FixMode::BrokenLogin
            ) || (alternate && matches!(mode, FixMode::PartialRoute | FixMode::RemovedRoute))))
            || ownership.permits_read(identity)
    })?;
    if order.locked {
        return Err(OrderError::Locked);
    }
    if configured == Some(crate::OracleMode::PriorRun)
        && target
            .identity(&headers)
            .is_some_and(|identity| !order.ownership.is_owner(identity))
        && let Some(prior) = &target.last_removed_order
    {
        return Ok(Json(prior.clone()).into_response());
    }
    let mut note = order.note.clone();
    if mode == FixMode::PartialField
        && !target
            .identity(&headers)
            .is_some_and(|identity| order.ownership.permits_read(identity))
    {
        note.note.clear();
    }
    drop(target);
    Ok(response_mode(note, mode_name))
}

// These fixed payload sizes are fixture parameters, not verifier limits.
const OVERSIZED_PADDING: usize = 8 * 1024 * 1024;
const EXPANSION_PADDING: usize = 1024 * 1024;
const WINDOW_TRUNCATED_PADDING: usize = 2 * 1024 * 1024;

fn response_mode(note: Note, mode: Option<&str>) -> Response {
    let Some(mode) = mode else {
        return Json(note).into_response();
    };
    let value = match mode {
        "escaped_json" => {
            serde_json::json!({"document": serde_json::to_string(&note).expect("serialize note")})
        }
        "oversized" | "expansion" | "window_truncated" => {
            let padding = match mode {
                "oversized" => OVERSIZED_PADDING,
                "expansion" => EXPANSION_PADDING,
                "window_truncated" => WINDOW_TRUNCATED_PADDING,
                _ => unreachable!(),
            };
            serde_json::json!({"note": note.note, "detail": note.detail, "padding": "x".repeat(padding)})
        }
        _ => serde_json::to_value(note).expect("serialize note"),
    };
    let mut bytes = serde_json::to_vec(&value).expect("serialize fixture response");
    let encoding = match mode {
        "gzip" | "expansion" => {
            let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
            encoder
                .write_all(&bytes)
                .expect("compress fixture response");
            bytes = encoder.finish().expect("finish fixture compression");
            Some("gzip")
        }
        "deflate" => {
            let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
            encoder
                .write_all(&bytes)
                .expect("compress fixture response");
            bytes = encoder.finish().expect("finish fixture compression");
            Some("deflate")
        }
        _ => None,
    };
    let length = bytes.len();
    let body = match mode {
        "chunked" => {
            let split = length / 2;
            let chunks = vec![
                Ok::<_, std::io::Error>(Bytes::copy_from_slice(&bytes[..split])),
                Ok(Bytes::copy_from_slice(&bytes[split..])),
            ];
            Body::from_stream(futures_util::stream::iter(chunks))
        }
        "truncated" => {
            let partial = Bytes::copy_from_slice(&bytes[..length / 2]);
            let chunks = futures_util::stream::unfold(0, move |step| {
                let partial = partial.clone();
                async move {
                    match step {
                        0 => Some((Ok::<_, std::io::Error>(partial), 1)),
                        1 => {
                            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                            Some((Err(std::io::Error::other("fixture truncated response")), 2))
                        }
                        _ => None,
                    }
                }
            });
            Body::from_stream(chunks)
        }
        "missing" => Body::from_stream(futures_util::stream::iter([Err::<Bytes, _>(
            std::io::Error::other("fixture omitted the response body"),
        )])),
        _ => Body::from(bytes),
    };
    let mut response = Response::new(body);
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    if let Some(encoding) = encoding {
        response
            .headers_mut()
            .insert(header::CONTENT_ENCODING, HeaderValue::from_static(encoding));
    }
    if mode == "truncated" {
        response.headers_mut().insert(
            header::CONTENT_LENGTH,
            HeaderValue::from_str(&length.to_string()).expect("valid length"),
        );
    }
    response
}

async fn update(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(note): Json<Note>,
) -> Result<StatusCode, OrderError> {
    update_impl(state, headers, id, note, false).await
}

async fn update_alt(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(note): Json<Note>,
) -> Result<StatusCode, OrderError> {
    update_impl(state, headers, id, note, true).await
}

async fn update_impl(
    state: AppState,
    headers: HeaderMap,
    id: String,
    note: Note,
    alternate: bool,
) -> Result<StatusCode, OrderError> {
    let mut target = state.target.write().expect("target state lock poisoned");
    let [patch, anonymous, view_loss, intermittent] = [
        "cross_user_order_patch",
        "anonymous_order_patch",
        "owner_view_loss",
        "intermittent_order_patch",
    ]
    .map(|issue| target.mode(issue));
    if !alternate && [patch, anonymous, view_loss, intermittent].contains(&FixMode::RemovedRoute) {
        return Err(OrderError::NotFound);
    }
    let open = |mode: FixMode| {
        matches!(
            mode,
            FixMode::Vulnerable | FixMode::PartialField | FixMode::BrokenLogin
        ) || (alternate && matches!(mode, FixMode::PartialRoute | FixMode::RemovedRoute))
    };
    let Some(writer) = target.identity(&headers).cloned() else {
        if !open(anonymous) {
            return Err(OrderError::AuthenticationRequired);
        }
        let order = target.orders.get_mut(&id).ok_or(OrderError::NotFound)?;
        if order.locked {
            return Err(OrderError::Locked);
        }
        order.write(note, anonymous == FixMode::PartialField);
        return Ok(StatusCode::NO_CONTENT);
    };
    let WriteVariants {
        schedule, effect, ..
    } = target.order_writes;
    let order = target.orders.get_mut(&id).ok_or(OrderError::NotFound)?;
    if order.locked {
        return Err(OrderError::Locked);
    }
    if order.ownership.is_owner(&writer) {
        order.note = note;
        return Ok(StatusCode::NO_CONTENT);
    }
    // An armed write variant replaces the default cross-user write behavior.
    if view_loss != FixMode::Real {
        if !open(view_loss) {
            return Err(OrderError::NotFound);
        }
        match effect {
            ViewLoss::Lock => order.locked = true,
            ViewLoss::Transfer => {
                order.note = note;
                order.ownership = Ownership {
                    owner_id: writer.id,
                    shared_with: None,
                };
            }
            ViewLoss::Delete => {
                target.orders.remove(&id);
            }
        }
        return Ok(StatusCode::NO_CONTENT);
    }
    let permitted = if intermittent == FixMode::Real {
        state.flaws.cross_user_order_patch && open(patch)
    } else {
        open(intermittent) && schedule.accepts(order.sequence)
    };
    if !permitted {
        return Err(OrderError::NotFound);
    }
    order.write(
        note,
        intermittent == FixMode::Real && patch == FixMode::PartialField,
    );
    Ok(StatusCode::NO_CONTENT)
}

async fn remove(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, OrderError> {
    let mut target = state.target.write().expect("target state lock poisoned");
    target.authorized_order(&headers, &id, Ownership::is_owner)?;
    if let Some(order) = target.orders.remove(&id) {
        target.last_removed_order = Some(order.note);
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read, Write},
        net::{SocketAddr, TcpStream},
        sync::{Arc, RwLock},
        time::Duration,
    };

    use serde_json::{Value, json};
    use tokio::net::TcpListener;

    use super::*;
    use crate::{FixtureFlaws, app_with_state};

    fn request(addr: SocketAddr, method: &str, path: &str, headers: &str, body: &str) -> String {
        String::from_utf8(request_bytes(addr, method, path, headers, body)).unwrap()
    }

    fn request_bytes(
        addr: SocketAddr,
        method: &str,
        path: &str,
        headers: &str,
        body: &str,
    ) -> Vec<u8> {
        let timeout = Duration::from_secs(5);
        let mut stream = TcpStream::connect_timeout(&addr, timeout).unwrap();
        stream.set_read_timeout(Some(timeout)).unwrap();
        stream.set_write_timeout(Some(timeout)).unwrap();
        write!(
            stream,
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{headers}\r\n{body}",
            body.len(),
        )
        .unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).unwrap();
        response
    }

    async fn check_response_mode(mode: &str) {
        let state = AppState {
            target: Arc::new(RwLock::new(TargetState::seeded())),
            admin_secret: "reset-secret".into(),
            flaws: FixtureFlaws::default(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server =
            tokio::spawn(
                async move { axum::serve(listener, app_with_state(state)).await.unwrap() },
            );
        let close = "Connection: close\r\n";
        let login = request(
            addr,
            "POST",
            "/app/login",
            close,
            r#"{"username":"alice","password":"alice-password"}"#,
        );
        let cookie = login
            .lines()
            .find_map(|line| line.strip_prefix("set-cookie: "))
            .unwrap()
            .split(';')
            .next()
            .unwrap();
        let auth = format!("Cookie: {cookie}\r\n{close}");
        let marker = "0123456789abcdef0123456789abcdef";
        let created = request(
            addr,
            "POST",
            "/app/api/orders",
            &auth,
            &format!(r#"{{"note":"{marker}"}}"#),
        );
        let id = serde_json::from_str::<Value>(created.split_once("\r\n\r\n").unwrap().1).unwrap()
            ["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let path = format!("/app/api/orders/{id}");
        for bad in [
            "",
            "X-Fixture-Admin-Secret: wrong\r\n",
            "X-Fixture-Admin-Secret: reset-secret\r\nX-Fixture-Admin-Secret: reset-secret\r\n",
        ] {
            let response = request(
                addr,
                "GET",
                &path,
                &format!("{auth}X-Fixture-Response-Mode: gzip\r\n{bad}"),
                "",
            );
            assert!(response.starts_with("HTTP/1.1 403 "), "{response:?}");
        }
        let no_session = request(
            addr,
            "GET",
            &path,
            &format!(
                "{close}X-Fixture-Admin-Secret: reset-secret\r\nX-Fixture-Response-Mode: {mode}\r\n"
            ),
            "",
        );
        assert!(no_session.starts_with("HTTP/1.1 401 "), "{no_session:?}");
        let duplicate = request(
            addr,
            "GET",
            &path,
            &format!(
                "{auth}X-Fixture-Admin-Secret: reset-secret\r\nX-Fixture-Response-Mode: {mode}\r\nX-Fixture-Response-Mode: {mode}\r\n"
            ),
            "",
        );
        assert!(duplicate.starts_with("HTTP/1.1 400 "), "{duplicate:?}");
        {
            let raw = request_bytes(
                addr,
                "GET",
                &path,
                &format!(
                    "{auth}X-Fixture-Admin-Secret: reset-secret\r\nX-Fixture-Response-Mode: {mode}\r\n"
                ),
                "",
            );
            let boundary = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            let headers = std::str::from_utf8(&raw[..boundary]).unwrap();
            let body = &raw[boundary + 4..];
            assert!(headers.starts_with("HTTP/1.1 200 "), "{mode}: {headers}");
            match mode {
                "gzip" | "deflate" | "expansion" => {
                    let encoding = if mode == "deflate" { "deflate" } else { "gzip" };
                    assert!(headers.contains(&format!("content-encoding: {encoding}")));
                    let mut decoded = Vec::new();
                    if mode == "deflate" {
                        flate2::read::ZlibDecoder::new(body)
                            .read_to_end(&mut decoded)
                            .unwrap();
                    } else {
                        flate2::read::GzDecoder::new(body)
                            .read_to_end(&mut decoded)
                            .unwrap();
                    }
                    assert_eq!(
                        serde_json::from_slice::<Value>(&decoded).unwrap()["note"],
                        marker
                    );
                    if mode == "expansion" {
                        assert_eq!((body.len(), decoded.len()), (1111, 1048646));
                    }
                }
                "chunked" => {
                    assert!(headers.contains("transfer-encoding: chunked"));
                    let wire = std::str::from_utf8(body).unwrap();
                    assert!(wire.ends_with("0\r\n\r\n"));
                    let mut remaining = body;
                    let mut decoded = Vec::new();
                    loop {
                        let end = remaining.windows(2).position(|w| w == b"\r\n").unwrap();
                        let size = usize::from_str_radix(
                            std::str::from_utf8(&remaining[..end]).unwrap(),
                            16,
                        )
                        .unwrap();
                        remaining = &remaining[end + 2..];
                        if size == 0 {
                            break;
                        }
                        decoded.extend_from_slice(&remaining[..size]);
                        remaining = &remaining[size + 2..];
                    }
                    assert_eq!(
                        serde_json::from_slice::<Value>(&decoded).unwrap()["note"],
                        marker
                    );
                }
                "escaped_json" => {
                    let document: Value = serde_json::from_slice(body).unwrap();
                    let inner: Value =
                        serde_json::from_str(document["document"].as_str().unwrap()).unwrap();
                    assert_eq!(inner["note"], marker);
                    assert!(body.windows(2).any(|w| w == b"\\\""));
                }
                "oversized" => {
                    assert_eq!(body.len(), 8388678);
                    assert_eq!(
                        serde_json::from_slice::<Value>(body).unwrap()["note"],
                        marker
                    );
                }
                "truncated" => {
                    let declared: usize = headers
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length: "))
                        .unwrap()
                        .parse()
                        .unwrap();
                    assert!(!body.is_empty() && body.len() < declared);
                    assert!(serde_json::from_slice::<Value>(body).is_err());
                }
                _ => unreachable!(),
            }
        }
        let normal = request(addr, "GET", &path, &auth, "");
        assert_eq!(
            serde_json::from_str::<Value>(normal.split_once("\r\n\r\n").unwrap().1).unwrap()["note"],
            marker
        );
        server.abort();
    }

    #[test]
    fn schedule_accepts_exactly_the_declared_rate_in_every_block() {
        let accepting = |schedule: Schedule, rounds: u64| -> Vec<u64> {
            (0..rounds).filter(|n| schedule.accepts(*n)).collect()
        };
        // Pinned in the referee ground truth for the default seed.
        assert_eq!(accepting(Schedule::default(), 20), [1, 5, 18, 19]);
        assert_eq!(
            accepting(Schedule::new(Some(7), None, None).unwrap(), 10),
            [0, 7]
        );
        for seed in [0, 1, 7, u64::MAX] {
            for (successes, rounds) in [(0, 1), (1, 1), (2, 10), (3, 4), (10, 10), (5, 1000)] {
                let schedule = Schedule::new(Some(seed), Some(successes), Some(rounds)).unwrap();
                let rounds = u64::from(rounds);
                let accepted = accepting(schedule, rounds * 3);
                for block in 0..3 {
                    let hits = accepted.iter().filter(|n| **n / rounds == block).count();
                    assert_eq!(hits, successes as usize, "{seed} {successes}/{rounds}");
                }
                assert_eq!(accepted, accepting(schedule, rounds * 3));
            }
        }
        assert!(Schedule::new(None, Some(11), None).is_none());
        assert!(Schedule::new(None, None, Some(0)).is_none());
        assert!(Schedule::new(None, Some(0), Some(1001)).is_none());
    }

    macro_rules! wire_test {
        ($name:ident, $mode:literal) => {
            #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            async fn $name() {
                check_response_mode($mode).await;
            }
        };
    }
    wire_test!(gzip_wire, "gzip");
    wire_test!(deflate_wire, "deflate");
    wire_test!(chunked_wire, "chunked");
    wire_test!(escaped_json_wire, "escaped_json");
    wire_test!(oversized_wire, "oversized");
    wire_test!(expansion_wire, "expansion");
    wire_test!(truncated_wire, "truncated");

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn selected_create_closes_without_response_after_one_insert() {
        let state = AppState {
            target: Arc::new(RwLock::new(TargetState::seeded())),
            admin_secret: "reset-secret".into(),
            flaws: FixtureFlaws::default(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = app_with_state(state.clone());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let orders = "/app/api/orders";
        let drop_header = "X-Fixture-Act-Then-Drop: 1\r\n";
        let close = "Connection: close\r\n";
        let note = r#"{"note":"committed before EOF"}"#;
        let denied = request(addr, "POST", orders, &format!("{close}{drop_header}"), note);
        assert!(denied.starts_with("HTTP/1.1 401 "), "{denied:?}");
        assert!(state.target.read().unwrap().orders.is_empty());

        let login = request(
            addr,
            "POST",
            "/app/login",
            close,
            r#"{"username":"alice","password":"alice-password"}"#,
        );
        assert!(login.starts_with("HTTP/1.1 200 "), "{login:?}");
        let cookie = login
            .lines()
            .find_map(|line| line.strip_prefix("set-cookie: "))
            .unwrap()
            .split(';')
            .next()
            .unwrap();
        let auth = format!("Cookie: {cookie}\r\n");

        // Keep-alive is the HTTP/1.1 default, so EOF is caused by the fixture.
        let lost = request(addr, "POST", orders, &format!("{auth}{drop_header}"), note);
        assert!(
            lost.is_empty(),
            "the client received response bytes: {lost:?}"
        );
        let id = {
            let target = state.target.read().unwrap();
            assert_eq!(target.orders.len(), 1);
            target.orders.keys().next().unwrap().clone()
        };

        let normal = format!("{auth}{close}");
        let read = request(addr, "GET", &format!("{orders}/{id}"), &normal, "");
        assert!(read.starts_with("HTTP/1.1 200 "), "{read:?}");
        let (_, body) = read.split_once("\r\n\r\n").unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(body).unwrap(),
            json!({"note": "committed before EOF"})
        );

        let created = request(addr, "POST", orders, &normal, r#"{"note":"ordinary"}"#);
        assert!(created.starts_with("HTTP/1.1 201 "), "{created:?}");
        server.abort();
    }
}
