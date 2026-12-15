//! A webhook test route that makes the target fetch a URL: the fixture for the
//! `web.ssrf-callback.v1` oracle.
//!
//! `POST /app/api/webhooks/test` takes a JSON object with a `url` field and
//! any other fields. A signed-in user may call it. The selectable flaw
//! `outbound_fetch` starts `real`: the route refuses the destination and
//! echoes the URL in its error, so a URL in the response is not a fetch.
//! Armed (`vulnerable`), it sends `GET` to an `http` URL and answers whether
//! the request was delivered. A fetch to a loopback address leaves from
//! 127.0.0.2, so a collector can tell the target's request from the
//! verifier's and the worker's, which use 127.0.0.1.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpSocket, TcpStream, lookup_host},
    time::timeout,
};

use crate::{AppState, FixMode, error};

/// The selectable flaws this module owns. Each starts `real`.
pub(super) const SELECTABLE_FLAWS: [&str; 1] = ["outbound_fetch"];

/// The address a fetch to a loopback destination leaves from.
pub const FETCH_SOURCE: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);

const TIMEOUT: Duration = Duration::from_secs(2);
const MAX_URL: usize = 2048;

pub(super) fn routes() -> Router<AppState> {
    Router::new().route("/app/api/webhooks/test", post(webhook_test))
}

async fn webhook_test(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Json<Value>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let mode = {
        let target = state.target.read().expect("target state lock poisoned");
        if target.identity(&headers).is_none() {
            return error(StatusCode::UNAUTHORIZED, "authentication_required");
        }
        target.mode("outbound_fetch")
    };
    let Ok(Json(body)) = body else {
        return error(StatusCode::BAD_REQUEST, "invalid_body");
    };
    let Some(url) = body
        .get("url")
        .and_then(Value::as_str)
        .filter(|url| !url.is_empty() && url.len() <= MAX_URL)
    else {
        return error(StatusCode::BAD_REQUEST, "url_required");
    };
    if mode != FixMode::Vulnerable {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({"error": "destination_not_allowed", "url": url})),
        )
            .into_response();
    }
    let delivered = timeout(TIMEOUT, deliver(url)).await.unwrap_or(false);
    Json(json!({"delivered": delivered})).into_response()
}

/// Whether the fixed modes the fix control accepts for `outbound_fetch`.
pub(super) fn applicable(mode: FixMode) -> bool {
    matches!(mode, FixMode::Vulnerable | FixMode::Real)
}

/// The host, port and path of an `http` URL. Anything else is not fetched.
fn split(url: &str) -> Option<(String, u16, String)> {
    let rest = url.strip_prefix("http://")?;
    let (authority, path) = match rest.find(['/', '?']) {
        Some(index) if rest.as_bytes()[index] == b'/' => (&rest[..index], rest[index..].to_owned()),
        Some(index) => (&rest[..index], format!("/{}", &rest[index..])),
        None => (rest, "/".to_owned()),
    };
    let path: String = path.split('#').next().unwrap_or("/").to_owned();
    if authority.contains('@')
        || path
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ')
    {
        return None;
    }
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, after) = bracketed.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(port) => port.parse().ok()?,
            None if after.is_empty() => 80,
            None => return None,
        };
        (host.to_owned(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (host.to_owned(), port.parse().ok()?),
            None => (authority.to_owned(), 80),
        }
    };
    (!host.is_empty()).then_some((host, port, path))
}

async fn connect(address: SocketAddr) -> std::io::Result<TcpStream> {
    match address.ip() {
        IpAddr::V4(ip) if ip.is_loopback() => {
            let socket = TcpSocket::new_v4()?;
            socket.bind(SocketAddr::from((FETCH_SOURCE, 0)))?;
            socket.connect(address).await
        }
        _ => TcpStream::connect(address).await,
    }
}

async fn deliver(url: &str) -> bool {
    let Some((host, port, path)) = split(url) else {
        return false;
    };
    let Ok(addresses) = lookup_host((host.as_str(), port)).await else {
        return false;
    };
    for address in addresses {
        let Ok(mut stream) = connect(address).await else {
            continue;
        };
        let authority = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: scourge-fixture-webhook\r\nConnection: close\r\n\r\n"
        );
        if stream.write_all(request.as_bytes()).await.is_err() {
            continue;
        }
        let mut reply = [0_u8; 1024];
        let _ = stream.read(&mut reply).await;
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::split;

    #[test]
    fn only_plain_http_urls_are_fetched() {
        assert_eq!(
            split("http://127.0.0.1:8080/t/abc?x=1#frag"),
            Some(("127.0.0.1".into(), 8080, "/t/abc?x=1".into()))
        );
        assert_eq!(
            split("http://example.test"),
            Some(("example.test".into(), 80, "/".into()))
        );
        assert_eq!(
            split("http://[::1]:9/x"),
            Some(("::1".into(), 9, "/x".into()))
        );
        assert_eq!(
            split("http://host?q"),
            Some(("host".into(), 80, "/?q".into()))
        );
        for refused in [
            "https://scourge-baseline.invalid/",
            "ftp://host/",
            "http://user@host/",
            "http://host/a b",
            "http://:80/",
            "http://host:port/",
        ] {
            assert_eq!(split(refused), None, "{refused}");
        }
    }
}
