use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    time::{Duration, Instant},
};

use time::OffsetDateTime;

use super::{
    Collector, CollectorError, Entropy, Interaction, Protocol, Purpose, TOKEN_BYTES, Token,
    TokenMint, Unavailable, Window,
    fixture::{FixtureCollector, MAX_BODY, token_in},
    ready,
};
use crate::{canonical::Sha256Digest, wire::ErrorCode};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

struct Repeating(Vec<u8>);

impl Entropy for Repeating {
    fn fill(&mut self, bytes: &mut [u8; TOKEN_BYTES]) -> Result<(), CollectorError> {
        let next = self.0.remove(0);
        *bytes = [next; TOKEN_BYTES];
        Ok(())
    }
}

fn always() -> Window {
    Window {
        from: OffsetDateTime::UNIX_EPOCH,
        until: OffsetDateTime::now_utc() + time::Duration::hours(1),
    }
}

/// Send `request` from `source` and read the reply.
fn send(collector: &FixtureCollector, source: &str, request: &[u8]) -> Vec<u8> {
    let mut stream = connect_from(source, collector.address());
    stream.write_all(request).expect("send");
    let mut reply = Vec::new();
    let _ = stream.read_to_end(&mut reply);
    reply
}

/// A connection whose source address is `source`, port chosen by the kernel.
fn connect_from(source: &str, to: SocketAddr) -> TcpStream {
    use rustix::net::{AddressFamily, SocketType, bind, connect, ipproto, socket};
    let fd = socket(AddressFamily::INET, SocketType::STREAM, Some(ipproto::TCP)).expect("socket");
    let from: SocketAddr = format!("{source}:0").parse().expect("source");
    bind(&fd, &from).expect("bind source");
    connect(&fd, &to).expect("connect");
    TcpStream::from(fd)
}

fn arrived(collector: &FixtureCollector, count: usize) -> Vec<Interaction> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let all = collector.interactions(always()).expect("poll");
        if all.len() >= count || Instant::now() > deadline {
            return all;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn a_token_is_exactly_32_lowercase_hex_characters() {
    assert!(Token::parse(TOKEN).is_some());
    assert!(Token::parse(&TOKEN.to_uppercase()).is_none());
    assert!(Token::parse(&TOKEN[1..]).is_none());
    assert!(Token::parse(&format!("{TOKEN}0")).is_none());
    assert!(Token::parse("0123456789abcdef0123456789abcdeg").is_none());
    let parsed: Token = serde_json::from_str(&format!("\"{TOKEN}\"")).expect("json");
    assert_eq!(parsed.as_str(), TOKEN);
    assert!(serde_json::from_str::<Token>("\"short\"").is_err());
}

#[test]
fn a_mint_never_issues_one_token_twice() {
    let mut mint = TokenMint::new(Repeating(vec![7, 7, 7, 9]));
    let first = mint.mint(1, Purpose::Probe).expect("first");
    let second = mint.mint(1, Purpose::Stimulus).expect("second");
    assert_eq!(first.token.as_str(), "07".repeat(TOKEN_BYTES));
    assert_eq!(second.token.as_str(), "09".repeat(TOKEN_BYTES));
    assert_eq!(second.purpose, Purpose::Stimulus);
}

#[test]
fn the_path_carries_the_token() {
    let token = Token::parse(TOKEN).expect("token");
    assert_eq!(token_in(&format!("/t/{TOKEN}")), Some(token.clone()));
    assert_eq!(
        token_in(&format!("/t/{TOKEN}/more?x=1")),
        Some(token.clone())
    );
    assert_eq!(token_in(&format!("/t/{TOKEN}?x=1")), Some(token));
    assert_eq!(token_in(&format!("/x/{TOKEN}")), None);
    assert_eq!(token_in(&format!("/t/{TOKEN}0")), None);
}

#[test]
fn the_fixture_collector_keeps_each_request_with_its_source_and_original_bytes() {
    let collector = FixtureCollector::start().expect("start");
    let token = Token::parse(TOKEN).expect("token");
    let url = collector.callback_url(&token);
    assert!(url.ends_with(&format!("/t/{TOKEN}")), "{url}");
    let request = format!(
        "POST /t/{TOKEN}?from=target HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello"
    );
    let reply = send(&collector, "127.0.0.2", request.as_bytes());
    assert!(reply.starts_with(b"HTTP/1.1 204"), "{reply:?}");
    send(
        &collector,
        "127.0.0.1",
        b"GET /favicon.ico HTTP/1.1\r\nHost: x\r\n\r\n",
    );

    let all = arrived(&collector, 2);
    assert_eq!(all.len(), 2, "{all:?}");
    let hit = all
        .iter()
        .find(|i| i.token.is_some())
        .expect("token interaction");
    assert_eq!(hit.token, Some(token));
    assert_eq!(hit.source.ip().to_string(), "127.0.0.2");
    assert_eq!(hit.protocol, Protocol::Http);
    assert_eq!(hit.method, "POST");
    assert_eq!(hit.path, format!("/t/{TOKEN}?from=target"));
    assert_eq!(hit.body, b"hello");
    assert!(!hit.truncated);
    assert_eq!(hit.raw, request.as_bytes());
    assert_eq!(hit.raw_sha256, Sha256Digest::of(request.as_bytes()));
    let other = all.iter().find(|i| i.token.is_none()).expect("tokenless");
    assert_eq!(other.source.ip().to_string(), "127.0.0.1");
}

#[test]
fn a_body_past_the_bound_is_kept_to_the_bound_and_marked_truncated() {
    let collector = FixtureCollector::start().expect("start");
    let mut request = format!(
        "POST /t/{TOKEN} HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
        MAX_BODY + 10
    )
    .into_bytes();
    request.extend(std::iter::repeat_n(b'a', MAX_BODY + 10));
    send(&collector, "127.0.0.1", &request);
    let all = arrived(&collector, 1);
    assert_eq!(all[0].body.len(), MAX_BODY);
    assert!(all[0].truncated);
}

#[test]
fn a_request_that_ends_early_is_marked_truncated() {
    let collector = FixtureCollector::start().expect("start");
    let mut stream = connect_from("127.0.0.1", collector.address());
    stream
        .write_all(
            format!("POST /t/{TOKEN} HTTP/1.1\r\nContent-Length: 50\r\n\r\nshort").as_bytes(),
        )
        .expect("send");
    stream
        .shutdown(std::net::Shutdown::Write)
        .expect("half close");
    let all = arrived(&collector, 1);
    assert_eq!(all[0].body, b"short");
    assert!(all[0].truncated);
}

#[test]
fn the_probe_is_not_an_interaction_and_a_poll_reads_only_its_window() {
    let collector = FixtureCollector::start().expect("start");
    let reachability = ready(&collector).expect("ready");
    assert_eq!(reachability.listener, collector.address());
    assert!(reachability.callback_base.ends_with("/t/"));
    let before = OffsetDateTime::now_utc() - time::Duration::minutes(5);

    send(
        &collector,
        "127.0.0.1",
        format!("GET /t/{TOKEN} HTTP/1.1\r\n\r\n").as_bytes(),
    );
    let live = arrived(&collector, 1).remove(0);
    assert_eq!(collector.all().len(), 1, "the probe was recorded");
    let mut early = live.clone();
    early.received_at = before;
    collector.inject(early);
    assert_eq!(collector.all().len(), 2);

    let recent = Window {
        from: before + time::Duration::minutes(1),
        until: OffsetDateTime::now_utc() + time::Duration::minutes(1),
    };
    assert_eq!(collector.interactions(recent).expect("poll"), vec![live]);
}

#[test]
fn a_stopped_collector_is_unavailable_and_never_a_negative() {
    let mut collector = FixtureCollector::start().expect("start");
    collector.stop();
    assert_eq!(ready(&collector), Err(Unavailable::Unreachable));
    assert_eq!(
        Unavailable::Unreachable.code(),
        ErrorCode::CapabilityUnavailable
    );
    assert_eq!(
        Unavailable::NotBound.code(),
        ErrorCode::CapabilityUnavailable
    );
    assert_eq!(
        collector.interactions(always()),
        Err(CollectorError::Unreachable)
    );
}
