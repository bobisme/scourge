//! A bounded HTTP/1.1 collector for tests and the fixture harness.
//!
//! It listens on a loopback port for the length of one test, and records each
//! request it receives with its original bytes. It is compiled only into test
//! builds (the `fixture-collector` feature, which only dev-dependencies turn
//! on), and no runtime file can name it. Callback URLs carry the token in the
//! path: `http://127.0.0.1:PORT/t/TOKEN`.

use std::{
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
    time::Duration,
};

use time::OffsetDateTime;

use super::{
    Callback, Collector, CollectorError, Interaction, OsEntropy, Protocol, Purpose, Reachability,
    Token, TokenMint, Window,
};
use crate::canonical::Sha256Digest;

/// The longest request head kept, in bytes.
pub const MAX_HEAD: usize = 16 * 1024;
/// The longest body kept, in bytes.
pub const MAX_BODY: usize = 64 * 1024;
const READ_TIMEOUT: Duration = Duration::from_secs(2);
const REPLY: &[u8] = b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// A running fixture collector. Dropping it stops the listener.
pub struct FixtureCollector {
    address: SocketAddr,
    mint: TokenMint<OsEntropy>,
    log: Arc<Mutex<Vec<Interaction>>>,
    stopped: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl FixtureCollector {
    /// Listen on an unused port of 127.0.0.1.
    pub fn start() -> io::Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let address = listener.local_addr()?;
        let log = Arc::new(Mutex::new(Vec::new()));
        let stopped = Arc::new(AtomicBool::new(false));
        let thread = {
            let log = Arc::clone(&log);
            let stopped = Arc::clone(&stopped);
            std::thread::spawn(move || serve(&listener, &log, &stopped))
        };
        Ok(Self {
            address,
            mint: TokenMint::new(OsEntropy),
            log,
            stopped,
            thread: Some(thread),
        })
    }

    /// The listener's address.
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// The URL that carries `token`, minted here or not: a fixture can place
    /// a token from an earlier run.
    pub fn callback_url(&self, token: &Token) -> String {
        format!("http://{}/t/{token}", self.address)
    }

    /// Stop listening. The probe then fails, as for a dead collector.
    pub fn stop(&mut self) {
        if self.stopped.swap(true, Ordering::SeqCst) {
            return;
        }
        // Wake the accept loop so it sees the flag and drops the listener.
        let _ = TcpStream::connect(self.address);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }

    /// Add an interaction as if it had arrived: for fixtures that model a
    /// faulty collector, such as one that reports an interaction dated before
    /// the stimulus.
    pub fn inject(&self, interaction: Interaction) {
        lock(&self.log).push(interaction);
    }

    /// Every interaction recorded so far, in arrival order.
    pub fn all(&self) -> Vec<Interaction> {
        lock(&self.log).clone()
    }
}

impl Drop for FixtureCollector {
    fn drop(&mut self) {
        self.stop();
    }
}

impl Collector for FixtureCollector {
    fn mint(&mut self, round: u64, purpose: Purpose) -> Result<Callback, CollectorError> {
        let minted = self.mint.mint(round, purpose)?;
        let url = self.callback_url(&minted.token);
        Ok(Callback { minted, url })
    }

    fn interactions(&self, window: Window) -> Result<Vec<Interaction>, CollectorError> {
        if self.stopped.load(Ordering::SeqCst) {
            return Err(CollectorError::Unreachable);
        }
        Ok(lock(&self.log)
            .iter()
            .filter(|interaction| window.contains(interaction.received_at))
            .cloned()
            .collect())
    }

    fn probe(&self) -> Result<Reachability, CollectorError> {
        if self.stopped.load(Ordering::SeqCst) {
            return Err(CollectorError::Unreachable);
        }
        TcpStream::connect_timeout(&self.address, READ_TIMEOUT)
            .map_err(|_| CollectorError::Unreachable)?;
        Ok(Reachability {
            listener: self.address,
            callback_base: format!("http://{}/t/", self.address),
        })
    }
}

fn lock(log: &Mutex<Vec<Interaction>>) -> std::sync::MutexGuard<'_, Vec<Interaction>> {
    log.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn serve(listener: &TcpListener, log: &Arc<Mutex<Vec<Interaction>>>, stopped: &AtomicBool) {
    for stream in listener.incoming() {
        if stopped.load(Ordering::SeqCst) {
            return;
        }
        let Ok(stream) = stream else { continue };
        let Ok(source) = stream.peer_addr() else {
            continue;
        };
        let received_at = OffsetDateTime::now_utc();
        // One thread per connection, so a slow sender cannot hide a request
        // that arrives at the same time.
        let log = Arc::clone(log);
        std::thread::spawn(move || {
            if let Some(interaction) = receive(stream, source, received_at) {
                lock(&log).push(interaction);
            }
        });
    }
}

/// Read one request and answer it. A connection that sends nothing (the
/// probe's) is not an interaction.
fn receive(
    mut stream: TcpStream,
    source: SocketAddr,
    received_at: OffsetDateTime,
) -> Option<Interaction> {
    let _ = stream.set_read_timeout(Some(READ_TIMEOUT));
    let mut raw = Vec::new();
    let mut buffer = [0_u8; 4096];
    let mut head_end = None;
    while head_end.is_none() && raw.len() < MAX_HEAD {
        match stream.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(read) => {
                raw.extend_from_slice(&buffer[..read]);
                head_end = find(&raw, b"\r\n\r\n").map(|at| at + 4);
            }
        }
    }
    if raw.is_empty() {
        return None;
    }
    let Some(head_end) = head_end else {
        raw.truncate(MAX_HEAD);
        return Some(interaction(raw, None, source, received_at, true));
    };
    let head = &raw[..head_end];
    let (length, chunked) = body_framing(head);
    let mut truncated = chunked;
    if let Some(length) = length {
        let want = head_end + length.min(MAX_BODY);
        truncated |= length > MAX_BODY;
        while raw.len() < want {
            match stream.read(&mut buffer) {
                Ok(0) | Err(_) => {
                    truncated = true;
                    break;
                }
                Ok(read) => raw.extend_from_slice(&buffer[..read]),
            }
        }
        raw.truncate(want);
    } else {
        raw.truncate(head_end);
    }
    let _ = stream.write_all(REPLY);
    let _ = stream.shutdown(Shutdown::Both);
    Some(interaction(
        raw,
        Some(head_end),
        source,
        received_at,
        truncated,
    ))
}

fn interaction(
    raw: Vec<u8>,
    head_end: Option<usize>,
    source: SocketAddr,
    received_at: OffsetDateTime,
    truncated: bool,
) -> Interaction {
    let head_len = head_end.unwrap_or(raw.len());
    let head = raw[..head_len].to_vec();
    let body = raw[head_len..].to_vec();
    let line = head
        .split(|&b| b == b'\n')
        .next()
        .map(|line| String::from_utf8_lossy(line).trim_end().to_owned())
        .unwrap_or_default();
    let mut parts = line.split(' ');
    let method = parts.next().unwrap_or_default().to_owned();
    let path = parts.next().unwrap_or_default().to_owned();
    let token = token_in(&path);
    Interaction {
        token,
        received_at,
        source,
        protocol: Protocol::Http,
        method,
        path,
        head,
        body,
        truncated,
        raw_sha256: Sha256Digest::of(&raw),
        raw,
    }
}

/// The token in a request target of the form `/t/TOKEN`, optionally followed
/// by `/`, `?` or `#` and anything after.
pub fn token_in(path: &str) -> Option<Token> {
    let rest = path.strip_prefix("/t/")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    Token::parse(&rest[..end])
}

fn body_framing(head: &[u8]) -> (Option<usize>, bool) {
    let text = String::from_utf8_lossy(head);
    let mut length = None;
    let mut chunked = false;
    for line in text.split("\r\n").skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            length = value.parse::<usize>().ok();
        } else if name.eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
        {
            chunked = true;
        }
    }
    (length, chunked)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}
