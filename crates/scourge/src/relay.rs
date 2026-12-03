//! The exploration relay of `scourge serve --relay` (isolated custody,
//! bn-13w6).
//!
//! The worker container has no network. Its only exploration route is a Unix
//! socket that this relay forwards, byte for byte, to the exploration
//! project's HTTP proxy on loopback (docs/adr/custody-topology.md). The relay
//! is deliberately small and bounded:
//!
//! - it forwards only to the one loopback address the operator named;
//! - its socket is owner-only in an owner-only directory, like the broker's,
//!   and it accepts a peer only when `SO_PEERCRED` shows its own uid;
//! - it handles at most [`MAX_CONNECTIONS`] connections at once, gives up on
//!   a proxy that does not accept within [`CONNECT_TIMEOUT`], and closes a
//!   connection idle in both directions for [`IDLE_TIMEOUT`].
//!
//! It parses nothing. What the proxy allows is the proxy's policy.

use std::{
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr, TcpStream},
    os::unix::net::{UnixListener, UnixStream},
    thread,
    time::Duration,
};

use crate::broker;

/// Relayed connections handled at once. Further connections wait.
pub const MAX_CONNECTIONS: usize = 16;
/// How long the relay waits for the proxy to accept a connection.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// A read that waits longer than this ends the connection.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Why a relay target is refused.
pub(crate) fn check_target(proxy: &str) -> Result<SocketAddr, &'static str> {
    let address: SocketAddr = proxy
        .parse()
        .map_err(|_| "The proxy must be a HOST:PORT address on loopback.")?;
    if !address.ip().is_loopback() || address.port() == 0 {
        return Err("The proxy must be a HOST:PORT address on loopback.");
    }
    Ok(address)
}

/// Serve the relay on its own threads until the process ends.
pub(crate) fn start(listener: UnixListener, proxy: SocketAddr) -> io::Result<()> {
    thread::Builder::new()
        .name("scourge-relay".into())
        .spawn(move || {
            broker::accept(&listener, MAX_CONNECTIONS, move |stream| {
                forward(stream, proxy)
            })
        })
        .map(|_| ())
}

fn forward(client: UnixStream, proxy: SocketAddr) {
    if !broker::peer_is_owner(&client) {
        return;
    }
    let Ok(upstream) = TcpStream::connect_timeout(&proxy, CONNECT_TIMEOUT) else {
        return;
    };
    let configured = [
        client.set_read_timeout(Some(IDLE_TIMEOUT)),
        client.set_write_timeout(Some(IDLE_TIMEOUT)),
        upstream.set_read_timeout(Some(IDLE_TIMEOUT)),
        upstream.set_write_timeout(Some(IDLE_TIMEOUT)),
    ];
    if configured.iter().any(Result::is_err) {
        return;
    }
    let (Ok(client_in), Ok(upstream_out)) = (client.try_clone(), upstream.try_clone()) else {
        return;
    };
    let outbound = thread::Builder::new().spawn(move || {
        pump(client_in, upstream_out, |out, ok| {
            let _ = out.shutdown(if ok { Shutdown::Write } else { Shutdown::Both });
        });
    });
    let Ok(outbound) = outbound else {
        return;
    };
    let (Ok(upstream_in), Ok(client_out)) = (upstream.try_clone(), client.try_clone()) else {
        let _ = upstream.shutdown(Shutdown::Both);
        let _ = outbound.join();
        return;
    };
    pump(upstream_in, client_out, |out, ok| {
        let _ = out.shutdown(if ok { Shutdown::Write } else { Shutdown::Both });
    });
    let _ = outbound.join();
    let _ = client.shutdown(Shutdown::Both);
    let _ = upstream.shutdown(Shutdown::Both);
}

/// Copy one direction to its end. A clean end half-closes the destination so
/// the other side sees it; an error or idle timeout closes it entirely, which
/// also ends the other direction.
fn pump<R: Read, W: Write>(mut from: R, mut to: W, close: impl FnOnce(&W, bool)) {
    let ok = io::copy(&mut from, &mut to)
        .and_then(|_| to.flush())
        .is_ok();
    close(&to, ok);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn only_loopback_proxies_are_relay_targets() {
        assert!(check_target("127.0.0.1:8080").is_ok());
        assert!(check_target("[::1]:8080").is_ok());
        for refused in [
            "10.0.0.1:80",
            "0.0.0.0:80",
            "127.0.0.1:0",
            "localhost:80",
            "x",
        ] {
            assert!(check_target(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn a_relayed_connection_carries_both_directions_and_half_close() {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = upstream.local_addr().unwrap();
        let echo = thread::spawn(move || {
            let (mut stream, _) = upstream.accept().unwrap();
            let mut request = Vec::new();
            stream.read_to_end(&mut request).unwrap();
            stream.write_all(b"reply:").unwrap();
            stream.write_all(&request).unwrap();
        });
        let (mut client, relay_side) = UnixStream::pair().unwrap();
        let relay = thread::spawn(move || forward(relay_side, address));
        client
            .write_all(b"GET http://target/ HTTP/1.1\r\n\r\n")
            .unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).unwrap();
        assert_eq!(reply, b"reply:GET http://target/ HTTP/1.1\r\n\r\n");
        echo.join().unwrap();
        relay.join().unwrap();
    }
}
