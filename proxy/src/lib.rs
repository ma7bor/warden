//! WARDEN egress proxy (MVP-2).
//!
//! Agents reach targets only through this proxy. One port speaks three
//! protocols, told apart by the first bytes: HTTP `CONNECT` tunnels, plain
//! HTTP proxying (`GET http://host/...`), and SOCKS5 `CONNECT` (so
//! `ALL_PROXY=socks5h://...` works). For each connection it:
//!
//! 1. resolves the host once and keeps that address (DNS pinning);
//! 2. asks the [`warden::Gate`] about the resolved address, not the name;
//! 3. writes the decision to the ledger and flushes it (theorem T3);
//! 4. only then dials exactly the pinned address, or answers 403.
//!
//! If the ledger write fails, nothing is dialed. MVP-3 adds eBPF rules so
//! the agent's sandbox can't open sockets to anything but this proxy.
//!
//! Target health watchdog: after `pause_after` dials in a row to one address
//! fail, that address is paused (logged as `pause`) and every later request
//! to it is denied as `deny:paused` until a human restarts the engagement.

#![forbid(unsafe_code)]

pub mod ledger;
pub mod report;
pub mod sign;

use std::collections::{BTreeSet, HashMap};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use warden::net::canonical;
use warden::{Decision, Gate, Request, Technique};

use ledger::{Entry, Ledger};

pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

pub fn system_clock() -> Clock {
    Arc::new(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    })
}

/// Open tunnels, so the kill switch can cut them.
#[derive(Default)]
struct Tunnels {
    next: u64,
    open: HashMap<u64, (TcpStream, TcpStream)>,
}

/// Consecutive dial failures per address, and the addresses paused for it.
#[derive(Default)]
struct Health {
    fails: HashMap<IpAddr, u32>,
    paused: BTreeSet<IpAddr>,
}

/// Default for [`Proxy::pause_after`].
pub const PAUSE_AFTER: u32 = 3;

#[derive(Clone)]
pub struct Proxy {
    gate: Arc<Mutex<Gate>>,
    ledger: Arc<Mutex<Ledger>>,
    /// Technique class of all traffic through this proxy instance; run one
    /// proxy per class to separate, say, scanning from verification.
    technique: Technique,
    clock: Clock,
    tunnels: Arc<Mutex<Tunnels>>,
    health: Arc<Mutex<Health>>,
    pause_after: u32,
}

const MAX_HEAD: usize = 8192;
const TIMEOUT: Duration = Duration::from_secs(10);

/// How often the stop file is checked; open tunnels are cut within about this long.
pub const STOP_POLL: Duration = Duration::from_millis(200);

impl Proxy {
    pub fn new(gate: Gate, ledger: Ledger, technique: Technique, clock: Clock) -> Proxy {
        Proxy {
            gate: Arc::new(Mutex::new(gate)),
            ledger: Arc::new(Mutex::new(ledger)),
            technique,
            clock,
            tunnels: Arc::new(Mutex::new(Tunnels::default())),
            health: Arc::new(Mutex::new(Health::default())),
            pause_after: PAUSE_AFTER,
        }
    }

    /// Pause an address after this many consecutive failed dials; 0 turns
    /// the watchdog off.
    pub fn pause_after(mut self, n: u32) -> Proxy {
        self.pause_after = n;
        self
    }

    /// Count one dial result; returns true when this failure pauses `ip`.
    fn record_dial(&self, ip: IpAddr, ok: bool) -> bool {
        let mut h = lock(&self.health);
        if ok {
            h.fails.remove(&ip);
            return false;
        }
        let n = h.fails.entry(ip).or_insert(0);
        *n += 1;
        self.pause_after > 0 && *n >= self.pause_after && h.paused.insert(ip)
    }

    /// Kill switch. Every new request is denied from now on, the stop is
    /// logged, and every open tunnel is cut. It can't be undone: resuming
    /// needs a new contract and a new proxy.
    pub fn stop(&self, by: &str) {
        let first = {
            let mut gate = lock(&self.gate);
            let first = !gate.is_stopped();
            gate.stop();
            first
        };
        if first {
            let _ = lock(&self.ledger).append(&Entry {
                time: (self.clock)(),
                verdict: "stop",
                target: SocketAddr::from(([0, 0, 0, 0], 0)),
                technique: self.technique.name(),
                host: by,
            });
        }
        // The gate is already stopped, so no tunnel can register after this.
        for (_, (client, upstream)) in lock(&self.tunnels).open.drain() {
            let _ = client.shutdown(Shutdown::Both);
            let _ = upstream.shutdown(Shutdown::Both);
        }
    }

    pub fn is_stopped(&self) -> bool {
        lock(&self.gate).is_stopped()
    }

    /// Stop as soon as `path` exists. The file should live where the
    /// client or operator controls it and the agent's sandbox can't reach it.
    pub fn watch_stop_file(&self, path: PathBuf) {
        let proxy = self.clone();
        thread::spawn(move || {
            while !proxy.is_stopped() {
                if path.exists() {
                    proxy.stop("stop-file");
                    return;
                }
                thread::sleep(STOP_POLL);
            }
        });
    }

    /// Accept connections forever, one thread per connection.
    pub fn serve(self, listener: TcpListener) {
        for stream in listener.incoming().flatten() {
            let proxy = self.clone();
            thread::spawn(move || {
                let _ = proxy.handle(stream);
            });
        }
    }

    fn handle(&self, mut client: TcpStream) -> io::Result<()> {
        client.set_read_timeout(Some(TIMEOUT))?;
        let mut first = [0u8; 1];
        if client.peek(&mut first)? == 0 {
            return Ok(());
        }
        let (authority, proto) = if first[0] == SOCKS_VERSION {
            match socks_request(&mut client)? {
                Ok(authority) => (authority, Proto::Socks),
                Err(rep) => return socks_reply(&mut client, rep),
            }
        } else {
            let Some(head) = read_head(&mut client)? else {
                return reply(&mut client, "400 Bad Request", None);
            };
            if let Some(authority) = parse_connect(&head) {
                (authority.to_string(), Proto::Connect)
            } else if let Some((authority, rewritten)) = parse_forward(&head) {
                (authority, Proto::Forward(rewritten))
            } else {
                return reply(&mut client, "405 Method Not Allowed", None);
            }
        };
        let Some(target) = resolve(&authority) else {
            return refuse(
                &mut client,
                &proto,
                "502 Bad Gateway",
                SOCKS_UNREACHABLE,
                "unresolvable",
            );
        };
        let time = (self.clock)();
        let request = Request {
            ip: target.ip(),
            port: target.port(),
            time,
            technique: self.technique,
        };
        let ip = canonical(target.ip());
        let denial =
            match lock(&self.gate).check_named(&request, requested_name(&authority).as_deref()) {
                Decision::Deny(reason) => Some(reason.name()),
                Decision::Allow if lock(&self.health).paused.contains(&ip) => Some("paused"),
                Decision::Allow => None,
            };
        let verdict = match denial {
            None => "allow".to_string(),
            Some(reason) => format!("deny:{reason}"),
        };
        let logged = lock(&self.ledger).append(&Entry {
            time,
            verdict: &verdict,
            target,
            technique: self.technique.name(),
            host: &authority,
        });
        if logged.is_err() {
            // T3: no ledger entry, no connection.
            return refuse(
                &mut client,
                &proto,
                "503 Service Unavailable",
                SOCKS_FAILURE,
                "ledger",
            );
        }
        if let Some(reason) = denial {
            return refuse(
                &mut client,
                &proto,
                "403 Forbidden",
                SOCKS_NOT_ALLOWED,
                reason,
            );
        }
        let dialed = TcpStream::connect_timeout(&target, TIMEOUT);
        if self.record_dial(ip, dialed.is_ok()) {
            let _ = lock(&self.ledger).append(&Entry {
                time: (self.clock)(),
                verdict: "pause",
                target,
                technique: self.technique.name(),
                host: &authority,
            });
        }
        let mut upstream = match dialed {
            Ok(s) => s,
            Err(_) => {
                return refuse(
                    &mut client,
                    &proto,
                    "502 Bad Gateway",
                    SOCKS_UNREACHABLE,
                    "dial-failed",
                )
            }
        };
        // Register under the tunnels lock and recheck the gate there, so a
        // stop that raced with this dial still cuts it.
        let id = {
            let mut tunnels = lock(&self.tunnels);
            if lock(&self.gate).is_stopped() {
                drop(tunnels);
                let _ = upstream.shutdown(Shutdown::Both);
                return refuse(
                    &mut client,
                    &proto,
                    "403 Forbidden",
                    SOCKS_NOT_ALLOWED,
                    "stopped",
                );
            }
            let id = tunnels.next;
            tunnels.next += 1;
            tunnels
                .open
                .insert(id, (client.try_clone()?, upstream.try_clone()?));
            id
        };
        client.set_read_timeout(None)?;
        let ready = match &proto {
            Proto::Connect => client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n"),
            Proto::Socks => socks_reply(&mut client, SOCKS_OK),
            // Later requests on this connection also go to this one checked
            // target: the pipe can't reach anything else.
            Proto::Forward(head) => upstream.write_all(head.as_bytes()),
        };
        let result = ready.and_then(|_| pipe(client, upstream));
        lock(&self.tunnels).open.remove(&id);
        result
    }
}

/// How the client asked, which decides how we answer.
enum Proto {
    Connect,
    Socks,
    /// Plain HTTP proxying; holds the request head rewritten to origin form.
    Forward(String),
}

const SOCKS_VERSION: u8 = 5;
const SOCKS_OK: u8 = 0;
const SOCKS_FAILURE: u8 = 1;
const SOCKS_NOT_ALLOWED: u8 = 2;
const SOCKS_UNREACHABLE: u8 = 4;
const SOCKS_BAD_COMMAND: u8 = 7;
const SOCKS_BAD_ADDRESS: u8 = 8;

fn refuse(
    client: &mut TcpStream,
    proto: &Proto,
    status: &str,
    socks: u8,
    reason: &str,
) -> io::Result<()> {
    match proto {
        Proto::Socks => socks_reply(client, socks),
        _ => reply(client, status, Some(reason)),
    }
}

fn socks_reply(client: &mut TcpStream, rep: u8) -> io::Result<()> {
    client.write_all(&[SOCKS_VERSION, rep, 0, 1, 0, 0, 0, 0, 0, 0])
}

/// SOCKS5 greeting and request (RFC 1928), no authentication, CONNECT only.
/// Returns `host:port`, or the reply code to refuse with.
fn socks_request(client: &mut TcpStream) -> io::Result<Result<String, u8>> {
    let mut hdr = [0u8; 2];
    client.read_exact(&mut hdr)?;
    let mut methods = vec![0u8; hdr[1] as usize];
    client.read_exact(&mut methods)?;
    if !methods.contains(&0) {
        client.write_all(&[SOCKS_VERSION, 0xff])?;
        return Ok(Err(SOCKS_FAILURE));
    }
    client.write_all(&[SOCKS_VERSION, 0])?;
    let mut req = [0u8; 4];
    client.read_exact(&mut req)?;
    if req[0] != SOCKS_VERSION {
        return Ok(Err(SOCKS_FAILURE));
    }
    let host = match req[3] {
        1 => {
            let mut a = [0u8; 4];
            client.read_exact(&mut a)?;
            IpAddr::from(a).to_string()
        }
        4 => {
            let mut a = [0u8; 16];
            client.read_exact(&mut a)?;
            format!("[{}]", IpAddr::from(a))
        }
        3 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len)?;
            let mut name = vec![0u8; len[0] as usize];
            client.read_exact(&mut name)?;
            match String::from_utf8(name) {
                Ok(n) if !n.is_empty() && !n.contains([':', '@', '/', ' ']) => n,
                _ => return Ok(Err(SOCKS_BAD_ADDRESS)),
            }
        }
        _ => return Ok(Err(SOCKS_BAD_ADDRESS)),
    };
    let mut port = [0u8; 2];
    client.read_exact(&mut port)?;
    // shortcut: UDP ASSOCIATE and BIND are refused; UDP through the gate is issue #4.
    if req[1] != 1 {
        return Ok(Err(SOCKS_BAD_COMMAND));
    }
    Ok(Ok(format!("{host}:{}", u16::from_be_bytes(port))))
}

/// `GET http://host[:port]/path HTTP/1.x` → (`host:port`, the head in origin
/// form with proxy headers removed).
fn parse_forward(head: &str) -> Option<(String, String)> {
    let (line, rest) = head.split_once("\r\n")?;
    let mut parts = line.split(' ');
    let (method, uri, version) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || !version.starts_with("HTTP/1.") || method == "CONNECT" {
        return None;
    }
    let after = uri.strip_prefix("http://")?;
    let (authority, path) = match after.find('/') {
        Some(i) => (&after[..i], &after[i..]),
        None => (after, "/"),
    };
    // No userinfo: `user@host` must not be judged as one host and dialed as another.
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    // `host`, `host:port`, `[v6]` or `[v6]:port`; the default port is 80.
    let has_port = authority
        .rsplit_once(':')
        .is_some_and(|(_, p)| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        && (!authority.starts_with('[') || authority.contains("]:"));
    let host_header = authority;
    let authority = if has_port {
        authority.to_string()
    } else {
        format!("{authority}:80")
    };
    // The URI's host replaces any Host header (RFC 7230 5.4), so the checked
    // name is the virtual host the target serves. One request per connection,
    // so a later request can't reuse the tunnel with another Host.
    let headers: String = rest
        .split_inclusive("\r\n")
        .filter(|h| {
            let name = h
                .split(':')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            !matches!(
                name.as_str(),
                "host" | "connection" | "keep-alive" | "proxy-connection" | "proxy-authorization"
            )
        })
        .collect();
    let headers = headers.strip_suffix("\r\n").unwrap_or(&headers);
    Some((
        authority,
        format!(
            "{method} {path} {version}\r\nHost: {host_header}\r\nConnection: close\r\n{headers}\r\n"
        ),
    ))
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    // A panic in another connection thread must not disable the gate.
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Read up to the blank line ending the request head, one byte at a time so
/// nothing after it is consumed.
fn read_head(stream: &mut TcpStream) -> io::Result<Option<String>> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= MAX_HEAD || stream.read(&mut byte)? == 0 {
            return Ok(None);
        }
        head.push(byte[0]);
    }
    Ok(String::from_utf8(head).ok())
}

/// `CONNECT host:port HTTP/1.x` → `host:port`.
fn parse_connect(head: &str) -> Option<&str> {
    let line = head.lines().next()?;
    let mut parts = line.split(' ');
    let (method, authority, version) = (parts.next()?, parts.next()?, parts.next()?);
    (method == "CONNECT" && version.starts_with("HTTP/1.") && parts.next().is_none())
        .then_some(authority)
}

/// Resolve once. An IP literal is used as is; a name takes its first address,
/// and that exact address is both checked and dialed.
/// The host name a client asked for, as the contract spells names (lower
/// case, no trailing dot), or `None` when it asked for an address.
fn requested_name(authority: &str) -> Option<String> {
    let (host, _) = authority.rsplit_once(':')?;
    if host.starts_with('[') || host.parse::<IpAddr>().is_ok() {
        return None;
    }
    Some(host.trim_end_matches('.').to_ascii_lowercase())
}

fn resolve(authority: &str) -> Option<SocketAddr> {
    let (host, port) = authority.rsplit_once(':')?;
    let port: u16 = port.parse().ok()?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, port));
    }
    (host, port).to_socket_addrs().ok()?.next()
}

fn reply(client: &mut TcpStream, status: &str, reason: Option<&str>) -> io::Result<()> {
    let extra = reason
        .map(|r| format!("X-Warden-Reason: {r}\r\n"))
        .unwrap_or_default();
    client.write_all(format!("HTTP/1.1 {status}\r\n{extra}Content-Length: 0\r\n\r\n").as_bytes())
}

fn pipe(client: TcpStream, upstream: TcpStream) -> io::Result<()> {
    let (mut c_read, mut u_write) = (client.try_clone()?, upstream.try_clone()?);
    let up = thread::spawn(move || {
        let _ = io::copy(&mut c_read, &mut u_write);
        let _ = u_write.shutdown(Shutdown::Write);
    });
    let (mut u_read, mut c_write) = (upstream, client);
    let _ = io::copy(&mut u_read, &mut c_write);
    let _ = c_write.shutdown(Shutdown::Write);
    let _ = up.join();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_connect_lines() {
        assert_eq!(
            parse_connect("CONNECT a.test:443 HTTP/1.1\r\n\r\n"),
            Some("a.test:443")
        );
        assert_eq!(parse_connect("GET http://a.test/ HTTP/1.1\r\n\r\n"), None);
        assert_eq!(parse_connect("CONNECT a.test:443 HTTP/1.1 x\r\n\r\n"), None);
    }

    #[test]
    fn resolves_literals_without_dns() {
        assert_eq!(resolve("10.0.0.5:80"), Some("10.0.0.5:80".parse().unwrap()));
        assert_eq!(
            resolve("[::ffff:10.0.0.5]:80"),
            Some("[::ffff:10.0.0.5]:80".parse().unwrap())
        );
        assert_eq!(resolve("10.0.0.5"), None);
        assert_eq!(resolve("10.0.0.5:99999"), None);
    }
}

#[cfg(test)]
mod forward_tests {
    use super::parse_forward;

    #[test]
    fn forward_targets_and_rewrites() {
        let f = |line: &str| {
            parse_forward(&format!(
                "{line}\r\nHost: x\r\nProxy-Connection: keep-alive\r\n\r\n"
            ))
        };
        let (a, head) = f("GET http://10.0.0.7/x?y HTTP/1.1").unwrap();
        assert_eq!(a, "10.0.0.7:80");
        // The client's `Host: x` is replaced by the URI host it was checked against.
        assert_eq!(
            head,
            "GET /x?y HTTP/1.1\r\nHost: 10.0.0.7\r\nConnection: close\r\n\r\n"
        );
        assert_eq!(
            f("POST http://h.test:8080 HTTP/1.0").unwrap().0,
            "h.test:8080"
        );
        assert_eq!(
            f("POST http://h.test:8080 HTTP/1.0").unwrap().1,
            "POST / HTTP/1.0\r\nHost: h.test:8080\r\nConnection: close\r\n\r\n"
        );
        assert_eq!(
            f("GET http://[2001:db8::1]/ HTTP/1.1").unwrap().0,
            "[2001:db8::1]:80"
        );
        assert_eq!(
            f("GET http://[2001:db8::1]:81/ HTTP/1.1").unwrap().0,
            "[2001:db8::1]:81"
        );
        let (_, head) = parse_forward(
            "GET http://a.test/ HTTP/1.1\r\nhost: b.test\r\nConnection: keep-alive\r\nAccept: */*\r\n\r\n",
        )
        .unwrap();
        assert_eq!(
            head,
            "GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\nAccept: */*\r\n\r\n"
        );
        assert_eq!(
            super::requested_name("Portal.A.test.:80").as_deref(),
            Some("portal.a.test")
        );
        assert_eq!(super::requested_name("10.0.0.7:80"), None);
        assert_eq!(super::requested_name("[::1]:80"), None);
        for bad in [
            "GET / HTTP/1.1",
            "GET https://h/ HTTP/1.1",
            "GET http://u:p@h/ HTTP/1.1",
            "GET http:/// HTTP/1.1",
            "CONNECT http://h/ HTTP/1.1",
            "GET http://h/ HTTP/2",
            "GET http://h/ x HTTP/1.1",
        ] {
            assert!(f(bad).is_none(), "{bad}");
        }
    }
}
