//! WARDEN egress proxy (MVP-2).
//!
//! Agents reach targets only through this proxy (HTTP `CONNECT`). For each
//! connection it:
//!
//! 1. resolves the host once and keeps that address (DNS pinning);
//! 2. asks the [`warden::Gate`] about the resolved address, not the name;
//! 3. writes the decision to the ledger and flushes it (theorem T3);
//! 4. only then dials exactly the pinned address, or answers 403.
//!
//! If the ledger write fails, nothing is dialed. MVP-3 adds eBPF rules so
//! the agent's sandbox can't open sockets to anything but this proxy.

#![forbid(unsafe_code)]

pub mod ledger;

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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

#[derive(Clone)]
pub struct Proxy {
    gate: Arc<Mutex<Gate>>,
    ledger: Arc<Mutex<Ledger>>,
    /// Technique class of all traffic through this proxy instance; run one
    /// proxy per class to separate, say, scanning from verification.
    technique: Technique,
    clock: Clock,
    tunnels: Arc<Mutex<Tunnels>>,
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
        }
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
        let head = match read_head(&mut client)? {
            Some(head) => head,
            None => return reply(&mut client, "400 Bad Request", None),
        };
        let Some(authority) = parse_connect(&head) else {
            return reply(&mut client, "405 Method Not Allowed", None);
        };
        let Some(target) = resolve(authority) else {
            return reply(&mut client, "502 Bad Gateway", Some("unresolvable"));
        };
        let time = (self.clock)();
        let request = Request {
            ip: target.ip(),
            port: target.port(),
            time,
            technique: self.technique,
        };
        let decision = lock(&self.gate).check(&request);
        let verdict = match decision {
            Decision::Allow => "allow".to_string(),
            Decision::Deny(reason) => format!("deny:{}", reason.name()),
        };
        let logged = lock(&self.ledger).append(&Entry {
            time,
            verdict: &verdict,
            target,
            technique: self.technique.name(),
            host: authority,
        });
        if logged.is_err() {
            // T3: no ledger entry, no connection.
            return reply(&mut client, "503 Service Unavailable", Some("ledger"));
        }
        if let Decision::Deny(reason) = decision {
            return reply(&mut client, "403 Forbidden", Some(reason.name()));
        }
        let upstream = match TcpStream::connect_timeout(&target, TIMEOUT) {
            Ok(s) => s,
            Err(_) => return reply(&mut client, "502 Bad Gateway", Some("dial-failed")),
        };
        // Register under the tunnels lock and recheck the gate there, so a
        // stop that raced with this dial still cuts it.
        let id = {
            let mut tunnels = lock(&self.tunnels);
            if lock(&self.gate).is_stopped() {
                drop(tunnels);
                let _ = upstream.shutdown(Shutdown::Both);
                return reply(&mut client, "403 Forbidden", Some("stopped"));
            }
            let id = tunnels.next;
            tunnels.next += 1;
            tunnels
                .open
                .insert(id, (client.try_clone()?, upstream.try_clone()?));
            id
        };
        client.set_read_timeout(None)?;
        let result = client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .and_then(|_| pipe(client, upstream));
        lock(&self.tunnels).open.remove(&id);
        result
    }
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
