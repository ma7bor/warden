//! End to end: real TCP through the proxy to a local echo server.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use warden::{parse, Gate, Technique};
use warden_proxy::ledger::{verify_text, Ledger, Sink};
use warden_proxy::Proxy;

const NOW: u64 = 1_000;

/// Echo server that counts accepted connections.
fn echo_server() -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = accepted.clone();
    thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            count.fetch_add(1, Ordering::SeqCst);
            thread::spawn(move || {
                let mut r = s.try_clone().unwrap();
                let _ = io::copy(&mut r, &mut s);
            });
        }
    });
    (port, accepted)
}

fn contract_text(port: u16, rate: u32) -> String {
    format!(
        "warden-contract 1\nid e2e\ntarget 127.0.0.0/8\nexclude 127.0.0.2/32\nport {port}-{port}\nwindow 0-100000\ntechnique scan\nrate {rate}\n"
    )
}

fn start_proxy(text: &str, ledger: Ledger) -> (u16, Proxy) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let proxy = Proxy::new(
        Gate::new(parse(text).unwrap()).unwrap(),
        ledger,
        Technique::Scan,
        Arc::new(|| NOW),
    );
    let serving = proxy.clone();
    thread::spawn(move || serving.serve(listener));
    (port, proxy)
}

/// Send CONNECT, return the status line and the stream.
fn connect(proxy: u16, authority: &str) -> (String, TcpStream) {
    let mut s = TcpStream::connect(("127.0.0.1", proxy)).unwrap();
    write!(
        s,
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n"
    )
    .unwrap();
    let mut reader = BufReader::new(s.try_clone().unwrap());
    let mut status = String::new();
    reader.read_line(&mut status).unwrap();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        if line == "\r\n" || line.is_empty() {
            break;
        }
    }
    (status.trim_end().to_string(), s)
}

#[test]
fn allowed_traffic_flows_and_denials_are_logged() {
    let (echo, accepted) = echo_server();
    let text = contract_text(echo, 2);
    let path = std::env::temp_dir().join(format!("warden-e2e-{}.log", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let (proxy, _) = start_proxy(&text, Ledger::open(&path, &text).unwrap());

    // In scope: tunnel works end to end.
    let (status, mut s) = connect(proxy, &format!("127.0.0.1:{echo}"));
    assert_eq!(status, "HTTP/1.1 200 Connection Established");
    s.write_all(b"ping").unwrap();
    let mut buf = [0u8; 4];
    s.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"ping");
    drop(s);

    // Excluded, in both spellings: refused, never dialed.
    for target in [
        format!("127.0.0.2:{echo}"),
        format!("[::ffff:127.0.0.2]:{echo}"),
    ] {
        assert_eq!(
            connect(proxy, &target).0,
            "HTTP/1.1 403 Forbidden",
            "{target}"
        );
    }
    // Wrong port.
    assert_eq!(connect(proxy, "127.0.0.1:1").0, "HTTP/1.1 403 Forbidden");
    // Rate cap 2 per second at a fixed clock: second allowed, third refused.
    assert!(connect(proxy, &format!("127.0.0.1:{echo}"))
        .0
        .contains("200"));
    assert_eq!(
        connect(proxy, &format!("127.0.0.1:{echo}")).0,
        "HTTP/1.1 403 Forbidden"
    );
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        2,
        "only the two allowed tunnels reach the target"
    );

    let ledger = std::fs::read_to_string(&path).unwrap();
    let (_, count) = verify_text(&ledger, &text).unwrap();
    assert_eq!(count, 6);
    assert_eq!(ledger.matches(" allow ").count(), 2);
    assert_eq!(ledger.matches(" deny:excluded ").count(), 2);
    assert_eq!(ledger.matches(" deny:rate-limited ").count(), 1);

    // Tampering with any entry is detected.
    let forged = ledger.replacen("deny:excluded", "allow", 1);
    assert!(verify_text(&forged, &text)
        .unwrap_err()
        .contains("hash mismatch"));
    let dropped: String = ledger
        .lines()
        .enumerate()
        .filter(|(i, _)| *i != 2)
        .map(|(_, l)| format!("{l}\n"))
        .collect();
    assert!(verify_text(&dropped, &text).is_err());
    // A ledger can't be passed off as belonging to another contract.
    assert!(verify_text(&ledger, &contract_text(echo, 3)).is_err());

    // Reopening continues the same chain.
    drop(Ledger::open(&path, &text).unwrap());
    let _ = std::fs::remove_file(&path);
}

struct FailingSink;

impl Sink for FailingSink {
    fn append_line(&mut self, line: &str) -> io::Result<()> {
        if line.starts_with("warden-ledger") {
            Ok(())
        } else {
            Err(io::Error::other("disk full"))
        }
    }
}

/// T3: if the decision can't be logged, nothing is dialed.
#[test]
fn no_ledger_entry_means_no_connection() {
    let (echo, accepted) = echo_server();
    let text = contract_text(echo, 10);
    let (proxy, _) = start_proxy(
        &text,
        Ledger::with_sink(Box::new(FailingSink), &text).unwrap(),
    );
    let (status, _) = connect(proxy, &format!("127.0.0.1:{echo}"));
    assert_eq!(status, "HTTP/1.1 503 Service Unavailable");
    assert_eq!(accepted.load(Ordering::SeqCst), 0);
}

#[test]
fn only_connect_is_accepted() {
    let (echo, _) = echo_server();
    let text = contract_text(echo, 10);
    let (proxy, _) = start_proxy(
        &text,
        Ledger::with_sink(Box::new(FailingSink), &text).unwrap(),
    );
    let mut s = TcpStream::connect(("127.0.0.1", proxy)).unwrap();
    write!(s, "GET http://127.0.0.1:{echo}/ HTTP/1.1\r\n\r\n").unwrap();
    let mut status = String::new();
    BufReader::new(s).read_line(&mut status).unwrap();
    assert_eq!(status.trim_end(), "HTTP/1.1 405 Method Not Allowed");
}

/// Kill switch: an open tunnel is cut, new connections are refused with
/// reason `stopped`, and the stop is in the ledger.
#[test]
fn kill_switch_cuts_tunnels_and_refuses_new_ones() {
    let (echo, accepted) = echo_server();
    let text = contract_text(echo, 100);
    let path = std::env::temp_dir().join(format!("warden-stop-{}.log", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let (port, proxy) = start_proxy(&text, Ledger::open(&path, &text).unwrap());

    let (status, mut tunnel) = connect(port, &format!("127.0.0.1:{echo}"));
    assert!(status.contains("200"));
    tunnel.write_all(b"ping").unwrap();
    let mut buf = [0u8; 4];
    tunnel.read_exact(&mut buf).unwrap();

    let started = Instant::now();
    proxy.stop("test");
    tunnel
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut rest = Vec::new();
    // The cut tunnel ends: EOF or a reset, not a hang.
    let _ = tunnel.read_to_end(&mut rest);
    assert!(started.elapsed() < Duration::from_secs(5), "tunnel not cut");

    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(s, "CONNECT 127.0.0.1:{echo} HTTP/1.1\r\n\r\n").unwrap();
    let mut head = String::new();
    BufReader::new(s).read_to_string(&mut head).unwrap();
    assert!(head.starts_with("HTTP/1.1 403 Forbidden"), "{head}");
    assert!(head.contains("X-Warden-Reason: stopped"), "{head}");
    assert_eq!(accepted.load(Ordering::SeqCst), 1);

    proxy.stop("again"); // idempotent: logged once
    let ledger = std::fs::read_to_string(&path).unwrap();
    verify_text(&ledger, &text).unwrap();
    assert_eq!(ledger.matches(" stop ").count(), 1, "{ledger}");
    assert_eq!(ledger.matches(" deny:stopped ").count(), 1, "{ledger}");
    let _ = std::fs::remove_file(&path);
}

/// The stop file arms the kill switch from outside the proxy.
#[test]
fn stop_file_triggers_kill_switch() {
    let (echo, _) = echo_server();
    let text = contract_text(echo, 100);
    let (port, proxy) = start_proxy(
        &text,
        Ledger::with_sink(Box::new(MemorySink), &text).unwrap(),
    );
    let stop = std::env::temp_dir().join(format!("warden-stopfile-{}", std::process::id()));
    let _ = std::fs::remove_file(&stop);
    proxy.watch_stop_file(stop.clone());
    assert!(connect(port, &format!("127.0.0.1:{echo}"))
        .0
        .contains("200"));

    std::fs::write(&stop, b"").unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !proxy.is_stopped() {
        assert!(Instant::now() < deadline, "stop file ignored");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        connect(port, &format!("127.0.0.1:{echo}")).0,
        "HTTP/1.1 403 Forbidden"
    );
    let _ = std::fs::remove_file(&stop);
}

struct MemorySink;

impl Sink for MemorySink {
    fn append_line(&mut self, _line: &str) -> io::Result<()> {
        Ok(())
    }
}
