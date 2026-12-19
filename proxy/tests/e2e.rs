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
fn non_proxy_requests_are_refused() {
    let (echo, _) = echo_server();
    let text = contract_text(echo, 10);
    let (proxy, _) = start_proxy(
        &text,
        Ledger::with_sink(Box::new(FailingSink), &text).unwrap(),
    );
    for req in [
        "GET / HTTP/1.1\r\n\r\n".to_string(),
        format!("GET https://127.0.0.1:{echo}/ HTTP/1.1\r\n\r\n"),
        format!("GET http://u@127.0.0.1:{echo}/ HTTP/1.1\r\n\r\n"),
    ] {
        let mut s = TcpStream::connect(("127.0.0.1", proxy)).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let mut status = String::new();
        BufReader::new(s).read_line(&mut status).unwrap();
        assert_eq!(
            status.trim_end(),
            "HTTP/1.1 405 Method Not Allowed",
            "{req:?}"
        );
    }
}

/// Plain HTTP proxying: the request reaches the target in origin form,
/// without proxy headers; denials are 403 with the reason.
#[test]
fn plain_http_proxying_goes_through_the_gate() {
    let (echo, accepted) = echo_server();
    let text = contract_text(echo, 10);
    let (proxy, _) = start_proxy(
        &text,
        Ledger::with_sink(Box::new(MemorySink), &text).unwrap(),
    );

    let mut s = TcpStream::connect(("127.0.0.1", proxy)).unwrap();
    write!(
        s,
        "GET http://127.0.0.1:{echo}/a?b HTTP/1.1\r\nHost: 127.0.0.1:{echo}\r\nProxy-Connection: keep-alive\r\n\r\n"
    )
    .unwrap();
    let expected =
        format!("GET /a?b HTTP/1.1\r\nHost: 127.0.0.1:{echo}\r\nConnection: close\r\n\r\n");
    let mut got = vec![0u8; expected.len()];
    s.read_exact(&mut got).unwrap();
    assert_eq!(String::from_utf8(got).unwrap(), expected);

    let mut s = TcpStream::connect(("127.0.0.1", proxy)).unwrap();
    write!(s, "GET http://127.0.0.2:{echo}/ HTTP/1.1\r\n\r\n").unwrap();
    let mut head = String::new();
    s.read_to_string(&mut head).unwrap();
    assert!(head.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{head}");
    assert!(head.contains("X-Warden-Reason: excluded"), "{head}");
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

/// SOCKS5 handshake and CONNECT request; returns the reply code and stream.
fn socks(proxy: u16, addr: &[u8], port: u16, cmd: u8) -> (u8, TcpStream) {
    let mut s = TcpStream::connect(("127.0.0.1", proxy)).unwrap();
    s.write_all(&[5, 1, 0]).unwrap();
    let mut choice = [0u8; 2];
    s.read_exact(&mut choice).unwrap();
    assert_eq!(choice, [5, 0]);
    let mut req = vec![5, cmd, 0];
    req.extend_from_slice(addr);
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).unwrap();
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).unwrap();
    (rep[1], s)
}

#[test]
fn socks5_goes_through_the_gate() {
    let (echo, accepted) = echo_server();
    let text = contract_text(echo, 10);
    let (proxy, _) = start_proxy(
        &text,
        Ledger::with_sink(Box::new(MemorySink), &text).unwrap(),
    );

    let (rep, mut s) = socks(proxy, &[1, 127, 0, 0, 1], echo, 1);
    assert_eq!(rep, 0);
    s.write_all(b"ping").unwrap();
    let mut buf = [0u8; 4];
    s.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"ping");

    // Excluded, by IPv4, by IPv4-mapped IPv6 and by name: "not allowed by ruleset".
    assert_eq!(socks(proxy, &[1, 127, 0, 0, 2], echo, 1).0, 2);
    let mut mapped = vec![4u8];
    mapped.extend_from_slice(
        &"::ffff:127.0.0.2"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    assert_eq!(socks(proxy, &mapped, echo, 1).0, 2);
    let mut name = vec![3u8, 9];
    name.extend_from_slice(b"127.0.0.2");
    assert_eq!(socks(proxy, &name, echo, 1).0, 2);
    // Wrong port, then UDP ASSOCIATE (not supported yet).
    assert_eq!(
        socks(proxy, &[1, 127, 0, 0, 1], echo.wrapping_add(1), 1).0,
        2
    );
    assert_eq!(socks(proxy, &[1, 127, 0, 0, 1], echo, 3).0, 7);
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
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

/// Target health watchdog: after three failed dials in a row the address is
/// paused, logged once, and refused from then on without being dialed.
#[test]
fn unhealthy_target_is_paused() {
    let closed = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let text = contract_text(port, 100);
    let path = std::env::temp_dir().join(format!("warden-pause-{}.log", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let (proxy, _) = start_proxy(&text, Ledger::open(&path, &text).unwrap());
    let target = format!("127.0.0.1:{port}");
    for _ in 0..3 {
        assert_eq!(connect(proxy, &target).0, "HTTP/1.1 502 Bad Gateway");
    }
    for _ in 0..2 {
        assert_eq!(connect(proxy, &target).0, "HTTP/1.1 403 Forbidden");
    }
    let ledger = std::fs::read_to_string(&path).unwrap();
    assert!(verify_text(&ledger, &text).is_ok());
    assert_eq!(ledger.matches(" allow ").count(), 3);
    assert_eq!(ledger.matches(" pause ").count(), 1);
    assert_eq!(ledger.matches(" deny:paused ").count(), 2);
    let _ = std::fs::remove_file(&path);
}

/// With the watchdog off, failures are only failures.
#[test]
fn watchdog_can_be_turned_off() {
    let closed = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let text = contract_text(port, 100);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = listener.local_addr().unwrap().port();
    let proxy = Proxy::new(
        Gate::new(parse(&text).unwrap()).unwrap(),
        Ledger::with_sink(Box::new(MemorySink), &text).unwrap(),
        Technique::Scan,
        Arc::new(|| NOW),
    )
    .pause_after(0);
    thread::spawn(move || proxy.serve(listener));
    for _ in 0..5 {
        assert_eq!(
            connect(proxy_port, &format!("127.0.0.1:{port}")).0,
            "HTTP/1.1 502 Bad Gateway"
        );
    }
}

/// A contract's host list refuses another name on the same address and
/// port (a virtual host); address literals are judged by address alone.
#[test]
fn host_list_refuses_other_virtual_hosts() {
    let (echo, _) = echo_server();
    let path = std::env::temp_dir().join(format!("warden-vhost-{}.log", std::process::id()));
    // Run one contract, return the status of each request and the ledger.
    let run = |host: &str, asks: &[String]| {
        let text = format!(
            "warden-contract 1\nid vhost\ntarget 127.0.0.0/8\ntarget ::1/128\nhost {host}\nport {echo}-{echo}\nwindow 0-100000\ntechnique scan\nrate 100\n"
        );
        let _ = std::fs::remove_file(&path);
        let (proxy, _) = start_proxy(&text, Ledger::open(&path, &text).unwrap());
        let statuses: Vec<String> = asks.iter().map(|a| connect(proxy, a).0).collect();
        (statuses, std::fs::read_to_string(&path).unwrap())
    };
    let localhost = format!("localhost:{echo}");
    // Listed: allowed by the gate, in any case and with a trailing dot.
    // (Windows may resolve localhost to ::1, where nothing listens; the
    // ledger shows the gate's decision either way.)
    let (_, ledger) = run(
        "localhost",
        &[localhost.clone(), format!("LocalHost.:{echo}")],
    );
    assert_eq!(ledger.matches(" allow ").count(), 2, "{ledger}");
    // Another name listed: localhost resolves to the same in-scope address
    // and port and is still refused; the address literal is not.
    let (statuses, ledger) = run("portal.invalid", &[localhost, format!("127.0.0.1:{echo}")]);
    assert_eq!(statuses[0], "HTTP/1.1 403 Forbidden");
    assert!(statuses[1].contains("200"), "{statuses:?}");
    assert_eq!(ledger.matches(" deny:host ").count(), 1);
    let _ = std::fs::remove_file(&path);
}
