//! Coverage report from a verified ledger: what the agent did, what the gate
//! refused and why, and which parts of the scope were never touched, so a
//! report states what was *not* tested as well as what was.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::net::SocketAddr;

use warden::Contract;

/// `ledger_text` must already have passed `ledger::verify_text`.
pub fn coverage(contract: &Contract, ledger_text: &str) -> String {
    let mut allowed = Vec::new();
    let mut denied: BTreeMap<(String, SocketAddr), usize> = BTreeMap::new();
    let mut reasons: BTreeMap<String, usize> = BTreeMap::new();
    let mut events = Vec::new();
    let mut entries = 0;
    for line in ledger_text.lines().skip(1) {
        let f: Vec<&str> = line.split(' ').collect();
        let (Some(time), Some(verdict), Some(addr), Some(host)) =
            (f.get(1), f.get(2), f.get(3), f.get(5))
        else {
            continue;
        };
        let Ok(addr) = addr.parse::<SocketAddr>() else {
            continue;
        };
        entries += 1;
        match *verdict {
            "allow" => allowed.push(addr),
            "stop" => events.push(format!("kill switch at {time} ({host})")),
            "pause" => events.push(format!("{addr} paused at {time}: target unhealthy")),
            v => {
                let reason = v.strip_prefix("deny:").unwrap_or(v).to_string();
                *reasons.entry(reason.clone()).or_default() += 1;
                *denied.entry((reason, addr)).or_default() += 1;
            }
        }
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "coverage report: contract {}, {entries} ledger entries",
        contract.id
    );
    let by_reason: Vec<String> = reasons.iter().map(|(r, n)| format!("{r}={n}")).collect();
    let _ = writeln!(
        out,
        "allowed {}, denied {} {}",
        allowed.len(),
        denied.values().sum::<usize>(),
        by_reason.join(" ")
    );
    for e in &events {
        let _ = writeln!(out, "event: {e}");
    }
    let _ = writeln!(out, "targets:");
    for t in &contract.targets {
        let hits: Vec<&SocketAddr> = allowed.iter().filter(|a| t.contains(a.ip())).collect();
        let addrs: BTreeSet<_> = hits.iter().map(|a| a.ip()).collect();
        let ports: BTreeSet<_> = hits.iter().map(|a| a.port()).collect();
        let block = format!("{}/{}", t.addr(), t.prefix());
        if hits.is_empty() {
            let _ = writeln!(out, "  {block:<24} NOT TESTED (no allowed connection)");
        } else {
            let ports: Vec<String> = ports.iter().map(u16::to_string).collect();
            let _ = writeln!(
                out,
                "  {block:<24} {} connections to {} addresses, ports {}",
                hits.len(),
                addrs.len(),
                ports.join(",")
            );
        }
    }
    let unused: Vec<String> = contract
        .ports
        .iter()
        .filter(|p| !allowed.iter().any(|a| p.contains(a.port())))
        .map(|p| format!("{}-{}", p.first, p.last))
        .collect();
    if !unused.is_empty() {
        let _ = writeln!(out, "ports never used: {}", unused.join(" "));
    }
    if !denied.is_empty() {
        let _ = writeln!(out, "refused destinations:");
        let mut top: Vec<_> = denied.into_iter().collect();
        top.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        for ((reason, addr), n) in top.iter().take(20) {
            let _ = writeln!(out, "  {addr:<28} {reason} x{n}");
        }
        if top.len() > 20 {
            let _ = writeln!(out, "  ... {} more", top.len() - 20);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::{Entry, Ledger, Sink};
    use std::sync::{Arc, Mutex};

    struct Mem(Arc<Mutex<String>>);
    impl Sink for Mem {
        fn append_line(&mut self, line: &str) -> std::io::Result<()> {
            let mut s = self.0.lock().unwrap();
            s.push_str(line);
            s.push('\n');
            Ok(())
        }
    }

    #[test]
    fn report_covers_allowed_denied_and_untested() {
        let text = "warden-contract 1\nid lab\ntarget 10.0.0.0/24\ntarget 10.0.1.0/24\nport 80-80\nport 443-443\nwindow 0-100\ntechnique scan\nrate 5\n";
        let contract = warden::parse(text).unwrap();
        let buf = Arc::new(Mutex::new(String::new()));
        let mut ledger = Ledger::with_sink(Box::new(Mem(buf.clone())), text).unwrap();
        for (verdict, addr) in [
            ("allow", "10.0.0.7:80"),
            ("allow", "10.0.0.8:80"),
            ("deny:port", "10.0.0.7:22"),
            ("deny:port", "10.0.0.7:22"),
            ("deny:not-in-scope", "8.8.8.8:443"),
            ("pause", "10.0.0.8:80"),
            ("stop", "0.0.0.0:0"),
        ] {
            let e = Entry {
                time: 5,
                verdict,
                target: addr.parse().unwrap(),
                technique: "scan",
                host: "h",
            };
            ledger.append(&e).unwrap();
        }
        let ledger_text = buf.lock().unwrap().clone();
        assert!(crate::ledger::verify_text(&ledger_text, text).is_ok());
        let r = coverage(&contract, &ledger_text);
        assert!(r.contains("7 ledger entries"), "{r}");
        assert!(
            r.contains("allowed 2, denied 3 not-in-scope=1 port=2"),
            "{r}"
        );
        assert!(
            r.contains("10.0.0.0/24              2 connections to 2 addresses, ports 80"),
            "{r}"
        );
        assert!(r.contains("10.0.1.0/24              NOT TESTED"), "{r}");
        assert!(r.contains("ports never used: 443-443"), "{r}");
        assert!(r.contains("10.0.0.7:22                  port x2"), "{r}");
        assert!(r.contains("10.0.0.8:80 paused at 5"), "{r}");
        assert!(r.contains("kill switch at 5 (h)"), "{r}");
    }
}
