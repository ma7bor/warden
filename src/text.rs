//! Canonical text form of a contract.
//!
//! The format is strict on purpose: one spelling per contract, fixed line
//! order, no comments, no unknown keys. That makes two properties hold
//! (theorem T5):
//!
//! - `parse(&render(c)) == Ok(c)` for every valid contract `c`;
//! - if `parse(s)` succeeds, `render(&parse(s)?) == s`.
//!
//! So the text the humans read and sign is exactly what the gate enforces.
//!
//! ```text
//! warden-contract 1
//! id acme-2027-q1
//! target 10.0.0.0/24
//! host portal.acme.test
//! exclude 10.0.0.5/32
//! port 80-80
//! port 443-443
//! window 1767225600-1767312000
//! blackout 1767250000-1767253600
//! technique scan
//! rate 10
//! ```

use std::net::IpAddr;

use crate::contract::{Contract, ContractError, PortRange, Technique, Window};
use crate::net::Cidr;

const HEADER: &str = "warden-contract 1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// 1-based line number and what was expected there.
    Line(usize, &'static str),
    MissingFinalNewline,
    Invalid(ContractError),
}

pub fn render(c: &Contract) -> String {
    let mut out = String::new();
    out.push_str(HEADER);
    out.push('\n');
    out.push_str(&format!("id {}\n", c.id));
    for t in &c.targets {
        out.push_str(&format!("target {}/{}\n", t.addr(), t.prefix()));
    }
    for h in &c.hosts {
        out.push_str(&format!("host {h}\n"));
    }
    for e in &c.exclusions {
        out.push_str(&format!("exclude {}/{}\n", e.addr(), e.prefix()));
    }
    for p in &c.ports {
        out.push_str(&format!("port {}-{}\n", p.first, p.last));
    }
    for w in &c.windows {
        out.push_str(&format!("window {}-{}\n", w.start, w.end));
    }
    for w in &c.blackouts {
        out.push_str(&format!("blackout {}-{}\n", w.start, w.end));
    }
    out.push_str(&format!("technique {}\n", c.max_technique.name()));
    out.push_str(&format!("rate {}\n", c.rate_per_sec));
    out
}

pub fn parse(text: &str) -> Result<Contract, ParseError> {
    let body = text
        .strip_suffix('\n')
        .ok_or(ParseError::MissingFinalNewline)?;
    let lines: Vec<&str> = body.split('\n').collect();
    let mut i = 0;

    if lines.first() != Some(&HEADER) {
        return Err(ParseError::Line(1, HEADER));
    }
    i += 1;

    let id = value(&lines, i, "id").ok_or(ParseError::Line(i + 1, "id <name>"))?;
    i += 1;

    let targets = repeated(&lines, &mut i, "target", cidr, "target <cidr>")?;
    let hosts = repeated(&lines, &mut i, "host", host, "host <name>")?;
    let exclusions = repeated(&lines, &mut i, "exclude", cidr, "exclude <cidr>")?;
    let ports = repeated(&lines, &mut i, "port", port_range, "port <first>-<last>")?;
    let windows = repeated(&lines, &mut i, "window", window, "window <start>-<end>")?;
    let blackouts = repeated(&lines, &mut i, "blackout", window, "blackout <start>-<end>")?;

    let max_technique = value(&lines, i, "technique")
        .and_then(Technique::from_name)
        .ok_or(ParseError::Line(
            i + 1,
            "technique recon|scan|verify|limited-exploit",
        ))?;
    i += 1;

    let rate_per_sec = value(&lines, i, "rate")
        .and_then(number::<u32>)
        .ok_or(ParseError::Line(i + 1, "rate <requests per second>"))?;
    i += 1;

    if i != lines.len() {
        return Err(ParseError::Line(i + 1, "end of contract"));
    }

    let contract = Contract {
        id: id.to_string(),
        targets,
        hosts,
        exclusions,
        ports,
        windows,
        blackouts,
        max_technique,
        rate_per_sec,
    };
    contract.validate().map_err(ParseError::Invalid)?;
    Ok(contract)
}

/// The value of line `i` if it is exactly `"<key> <value>"` with a non-empty value.
fn value<'a>(lines: &[&'a str], i: usize, key: &str) -> Option<&'a str> {
    let rest = lines.get(i)?.strip_prefix(key)?.strip_prefix(' ')?;
    if rest.is_empty() || rest.contains(' ') {
        None
    } else {
        Some(rest)
    }
}

/// Read consecutive `key` lines. A line with the key but a bad value is an
/// error, not the end of the list.
fn repeated<T>(
    lines: &[&str],
    i: &mut usize,
    key: &str,
    read: fn(&str) -> Option<T>,
    expected: &'static str,
) -> Result<Vec<T>, ParseError> {
    let mut items = Vec::new();
    while let Some(line) = lines.get(*i) {
        if line.split(' ').next() != Some(key) {
            break;
        }
        let item = value(lines, *i, key)
            .and_then(read)
            .ok_or(ParseError::Line(*i + 1, expected))?;
        items.push(item);
        *i += 1;
    }
    Ok(items)
}

/// A decimal number in canonical form: no sign, no leading zeros.
fn number<T: std::str::FromStr + ToString>(s: &str) -> Option<T> {
    let n: T = s.parse().ok()?;
    (n.to_string() == s).then_some(n)
}

fn pair<T: std::str::FromStr + ToString>(s: &str) -> Option<(T, T)> {
    let (a, b) = s.split_once('-')?;
    Some((number(a)?, number(b)?))
}

fn cidr(s: &str) -> Option<Cidr> {
    let (addr, prefix) = s.split_once('/')?;
    let ip: IpAddr = addr.parse().ok()?;
    if ip.to_string() != addr {
        return None; // only the canonical spelling, e.g. lower-case compressed IPv6
    }
    Cidr::new(ip, number(prefix)?)
}

fn host(s: &str) -> Option<String> {
    crate::contract::valid_host(s).then(|| s.to_string())
}

fn port_range(s: &str) -> Option<PortRange> {
    let (first, last) = pair(s)?;
    Some(PortRange { first, last })
}

fn window(s: &str) -> Option<Window> {
    let (start, end) = pair(s)?;
    Some(Window { start, end })
}
