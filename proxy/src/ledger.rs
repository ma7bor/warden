//! Hash-chained, append-only ledger of gate decisions.
//!
//! ```text
//! warden-ledger 1 <sha256 of the canonical contract>
//! <seq> <time> <verdict> <ip>:<port> <technique> <host> <prev> <hash>
//! ```
//!
//! `hash = sha256(prev || line-without-hash)`, and the first `prev` is the
//! sha256 of the header line, so the chain is bound to one contract. Each
//! append is flushed to disk before it returns: the proxy dials only after
//! that (theorem T3), and refuses the connection if the append fails.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

use sha2::{Digest, Sha256};

pub const HEADER: &str = "warden-ledger 1";

/// Where ledger lines go. A file in production; tests use a failing sink to
/// show that a refused append means no connection.
pub trait Sink: Send {
    fn append_line(&mut self, line: &str) -> io::Result<()>;
}

impl Sink for File {
    fn append_line(&mut self, line: &str) -> io::Result<()> {
        self.write_all(line.as_bytes())?;
        self.write_all(b"\n")?;
        self.sync_data()
    }
}

pub struct Ledger {
    sink: Box<dyn Sink>,
    prev: String,
    seq: u64,
}

/// One decision, before it is chained.
pub struct Entry<'a> {
    pub time: u64,
    pub verdict: &'a str,
    pub target: std::net::SocketAddr,
    pub technique: &'a str,
    pub host: &'a str,
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

fn header_line(contract_text: &str) -> String {
    format!("{HEADER} {}", sha256_hex(contract_text.as_bytes()))
}

/// Client-supplied host names are informational; keep them to a safe
/// alphabet so they can't break the line format.
fn clean_host(host: &str) -> String {
    let cleaned: String = host
        .chars()
        .take(253)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "-".into()
    } else {
        cleaned
    }
}

impl Ledger {
    /// Open or create a ledger file for `contract_text`. An existing ledger
    /// must verify against the same contract, and new entries continue its chain.
    pub fn open(path: &Path, contract_text: &str) -> Result<Ledger, String> {
        let existing = std::fs::read_to_string(path).unwrap_or_default();
        let (prev, seq) = if existing.is_empty() {
            let header = header_line(contract_text);
            let mut file = File::create(path).map_err(|e| e.to_string())?;
            file.append_line(&header).map_err(|e| e.to_string())?;
            (sha256_hex(header.as_bytes()), 0)
        } else {
            verify_text(&existing, contract_text)?
        };
        let file = OpenOptions::new()
            .append(true)
            .open(path)
            .map_err(|e| e.to_string())?;
        Ok(Ledger {
            sink: Box::new(file),
            prev,
            seq,
        })
    }

    /// A ledger writing to any sink, starting a new chain.
    pub fn with_sink(mut sink: Box<dyn Sink>, contract_text: &str) -> io::Result<Ledger> {
        let header = header_line(contract_text);
        sink.append_line(&header)?;
        Ok(Ledger {
            sink,
            prev: sha256_hex(header.as_bytes()),
            seq: 0,
        })
    }

    /// Append and flush one entry. Only on `Ok` may the action go ahead.
    pub fn append(&mut self, e: &Entry) -> io::Result<()> {
        let seq = self.seq + 1;
        let body = format!(
            "{seq} {} {} {} {} {} {}",
            e.time,
            e.verdict,
            e.target,
            e.technique,
            clean_host(e.host),
            self.prev
        );
        let hash = sha256_hex(body.as_bytes());
        self.sink.append_line(&format!("{body} {hash}"))?;
        self.prev = hash;
        self.seq = seq;
        Ok(())
    }
}

/// Check a whole ledger: header bound to the contract, consecutive sequence
/// numbers, every hash recomputed. Returns the last hash and entry count.
pub fn verify_text(text: &str, contract_text: &str) -> Result<(String, u64), String> {
    let mut lines = text.lines();
    let header = header_line(contract_text);
    if lines.next() != Some(header.as_str()) {
        return Err("line 1: header doesn't match this contract".into());
    }
    let mut prev = sha256_hex(header.as_bytes());
    let mut seq = 0u64;
    for (n, line) in lines.enumerate() {
        let lineno = n + 2;
        let (body, hash) = line
            .rsplit_once(' ')
            .ok_or(format!("line {lineno}: malformed"))?;
        let fields: Vec<&str> = body.split(' ').collect();
        if fields.len() != 7 {
            return Err(format!("line {lineno}: expected 8 fields"));
        }
        if fields[0] != (seq + 1).to_string() {
            return Err(format!("line {lineno}: sequence number out of order"));
        }
        if fields[6] != prev {
            return Err(format!("line {lineno}: chain broken (prev hash)"));
        }
        if sha256_hex(body.as_bytes()) != hash {
            return Err(format!("line {lineno}: hash mismatch (entry altered)"));
        }
        prev = hash.to_string();
        seq += 1;
    }
    Ok((prev, seq))
}
