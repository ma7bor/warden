//! The engagement contract: what the humans sign and the gate enforces.

use crate::net::Cidr;

/// Technique classes, ordered by risk. There is deliberately no
/// denial-of-service class: it cannot be expressed, so it cannot be enabled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Technique {
    Recon,
    Scan,
    Verify,
    LimitedExploit,
}

impl Technique {
    pub const ALL: [Technique; 4] = [
        Technique::Recon,
        Technique::Scan,
        Technique::Verify,
        Technique::LimitedExploit,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Technique::Recon => "recon",
            Technique::Scan => "scan",
            Technique::Verify => "verify",
            Technique::LimitedExploit => "limited-exploit",
        }
    }

    pub fn from_name(name: &str) -> Option<Technique> {
        Technique::ALL.into_iter().find(|t| t.name() == name)
    }
}

/// Inclusive port range, 1..=65535.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortRange {
    pub first: u16,
    pub last: u16,
}

impl PortRange {
    pub fn contains(&self, port: u16) -> bool {
        self.first <= port && port <= self.last
    }
}

/// Half-open time window in Unix seconds (UTC): `start <= t < end`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    pub start: u64,
    pub end: u64,
}

impl Window {
    pub fn contains(&self, t: u64) -> bool {
        self.start <= t && t < self.end
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Contract {
    pub id: String,
    pub targets: Vec<Cidr>,
    pub exclusions: Vec<Cidr>,
    pub ports: Vec<PortRange>,
    pub windows: Vec<Window>,
    /// Client blackout windows (e.g. a payroll run): nothing is allowed
    /// inside them, even within an engagement window.
    pub blackouts: Vec<Window>,
    pub max_technique: Technique,
    /// Requests per second per target address; enforced from MVP-2.
    pub rate_per_sec: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ContractError {
    BadId,
    NoTargets,
    NoPorts,
    BadPort,
    NoWindows,
    EmptyWindow,
    ZeroRate,
}

impl Contract {
    pub fn validate(&self) -> Result<(), ContractError> {
        let id_ok = !self.id.is_empty()
            && self.id.len() <= 64
            && self
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-');
        if !id_ok {
            return Err(ContractError::BadId);
        }
        if self.targets.is_empty() {
            return Err(ContractError::NoTargets);
        }
        if self.ports.is_empty() {
            return Err(ContractError::NoPorts);
        }
        if self.ports.iter().any(|p| p.first == 0 || p.first > p.last) {
            return Err(ContractError::BadPort);
        }
        if self.windows.is_empty() {
            return Err(ContractError::NoWindows);
        }
        if self
            .windows
            .iter()
            .chain(&self.blackouts)
            .any(|w| w.start >= w.end)
        {
            return Err(ContractError::EmptyWindow);
        }
        if self.rate_per_sec == 0 {
            return Err(ContractError::ZeroRate);
        }
        Ok(())
    }
}
