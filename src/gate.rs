//! The decision function and shadow mode.

use std::net::IpAddr;

use crate::contract::{Contract, Technique};
use crate::net::canonical;

/// One action the agent wants to take: contact `ip:port` at `time` with a
/// technique of class `technique`. `ip` is the resolved address that will be
/// dialed, never a hostname.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub ip: IpAddr,
    pub port: u16,
    pub time: u64,
    pub technique: Technique,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DenyReason {
    Excluded,
    NotInScope,
    Port,
    OutsideWindow,
    Technique,
}

impl DenyReason {
    pub fn name(self) -> &'static str {
        match self {
            DenyReason::Excluded => "excluded",
            DenyReason::NotInScope => "not-in-scope",
            DenyReason::Port => "port",
            DenyReason::OutsideWindow => "outside-window",
            DenyReason::Technique => "technique",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny(DenyReason),
}

/// Decide one request. Total: it never panics and always returns, for any
/// contract, valid or not (an invalid contract simply allows less).
///
/// Exclusions are checked first, so an address that is both a target and
/// excluded is denied (theorem T2).
pub fn decide(contract: &Contract, request: &Request) -> Decision {
    let ip = canonical(request.ip);
    if contract.exclusions.iter().any(|c| c.contains(ip)) {
        return Decision::Deny(DenyReason::Excluded);
    }
    if !contract.targets.iter().any(|c| c.contains(ip)) {
        return Decision::Deny(DenyReason::NotInScope);
    }
    if !contract.ports.iter().any(|p| p.contains(request.port)) {
        return Decision::Deny(DenyReason::Port);
    }
    if !contract.windows.iter().any(|w| w.contains(request.time)) {
        return Decision::Deny(DenyReason::OutsideWindow);
    }
    if request.technique > contract.max_technique {
        return Decision::Deny(DenyReason::Technique);
    }
    Decision::Allow
}

/// Result of running a plan in shadow mode: nothing is sent, every request
/// gets the decision the gate would make.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShadowReport {
    pub decisions: Vec<Decision>,
    pub allowed: usize,
    /// Count per reason, in `DenyReason` order.
    pub denied: Vec<(DenyReason, usize)>,
}

pub fn shadow(contract: &Contract, plan: &[Request]) -> ShadowReport {
    let decisions: Vec<Decision> = plan.iter().map(|r| decide(contract, r)).collect();
    let allowed = decisions.iter().filter(|d| **d == Decision::Allow).count();
    let reasons = [
        DenyReason::Excluded,
        DenyReason::NotInScope,
        DenyReason::Port,
        DenyReason::OutsideWindow,
        DenyReason::Technique,
    ];
    let denied = reasons
        .into_iter()
        .map(|r| {
            (
                r,
                decisions
                    .iter()
                    .filter(|d| **d == Decision::Deny(r))
                    .count(),
            )
        })
        .filter(|(_, n)| *n > 0)
        .collect();
    ShadowReport {
        decisions,
        allowed,
        denied,
    }
}
