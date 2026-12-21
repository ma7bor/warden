//! The decision function and shadow mode.

use std::collections::BTreeMap;
use std::net::IpAddr;

use crate::contract::{Contract, ContractError, Technique};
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
    Host,
    Port,
    OutsideWindow,
    Blackout,
    Technique,
    RateLimited,
    Stopped,
}

impl DenyReason {
    pub const ALL: [DenyReason; 9] = [
        DenyReason::Excluded,
        DenyReason::NotInScope,
        DenyReason::Host,
        DenyReason::Port,
        DenyReason::OutsideWindow,
        DenyReason::Blackout,
        DenyReason::Technique,
        DenyReason::RateLimited,
        DenyReason::Stopped,
    ];

    pub fn name(self) -> &'static str {
        match self {
            DenyReason::Excluded => "excluded",
            DenyReason::NotInScope => "not-in-scope",
            DenyReason::Host => "host",
            DenyReason::Port => "port",
            DenyReason::OutsideWindow => "outside-window",
            DenyReason::Blackout => "blackout",
            DenyReason::Technique => "technique",
            DenyReason::RateLimited => "rate-limited",
            DenyReason::Stopped => "stopped",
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
    decide_named(contract, request, None)
}

/// [`decide`] for a request the agent made by host name (`name` is the
/// lower-case name without a trailing dot; `None` for an address literal).
/// If the contract lists hosts, a named request must use one of them. The
/// address rules still apply, so a name can only narrow, never widen.
pub fn decide_named(contract: &Contract, request: &Request, name: Option<&str>) -> Decision {
    let ip = canonical(request.ip);
    if contract.exclusions.iter().any(|c| c.contains(ip)) {
        return Decision::Deny(DenyReason::Excluded);
    }
    if !contract.targets.iter().any(|c| c.contains(ip)) {
        return Decision::Deny(DenyReason::NotInScope);
    }
    if let Some(name) = name {
        if !contract.hosts.is_empty() && !contract.hosts.iter().any(|h| h == name) {
            return Decision::Deny(DenyReason::Host);
        }
    }
    if !contract.ports.iter().any(|p| p.contains(request.port)) {
        return Decision::Deny(DenyReason::Port);
    }
    if !contract.windows.iter().any(|w| w.contains(request.time)) {
        return Decision::Deny(DenyReason::OutsideWindow);
    }
    if contract.blackouts.iter().any(|w| w.contains(request.time)) {
        return Decision::Deny(DenyReason::Blackout);
    }
    if request.technique > contract.max_technique {
        return Decision::Deny(DenyReason::Technique);
    }
    Decision::Allow
}

/// The live gate: a contract plus per-address counters for the rate cap.
///
/// The contract is private and has no setter, so nothing a request carries
/// can change the scope (theorem T6); a new scope needs a new `Gate`.
#[derive(Clone, Debug)]
pub struct Gate {
    contract: Contract,
    second: u64,
    counts: BTreeMap<IpAddr, u32>,
    stopped: bool,
}

impl Gate {
    /// Only a valid contract makes a gate.
    pub fn new(contract: Contract) -> Result<Gate, ContractError> {
        contract.validate()?;
        Ok(Gate {
            contract,
            second: 0,
            counts: BTreeMap::new(),
            stopped: false,
        })
    }

    pub fn contract(&self) -> &Contract {
        &self.contract
    }

    /// Kill switch: from now on every request is denied. There is no way
    /// back; resuming needs a new contract and a new gate.
    pub fn stop(&mut self) {
        self.stopped = true;
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped
    }

    /// Decide and count one request. On top of [`decide`], at most
    /// `rate_per_sec` requests per address are allowed in any one second
    /// (theorem T4). A request stamped earlier than one already seen is
    /// counted in the latest second, so a clock going backwards can't reset
    /// the counters.
    pub fn check(&mut self, request: &Request) -> Decision {
        self.check_named(request, None)
    }

    /// [`Gate::check`] for a request made by host name; see [`decide_named`].
    pub fn check_named(&mut self, request: &Request, name: Option<&str>) -> Decision {
        if self.stopped {
            return Decision::Deny(DenyReason::Stopped);
        }
        let decision = decide_named(&self.contract, request, name);
        if decision != Decision::Allow {
            return decision;
        }
        if request.time > self.second {
            self.second = request.time;
            self.counts.clear();
        }
        let count = self.counts.entry(canonical(request.ip)).or_insert(0);
        if *count >= self.contract.rate_per_sec {
            return Decision::Deny(DenyReason::RateLimited);
        }
        *count += 1;
        Decision::Allow
    }
}

/// Result of running a plan in shadow mode: nothing is sent, every request
/// gets the scope decision the gate would make. The rate cap is not applied:
/// a plan has no real timing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShadowReport {
    pub decisions: Vec<Decision>,
    pub allowed: usize,
    /// Count per reason, in `DenyReason` order.
    pub denied: Vec<(DenyReason, usize)>,
}

pub fn shadow(contract: &Contract, plan: &[Request]) -> ShadowReport {
    let named: Vec<(Request, Option<String>)> = plan.iter().map(|r| (*r, None)).collect();
    shadow_named(contract, &named)
}

/// [`shadow`] for a plan whose requests may carry a host name.
pub fn shadow_named(contract: &Contract, plan: &[(Request, Option<String>)]) -> ShadowReport {
    let decisions: Vec<Decision> = plan
        .iter()
        .map(|(r, n)| decide_named(contract, r, n.as_deref()))
        .collect();
    let allowed = decisions.iter().filter(|d| **d == Decision::Allow).count();
    let denied = DenyReason::ALL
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
