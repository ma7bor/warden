//! Scope changes: a changed contract needs both signatures again, and
//! reviewers need to see at a glance whether it lets the agent do more.

use crate::contract::{Contract, PortRange, Window};
use crate::net::Cidr;

/// The ways `new` allows something `old` did not, as short labels; empty
/// means `new` is no wider than `old`. Sound but conservative: an item
/// covered only by the union of several old items is reported as widening.
pub fn widenings(old: &Contract, new: &Contract) -> Vec<&'static str> {
    let mut out = Vec::new();
    if !new
        .targets
        .iter()
        .all(|n| old.targets.iter().any(|o| cidr_within(n, o)))
    {
        out.push("targets");
    }
    // An empty host list allows every name; otherwise every new name must be old.
    if !old.hosts.is_empty()
        && (new.hosts.is_empty() || !new.hosts.iter().all(|h| old.hosts.contains(h)))
    {
        out.push("hosts");
    }
    if !old
        .exclusions
        .iter()
        .all(|o| new.exclusions.iter().any(|n| cidr_within(o, n)))
    {
        out.push("exclusions");
    }
    if !new
        .ports
        .iter()
        .all(|n| old.ports.iter().any(|o| port_within(n, o)))
    {
        out.push("ports");
    }
    if !new
        .windows
        .iter()
        .all(|n| old.windows.iter().any(|o| window_within(n, o)))
    {
        out.push("windows");
    }
    if !old
        .blackouts
        .iter()
        .all(|o| new.blackouts.iter().any(|n| window_within(o, n)))
    {
        out.push("blackouts");
    }
    if new.max_technique > old.max_technique {
        out.push("technique");
    }
    if new.rate_per_sec > old.rate_per_sec {
        out.push("rate");
    }
    out
}

fn cidr_within(inner: &Cidr, outer: &Cidr) -> bool {
    inner.addr().is_ipv4() == outer.addr().is_ipv4()
        && outer.prefix() <= inner.prefix()
        && outer.contains(inner.addr())
}

fn port_within(inner: &PortRange, outer: &PortRange) -> bool {
    outer.first <= inner.first && inner.last <= outer.last
}

fn window_within(inner: &Window, outer: &Window) -> bool {
    outer.start <= inner.start && inner.end <= outer.end
}
