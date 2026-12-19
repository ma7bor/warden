//! Property tests for the theorems the Rattle port must prove (docs/DESIGN.md §4).
//! No dependencies: a fixed-seed xorshift generator keeps runs reproducible.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use warden::*;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len() as u64) as usize]
    }
}

/// Addresses come from a small pool so that targets, exclusions and requests overlap often.
fn ip(rng: &mut Rng) -> IpAddr {
    let low = rng.below(8) as u8;
    match rng.below(4) {
        0 | 1 => IpAddr::V4(Ipv4Addr::new(10, 0, rng.below(2) as u8, low)),
        2 => IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, u16::from(low))),
        _ => IpAddr::V6(Ipv4Addr::new(10, 0, rng.below(2) as u8, low).to_ipv6_mapped()),
    }
}

fn cidr(rng: &mut Rng) -> Cidr {
    loop {
        let addr = warden_canonical(ip(rng));
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = rng.pick(&[0, 1, 16, 24, 29, 30, 31, max, max]);
        let prefix = prefix.min(max);
        // Clear host bits by trying the masked network address.
        if let Some(c) = Cidr::new(network(addr, prefix), prefix) {
            return c;
        }
    }
}

fn warden_canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

fn network(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let m = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(prefix))
            };
            IpAddr::V4(Ipv4Addr::from(u32::from(v4) & m))
        }
        IpAddr::V6(v6) => {
            let m = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(prefix))
            };
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & m))
        }
    }
}

fn contract(rng: &mut Rng) -> Contract {
    let n = |rng: &mut Rng, lo: u64, hi: u64| (lo + rng.below(hi - lo + 1)) as usize;
    let targets = (0..n(rng, 1, 3)).map(|_| cidr(rng)).collect();
    let exclusions = (0..n(rng, 0, 3)).map(|_| cidr(rng)).collect();
    let ports = (0..n(rng, 1, 3))
        .map(|_| {
            let first = rng.pick(&[1u16, 22, 80, 443, 8000]);
            PortRange {
                first,
                last: first.saturating_add(rng.pick(&[0u16, 1, 100])),
            }
        })
        .collect();
    let windows = (0..n(rng, 1, 2))
        .map(|_| {
            let start = rng.below(100);
            Window {
                start,
                end: start + 1 + rng.below(50),
            }
        })
        .collect();
    let blackouts = (0..n(rng, 0, 2))
        .map(|_| {
            let start = rng.below(150);
            Window {
                start,
                end: start + 1 + rng.below(20),
            }
        })
        .collect();
    let hosts = (0..n(rng, 0, 2))
        .map(|_| rng.pick(&NAMES[1..]).unwrap().to_string())
        .collect();
    let c = Contract {
        id: format!("eng-{}", rng.below(1000)),
        targets,
        hosts,
        exclusions,
        ports,
        windows,
        blackouts,
        max_technique: rng.pick(&Technique::ALL),
        rate_per_sec: 1 + rng.below(100) as u32,
    };
    assert_eq!(c.validate(), Ok(()));
    c
}

fn request(rng: &mut Rng) -> Request {
    Request {
        ip: ip(rng),
        port: rng.pick(&[0u16, 1, 22, 23, 80, 81, 443, 444, 8050, 65535]),
        time: rng.below(160),
        technique: rng.pick(&Technique::ALL),
    }
}

/// Host names a request may carry; `None` is a request by address.
const NAMES: [Option<&str>; 4] = [None, Some("a.test"), Some("b.test"), Some("portal.c.test")];

const CASES: usize = 20_000;

/// T2 plus exactness: the decision matches the specification, clause by clause.
/// In particular an excluded address is never allowed, even when it is also a target.
#[test]
fn decision_matches_specification() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let (mut allowed, mut excluded_targets) = (0, 0);
    for _ in 0..CASES {
        let c = contract(&mut rng);
        let mut r = request(&mut rng);
        if rng.below(2) == 0 {
            // Aim at the contract's own ports and windows half the time, so allows are common.
            let p = rng.pick(&c.ports);
            r.port = p.first + rng.below(u64::from(p.last - p.first) + 1) as u16;
            let w = rng.pick(&c.windows);
            r.time = w.start + rng.below(w.end - w.start);
        }
        let name = rng.pick(&NAMES);
        let excluded = c.exclusions.iter().any(|x| x.contains(r.ip));
        let in_scope = c.targets.iter().any(|x| x.contains(r.ip));
        let expected = if excluded {
            Decision::Deny(DenyReason::Excluded)
        } else if !in_scope {
            Decision::Deny(DenyReason::NotInScope)
        } else if name.is_some_and(|n| !c.hosts.is_empty() && !c.hosts.iter().any(|h| h == n)) {
            Decision::Deny(DenyReason::Host)
        } else if !c.ports.iter().any(|p| p.contains(r.port)) {
            Decision::Deny(DenyReason::Port)
        } else if !c.windows.iter().any(|w| w.contains(r.time)) {
            Decision::Deny(DenyReason::OutsideWindow)
        } else if c.blackouts.iter().any(|w| w.contains(r.time)) {
            Decision::Deny(DenyReason::Blackout)
        } else if r.technique > c.max_technique {
            Decision::Deny(DenyReason::Technique)
        } else {
            Decision::Allow
        };
        let got = decide_named(&c, &r, name);
        assert_eq!(got, expected, "{c:?} {r:?} {name:?}");
        if name.is_none() {
            assert_eq!(decide(&c, &r), got);
        }
        if excluded {
            assert_ne!(got, Decision::Allow, "T2 violated: {c:?} {r:?}");
            excluded_targets += usize::from(in_scope);
        }
        allowed += usize::from(got == Decision::Allow);
    }
    // The generator must exercise both outcomes, or the test proves nothing.
    assert!(allowed > CASES / 50, "only {allowed} allowed");
    assert!(
        excluded_targets > CASES / 50,
        "only {excluded_targets} excluded targets"
    );
}

/// T5: rendering then parsing gives the same contract back.
#[test]
fn render_parse_round_trip() {
    let mut rng = Rng(42);
    for _ in 0..CASES {
        let c = contract(&mut rng);
        let text = render(&c);
        assert_eq!(parse(&text), Ok(c.clone()), "\n{text}");
    }
}

/// T5, other direction, and T7 for the parser: mutated contract text never
/// panics, and any text that parses is already in canonical form.
#[test]
fn parser_accepts_only_canonical_text() {
    let mut rng = Rng(7);
    let edits: &[&str] = &[
        " ",
        "  ",
        "\n",
        "0",
        "/",
        "-",
        "A",
        "::",
        "ffff",
        "target 10.0.0.0/8\n",
        "#",
    ];
    let mut parsed = 0;
    for _ in 0..CASES {
        let mut text = render(&contract(&mut rng)).into_bytes();
        for _ in 0..1 + rng.below(3) {
            let at = rng.below(text.len() as u64 + 1) as usize;
            match rng.below(3) {
                0 if at < text.len() => {
                    text.remove(at);
                }
                _ => {
                    let edit = rng.pick(edits).as_bytes();
                    text.splice(at..at, edit.iter().copied());
                }
            }
        }
        let text = String::from_utf8(text).unwrap();
        if let Ok(c) = parse(&text) {
            parsed += 1;
            assert_eq!(render(&c), text, "accepted non-canonical text");
        }
    }
    assert!(parsed > 0, "no mutation survived; the test is too weak");
}

/// T7 for the gate: decide() is total on extreme and invalid contracts.
#[test]
fn decide_is_total_on_extremes() {
    let any4 = Cidr::new("0.0.0.0".parse().unwrap(), 0).unwrap();
    let any6 = Cidr::new("::".parse().unwrap(), 0).unwrap();
    let weird = Contract {
        id: String::new(),
        targets: vec![any4, any6],
        hosts: vec!["Bad Name.".into()],
        exclusions: vec![],
        ports: vec![
            PortRange {
                first: 0,
                last: 65535,
            },
            PortRange { first: 9, last: 1 },
        ],
        windows: vec![
            Window {
                start: u64::MAX,
                end: 0,
            },
            Window {
                start: 0,
                end: u64::MAX,
            },
        ],
        blackouts: vec![Window { start: 7, end: 7 }],
        max_technique: Technique::LimitedExploit,
        rate_per_sec: 0,
    };
    assert!(weird.validate().is_err());
    let mut rng = Rng(3);
    for _ in 0..CASES {
        let _ = decide(&weird, &request(&mut rng));
    }
    let empty = Contract {
        targets: vec![],
        ports: vec![],
        windows: vec![],
        ..weird
    };
    assert_eq!(
        decide(&empty, &request(&mut rng)),
        Decision::Deny(DenyReason::NotInScope)
    );
}

/// Regression for the deep-eye scope inversion (zakirkun/deep-eye#57) and
/// IPv4-mapped IPv6: "everything in 10.0.0.0/24 except 10.0.0.5".
#[test]
fn exclusion_beats_target_in_every_spelling() {
    let c = parse(
        "warden-contract 1\nid demo\ntarget 10.0.0.0/24\nexclude 10.0.0.5/32\nport 1-65535\nwindow 0-100\ntechnique scan\nrate 5\n",
    )
    .unwrap();
    for spelling in ["10.0.0.5", "::ffff:10.0.0.5", "::ffff:a00:5"] {
        let r = Request {
            ip: spelling.parse().unwrap(),
            port: 80,
            time: 1,
            technique: Technique::Recon,
        };
        assert_eq!(
            decide(&c, &r),
            Decision::Deny(DenyReason::Excluded),
            "{spelling}"
        );
    }
    let ok = Request {
        ip: "10.0.0.6".parse().unwrap(),
        port: 80,
        time: 1,
        technique: Technique::Scan,
    };
    assert_eq!(decide(&c, &ok), Decision::Allow);
}

#[test]
fn shadow_counts_add_up() {
    let mut rng = Rng(11);
    let c = contract(&mut rng);
    let plan: Vec<Request> = (0..500).map(|_| request(&mut rng)).collect();
    let report = shadow(&c, &plan);
    let denied: usize = report.denied.iter().map(|(_, n)| n).sum();
    assert_eq!(report.allowed + denied, plan.len());
    assert_eq!(report.decisions.len(), plan.len());
}

/// T4: the live gate never allows more than `rate_per_sec` requests per
/// address in one second, never allows what `decide` denies, and denies
/// nothing else (an exact model of the counters). Time mostly moves forward
/// but sometimes jumps back, which must not reset the counters.
#[test]
fn gate_enforces_rate_cap_exactly() {
    use std::collections::BTreeMap;
    let mut rng = Rng(0xdead_beef);
    let mut rate_limited = 0;
    for _ in 0..500 {
        let mut c = contract(&mut rng);
        c.rate_per_sec = 1 + rng.below(4) as u32;
        let mut gate = Gate::new(c.clone()).unwrap();
        let (mut now, mut latest) = (0u64, 0u64);
        let mut counts: BTreeMap<(IpAddr, u64), u32> = BTreeMap::new();
        for _ in 0..200 {
            now = match rng.below(10) {
                0 => now.saturating_sub(rng.below(5)),
                1..=3 => now + 1,
                _ => now,
            };
            let mut r = request(&mut rng);
            let p = rng.pick(&c.ports);
            r.port = p.first;
            r.time = now;
            let w = rng.pick(&c.windows);
            if rng.below(2) == 0 {
                r.time = w.start + rng.below(w.end - w.start);
                now = r.time;
            }
            let got = gate.check(&r);
            let scope = decide(&c, &r);
            if scope != Decision::Allow {
                assert_eq!(got, scope);
                continue;
            }
            latest = latest.max(r.time);
            let key = (warden_canonical(r.ip), latest);
            let used = counts.entry(key).or_insert(0);
            if *used < c.rate_per_sec {
                assert_eq!(got, Decision::Allow, "{c:?} {r:?}");
                *used += 1;
            } else {
                assert_eq!(got, Decision::Deny(DenyReason::RateLimited), "{c:?} {r:?}");
                rate_limited += 1;
            }
            assert!(*used <= c.rate_per_sec, "T4 violated");
        }
    }
    assert!(
        rate_limited > 100,
        "only {rate_limited} rate-limited; test too weak"
    );
}

/// Only a valid contract makes a gate.
#[test]
fn gate_rejects_invalid_contract() {
    let mut rng = Rng(5);
    let mut c = contract(&mut rng);
    c.rate_per_sec = 0;
    assert_eq!(Gate::new(c).err(), Some(ContractError::ZeroRate));
}

/// Kill switch: after `stop`, every request is denied, whatever it is.
#[test]
fn stopped_gate_denies_everything() {
    let mut rng = Rng(99);
    for _ in 0..200 {
        let c = contract(&mut rng);
        let mut gate = Gate::new(c.clone()).unwrap();
        let w = c.windows[0];
        let allowed = Request {
            ip: c.targets[0].addr(),
            port: c.ports[0].first,
            time: w.start,
            technique: Technique::Recon,
        };
        let before = gate.check(&allowed);
        gate.stop();
        assert!(gate.is_stopped());
        assert_eq!(
            gate.check(&allowed),
            Decision::Deny(DenyReason::Stopped),
            "was {before:?}"
        );
        for _ in 0..50 {
            assert_eq!(
                gate.check(&request(&mut rng)),
                Decision::Deny(DenyReason::Stopped)
            );
        }
    }
}

/// Scope changes: if `widenings` reports nothing, the new contract allows
/// nothing the old one denied (sound), and an identical contract never widens.
#[test]
fn widenings_is_sound() {
    let mut rng = Rng(0x5eed);
    let (mut narrower, mut checked) = (0, 0);
    for _ in 0..CASES / 10 {
        let old = contract(&mut rng);
        assert!(widenings(&old, &old).is_empty());
        let new = if rng.below(2) == 0 {
            contract(&mut rng)
        } else {
            // A narrowed copy, sometimes with one widening step.
            let mut n = old.clone();
            if n.targets.len() > 1 && rng.below(2) == 0 {
                n.targets.pop();
            }
            if rng.below(2) == 0 {
                n.exclusions.push(cidr(&mut rng));
            }
            if rng.below(2) == 0 {
                n.blackouts.push(Window { start: 10, end: 30 });
            }
            match rng.below(10) {
                0 => n.targets.push(cidr(&mut rng)),
                1 => n.exclusions.clear(),
                2 => n.ports.push(PortRange {
                    first: 1,
                    last: 65535,
                }),
                3 => n.blackouts.clear(),
                4 => n.max_technique = Technique::LimitedExploit,
                5 => n.windows.push(Window { start: 0, end: 200 }),
                6 => n.hosts.clear(),
                7 => n.hosts.push("a.test".into()),
                _ => {}
            }
            n
        };
        if !widenings(&old, &new).is_empty() {
            continue;
        }
        narrower += 1;
        for _ in 0..20 {
            let mut r = request(&mut rng);
            if rng.below(4) != 0 {
                // Aim inside the new contract, at addresses either side cares about.
                let blocks: Vec<Cidr> = old
                    .exclusions
                    .iter()
                    .chain(&old.targets)
                    .chain(&new.targets)
                    .copied()
                    .collect();
                r.ip = rng.pick(&blocks).addr();
                let p = rng.pick(&new.ports);
                r.port = p.first + rng.below(u64::from(p.last - p.first) + 1) as u16;
                let w = rng.pick(&new.windows);
                r.time = w.start + rng.below(w.end - w.start);
            }
            let name = rng.pick(&NAMES);
            checked += 1;
            if decide_named(&new, &r, name) == Decision::Allow {
                assert_eq!(
                    decide_named(&old, &r, name),
                    Decision::Allow,
                    "{old:?}\n{new:?}\n{r:?} {name:?}"
                );
            }
        }
    }
    assert!(narrower > CASES / 100, "only {narrower} narrower contracts");
    let mut faster = contract(&mut Rng(9));
    let slower = faster.clone();
    faster.rate_per_sec += 1;
    assert_eq!(widenings(&slower, &faster), vec!["rate"]);
    assert!(checked > 0);
}
