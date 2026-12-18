# WARDEN

[![ci](https://github.com/ma7bor/warden/actions/workflows/ci.yml/badge.svg)](https://github.com/ma7bor/warden/actions/workflows/ci.yml) [![license](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

**A provably scoped control plane for AI penetration testing.** For authorized security testing only.

AI pentest agents read hostile content all day, and their scope is usually checked by the same code that can be steered or misread. A real example: a popular AI scanner turned "no host X" into "scan X" ([zakirkun/deep-eye#57](https://github.com/zakirkun/deep-eye/issues/57)). WARDEN takes the decision away from the agent. Every action goes through a small gate that enforces a signed engagement contract, and the gate is meant to be **proven correct** in [Rattle](https://github.com/anthropics/rattle), Anthropic's verified Rust-like language.

WARDEN doesn't ship exploits or payloads. It governs tools; it doesn't provide them.


## See it run

Real sessions, recorded by [`docs/demo/record.py`](docs/demo/record.py) against local lab targets only.

**The gate**: a contract, and a dry run where every request is judged before anything is sent.

![warden shadow run](docs/demo/gate.gif)

**The proxy**: allowed traffic flows, exclusions and wrong ports are refused with a reason, one file stops everything, and the hash-chained ledger catches tampering.

![warden-proxy demo](docs/demo/proxy.gif)

**The kernel guard**: an agent that ignores the proxy can't connect, can't even resolve names, and still works through the proxy.

![warden-guard demo](docs/demo/guard.gif)

## Status: MVP-1 done, MVP-2 core done

| Piece | State |
|---|---|
| Contract types, strict canonical text format | done, Rust |
| Scope decision (`decide`) and shadow mode (dry run) | done, Rust |
| Property tests for theorems T2, T5, T7 (20,000 cases each, mutation-checked) | done |
| Live gate with per-address rate cap (`Gate`) | done, property-tested (T4, T6) |
| Egress proxy (`warden-proxy`): CONNECT, DNS pinning, ledger flushed before dial | done, end-to-end tested (T3) |
| Hash-chained ledger bound to the contract, `verify` command | done, tamper tests |
| Port to Rattle + machine-checked proofs | needs a machine that can bootstrap Rattle (12 cores, 32 GB, 4–6 h) |
| Kill switch: irreversible stop, open tunnels cut, logged; `--stop-file` trigger | done, end-to-end tested |
| Kernel enforcement (`warden-guard`): cgroup eBPF lets the agent reach only the proxy; agent runs unprivileged | done, end-to-end tested as root on Linux |

The workspace has two crates, plus the Linux-only `guard/`. `warden` (root) is the gate and the executable specification. It has no dependencies, no `unsafe`, no panicking paths, written in the subset Rattle accepts, so the port is mostly mechanical. `warden-proxy` is the acting side that the proofs don't cover: networking, threads, SHA-256. `guard/` holds `warden-guard`, the kernel side: cgroup BPF programs (C, built with clang) loaded with [Aya](https://github.com/aya-rs/aya).

## Try it

```sh
cargo test --workspace
cargo run -- check  examples/contract.txt
cargo run -- shadow examples/contract.txt examples/plan.txt

# live proxy: point an agent's HTTPS_PROXY at it
cargo run -p warden-proxy -- serve  --contract examples/contract.txt --ledger engagement.log --technique scan --stop-file /run/warden/STOP
cargo run -p warden-proxy -- verify --contract examples/contract.txt --ledger engagement.log

# kernel enforcement (Linux, root): the agent can reach nothing but the proxy
cd guard && cargo build --release
sudo target/release/warden-guard --cgroup agent --proxy 127.0.0.1:8080 --user 1000:1000 -- ./my-agent
sudo bash tests/e2e.sh target/release/warden-guard ../target/release/warden-proxy
```

Under `warden-guard`, the agent's direct TCP, UDP (DNS included), raw, packet and ICMP sockets fail with `EPERM`, including `::ffff:` spellings; it runs with no capabilities as a non-root user, so it can't detach the filter or leave its cgroup. The filter fails closed: its links are pinned in bpffs, so even if `warden-guard` is killed with SIGKILL the agent stays filtered. Clean up with `warden-guard release --cgroup NAME`.

```text
ALLOW                  10.0.0.7 443 1767230000 scan
DENY excluded          10.0.0.5 443 1767230000 recon
DENY excluded          ::ffff:10.0.0.5 80 1767230000 recon
DENY not-in-scope      192.168.1.10 80 1767230000 recon
DENY port              10.0.0.7 22 1767230000 scan
DENY outside-window    10.0.0.7 80 1767400000 scan
DENY technique         10.0.0.7 80 1767230000 limited-exploit
ALLOW                  2001:db8::42 443 1767230000 verify
-- 2 allowed, 6 denied excluded=2 not-in-scope=1 port=1 outside-window=1 technique=1
```

## The theorems

| # | Property | Status |
|---|---|---|
| T1 | Every allowed request goes to an allowed address, port and time | tested (exact spec match) |
| T2 | An excluded address is never allowed, even if it's also a target, in any spelling (`::ffff:10.0.0.5`) | tested |
| T3 | Log before act: no flushed ledger entry, no connection | tested end to end |
| T4 | At most `rate` requests per address per second; a clock going back doesn't reset it | tested (exact model) |
| T5 | `parse(render(c)) == c`, and only canonical text parses: what humans sign is what's enforced | tested |
| T6 | Nothing on the agent side can widen the scope | by construction: the gate's contract is private with no setter |
| T7 | The gate never panics and always answers | tested |

Denial of service can't be enabled: there's no technique class for it.

## Contract format

```text
warden-contract 1
id demo-lab
target 10.0.0.0/24
target 2001:db8::/64
exclude 10.0.0.5/32
port 80-80
port 443-443
window 1767225600-1767312000
technique verify
rate 10
```

One spelling per contract: fixed line order, canonical addresses and numbers, no comments, no unknown keys. Windows are half-open Unix-second ranges; technique classes are `recon < scan < verify < limited-exploit`.

## Design and roadmap

[docs/DESIGN.md](docs/DESIGN.md) covers the architecture (Rattle decides, Rust acts, eBPF enforces), the 36-feature set compared with nine AI pentest tools, and the roadmap from a Linux gate to a Rattle policy server for an agent microkernel.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Good first areas: Rattle port and proofs, proxy hardening, eBPF enforcement, and the counter-injection benchmark.

## License

Apache-2.0
