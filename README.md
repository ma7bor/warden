# WARDEN

**A provably scoped control plane for AI penetration testing.** For authorized security testing only.

AI pentest agents read hostile content all day, and their scope is usually checked by the same code that can be steered or misread. A real example: a popular AI scanner turned "no host X" into "scan X" ([zakirkun/deep-eye#57](https://github.com/zakirkun/deep-eye/issues/57)). WARDEN takes the decision away from the agent. Every action goes through a small gate that enforces a signed engagement contract, and the gate is meant to be **proven correct** in [Rattle](https://github.com/anthropics/rattle), Anthropic's verified Rust-like language.

WARDEN doesn't ship exploits or payloads. It governs tools; it doesn't provide them.

## Status: MVP-1 (reference model)

| Piece | State |
|---|---|
| Contract types, strict canonical text format | done, Rust |
| Scope decision (`decide`) and shadow mode (dry run) | done, Rust |
| Property tests for theorems T2, T5, T7 (20,000 cases each, mutation-checked) | done |
| Port to Rattle + machine-checked proofs | next: needs a machine that can bootstrap Rattle (12 cores, 32 GB, 4–6 h) |
| Live gate, ledger, eBPF enforcement | MVP-2 / MVP-3 |

The Rust code is the executable specification: no dependencies, no `unsafe`, no panicking paths, written in the subset Rattle accepts, so the port is mostly mechanical.

## Try it

```sh
cargo test
cargo run -- check  examples/contract.txt
cargo run -- shadow examples/contract.txt examples/plan.txt
```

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

| # | Property | MVP-1 |
|---|---|---|
| T1 | Every allowed request goes to an allowed address, port and time | tested (exact spec match) |
| T2 | An excluded address is never allowed, even if it's also a target, in any spelling (`::ffff:10.0.0.5`) | tested |
| T3 | Log before act | MVP-2 |
| T4 | Per-target rate cap | MVP-2 |
| T5 | `parse(render(c)) == c`, and only canonical text parses: what humans sign is what's enforced | tested |
| T6 | Nothing on the agent side can widen the scope | MVP-2 |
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

See [CONTRIBUTING.md](CONTRIBUTING.md). Good first areas: Rattle port and proofs, the MVP-2 gate, eBPF enforcement, and the counter-injection benchmark.

## License

Apache-2.0
