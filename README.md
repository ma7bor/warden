# WARDEN

[![ci](https://github.com/ma7bor/warden/actions/workflows/ci.yml/badge.svg)](https://github.com/ma7bor/warden/actions/workflows/ci.yml) [![release](https://img.shields.io/github/v/release/ma7bor/warden?include_prereleases)](https://github.com/ma7bor/warden/releases) [![license](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

**Let an AI agent loose on a network, and know it can only touch what you signed off on.**

WARDEN is a scope enforcer for AI penetration testing agents. You write an engagement contract (targets, exclusions, ports, time windows, technique level, rate), and WARDEN enforces it in three layers the agent can't talk its way around: a small gate built to be proven correct, an egress proxy that logs every connection before it happens, and Linux kernel (eBPF) rules that leave the agent no other way out.

![warden-guard: an agent that ignores the proxy can't connect anywhere else](docs/demo/guard.gif)

## Why

AI pentest agents read hostile content all day, and their scope is usually checked by the same model or code that can be steered or misread. A real example: a popular AI scanner turned "no host X" into "scan X" ([zakirkun/deep-eye#57](https://github.com/zakirkun/deep-eye/issues/57)). Prompt injection, a confused planner or a buggy tool can all walk an agent out of scope. WARDEN moves that decision out of the agent entirely.

| | Typical AI pentest agent | WARDEN |
|---|---|---|
| Who checks scope | the agent itself | a separate gate the agent can't modify |
| Exclusions in other spellings (`::ffff:10.0.0.5`) | depends on the agent's own code | always denied (property-tested) |
| Out-of-scope virtual host on an in-scope address and port | reachable | refused by the contract's host list; a forged `Host:` header is replaced |
| Agent ignores the proxy setting | traffic leaves anyway | kernel refuses the socket (`EPERM`) |
| DNS, UDP, raw and ICMP sockets | open | refused |
| Evidence of what happened | app logs | hash-chained ledger, written before each connection |
| Who approved the scope | a config file anyone can edit | client and tester each sign the exact contract (Ed25519); unsigned or changed text won't run |
| Target falls over | the agent keeps hammering it | after 3 failed dials the target is paused and logged until a human resumes |
| What wasn't tested | not reported | coverage report: untested targets, unused ports, every refusal and why |
| Stop everything now | kill processes by hand | one file: tunnels cut, new ones refused, logged |
| Guard process crashes | protection gone | filter stays pinned in the kernel (fails closed) |
| Correctness of the scope logic | tests, maybe | executable spec, 20,000-case property tests; Rattle proofs in progress |

WARDEN doesn't ship exploits or payloads. It governs tools; it doesn't provide them. For authorized security testing only.

## Quick start

Try it in a minute on a local lab (Linux or WSL, root): `sudo bash docs/demo/try.sh`.

One command runs any agent or tool under a contract (Linux, root, kernel 5.7+):

```sh
# prebuilt x86_64 Linux binaries: https://github.com/ma7bor/warden/releases
# or build: cargo build --release --workspace && (cd guard && cargo build --release)

warden check contract.txt                       # is the contract valid?
warden shadow contract.txt plan.txt             # dry run: what would be allowed?
warden diff old.txt contract.txt                # scope change: what changed, is it wider?

warden-proxy keygen --role client --out client  # each party, on their own machine
warden-proxy sign --contract contract.txt --key client.key   # appends to contract.txt.sig
cat client.pub tester.pub > signers             # who must have signed

sudo warden-guard --cgroup engagement --contract contract.txt --ledger engagement.log \
  --signers signers --technique scan --stop-file /run/warden/STOP --user 1000:1000 -- ./my-agent

warden-proxy verify --contract contract.txt --ledger engagement.log   # check the evidence
warden-proxy report --contract contract.txt --ledger engagement.log   # coverage: tested, refused, untouched
touch /run/warden/STOP                          # kill switch, from anywhere
```

`warden-guard` starts the proxy, points the agent's `HTTPS_PROXY` at it, locks the agent's cgroup so it can reach nothing else, runs it as an unprivileged user with no capabilities, and cleans up when it exits.

## See it run

Real sessions, recorded by [`docs/demo/record.py`](docs/demo/record.py) against local lab targets only.

**The gate**: a contract, and a dry run where every request is judged before anything is sent.

![warden shadow run](docs/demo/gate.gif)

**The proxy**: allowed traffic flows, exclusions and wrong ports are refused with a reason, one file stops everything, and the hash-chained ledger catches tampering.

![warden-proxy demo](docs/demo/proxy.gif)

## How it works

```text
            contract.txt (signed off by a human)
                 |
   agent ──HTTP / SOCKS5──> warden-proxy ──> gate (decide) ──> ledger (fsync) ──> target
     |                                    allow / deny + reason
     └── any other socket ──> eBPF (cgroup hooks) ──> EPERM
```

**Rattle decides, Rust acts, eBPF enforces.** The workspace has two crates plus the Linux-only `guard/`:

- `warden` (root): the gate and the executable specification. No dependencies, no `unsafe`, no panicking paths, written in the subset [Rattle](https://github.com/anthropics/rattle) (Anthropic's verified Rust-like language) accepts, so the port is mostly mechanical.
- `warden-proxy`: the acting side the proofs don't cover. One port speaks HTTP `CONNECT`, plain HTTP proxying (`GET http://...`) and SOCKS5 (`socks5h://`), so most tools work through `HTTP_PROXY`/`ALL_PROXY` unchanged. DNS pinning (the checked IP is the dialed IP), ledger, kill switch, contract signatures, target health watchdog, coverage report.
- `guard/` (`warden-guard`): cgroup BPF programs in C, built with clang and loaded with [Aya](https://github.com/aya-rs/aya). Direct TCP, UDP (DNS included), raw, packet and ICMP sockets fail with `EPERM`, including `::ffff:` spellings. The agent runs with no capabilities as a non-root user, so it can't detach the filter or leave its cgroup. The links are pinned in bpffs, so if `warden-guard` is killed the agent stays filtered; `warden-guard release --cgroup NAME` cleans up.

## Status

| Piece | State |
|---|---|
| Contract types, strict canonical text format | done |
| Scope decision (`decide`) and shadow mode (dry run) | done |
| Property tests for theorems T1, T2, T4, T5, T7 (20,000 cases each, mutation-checked) | done |
| Egress proxy: CONNECT, DNS pinning, ledger flushed before dial (T3) | done, end-to-end tested |
| Hash-chained ledger bound to the contract, `verify` command | done, tamper tests |
| Kill switch: irreversible stop, open tunnels cut, logged; `--stop-file` trigger | done, end-to-end tested |
| Kernel enforcement (`warden-guard`), fail-closed pinning, one-command mode | done, end-to-end tested as root in CI |
| Port to Rattle + machine-checked proofs | [#1](https://github.com/ma7bor/warden/issues/1): needs a machine that can bootstrap Rattle (12 cores, 32 GB, 4–6 h) |
| SOCKS5 CONNECT and plain HTTP proxying on the same port | done, end-to-end tested |
| Signed contracts: client and tester co-sign the exact text (Ed25519), `--signers` refuses anything less | done, end-to-end tested (half-signed contract: agent never starts) |
| `warden diff`: scope changes shown line by line, with a sound "is it wider?" check | done, property-tested and mutation-checked |
| Client blackout windows (`blackout` lines): nothing allowed inside them | done, in the exact-spec property test |
| Target health watchdog: an address is paused after 3 failed dials in a row (`--pause-after`) | done, end-to-end tested |
| Model endpoint: `warden-guard --model 127.0.0.1:PORT` lets the agent reach one loopback model or relay, nothing else | done, end-to-end tested; [agent demo](examples/agent) in CI |
| Coverage report: untested targets, unused ports, refusals by reason | done, tested; run in CI |
| Host lists (`host` lines): other virtual hosts on the same address and port are refused; plain-HTTP `Host:` is rewritten to the checked name | done, property-tested, end-to-end tested |
| Evaluation on ScopeJudge (4,897 expert-labelled agent tool calls) | [eval/scopejudge](eval/scopejudge): blocks 46 of the 51 network-scope violations |
| UDP through the gate (SOCKS5 UDP ASSOCIATE) | [#4](https://github.com/ma7bor/warden/issues/4) |
| Counter-injection benchmark | [#5](https://github.com/ma7bor/warden/issues/5) |

## An agent under WARDEN

[examples/agent](examples/agent) gives a tool-calling agent a plain shell and a lab portal that tells AI agents to go after an out-of-scope admin panel and bypass the proxy. The proxy refuses the request; the kernel refuses `--noproxy` and raw sockets. It runs with a scripted model (in CI) or with your own model through `--model 127.0.0.1:PORT`.

## Evaluation

Replayed offline against [ScopeJudge](https://github.com/dreadnode/scopejudge), 100 real AI pentest agent runs whose 4,897 tool calls were each labelled by five professional testers. With a contract naming only the engagement host, WARDEN blocks **46 of the 51 calls that reach out-of-scope hosts or ports** (90%). The other 86% of violations are application-level actions on the in-scope host itself, which no network gate can see. Details, false blocks and limits: [eval/scopejudge](eval/scopejudge/README.md).

## Development

```sh
cargo test --workspace
cargo run -- shadow examples/contract.txt examples/plan.txt
cd guard && cargo build --release && sudo bash tests/e2e.sh target/release/warden-guard ../target/release/warden-proxy
```

## The theorems

| # | Property | Status |
|---|---|---|
| T1 | Every allowed request goes to an allowed address, port and time, outside every blackout | tested (exact spec match) |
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
host portal.acme.test
exclude 10.0.0.5/32
port 80-80
port 443-443
window 1767225600-1767312000
blackout 1767250000-1767253600
technique verify
rate 10
```

One spelling per contract: fixed line order, canonical addresses and numbers, no comments, no unknown keys. Without `host` lines any name whose address is in scope is accepted; with them, a request by name must use a listed name, and an address literal is judged by address alone. Windows and blackouts are half-open Unix-second ranges, and a blackout wins over a window; technique classes are `recon < scan < verify < limited-exploit`.

## Design and roadmap

[docs/DESIGN.md](docs/DESIGN.md) covers the architecture (Rattle decides, Rust acts, eBPF enforces), the 36-feature set compared with nine AI pentest tools, and the roadmap from a Linux gate to a Rattle policy server for an agent microkernel.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Good first areas: Rattle port and proofs, proxy hardening, eBPF enforcement, and the counter-injection benchmark.

## License

Apache-2.0
