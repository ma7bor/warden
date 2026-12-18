# Contributing to WARDEN

Thanks for helping. WARDEN is a security control plane, so the bar is correctness first.

## Ground rules

- **No offensive payloads.** No exploits, shellcode, or target lists. WARDEN decides whether an action is allowed; it never performs attacks.
- **The gate stays small and dependency-free.** Code under `src/` must stay portable to Rattle: no external crates, no `unsafe`, no `unwrap`/indexing/arithmetic that can panic, no I/O in the decision path.
- **Every property has a test.** A change to `decide`, the contract or the text format comes with a property test, and the test must fail on a deliberately broken gate (mutation check). Say in the PR how you checked that.
- **Format changes are versioned.** Changing the contract text means a new header version (`warden-contract 2`); old contracts keep their meaning.

## Before opening a PR

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Where help is most useful

| Area | Skills | Notes |
|---|---|---|
| Rattle port + proofs of T2, T5, T7 | Rattle/AnTT, Lean or Coq experience | needs a machine that can bootstrap Rattle |
| Proxy hardening: SOCKS5 and UDP, per-tool-call identity, ledger signing | Rust, networking | builds on `warden-proxy` |
| eBPF: pin links in bpffs, per-command attribution | Rust/Aya, C BPF | builds on `guard/`; run `guard/tests/e2e.sh` as root |
| Counter-injection lab | web security, LLM agents | local targets only |
| Adapters for existing agents (ARTEX, Strix, PentAGI...) | Go/Python/TS | route their egress through the gate |

## Reporting security issues

Please don't open a public issue for a way to bypass the gate. Use GitHub's private vulnerability reporting on this repository.
