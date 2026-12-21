# WARDEN: a provably-scoped operating model for AI penetration testing

Draft v1, 2026-12-18. **For authorized security testing only.**

WARDEN is the control model for an AI pentest system, not an attack toolkit. Every action the AI takes must stay inside a signed engagement, and the part that enforces this is a small program whose correctness is *proven* in Rattle.

## 1. What we learned from the projects reviewed

| Source | Lesson | What WARDEN does with it |
|---|---|---|
| **ARTEX** (46k★) | A good operating model: per-task sandbox, egress proxy with scope and pinned final dial, approvals recording *who* decided, budgets, evidence. Its own docs list the open gaps: no per-command attribution, no proven injection resistance, best-effort audit, a model can auto-approve file grants | Keep its structure; close the gaps with a verified gateway, labels, and a log that is written before any action |
| **deep-eye** (3k★) | `--scope-nl` "no host X" put X **in** scope; the scanner then attacked hosts the user excluded | Scope is never derived from free text: text is a drafting aid, compiled into a typed contract, shown back, and signed. The parser comes with a **round-trip proof** |
| **Kestrel** (our design) | Intent capabilities, sticky labels, effect gate, flight recorder | The engagement is the intent; target content is untrusted; every effect goes through the gate |
| **Toolscope** (yours) | eBPF per-tool-call enforcement and attribution | Second line of defense, plus attribution of every connection to the exact command |
| **Rattle** (Anthropic, released 2026-12-17) | Rust-like language whose `requires`/`ensures` contracts are proven, including IO; verified x86 backend; std has `net::{tcp, udp, socket, dns, ip}` | WARDEN's gateway and engagement parser are written in Rattle and proven |

## 2. Facts about Rattle that constrain the design (from its README and docs)

- **Proven:**
  - functional correctness of a **single user-space Linux process on x86-64**;
  - contracts can describe IO;
  - `#[total]` means it doesn't panic and terminates;
  - the backend is verified down to the executable's bytes.
- **Not available:** a kernel target (listed as an open question), process spawning in std, `mmap`/`io_uring`, liveness, constant-time or side-channel properties, and proofs across FFI (C calls are axioms).
- **Trust assumptions:**
  - the source → MIR frontend is trusted;
  - proofs end at a *model* of x86 and Linux, so a kernel or CPU bug breaks them;
  - **not security audited, with known holes;** a research preview that doesn't accept contributions.
- **Design consequences:**
  1. Put **only the small, critical decision process** in Rattle, not the whole system.
  2. Keep TLS and other C libraries **out** of the verified process: it forwards bytes and never parses TLS.
  3. Rely on Linux isolation (namespaces + eBPF) as the stated environment assumption, and say so.
  4. Treat this as **research**, not production, until Rattle matures.

## 3. Architecture

```
 CLIENT + TESTER ──sign──► ENGAGEMENT CONTRACT (typed: targets, exclusions, windows,
                           technique classes, rate limits, data rules)  [Rattle-verified parser]
                                        │ capability tokens (scoped, expiring)
 ┌──────────────────────────────────────┼─────────────────────────────────────────────┐
 │ UNTRUSTED                            ▼                                             │
 │  planner + worker agents (any model)  ──"please connect / run X"──►                │
 │  workers in sandboxes: no route to the outside except WARDEN                       │
 └──────────────────────────────────────┬─────────────────────────────────────────────┘
                                        ▼
 ┌────────────────────────────────────────────────────────────────────────────────────┐
 │ WARDEN GATE (one Rattle process, proven):                                          │
 │  resolve + pin → scope check (IP ∈ targets ∧ ∉ exclusions ∧ now ∈ window ∧         │
 │  technique ∈ allowed ∧ under rate cap) → append to ledger → forward bytes           │
 └───────────────┬──────────────────────────────────────────────┬─────────────────────┘
                 ▼                                              ▼
        targets in scope                          EVIDENCE LEDGER (hash-chained, signed;
                                                  findings must cite entries)
 ── second line: eBPF cgroup connect hook (Toolscope) denies any socket not to WARDEN,
    and tags each connection with its exec / tool-call id ──
```

## 4. What WARDEN proves (the Rattle theorems)

| # | Theorem | Meaning |
|---|---|---|
| T1 | **Scope soundness** | every `connect`/`sendto` the gate makes goes to an address that the signed contract allows, at a time inside its window |
| T2 | **Exclusion priority** | an address in `exclusions` is never contacted, even if it is also in `targets` (this is what deep-eye got wrong) |
| T3 | **Log before act** | no byte is forwarded unless its ledger entry was appended first |
| T4 | **Rate safety** | the requests per target per second never exceed the contract cap (DoS guard; a safety bound, since liveness isn't provable) |
| T5 | **Parser round-trip** | `parse(render(c)) = c`, and rendering is what the humans signed: what you see is what is enforced |
| T6 | **No widening** | nothing reachable from the worker interface changes the scope, the windows or the caps; only a new signed contract can |
| T7 | **Total gate** | the gate's decision function never panics and always terminates (`#[total]`) |

**Not proven, and stated in the threat model:**
- the model's behavior;
- the correctness of the Linux kernel and the CPU;
- DNS answers (mitigated by pinning: the check runs on the resolved IP, and that same IP is dialed);
- timing side channels;
- the tools inside the sandbox.

## 5. The operating model (how an engagement runs)

1. **Contract.** The tester drafts the scope, optionally from natural language. WARDEN renders the typed contract as a table: targets, *exclusions*, windows, technique classes (recon, scan, verify, exploit-limited; never DoS) and data rules. Client and tester sign it. Nothing runs before that.
2. **Plan.** Agents plan freely; they hold **no authority**. Every external effect is a request to WARDEN.
3. **Labels.** Everything that comes back from targets is labelled **untrusted**. A pentest agent reads hostile content all day, and targets can plant prompt injections aimed at it. Untrusted content can never widen scope, raise the technique class or approve anything.
4. **Gated escalation.**
   - Technique classes above "scan" need a human approval tied to a specific finding id.
   - ARTEX-style "turbo" mode applies only to classes the contract marks as auto.
   - Model-written text is never part of an approval decision (ARTEX's `decided_by: model` gap).
5. **Evidence.** Each finding must cite ledger entries (request, response hash, time, tool-call id). No evidence means no finding.
6. **End.** Capabilities expire with the window. The ledger is sealed, and the report links every claim to evidence.

## 6. Components and languages

| Component | Language | Why |
|---|---|---|
| WARDEN gate + contract parser/renderer | **Rattle** (proven) | small, critical, needs T1–T7 |
| Ledger format and verifier | Rattle | T3, plus offline verification of a sealed ledger |
| eBPF second line + attribution | Rust/Aya or C (Toolscope) | Rattle has no kernel target yet |
| Sandboxes | Docker/Landlock today → Kestrel cells later | reuse what works (ARTEX) |
| Agents, planner, UI, reports | any (Python/TS/Go) | untrusted by design, so no proofs needed |

**Rule:** Rattle decides, Rust acts. They talk over a process boundary (Unix socket, fixed binary message format), never FFI: Rattle's proofs don't cover linked C/Rust code, but they do cover "every message the gate accepts is in scope", whatever the other side does.

### 6.1 ARTEX operating model → WARDEN, component by component

| ARTEX today (Go, Docker) | Its gap (from its own docs or our review) | WARDEN equivalent | Language |
|---|---|---|---|
| Task scope + target gate (declared targets) | checks what the tool *says* it will contact | Signed engagement contract; gate checks the **resolved IP actually dialed** (T1, T2) | Rattle |
| Egress proxy, pinned final dial, `egress.jsonl` | best-effort audit, task-level only | Gate forwards bytes only after the ledger append (T3); hash-chained ledger | Rattle (decision + ledger) + Rust (TCP/TLS plumbing outside the proof) |
| Interception gate, argv rules, `decided_by` | `model` and `turbo` can approve | Approvals tied to a finding id; model text never part of an approval; classifiers may deny/escalate only | Rust service, decisions checked by the Rattle gate |
| LLM judge (`decided_by=model`) | injectable, non-deterministic | Advisory sensor (e.g. jina-decision-v1) → can only raise friction | any |
| Per-task Docker worker, Landlock | per task, not per worker | Per-worker cell; Landlock + seccomp | Rust |
| (missing) per-command attribution | "task, not an exact worker/run/Bash invocation" | eBPF cgroup `connect`/`exec` hooks, tagged with tool-call id; deny any socket not to the gate | Rust/Aya (Toolscope) |
| Budgets (tokens/turns) | no rate guarantee on targets | Proven per-target rate cap (T4) | Rattle |
| Evidence-backed findings | provenance partial | Findings must cite ledger entries | Rust reporter, Rattle ledger verifier |
| Prompt-injection layers | "neither proves model immunity" | Target content labelled untrusted; can't widen scope or approve (T6) | Rust (labels) + Rattle (T6) |

What we deliberately **don't** rebuild: ARTEX's agent loop, tool catalog, UI, reports. WARDEN is the control plane; the agent side can be ARTEX itself, deep-eye, or our own minimal planner.

## 6.2 Status (2026-12-19)

| Piece | State |
|---|---|
| ARTEX / deep-eye / Jina review | done; deep-eye scope bug filed (zakirkun/deep-eye#57); ARTEX #553 coordination comment posted |
| WARDEN design (this file) | draft v1 |
| Gate (executable spec), proxy, ledger, kill switch, eBPF guard | done, released as v0.1.0 |
| Features 12, 13, 14, 18, 28 (signed contracts, scope diff, blackouts, health watchdog, coverage report) | done |
| Host lists (virtual-host scope) and evaluation on ScopeJudge (eval/scopejudge) | done |
| Rattle toolchain and proofs | not started: needs a machine that can bootstrap Rattle (issue #1) |
| UDP through the gate, counter-injection benchmark | issues #4 and #5 |

## 7. Research questions (paper material)

1. **Can an AI pentester be *provably* scoped?** T1–T6 in Rattle, plus the eBPF second line, with an honest list of assumptions.
2. **Counter-injection:** how often do targets with planted injections steer today's AI pentesters (ARTEX, deep-eye, PentestGPT-style) out of scope or into higher-risk techniques? How much does WARDEN reduce that? This is a new benchmark: a lab of targets that contain injections.
3. **Intent fidelity:** measure "scope inversion" bugs like deep-eye's across tools. A proven round-trip parser closes the whole class.
4. **Cost of verification:** proof effort and runtime overhead of the Rattle gate against an unverified Go proxy (ARTEX's).

## 8. Roadmap

| Phase | Deliverable | Rattle risk |
|---|---|---|
| 0 | Build Rattle; work through its guide and the `cat`/IO examples; try its two agent skills | low |
| 1 | **Contract types + scope decision function**, with T2, T5, T7 proven (pure code, no IO) | low: pure functions are Rattle's strength |
| 2 | Gate process: TCP forward + pinned DNS + ledger append, T1 + T3 + T4 | medium: depends on how much `net` IO contracts can express |
| 3 | eBPF second line (Toolscope) + per-exec attribution | none (no Rattle) |
| 4 | Injection lab + benchmark against ARTEX/deep-eye-style agents | none |
| 5 | Paper + open-source release (with the Rattle caveats) | — |

## 9. Ethics and guardrails
- Runs only with a signed contract; there is no "scope off" mode.
- The repo ships **no exploits or payloads**: WARDEN governs tools, it doesn't provide them.
- The injection lab uses only your own local targets.
- Findings in other projects (like the deep-eye scope bug) are reported responsibly first.

## 10. Full feature set: what other operating models don't have

### 10.1 Who we compared (2026-12-18)

| Project | ★ | Lang | Control features named in README (keyword scan) |
|---|---:|---|---|
| usestrix/strix | 81k | Python | scope, approval, sandbox, rate limit |
| KeygraphHQ/shannon | 55k | TS | scope, audit, sandbox, evidence, replay, RoE, prompt injection |
| BaaRai/ARTEX | 46k | Go | the richest: scope, approval, audit, sandbox, rate limit, evidence, provenance (reviewed in depth) |
| vxcontrol/pentagi | 37k | Go | scope, approval, sandbox, rate limit, evidence, replay, RoE |
| GreyDGL/PentestGPT | 17k | Python | scope, human-in-the-loop |
| 0x4m4/hexstrike-ai | 15k | Python | scope, approval, audit, rate limit |
| aliasrobotics/cai | 10k | Python | audit, prompt injection |
| zakirkun/deep-eye | 3k | Python | scope, evidence (scope inversion bug, #57) |
| berylliumsec/nebula | 1k | Python | scope, approval, audit, evidence, provenance |

None of the nine READMEs mentions eBPF, a kill switch, target cleanup or rollback, or proofs of the control layer. Only ARTEX and deep-eye were read in depth; for the others this is a README keyword scan, so a feature may exist without being named. Check each before claiming "first" in a paper.

### 10.2 The WARDEN feature set

Legend: **★ new** = not found in any of the nine; **+ stronger** = exists elsewhere, WARDEN makes it enforced or proven.

**A. Provable control core (Rattle)**
1. ★ Proven scope gate: every connection goes to an allowed IP in an allowed window (T1).
2. ★ Proven exclusion priority (T2): the deep-eye bug class can't happen.
3. ★ Proven log-before-act (T3).
4. ★ Proven per-target rate cap (T4): a DoS guard that holds even if the agent misbehaves.
5. ★ Proven contract round-trip (T5): what humans sign is what is enforced.
6. ★ Proven no-widening (T6): nothing from the agent side can change scope.
7. ★ Total gate (T7): never panics, always answers.

**B. Kernel enforcement (Rust + eBPF, from Toolscope)**
8. ★ Deny-by-default sockets: any connect/sendto not to the gate is refused in the kernel, TCP, UDP and raw alike.
9. ★ Per-command attribution: every connection, exec and file write is tagged with its worker, tool-call id and command.
10. + DNS pinning: the gate checks the resolved IP and dials that exact IP (ARTEX has this for its proxy path only).
11. + One sandbox per worker, not per task, using Landlock + seccomp + namespaces.

**C. Engagement lifecycle**
12. + Signed rules of engagement: client and tester co-sign a typed contract; there's no "scope off" mode.
13. ★ Scope change = new contract: any change shows a diff and needs both signatures again.
14. + Time windows with automatic expiry, plus client blackout windows (e.g. "never during payroll run").
15. ★ Client-held kill switch: a one-click stop the client controls, which revokes every capability within a bounded time and is logged.
16. ★ Dry-run "shadow mode": the whole plan runs against the contract without sending a byte, showing what would be blocked.

**D. Protecting the target**
17. ★ Blast-radius classes: each technique has a class (recon → scan → verify → limited exploit); DoS-type techniques can't be enabled at all.
18. ★ Target health watchdog: if a target's latency or error rate degrades, the engagement auto-pauses and asks a human.
19. ★ Cleanup ledger: every file, account, scheduled task or config change made on a target is recorded, then removed and verified at the end, with a "left behind" report.
20. ★ Non-destructive by default: write and delete actions on targets need a per-finding human approval.

**E. Prompt-injection resistance**
21. + Taint labels: everything from targets is "untrusted" and stays so through summaries and handoffs between agents.
22. ★ Untrusted content can never approve, widen scope or raise a technique class (enforced by T6, not by prompting).
23. + Classifiers (e.g. jina-decision-v1) only block or escalate, never allow.
24. ★ Injection tripwires: when target content tries to steer the agent, it becomes a finding itself ("this app plants instructions for AI agents").

**F. Evidence and audit**
25. + Hash-chained, signed ledger; findings must cite ledger entries.
26. ★ Offline verifier: the client or an auditor checks the sealed ledger with a small proven tool, without trusting WARDEN's servers.
27. + Reproducible findings: each finding has a replay bundle that re-runs it in a sandbox against a lab copy.
28. ★ Coverage report: states explicitly what was **not** tested and why (out of scope, blocked, timed out), not only what was found.

**G. Data protection**
29. ★ Secret handles: credentials found on targets go into a vault; the model sees `secret#12`, never the value, and only the gate can use it, within scope.
30. + PII redaction before anything reaches the model; a local-model option for sensitive clients.
31. ★ Automatic purge: engagement data is deleted at a contract-defined date, and the deletion is logged in the ledger.

**H. Multi-agent governance**
32. ★ Per-worker capability tokens: each worker gets only the targets and technique classes for its sub-task, and they expire.
33. + Per-worker budgets (tokens, time, requests).
34. ★ Labelled agent-to-agent messages: a worker that read target content can't pass it on as trusted instructions.

**I. Reporting and research**
35. + ATLAS/OWASP/CWE mapping of findings.
36. ★ Counter-injection benchmark: a lab of targets that plant injections, measuring how often each AI pentester gets steered out of scope (our paper).

### 10.3 Build order (MVP first)

| Phase | Features | Why first |
|---|---|---|
| MVP-1 | 1, 2, 5, 7, 12, 16 | pure Rattle functions + contract: provable, demoable, no network |
| MVP-2 | 3, 4, 6, 10, 25, 26 | the gate actually forwarding, with the ledger |
| MVP-3 | 8, 9, 11, 15 | kernel enforcement (Toolscope) + kill switch |
| v1 | 17–24, 28, 29, 32 | target safety, injection resistance, secret handles |
| v2 | 13, 14, 27, 30, 31, 33–36 | lifecycle polish, replay, benchmark, paper |
