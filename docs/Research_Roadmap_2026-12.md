# Research Roadmap — post-1.0.0 priorities (2026-12)

**Status:** Proposal for external validation (Gemini, Claude/Fable, Astra). **No code changes.**
Prepared 2026-12-20 from independent web research reconciled with the incoming review
handover `handoffs/MISTRAL_HANDOVER_1.0.0.md` (local, unpublished). Baseline: `main` @ `12e30a9` = `v1.0.0`.

## 1. Verified baseline

| Item | State | Evidence |
|---|---|---|
| Release | `v1.0.0` on `main` @ `12e30a9`, published on PyPI as `agent-firewall-core 1.0.0` | PyPI JSON: wheel SHA-256 `6eba08fa…f4afde7`, sdist `02edf486…169a0`, both with provenance attestations from `release.yml` (env `pypi`) |
| CI | 18/18 jobs green on the release commit (Python 3.10–3.14 × Ubuntu/macOS/Windows, static checks, evidence integration, wheel/Action test) | Actions run `50412389088` |
| Release workflow | 2/2 jobs green | Actions run `50412439349` |
| Local tests (Win 11, CPython 3.12.10) | 559 passed, 6 failed, 4 platform skips; all 6 failures in evidence integration (local `agent_evidence 0.1.0` import shadowing; `SUPERVISOR_PERSIST_FAILED` at SQLite WAL start — root cause not isolated). Clean hash-pinned rerun: 7/7 | `handoffs/MISTRAL_HANDOVER_1.0.0.md` |
| Coverage | 77 % of statements (proxy 72 %, journal 74 %) — indicative; subprocess effects not isolated | same |

## 2. Confirmed documentation drift (P0)

Verified in the tree on 2026-12-20:

- `README.md:23` states CI-verified across three OSes, while `README.md:224` still says CI "has not yet executed" — a direct contradiction.
- `IMPLEMENTATION_STATUS.md:3,34-43` still presents `1.0.0rc3` as the current target and lists "no Git initialization/commit/push" as not performed.
- `SECURITY.md:14` marks the POSIX lock path UNVERIFIED; POSIX CI jobs are now green, but that specific path needs an explicit re-verification statement, not an assumption.
- `pyproject.toml:25` still classifies the project as `Development Status :: 4 - Beta` although `1.0.0` stable is published — a maintainer decision is required before changing it.

## 3. Prioritized roadmap

### P0 — Truthful release status and real-client compatibility

1. **P0.1 Documentation truthfulness.** Date historical claims, link CI/release runs, separate "ran on platform X" from "guaranteed under power loss".
   *Done when:* a reader can follow version → CI → publish → remaining verification without interpreting rc3 text as current status.
2. **P0.2 Real-client compatibility matrix.** Start with a local stdio client (Mistral Vibe if available) or a version-locked official SDK client as control; then Claude Code, Codex and Cursor separately. Synthetic data, local demo server, separate test configuration. Record client version, OS, first method, protocol revision on both sides, listing, allowed call, denied call, interrupt, close.
   *Done when:* a sanitized transcript replays offline in `tests/test_proxy.py` (visible tool list, exact child call counters, verified journal). A documented incompatibility is a valid result.

### P1 — Protocol evolution, whole-workflow evaluation, external review

3. **P1.1 MCP 2026-07-28 design decision (separate proposal).** The 2026-07-28 specification removes the `initialize` handshake on all transports (including stdio), makes the protocol stateless (per-request `_meta` version/capabilities plus routing headers), adds a mandatory `server/discover` RPC, and deprecates roots/sampling/logging/DCR. The proxy today requires `initialize` first and exactly `2025-11-25` (`docs/PROTOCOL.md`, `inspect_cmd.py:646`). **Keep the 2025-11-25 profile as default** until an explicit design decision. Acceptance cases: legacy client+server pair unchanged; modern discovery shows the same reviewed tools with no new rights; a direct call as first message still verifies lock and policy before dispatch; unknown revision returns the specification's error −32022 with supported revisions and no automatic tool-call retry; read-then-reconnect keeps taint and budget on the same run. HTTP, concurrency and broader response formats remain separate decisions.
4. **P1.2 Whole-workflow evaluation.** Log-To-Leak (arXiv 2610.36108) shows task success coexisting with unwanted post-hoc tool calls induced via tool metadata — measure task outcome and all side effects separately (local counters, synthetic responses; compare allowed read, denied subsequent send, and an allowed control in a clean run). Execution Control (arXiv 2606.29073) defines eight execution-layer invariants (I1–I8: structured authority, canonical resource resolution, principal/delegation binding, handle lifecycle, explicit source-to-target data-flow authorization, request-correlated denial evidence, single-use approval state, scoped capability invocation) — map each to an existing test, a new control, or an explicit limit. Independent proxy processes with separate supervisors share no history; document host responsibilities when one model context spans multiple servers.
5. **P1.3 Adaptive evaluation of the taint model.** arXiv 2606.26479 demonstrates adaptive attacks bypassing eight out-of-band defenses, chiefly via **implicit flows and side channels** (indirect-dependency leaks, exception leaks) that explicit-data-dependence taint misses by design, plus string optimization against monitors. Static benchmarks (AgentDojo) are insufficient. *Proposal:* build an adaptive red-team harness following that paper's protocol, publish attack-success rates against this proxy, and treat implicit-flow exfiltration as a documented residual risk or add controls (see P2.3).
6. **P1.4 External independent security review + release gating.** Still open since the pre-1.0 plan (`docs/PLAN.md`). Separately: `release.yml` runs core tests but excludes evidence integration and has no explicit dependency on full CI for the same SHA — propose requiring green CI for the same SHA before publish, tested offline for missing/running/failing/green runs and foreign SHAs; keep manual release and environment protection.

### P2 — Measurement quality and detection hardening

7. **P2.1 Performance re-baseline.** The stored benchmark (`benchmarks/results/latest_summary.json`) is from rc3, Windows 11, `git_revision: null`; 4 KiB paired p95 delta **17.2152 ms** vs the 5 ms target. Re-run the documented method on a clean tagged copy; keep raw data per SHA and platform; measure journal, supervisor and process I/O separately; keep fsync/FULL/ack ordering. Any durability-profile change (e.g. group commit) is a separate documented trade-off decision.
8. **P2.2 Held-out secret-detection calibration.** README reports 50 synthetic secrets / 50 benign samples; the default `credentials_v1` profile missed **10/50**, `credentials_v1+entropy_v1` missed 0/50 on that corpus. Create a separate, previously unused corpus (synthetic keys, multilingual text, pagination tokens, legitimate opaque IDs) and report false positives/negatives per category and profile. No general coverage claims from the existing corpus.
9. **P2.3 Detection-evasion hardening (research-driven).** 2026 results: cross-call/cross-channel fragmentation reached up to 100 % exfiltration in tests; covert channels via benign tools (secrets in URL/query arguments) reached 79.7 % ASR; steganographic encoding (synonyms, whitespace, Unicode homoglyphs/variation selectors — CamoLeak CVE-2025-59145, StegoAttack arXiv 2603.08104) reached 92 %; exact-value redaction caught only 42 % of planted secrets in agent logs. Candidate controls, each as an opt-in profile with measured FP/FN: recursive encoding-aware decoding before scanning; Unicode variation-selector/homoglyph detection; sliding-window cross-call fragment detection over the journal; taint propagation to *all* outbound arguments (strict mode) against covert channels; argument-content inspection on allowed tools.

### P3 — Positioning and mappings

10. **P3.1 Update threat-model mappings** to OWASP MCP Top 10 2026 (new: MCP09 Shadow MCP Servers, MCP10 Context Over-Sharing) and OWASP Agentic Top 10 2026 (new: ASI07 Insecure Inter-Agent Communication, ASI08 Cascading Failures, ASI10 Rogue Agents; ASI06 Memory/Context Poisoning is relevant to supervisor state).
11. **P3.2 Comparison matrix** vs published reference-monitor designs (CaMeL arXiv 2503.18813, FIDES, Progent, RTBAS, FORGE) — this project's deterministic, zero-dependency, local stance is directly comparable; publish measured numbers only.
12. **P3.3 Supply-chain provenance.** The official MCP registry verifies namespaces (GitHub/DNS TXT) and supports SLSA/Sigstore provenance, but adoption is partial (56/99 popular npm packages attested in a September 2026 audit). Candidate: verify server package provenance/attestations during `inspect` and bind them into the lock.

## 4. Context: 2026 threat landscape (indicative)

- ~30 MCP-related CVEs in the first 60 days of 2026; CVE-2025-6514 (`mcp-remote` RCE, CVSS 9.6), CVE-2026-33032 (nginx-ui MCP unauthenticated RCE, first MCP CVE on CISA KEV), CVE-2025-54136 (MCPoison, Cursor tool poisoning/rug pull). A scan of 2 614 MCP implementations reportedly found 82 % path traversal, 67 % code injection, 34 % command injection; 38–41 % of registered servers without meaningful auth. Treat scan statistics as indicative, not audited.
- Community discussions (r/mcp, r/cybersecurity, r/AI_Agents, Hacker News, 2026) consistently ask for: centralized audit logs, deny-by-default allowlists with owner and expiry, exact version pinning, per-call policy enforcement at a proxy/gateway, and egress control. These are this project's core strengths — the gap is *verified real-client evidence* (P0.2), not features.

## 5. Non-goals (separate decisions)

HTTP transports, multi-server orchestration, concurrent requests, structured content beyond plain text, MCP Apps/UI extensions, `Content-Length` framing.

## 6. Sources

- MCP spec 2026-07-28: https://modelcontextprotocol.io/specification/2026-07-28/changelog · https://blog.modelcontextprotocol.io/posts/2026-07-28/
- arXiv 2606.26479 (adaptive evaluation of out-of-band defenses): https://arxiv.org/abs/2606.26479
- arXiv 2610.36108 (Log-To-Leak): https://arxiv.org/abs/2610.36108
- arXiv 2606.29073 (Execution Control, invariants I1–I8): https://arxiv.org/abs/2606.29073
- arXiv 2503.18813 (CaMeL): https://arxiv.org/abs/2503.18813
- arXiv 2603.08104 (StegoAttack): https://arxiv.org/abs/2603.08104
- OWASP MCP Top 10: https://owasp.org/www-project-mcp-top-10/ · OWASP Agentic Top 10 2026: https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/
- AgentDojo: https://arxiv.org/abs/2406.13352
- MCP registry: https://registry.modelcontextprotocol.io/
- 2026 CVE wave overviews: https://techcommunity.microsoft.com/blog/microsoft-security-blog/the-state-of-mcp-security-in-2026/4531327 · https://labs.cloudsecurityalliance.org/research/csa-research-note-mcp-security-crisis-20260504-csa-styled/
- Community discussions: reddit.com/r/mcp, r/cybersecurity, r/AI_Agents (2026 threads on audit logging, allowlists, pinning); news.ycombinator.com/item?id=47356600
