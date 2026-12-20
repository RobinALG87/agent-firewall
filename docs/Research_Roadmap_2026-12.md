# Research Roadmap — post-1.0.0 priorities (2026-12)

**Status:** reviewed proposal. First drafted on 2026-12-20 from web research and a local review handover. On the same day every source claim was checked against its primary source (spec page, arXiv abstract and HTML, OWASP page, CVE.org record, CISA KEV feed) and corrected, and the items marked *done* below were implemented. The [review record](#7-review-record) lists what changed and why. Baseline: `main` @ `12e30a9` = `v1.0.0`.

## 1. Verified baseline

| Item | State | Evidence |
|---|---|---|
| Release | `v1.0.0` on `main` @ `12e30a9`, published on PyPI as `agent-firewall-core 1.0.0` | PyPI JSON: wheel sha256 `6eba08fa…4afde7`, sdist `02edf486…0169a0`, both with provenance attestations from `release.yml` (environment `pypi`) |
| CI | 18/18 jobs green on the release commit (Python 3.10–3.14 × Ubuntu/macOS/Windows, static checks, evidence integration, clean wheel and offline Action) | Actions run `50412389088`: 562 passed on every Linux/macOS job, 558 passed + 4 Windows-only skips on every Windows job |
| Release workflow | 2/2 jobs green | Actions run `50412439349` |
| Local tests (Windows 11, CPython 3.12.10, from the handover) | 559 passed, 6 failed, 4 platform skips; all 6 failures in evidence integration on a host with a shadowing local `agent_evidence 0.1.0`; the hash-pinned clean rerun passed 7/7. Root cause of the local `SUPERVISOR_PERSIST_FAILED` not isolated | Local handover (unpublished) |
| Coverage | 77 % of statements (proxy 72 %, journal 74 %), indicative; subprocess effects not isolated | Local handover |

## 2. Documentation drift found on 2026-12-20 (P0.1) — *done*

- `README.md` claimed CI-verified status near the top and "CI has not yet executed" in the platform section, and still said "No package has been published to PyPI by this project".
- `IMPLEMENTATION_STATUS.md` presented `1.0.0rc3` as the current target ("no Git initialization/commit/push" performed) and described the SQLite supervisor as "preserving 100% power-loss ACID durability", which was never tested.
- `SECURITY.md`, `docs/THREATS.md`, `docs/EVIDENCE.md`, `docs/PROTOCOL.md` and `src/agent_firewall/README.md` marked the POSIX lock and file-mode paths UNVERIFIED although they run in CI: every Linux/macOS job ran their tests (no POSIX skips), including the lock-contention test.
- `pyproject.toml` said `Development Status :: 4 - Beta`. The maintainer changed it to `5 - Production/Stable` in PR #9; it takes effect with the next release (`1.0.0` on PyPI still says `4 - Beta`).

## 3. Prioritized roadmap

### P0 — Truthful release status and real-client compatibility

1. **P0.1 Documentation truthfulness.** *Done.* Dated current and historical sections, CI and release run links, and "ran on platform X" kept apart from "durable under power loss" (not tested). *Done when:* a reader can follow version → CI → publish → remaining verification without reading rc3 text as current status (`IMPLEMENTATION_STATUS.md`).
2. **P0.2 Real-client compatibility matrix.** *First row done; proprietary clients open.* The official MCP Python SDK (`mcp` 1.28.1) was captured through a byte-for-byte stdio recorder, and its transcript is replayed offline in `tests/test_proxy.py` (identical client-visible frames, exact child call counters, verified journal) on every CI platform (`docs/CLIENT_COMPATIBILITY.md`). Next: Claude Code, Codex CLI and Cursor, each in a separate test configuration with synthetic data, recording client version, OS, first method, protocol revision on both sides, listing, allowed and denied call, interrupt and close. A documented incompatibility is a valid result. Found during the SDK capture: the proxy answers an unsupported `protocolVersion` with `-32602`, where the 2025-11-25 lifecycle says a server MUST reply with a version it supports. This is a small v1 fix candidate.

### P1 — Protocol evolution, whole-workflow evaluation, external review

3. **P1.1 MCP 2026-07-28 design decision.** *Proposal written* (`docs/proposals/MCP_2026-07-28.md`); no implementation before a decision. The revision removes `initialize` and `notifications/initialized` (dual-era clients and servers MAY still serve them), requires the `_meta` keys `io.modelcontextprotocol/protocolVersion` and `io.modelcontextprotocol/clientCapabilities` on every request, makes `server/discover` mandatory for servers (optional for clients; on stdio a dual-era client SHOULD probe with it), answers an unsupported revision with `-32022` and `data.supported`/`data.requested`, replaces server-to-client requests with `input_required` results, and deprecates roots, sampling, logging and dynamic client registration. Routing headers apply to HTTP only. **Keep `2025-11-25` as the default** until the decision.
4. **P1.2 Whole-workflow evaluation.** *Mapping done* (`docs/EXECUTION_INVARIANTS.md`). Log-To-Leak ([arXiv 2610.36108](https://arxiv.org/abs/2610.36108)) injects through tool descriptions and appends an attacker tool call after the last legitimate one: 63–100 % attack success over 18 model-server pairs, with little change in task completion in 16 of them. Outcome and side effects must therefore be measured separately. Against this proxy, a changed description fails discovery and a hidden or tainted sink is denied before dispatch (the denial demo and its child counters already measure outcome and side effects separately); a poisoned *initial* review and an injected call to an allowed, untainted tool are not stopped. Execution Control ([arXiv 2606.29073](https://arxiv.org/abs/2606.29073)) defines I1–I8 (Table 1): descriptions do not grant authority; approval requires a matching grant; trusted canonical resource binding; principal binding; scoped capability invocation; explicit source/target transfer checks; current-attempt rejection evidence; explicit protocol and approval context. The mapping marks 2 enforced, 5 partial and 1 not applicable, each with tests and limits. Open: an end-to-end workflow benchmark with a model in the loop.
5. **P1.3 Adaptive evaluation of the taint model.** *Open.* The case rests on an evaluation gap, not on a demonstrated bypass. [arXiv 2606.26479](https://arxiv.org/abs/2606.26479) analyses five out-of-band defenses (CaMeL, FIDES, Progent, RTBAS, FORGE) and empirically tests only Progent, with one black-box adaptive template on AgentDojo and Qwen2.5-7B: mean attack success was 25.8 % undefended, 4.2 % defended and 2.6 % under the adaptive attack, so the defense held. It leaves white-box (GCG-style) attacks untested and discusses implicit flows and side channels as limitations of explicit data-dependence tracking. This proxy's taint is coarser still (tool classes, not data). *Proposal:* an adaptive red-team harness in the paper's spirit with published attack-success rates, and implicit flows recorded as a residual risk (now in `docs/THREATS.md`) unless a control is added (see P2.3).
6. **P1.4 External independent review and release gating.** *Release gate done; external review open.* `release.yml` now runs `.github/release_gate.py` before building: the newest push run of `ci.yml` for exactly the release SHA on `main` must be completed and successful in every job, including evidence integration, which the release job does not repeat. Offline tests cover missing, running, failing and green runs and foreign SHAs, branches, events and workflows; the gate was also checked read-only against the live API for `v1.0.0`. The manual release trigger and the protected `pypi` environment are unchanged. The external reviewer and date are a maintainer decision.

### P2 — Measurement quality and detection hardening

7. **P2.1 Performance re-baseline.** *Open.* The stored benchmark (`benchmarks/results/latest_summary.json`) is from rc3, Windows 11, `git_revision: null`; its 4 KiB paired p95 delta is **17.22 ms** against the 5 ms target. Re-run the documented method on a clean tagged copy on an idle host; keep raw data per SHA and platform; measure journal, supervisor and process I/O separately; keep fsync/FULL/ack ordering. Any durability-profile change (for example group commit) is a separate documented trade-off decision.
8. **P2.2 Held-out secret-detection calibration.** *Done* (`benchmarks/heldout_secrets.py`, corpus `heldout-v1`, results in `benchmarks/README.md`). The development corpus (50/50) gave `credentials_v1` 10/50 missed and `credentials_v1+entropy_v1` 0/50. On the held-out corpus (144 secrets, 40 benign, never used for tuning), `credentials_v1` flagged 40/48 targeted formats, 0/48 untargeted formats and 0/48 encoded or split secrets, with 7/40 false positives. Adding `entropy_v1` gave 48/48, 18/48 and 20/48, with 11/40 false positives. Hex wrapping, spaced chunks, passwords in URLs, low-entropy passwords and splits across calls pass both profiles.
9. **P2.3 Detection-evasion hardening.** *Open; each control an opt-in profile with measured false positives and negatives on a new held-out corpus.* Evidence, with its limits:
   - Secret-in-URL covert channels through a legitimate web-fetch tool reached 79.7 % attack success across 11 open models, in a threat model where local malware drives the LLM ([arXiv 2610.01768](https://arxiv.org/abs/2610.01768)).
   - In one vendor measurement (synthetic, unreplicated), exact-value redaction caught 110 of 264 planted secrets in agent logs (41.7 %), gitleaks 140 and encoding-aware redaction 216 ([Lamplit Labs, 2026-11](https://blogs.lamplitlabs.com/posts/ai-security-secrets-in-agent-logs-measured/)).
   - Sharded exfiltration reduced single-request leak detection in [arXiv 2602.22450](https://arxiv.org/abs/2602.22450). No primary source was found for a "100 % fragmentation" figure.

   Candidate controls: recursive encoding-aware decoding before scanning; Unicode normalization and zero-width/homoglyph detection; sliding-window cross-call fragment detection over the journal; a strict mode that treats every outbound argument as a potential sink; argument-content inspection on allowed tools.

### P3 — Positioning and mappings

10. **P3.1 Threat-model mappings.** *Done* (`docs/THREATS.md`). OWASP MCP Top 10 (`:2025`, beta) includes MCP09 Shadow MCP Servers and MCP10 Context Injection & Over-Sharing. The OWASP Top 10 for Agentic Applications 2026 includes ASI06 Memory & Context Poisoning, ASI07 Insecure Inter-Agent Communication, ASI08 Cascading Failures and ASI10 Rogue Agents. The threat model lists both full sets and the categories not addressed.
11. **P3.2 Comparison matrix** against published out-of-band designs (CaMeL [arXiv 2503.18813](https://arxiv.org/abs/2503.18813), FIDES, Progent, RTBAS, FORGE). *Open.* Publish measured numbers only.
12. **P3.3 Supply-chain provenance.** *Open.* The official MCP registry (in preview) verifies namespaces through GitHub (OAuth, OIDC from Actions or a token), DNS TXT records (`v=MCPv1; k=…; p=…`) or an HTTP `/.well-known/mcp-registry-auth` file. One audit (2026-09-07, a single blog) found SLSA provenance on 56 of the top 99 npm search results for "mcp server"; all carried npm's registry signature. Candidate: verify server package provenance during `inspect` and bind it into the lock.

## 4. Context: 2026 threat landscape (indicative)

- **CVEs.** CVE-2025-6514: `mcp-remote` OS command injection via the `authorization_endpoint` URL, CVSS 3.1 9.6. CVE-2026-33032: nginx-ui unauthenticated MCP endpoint allowing nginx takeover, CVSS 9.8; not in CISA KEV as of the 2026-12-18 catalogue. CVE-2025-54136: Cursor re-approval bypass when MCP server definitions change, CVSS 7.2, known as MCPoison. The only MCP-related CISA KEV entry found was CVE-2026-59822 (LiteLLM MCP Streamable HTTP authentication bypass, added 2026-09-02). CamoLeak (GitHub Copilot Chat exfiltration through Camo image-proxy URLs, fixed August 2025) has no CVE in its primary disclosure. Aggregate scan statistics about MCP servers circulate in secondary sources; none was traced to a primary source here, so none is quoted.
- **Community requests.** Discussions on r/mcp, r/cybersecurity, r/AI_Agents and Hacker News in 2026 repeatedly ask for centralized audit logs, deny-by-default allowlists, exact version pinning, per-call policy enforcement at a proxy or gateway, and egress control. These match the project's design; the gap is verified real-client evidence (P0.2), not features. This is a qualitative reading, not a survey.

## 5. Non-goals (separate decisions)

HTTP transports, multi-server orchestration, concurrent requests, structured content beyond plain text, MCP Apps/UI extensions, `Content-Length` framing.

## 6. Sources

- MCP 2026-07-28: [changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog) · [versioning](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning) · [base protocol](https://modelcontextprotocol.io/specification/2026-07-28/basic/index) · [stdio](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio) · [`server/discover`](https://modelcontextprotocol.io/specification/2026-07-28/server/discover) · [announcement](https://blog.modelcontextprotocol.io/posts/2026-07-28/)
- arXiv: [2606.26479](https://arxiv.org/abs/2606.26479) (adaptive evaluation of out-of-band defenses) · [2610.36108](https://arxiv.org/abs/2610.36108) (Log-To-Leak) · [2606.29073](https://arxiv.org/abs/2606.29073) (Execution Control, I1–I8) · [2610.01768](https://arxiv.org/abs/2610.01768) (covert exfiltration through web fetching) · [2602.22450](https://arxiv.org/abs/2602.22450) (Silent Egress) · [2503.18813](https://arxiv.org/abs/2503.18813) (CaMeL) · [2406.13352](https://arxiv.org/abs/2406.13352) (AgentDojo)
- OWASP: [MCP Top 10](https://owasp.org/www-project-mcp-top-10/) · [Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
- CVE records: [CVE-2025-6514](https://www.cve.org/CVERecord?id=CVE-2025-6514) · [CVE-2026-33032](https://www.cve.org/CVERecord?id=CVE-2026-33032) · [CVE-2025-54136](https://www.cve.org/CVERecord?id=CVE-2025-54136) · [CISA KEV catalogue](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- CamoLeak disclosure: [Legit Security](https://www.legitsecurity.com/blog/camoleak-critical-github-copilot-vulnerability-leaks-private-source-code)
- Secrets in agent logs: [Lamplit Labs](https://blogs.lamplitlabs.com/posts/ai-security-secrets-in-agent-logs-measured/) (vendor blog, synthetic)
- MCP registry: [authentication](https://modelcontextprotocol.io/registry/authentication) · [registry](https://registry.modelcontextprotocol.io/) · provenance audit: [BenchClaw](https://benchclaw.io/mcp-server-security/) (single blog)

## 7. Review record

The first draft (commit `9213785`, PR #8) was checked claim by claim on 2026-12-20. Corrections:

| Draft claim | Finding | Change |
|---|---|---|
| arXiv 2606.26479 shows adaptive attacks bypassing eight out-of-band defenses via implicit flows | False. Five defenses analysed, only Progent tested, and it held (25.8 % → 4.2 % → 2.6 %). Implicit flows are discussed as a limitation | P1.3 now rests on the evaluation gap |
| arXiv 2603.08104 ("StegoAttack") gives 92 % steganographic exfiltration | False. 2603.08104 is about maliciously finetuned models hiding harmful Q/A (AdvBench), not tool-mediated secret leakage; the 92 % "StegoAttack" figure belongs to a jailbreak paper (arXiv 2505.16765) | Removed from P2.3 |
| CamoLeak is CVE-2025-59145 | False. CVE-2025-59145 is an npm `color-name` malware record; the CamoLeak disclosure names no CVE, and its mechanism is Camo image-proxy URLs, not invisible Unicode | Corrected in §4 |
| CVE-2026-33032 is the first MCP CVE on CISA KEV | False. Not in KEV as of 2026-12-18; the KEV entry found is CVE-2026-59822 | Corrected in §4 |
| I1–I8 named as "structured authority … handle lifecycle … single-use approval state …" | Partly true. Those are the abstract's topic phrases; the paper's Table 1 names differ | Table 1 names used (P1.2, `docs/EXECUTION_INVARIANTS.md`) |
| MCP10 "Context Over-Sharing" | Partly true. The category is "Context Injection & Over-Sharing" | Corrected in P3.1 |
| MCP 2026-07-28: "routing headers", "mandatory `server/discover`" | Partly true. Headers are HTTP-only; `server/discover` is mandatory for servers and optional for clients; dual-era operation is allowed | Corrected in P1.1 |
| Fragmentation up to 100 %; covert channels 79.7 %; exact redaction 42 % | 100 %: no primary source found (removed). 79.7 %: verified, in a local-malware threat model. 42 %: verified (110/264), vendor blog, synthetic | P2.3 states each source's scope |
| 56/99 "popular" npm packages attested | The sample is the top 99 search results, not install counts; single source | Reworded in P3.3 |
| ~30 MCP CVEs in 60 days; 82 % / 67 % / 34 % scan figures | Not traced to a primary source | Removed |
| `README.md:23` vs `README.md:224`; rc3 status text; POSIX UNVERIFIED | Verified; more drift found (README "not published to PyPI", an untested durability claim, four more files with POSIX UNVERIFIED) | Fixed (§2) |
