# Security Policy

## Scope and Trust Boundaries

`agent-firewall` is a local stdio MCP proxy designed to enforce fail-closed tool allowlists, pinned tool descriptors, lexical argument/path rules, secret redaction, run-scoped taint tracking, and tamper-evident execution records.

**What `agent-firewall` enforces:**
- Exposes only reviewed tools matching an exact 3-field projection (`name`, `description`, `inputSchema`) pinned by `af-json-v1+sha256` digests.
- Discards upstream `initialize` instructions, extra `serverInfo` fields, and unsupported capabilities.
- Rejects unapproved tools (including direct calls without listing), extra arguments, lexical path traversal / Windows device stems, and credential patterns in arguments before dispatching to the child.
- Redacts detected credentials across response text block boundaries (replacing the entire joined text with `[REDACTED]`) and rejects `structuredContent`, binary/image blocks, embedded resources, and raw upstream error details.
- Enforces irreversible pre-dispatch run taint across proxy reconnects in `restricted` mode when backed by an independent trusted supervisor.
- Authenticates the socket supervisor connection in both directions with a shared token of at least 32 characters (nonce-based HMAC-SHA256, `af-supervisor-ipc/2`; the token is never sent). Whoever can read the token can act as the proxy, so it is only as strong as its file permissions; the connection is loopback-only and not encrypted.
- Refuses to append to a journal or trace that another writer changed (OS lock plus size check, `JOURNAL_CONCURRENT_WRITER` / `TRACE_CONCURRENT_WRITER`), and refuses to start when the journal or trace does not match the supervisor checkpoint (`JOURNAL_CHECKPOINT_MISMATCH`, `TRACE_CHECKPOINT_MISMATCH`); such runs are never sealed. The POSIX lock path (`fcntl.flock`) runs in CI on Ubuntu and macOS, including a lock-contention test; the lock is advisory, so a writer that does not take it is caught by the size check alone.
- Denies result text containing control characters (including ANSI escape sequences) and escapes control characters in error output (error messages are reduced to printable ASCII).

**Explicit non-goals and residual risks:**
- `agent-firewall` is **not** an OS sandbox. A child MCP server runs with the permissions of the OS user that spawns it. Only execute MCP servers you already trust to run locally, and isolate the child under a dedicated unprivileged OS identity / container / restricted network where host security matters.
- Lexical `relative_path` validation cannot prevent symlink/junction traversal, TOCTOU races, or child reinterpretation of path strings inside the child process.
- Same-user local storage cannot protect journals, traces, or supervisor state from a malicious child running as the same OS user. See [docs/SUPERVISOR_ISOLATION.md](docs/SUPERVISOR_ISOLATION.md) for deployment isolation requirements.
- Secret detection (`credentials_v1` and optional `entropy_v1`) reduces accidental leakage of common credential formats; it cannot guarantee removal of novel, encoded, split-across-calls, or low-entropy secrets.
- Offline GitHub Action checks (`action.yml`) never execute untrusted MCP server commands from pull requests.

## Supported Versions

Only the latest `1.0.x` release (currently `1.0.0`) is supported. Published on PyPI as `agent-firewall-core`. There is no independent external security review of this project yet.

## Reporting a Vulnerability

Report privately through GitHub private vulnerability reporting on `RobinALG87/agent-firewall`: open the repository's **Security** tab and choose **Report a vulnerability**. Do not report vulnerabilities in public issues, pull requests or discussions.

This is a single-maintainer project. Reports are handled on a best-effort basis; there is no response-time commitment.

Please include:
- The version (`python -m agent_firewall --version`), OS and Python version.
- The policy, lock and launch command (with secrets removed), and the exact steps or a minimal reproduction.
- What you expected, what happened, and which guarantee from [docs/THREATS.md](docs/THREATS.md) you believe is broken.

Do not include real secrets, private keys, personal data or production traces in a report, issue, pull request or test fixture. Use synthetic canaries.

### In scope

A violation of an invariant in the "Enforced invariant" column of [docs/THREATS.md](docs/THREATS.md), for example: an unreviewed tool, descriptor or changed digest reaching the client; a call forwarded to the child after a policy, argument, taint or budget denial; a secret matching a frozen detection profile leaking in a result, trace, journal or log; taint not persisting across reconnects of a supervised run; a framing or JSON bug that lets one peer reach the other with an unvalidated frame; or a journal, trace or supervisor-checkpoint defect that lets `verify` accept a tampered, truncated or incomplete run.

### Out of scope

Anything listed as residual risk or an explicit exclusion in [docs/THREATS.md](docs/THREATS.md) and in the non-goals above, including: OS sandboxing and a malicious child using its own OS privileges; a same-user child tampering with same-user files; symlink, junction and TOCTOU path issues inside the child; secrets that the documented profiles do not detect (encoded, novel, split-across-call or low-entropy); a poisoned initial review or prompt injection in ordinary text; authenticating the server; blocking direct network access; and resource exhaustion that needs OS-level limits. Such reports are welcome as documentation or hardening suggestions through public issues, but they are not treated as vulnerabilities.
