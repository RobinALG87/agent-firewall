# Changelog

All notable changes to `agent-firewall` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **Real-client transcript replay**: a transcript of the official MCP Python SDK (`mcp` 1.28.1) driving the proxy, captured with a byte-for-byte stdio recorder (`tests/compat/`), is replayed offline on every CI platform; the client-visible frames, the child's own call counters and the verified journal must match. `docs/CLIENT_COMPATIBILITY.md` records the client matrix (Claude Code, Codex and Cursor remain unverified).
- **Release gate**: `release.yml` builds and publishes only after `.github/release_gate.py` confirms that the newest CI run for exactly the release commit on `main` succeeded in every job, including evidence integration and static analysis. Missing, running, failed or foreign runs fail closed.
- **Held-out secret calibration** (`benchmarks/heldout_secrets.py`, corpus `heldout-v1`): a separate synthetic corpus never used for tuning, reported per category and profile on the result and argument surfaces. No detector changed.
- **Documents**: post-1.0.0 research roadmap (sources checked), execution-control invariant mapping (`docs/EXECUTION_INVARIANTS.md`) and a design proposal for MCP 2026-07-28 (`docs/proposals/MCP_2026-07-28.md`; no protocol change).

### Changed

- **Trove classifier**: `pyproject.toml` now says `Development Status :: 5 - Production/Stable`. It takes effect with the next published release; the metadata of `1.0.0` on PyPI still says `4 - Beta`.
- `README.md`: an illustrative `mnemocore-mcp` client configuration, with the v1 schema rules that decide which of its tools can be allowed (2 of 12 in the checked source).
- Documentation now matches the published 1.0.0 state: dated current and historical sections in `IMPLEMENTATION_STATUS.md`, CI and release run links, POSIX lock and file-mode statements updated to "runs in CI", the stale "not published to PyPI" and "CI has not executed" statements removed, and "ran on a platform" kept apart from "durable under power loss" (not tested).
- `docs/THREATS.md`: OWASP MCP Top 10 and Agentic Top 10 2026 category lists as published on 2026-12-20, a row for shadow servers and context over-sharing, the categories not addressed, and implicit flows and side channels as a residual risk of the taint model.

## [1.0.0] - 2026-12-19

First stable release of `agent-firewall-core` on PyPI and GitHub Releases. Verified across Ubuntu, macOS, and Windows (Python 3.10–3.14) in CI ([run 50412389088](https://github.com/RobinALG87/agent-firewall/actions/runs/50412389088): 18/18 jobs passed; this entry said `20/20` until corrected on 2026-12-20), including POSIX directory fsync and file locking. Independent external security review and real MCP client validation remain open follow-ups.

### Changed

- Promoted `1.0.0rc3` to stable `1.0.0` (`pyproject.toml`, `src/agent_firewall/__init__.py`, docs).
- Updated GitHub Actions workflows and `action.yml` to SHA-pinned Node.js 24-compatible versions (`actions/checkout` `v7.0.1`, `actions/setup-python` `v7.1.0`, `actions/upload-artifact` `v7.0.2`, `actions/download-artifact` `v8.0.2` via `#4`–`#7`).

## [1.0.0rc3] - 2026-12-17 (Local Release Candidate 3)

Fixes from internal reviews and subsequent release hardening, plus CI and packaging files. Still a local release candidate (not published to PyPI, not pushed). Test counts are recorded in `IMPLEMENTATION_STATUS.md`. Everything below is verified on Windows 11 / CPython 3.12 only. Linux, macOS, other Python versions, real MCP clients and an external security review remain unverified. POSIX file modes and directory fsync (see Security) are implemented but have not been run.

### Security

- **Mutually authenticated supervisor IPC (`supervisor.py`)**: nonce-based HMAC-SHA256 in both directions; the token is never sent on the wire; the client rejects unauthenticated responses (`SUPERVISOR_RESPONSE_UNAUTHENTICATED`).
- **Supervisor server limits**: `client_timeout` is an overall per-connection deadline (`SUPERVISOR_IPC_TIMEOUT`); concurrent connections are capped (default 16); on Windows the listener uses `SO_EXCLUSIVEADDRUSE`. A separate handshake deadline (default 1 s, never more than `client_timeout`; Python API `handshake_timeout`) bounds the hello and authentication, so an idle unauthenticated peer frees its slot quickly. A connection over the cap waits up to that deadline for a free slot instead of being dropped at once, and is closed if none frees up.
- **`FileSupervisor` compare-and-swap writes** inside `BEGIN IMMEDIATE`: a write after another writer changed the state is refused (`SUPERVISOR_CONCURRENT_WRITER`) and taint can never regress (`SUPERVISOR_TAINT_REGRESSION`).
- **`supervisor close` replays the journal first** (`JOURNAL_MISSING`, `CLOSE_JOURNAL_MISMATCH`; exit 2, nothing written). A retry after a lost acknowledgement acknowledges the existing close record instead of appending a second one. It also refuses with `SUPERVISOR_CONCURRENT_WRITER` if the checkpoint changed between validation and append (a live writer), writing nothing.
- **Guarded journal and trace appends (`journal.py`)**: every append takes a short exclusive OS lock (`msvcrt.locking` on Windows, `fcntl.flock` on POSIX), checks that the file is exactly the size this writer last left, then appends and fsyncs. Otherwise nothing is written and the append fails closed with `JOURNAL_CONCURRENT_WRITER` / `TRACE_CONCURRENT_WRITER`: the session closes unclean and is never sealed. An earlier idle writer may stay open; it is refused only if it writes again. The POSIX lock path is implemented but UNVERIFIED (not run on Linux or macOS).
- **Start-up audit-file check (`proxy.py`)**: before any file is opened or the child is spawned, the journal is replayed and its head and record count must equal the supervisor checkpoint (`JOURNAL_CHECKPOINT_MISMATCH`), and the trace's last row must match the checkpoint (`TRACE_CHECKPOINT_MISMATCH`). A fresh run needs an absent or empty journal and trace. The CLI exits 2 with nothing spawned or written, and the journal is never truncated. A different run's journal fails earlier with `RUN_ID_MISMATCH`. An orphan record from a crash between journal append and supervisor acknowledgement means the run cannot be resumed or sealed: keep the files as evidence and start a new run id with new state, journal and trace paths.
- **Atomic supervisor state creation**: the SQLite state is built under a temporary `.<name>.*.creating` file and published without replacing an existing file. A crash during creation can leave such a temporary file; it is never read, is harmless and may be deleted.
- **`status` and `verify` open SQLite state read-only** (SQLite may still create `-wal` / `-shm` side files).
- **Malformed attempts are budgeted**: malformed `tools/call` / `resources/read` requests count against `session_calls` and `calls_per_minute` and can close the session (`SESSION_BUDGET_EXCEEDED` / `RATE_LIMIT_EXCEEDED`), without a sequence number or trace row.
- **`credentials_v1`** also matches `password`, `token`, `api key` and `authorization` field names at camelCase, PascalCase and ALLCAPS boundaries (`accessToken`, `SessionToken`, `DBPASSWORD`). Argument scanning also covers values joined across arguments (the opt-in `entropy_v1` detector is not applied to the values concatenated without a separator, where it flagged unrelated short values; credential patterns still are). Verified descriptors are deep-copied (Python API only).
- **Credential-boundary fixes**: bearer detection now treats underscore as a separator (`foo_bearer ...`), and credential assignments may contain CR/LF around `:` or `=` (including pretty-printed JSON).
- **Inspect metadata containment**: secret-bearing `initialize.instructions`, hidden tool names and resource URIs are rejected with `DESCRIPTOR_SECRET_DETECTED` before a review is rendered; credential-shaped review text is also redacted as defense in depth. Inspect stdout now has a bounded queue and a total byte budget (`UPSTREAM_BYTES_EXCEEDED`).
- **Terminal-escape injection**: `AF_ERROR` lines escape control characters, and error and exception messages are reduced to printable ASCII (`\uXXXX`), so server-supplied text cannot inject terminal escape sequences; non-ASCII path characters appear escaped.
- **POSIX (implemented, UNVERIFIED)**: journal, trace and state files are created with mode `0o600` and the parent directory is fsynced on first creation. Not run on Linux or macOS.

### Fixed

- **Unclean close reporting (`proxy.py`)**: a run that cannot be sealed (pending work, failed output, or an output suppressed after a client cancellation) reports stderr `AF_REASON:CLOSE_REFUSED` and CLI exit 1 instead of a clean close. Unexpected internal errors close as `INTERNAL_ERROR` and are never sealed.
- **Stalled client stdout**: a client that stops reading can no longer stall deadlines. After `max(timeout_ms, 1 s)` the session closes with `CLIENT_OUTPUT_FAILED` and the child is killed. Client writes no longer block the asyncio event loop; real descriptors use nonblocking writes, and writer close is bounded with abort handling so late frames and worker leaks are prevented on the tested pipe paths. While a call is in flight, a client write waits at most the time remaining before that call's deadline (with a small floor). On Windows the stdin reader thread cannot be woken portably and stays a daemon thread after the session ends (matters to embedders only).
- **Discovery/EOF race**: terminal client events have a separate abort channel. EOF with queued input aborts before any queued request can be admitted or dispatched; EOF with no queued input lets discovery finish and retains the normal clean-close behavior. Initialize/discovery/call child writes share absolute monotonic deadlines, including cancellation writes.
- **Output-failure latching**: every failed client write, including a closed or already-stalled writer, marks the run unsealable; an aborted initialize can no longer report `closed_cleanly=True`.
- **Journal type safety**: malformed enum fields such as `"disposition": []` raise `AuditError` instead of an uncaught `TypeError` / CLI traceback.
- **Engine and demo robustness**: non-list discovery collections and all frame methods on a closed engine state are refused; invalid `--max-frame-bytes` is a CLI error, and malformed demo envelopes preserve a valid request ID.
- **Pipelined `notifications/initialized`** (sent before the initialize response) is accepted. On a handshake abort the pending `initialize` request is answered with an error (-32600, or -32007 on an audit fault).
- **Exit with stdin open**: the proxy exits with its documented exit code when the client keeps stdin open (the interpreter could abort at exit).
- **NDJSON framing** cost is linear in frame size regardless of chunking.
- **CLI I/O errors**: I/O and encoding failures print `AF_ERROR:IO_ERROR` / `AF_ERROR:ENCODING_ERROR` and exit 2 instead of a traceback.

### Changed

- INCOMPATIBLE: **Supervisor wire protocol** is now `af-supervisor-ipc/2`. Client and server must be upgraded together; old-protocol peers are refused (`SUPERVISOR_PROTOCOL_MISMATCH`).
- INCOMPATIBLE: **Supervisor tokens** must be at least 32 characters without control characters (`SUPERVISOR_INVALID_TOKEN`). Shorter tokens that worked before are refused.
- INCOMPATIBLE: **Legacy flat-JSON supervisor state** can still be read, inspected and verified but can no longer be resumed for writing (`SUPERVISOR_LEGACY_STATE_READ_ONLY`). Start new runs with SQLite state.
- INCOMPATIBLE: **`inspect --out` never overwrites**: an existing path fails with `INSPECT_OUT_EXISTS`, and the same file as `--diff` with `INSPECT_OUT_IS_DIFF_LOCK`. Scripts that re-run `inspect --out` onto the same path must choose a new path.
- INCOMPATIBLE: **`verify` exits 2 for a missing or unreadable journal or trace** (`JOURNAL_READ_ERROR` / `TRACE_READ_ERROR`). An existing file that fails verification still exits 1.
- INCOMPATIBLE: **Control characters in results are denied.** Tool and resource result text containing C0 controls other than TAB/LF/CR, DEL or C1 controls is denied (`UNSAFE_RESULT_UNICODE` / `UNSAFE_RESOURCE_TEXT`), so ANSI-coloured tool output is rejected. Approved descriptor text containing them fails discovery (`DESCRIPTOR_UNSAFE_TEXT`), and `inspect` refuses to produce a lock for it.
- INCOMPATIBLE: **Stricter `credentials_v1` field matching** (see Security). Benign fields such as `nextPageToken` in results are now redacted too.
- INCOMPATIBLE: **Discovery-time EOF with queued input** now aborts the run before those requests are answered or dispatched. Clients that pipeline requests must keep stdin open until their responses arrive; clean EOF with no queued input remains supported.
- INCOMPATIBLE: **Stricter literal URI lexical checks**. Dot segments in query parameters and nested percent-encoded traversal (`%252e`, `%252f`, `%255c`, `%2500`, up to four unfolding rounds) are rejected. Exact operator-pinned URI matching is unchanged.
- **`inspect --out`** prints the review before writing the candidate lock.
- INCOMPATIBLE: **Reused audit paths are refused at start.** `proxy` previously appended silently to an existing `--trace-out` / `--journal-out`; it now refuses with `JOURNAL_CHECKPOINT_MISMATCH`, `TRACE_CHECKPOINT_MISMATCH` or `RUN_ID_MISMATCH` (exit 2) unless the files are exactly what the supervisor checkpoint acknowledged (resuming a supervised run on the same run id, for example after `--keep-run-open`). Launchers with fixed output paths must create per-run paths.
- **No event-loop policy is installed any more.** Only embedders using the Python API on Windows with a non-default policy are affected.

### Added

- **CI and packaging**: workflow YAML fix, job timeouts, concurrency group, Python 3.14 in the test matrix, `MANIFEST.in`, `.gitignore`, `.gitattributes`, Dependabot configuration, and a release workflow (`.github/workflows/release.yml`) that only runs when a GitHub release is published (PyPI trusted publishing; nothing is published until the maintainer configures it).
- **Contributor files**: `CONTRIBUTING.md`, issue templates and a pull request template under `.github/`.

### Documentation

- Updated supervisor isolation (including the operator lifecycle for refused or orphaned runs), migration (rc2 to rc3 upgrade note), protocol (startup and output paths), evidence, threat model, contract notes and README for the changes above. The rule for sealed runs with suppressed or failed outputs in `docs/EVIDENCE.md` now matches `verify_journal_and_trace`.

### Verification

- Windows 11 / CPython 3.12 only: the core suite and the evidence-integration tests (clean venv, hash-pinned `agent-evidence-core==1.0.0`), with their counts, are recorded in `IMPLEMENTATION_STATUS.md`. Ruff, mypy and Bandit report no errors and no Medium/High findings.
- A fresh benchmark run (seed `20261217`, output kept outside the repository) completed in 87.92 s: 4 KiB paired delta vs direct median/p95/p99 **8.07/11.68/14.49 ms**, peak RSS **28.51 MB**, and `credentials_v1+entropy_v1` **0/50 false positives, 0/50 missed**. The <5 ms p95 target remains unmet; no fsync or SQLite durability setting was weakened. Stored historical benchmark JSON retains its own explicit `package_version` provenance.

## [1.0.0rc2] - 2026-12-17 (Local Release Candidate 2)

Hardening, durability-preserving latency optimization, and strict release-gate integration over `1.0.0rc1`. Still a local release candidate (not yet published to PyPI).

### Added

- **Combined Release Gate (`verify --release`)**: Separates `integrity_verified`, `policy_compliant`, and `release_allowed` in CLI JSON output; invokes `agent-evidence-core==1.0.0` with strict commitment + byte-digest matching when `--release` is passed.
- **Mandatory CI Evidence Integration**: Added hash-pinned PyPI `agent-evidence-core==1.0.0` verification in `.github/workflows/ci.yml` (`.github/requirements-evidence.txt`, `AF_REQUIRE_EVIDENCE=1`).
- **Isolated Offline Action Entry Point**: `action.yml` runs `python -I -S "$GITHUB_ACTION_PATH/.github/offline_check.py"` so untrusted repository checkouts cannot hijack imports or invoke `--release`.
- **Exchange Profiler (`benchmarks/profile_exchange.py`)**: Separate diagnostic profiler for 100 real 4 KiB exchanges reporting self-time by module and filesystem operation.

### Changed

- **SQLite WAL Supervisor Store (`supervisor.py`)**: Upgraded `FileSupervisor` to stdlib SQLite WAL (`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000`) with automatic WAL truncation on `ack_close` and transparent backward-compatible reading/resuming of legacy flat JSON checkpoints. Eliminated per-call `os.replace` overhead (7.37 ms/call → 0.00 ms/call) and reduced 4 KiB p95 delta vs direct on Windows 11 NTFS from 27.68 ms to 15.09 ms (-45.5%) while retaining 100% power-loss ACID durability.

### Fixed

- **Intent/Terminal Disposition Integrity (`journal.py`)**: `verify_journal_and_trace` now rejects forged journals where `terminal.disposition` disagrees with `intent.disposition` (`DISPOSITION_MISMATCH`).
- **Underscore-Prefixed Credential Tokens (`secrets.py`)**: Updated `_SK_PREFIX_RE` and `_GHP_PREFIX_RE` to use `(?<![A-Za-z0-9])` so tokens like `foo_sk-...` and `foo_ghp_...` match under `credentials_v1`.
- **CLI Flag Abbreviation Hardening (`cli.py`)**: Set `allow_abbrev=False` on `ArgumentParser` and subparsers so abbreviated flags like `--rel` cannot match `--release`.

## [1.0.0rc1] - 2026-12-17 (Local Release Candidate)

Local release candidate implementing the v0.1 through v0.9/1.0-RC design milestones with a stdlib-only Python 3.10+ runtime (`dependencies = []`). Not yet published to PyPI.

### Added

- **Policy & Lock v1 (`contracts/policy.schema.json`, `contracts/mcp-tools.lock.schema.json`)**:
  - Closed stdlib-only validation matching the Draft 2020-12 contract (`read_only` and `restricted` presets, flat string `text` / `relative_path` arguments, exact UTF-8 byte caps, strict ASCII identifiers, Windows device-stem / traversal / control rejection, and frame/result budget cross-checks).
  - Launch binding (`server`, resolved absolute `executable`, `argv`, `cwd`, explicit non-secret `env`, `client_framing`, `child_framing`) and `policy_sha256` / `launch_sha256` verification at startup.
- **`af-json-v1` Canonical JSON & Strict Parsing (`canonical.py`)**:
  - Deterministic compact UTF-8 JSON serialization (recursive key sort by Unicode scalar value, no floats, signed safe integers within ±(2^53−1)) and `af-json-v1+sha256` digest profile.
  - Strict JSON parser rejecting invalid UTF-8, BOM, duplicate decoded keys at every nesting level, trailing data, JSON-RPC batches, nonfinite numbers, unpaired surrogates, bidi controls, lexical depth > 32, and > 8192 values.
- **Binary NDJSON Framing (`framing.py`)**:
  - Binary pipe/stream NDJSON reader and writer with pre-allocation octet budgets, optional CR before LF, bounded delimiter lookahead, raw control-byte rejection (including `0x1A`), and fixed JSON-RPC 2.0 local error code mapping (`-32700` to `-32007`).
- **Strict MCP 2025-11-25 Stdio Proxy (`proxy.py`, `engine.py`)**:
  - Independent `initialize` termination stripping upstream instructions, extra `serverInfo` fields, and unsupported capabilities.
  - Multi-page upstream `tools/list` discovery (up to 16 pages, 512 unique tools, 2 MiB aggregate) with cursor-cycle, duplicate, overflow, and 3-field projection (`name`, `description`, `inputSchema`) digest verification; unknown tools hidden and any drift fails closed before `READY`.
  - Serialized single-flight `tools/call` dispatcher (`READY` → `BUSY` → `READY`) with exact snapshot lookup even without prior `tools/list`, argument rebuilding without `_meta`/task extensions, local `ping`, in-flight `notifications/cancelled` handling, immediate session invalidation on `notifications/tools/list_changed`, and bounded child shutdown/drain.
- **Hash-Chained Journal, Output Outcomes & Trusted Supervisor (`journal.py`, `supervisor.py`)**:
  - Private `decisions.jsonl` keyed by `(run_id, sequence)` with SHA-256 hash chaining from 32-zero-byte genesis, exact trace-row SHA-256 binding, and separate output-outcome records (`output_written`, `output_failed`, `output_suppressed`).
  - Independent checkpoint persistence via atomic `FileSupervisor` (`--supervisor-state`) and authenticated loopback `SocketSupervisorServer` / `SocketSupervisorClient` (`agent-firewall supervisor serve` + `--supervisor-url`).
  - Offline verification command (`agent-firewall verify`) checking chain integrity, trace alignment, supervisor head/count/close consistency, and clean output outcomes.
- **`agent-evidence-core 1.0.0` Integration & Deterministic Demos (`cli.py`, `demo_server.py`)**:
  - Six-field `trace.jsonl` writer (`run_id`, `sequence`, `event_type`, `tool_name`, `status`, `approval_state`) with reserved `unknown_tool` mapping and zero peer-controlled payload leakage.
  - `agent-firewall demo` supporting both the 5-session live-proxy `happy` path (`h1`, `h2`, `h3`, `h4`, `healthy_candidate` → 12 rows verified via `agent-evidence commit` + `agent-evidence gate`) and the `denial` scenario (Run A hidden `send`, Run B `restricted` clean positive control vs tainted reconnect, Run C 1-character description drift refusal).
- **Restricted Taint, Budgets & Secret Detection (`engine.py`, `secrets.py`)**:
  - Irreversible pre-dispatch run taint on `untrusted_read` (persisted across reconnects by the supervisor, blocking `write` and `network_egress` sinks; sinks disabled without a supervisor).
  - Rolling 60-second rate window, hard session attempt ceiling, and consecutive identical-call cap counting denied attempts too.
  - `credentials_v1` argument denial and whole-response `[REDACTED]` redaction across text block boundaries, plus opt-in `entropy_v1` Shannon-entropy detector.
- **Versioned Opt-In Literal Resources (`docs/RESOURCES_V2.md`, `policy.v2.schema.json`, `mcp-tools.lock.v2.schema.json`)**:
  - Opt-in Policy v2 / Lock v2 support for reviewed exact literal URI allowlists (`resources/list`, `resources/read`), text-only content, strict returned-URI binding (no redirects), and mandatory pre-read run taint.
- **Pure Typed Python API (`api.py`, `py.typed`)**:
  - Zero-I/O `FirewallDecisionEngine`, `evaluate_frame_decision`, `evaluate_discovery`, `evaluate_tool_call`, `evaluate_tool_result`, `evaluate_resource_read`, and `evaluate_resource_result` alongside full policy, lock, journal, supervisor, and inspect re-exports.
- **Operator `inspect` Ceremony (`inspect_cmd.py`)**:
  - Offline review command rendering escaped metadata, Unicode/bidi/instruction warnings, and lock diffs, writing candidate locks to an operator-specified path without auto-installing.
- **Offline Composite GitHub Action (`action.yml`)**:
  - Validates policy, optional lock, and optional journal/trace/supervisor checkpoints using pinned actions and read-only permissions without executing untrusted PR server commands.
- **Reproducible Benchmark Harness (`benchmarks/README.md`, `benchmarks/run_benchmarks.py`)**:
  - Scripted comparison of direct child, pass-through harness, and full policy across tool counts and payload sizes with raw sample retention.
- **Documentation & Governance**:
  - Added [SECURITY.md](SECURITY.md), [docs/SUPERVISOR_ISOLATION.md](docs/SUPERVISOR_ISOLATION.md), [docs/RESOURCES_V2.md](docs/RESOURCES_V2.md), and [docs/MIGRATION_AND_ROLLBACK.md](docs/MIGRATION_AND_ROLLBACK.md).

### Remaining Pre-1.0.0 Release Gates

Before tagging and publishing `1.0.0`:
- Run and verify the full test and adversarial matrix in Linux and macOS CI (in addition to Windows).
- Complete an independent third-party security review and resolve any blocking findings.
- Validate wire compatibility against real proprietary MCP client captures/transcripts.
- Independently reproduce benchmark measurements on a named reference host and publish raw data.
- Recheck PyPI package name availability, build clean zero-dependency distributions, generate signed release provenance, and publish to PyPI.
