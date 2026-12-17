# Package architecture (`agent_firewall`)

`agent_firewall` is a typed (`py.typed`), stdlib-only Python 3.10+ package (`dependencies = []` — no MCP SDK or JSON Schema runtime dependency). The CLI, Python API, and offline GitHub Action all share the same validators and decision engine.

The codebase enforces a strict boundary between **pure, zero-I/O decision modules** and the **I/O coordinator, persistence, and tooling layer**.

## Pure zero-I/O decision modules

These modules perform no subprocess execution, socket traffic, or filesystem mutation during evaluation:

- `errors.py` — Typed exception hierarchy (`FirewallError`, `ConfigError`, `CanonicalJsonError`, `FramingError`, `DriftError`, `AuditError`), protocol constants (`MCP_PROTOCOL_VERSION`), and fixed JSON-RPC error codes/messages.
- `canonical.py` — `af-json-v1` deterministic compact UTF-8 serializer, SHA-256 digest helper, Unicode surrogate/bidi checks, and strict JSON parser with lexical depth/value bounds and duplicate-key rejection.
- `models.py` — Frozen immutable dataclasses and literal types for `Policy`, `ToolLock`, `LaunchSpec`, `FirewallState`, `Decision`, `TraceRow`, and `SupervisorCheckpoint`.
- `secrets.py` — `credentials_v1` pattern matcher (snake_case, camelCase, PascalCase and ALLCAPS field names), identifier checks, joined-argument scanning (`entropy_v1` is skipped on values joined without a separator), cross-block response redaction (`[REDACTED]`), and optional `entropy_v1` Shannon-entropy detector.
- `validators.py` — Lexical validation for ASCII identifiers, `text` arguments (and the control-character rule shared with result and descriptor text), `relative_path` segments (rejecting traversal, controls, and Windows device stems), v2 literal resource URIs, and closed tool argument maps.
- `policy.py` — Closed stdlib validator and loader reproducing `contracts/policy.schema.json` (v1) and `contracts/policy.v2.schema.json` (v2).
- `lock.py` — Lock v1/v2 validation, `launch_sha256` / tool / resource digest computation, strict 3-field tool descriptor verification, and policy/launch binding checks.
- `framing.py` — Binary NDJSON frame reader/encoder and JSON-RPC 2.0 message classification/envelope builders with pre-allocation byte limits.
- `engine.py` — Pure state-transition functions (`evaluate_discovery`, `evaluate_tool_call`, `evaluate_tool_result`, `evaluate_resource_read`, `evaluate_resource_result`, `evaluate_frame_decision`) enforcing allowlists, budgets, consecutive-call limits, taint transitions, and response sanitization.

## I/O coordinator, persistence, and tooling

One session coordinator owns ordering, child lifetime, and audit durability; external callers interact through the typed API or CLI:

- `journal.py` — Serialized binary `TraceWriter` (six-field `trace.jsonl`), hash-chained `JournalWriter` (`decisions.jsonl` with intent, terminal, output-outcome, and close records), and offline `verify_journal_and_trace`. Appends take a short exclusive OS lock (`msvcrt.locking` / `fcntl.flock`; POSIX UNVERIFIED) and require the file to be the size the writer last left, otherwise `JOURNAL_CONCURRENT_WRITER` / `TRACE_CONCURRENT_WRITER`; `replay_journal_tail` and `read_trace_tail` support the proxy's start-up check against the supervisor checkpoint.
- `supervisor.py` — Trusted checkpoint state machine implemented by `FileSupervisor` (a stdlib SQLite WAL database with `synchronous=FULL`; compare-and-swap writes; legacy flat-JSON checkpoints are read-only) and loopback TCP `SocketSupervisorServer` / `SocketSupervisorClient` speaking the mutually authenticated `af-supervisor-ipc/2` protocol (HMAC-SHA256 over nonces, token never sent, minimum 32-character token, 1 s handshake deadline, connection cap with a bounded wait for a free slot). State creation is atomic (temporary `.<name>.*.creating` file, published without replacing).
- `proxy.py` — Async stdio MCP 2025-11-25 session coordinator (`run_proxy`, `run_proxy_async`, `run_scripted_session`) refusing to start when the journal or trace does not match the supervisor checkpoint (`JOURNAL_CHECKPOINT_MISMATCH`, `TRACE_CHECKPOINT_MISMATCH`), owning handshake termination, paginated discovery, single-flight dispatch, cancellation, child shutdown/drains, and supervisor-acknowledged audit ordering.
- `inspect_cmd.py` — Offline operator review ceremony (`inspect_server`, `write_candidate_lock`, which never overwrites an existing file) rendering escaped metadata, Unicode/instruction warnings, and lock diffs without auto-installing locks.
- `api.py` — Public typed Python API facade exposing `FirewallDecisionEngine` and re-exporting core validators, engine functions, journal/supervisor types, and inspect helpers.
- `cli.py` — `agent-firewall` command-line entry point (`proxy`, `validate`, `inspect`, `verify`, `demo`, `supervisor`). Exit 0 success, 1 rejection or unclean close, 2 configuration, input or I/O error; control characters in messages are escaped and error messages are reduced to printable ASCII.
- `demo_server.py` — Local synthetic stdio MCP server fixture supporting the 40-tool `notes`, `restricted`, and description-drift demo scenarios with independent call counters.
