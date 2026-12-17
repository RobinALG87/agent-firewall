# Trusted Supervisor Host Isolation Guide

## Why Host Isolation Matters

As established in [docs/EVIDENCE.md](EVIDENCE.md), a hash-chained `decisions.jsonl` stored in a directory writable by the child MCP server cannot by itself detect:
- Deleting an entire `intent`/`terminal`/`output` tuple and recomputing local chain hashes.
- Truncating a journal suffix before close and attempting to reseal.
- Resetting taint state by overwriting a same-user state file.

The journal's hash chain only proves internal consistency: whoever can write the files can rebuild a consistent chain. Only an independently retained checkpoint (head, record count, run id) held outside the child's reach can expose truncation or substitution.

Because the child process inherits the OS privileges of the user account that launches it, true tamper-evidence and cross-reconnect taint enforcement require separating the **trusted supervisor** from the **child MCP server**.

## Deployment Topologies

### 1. Local Synthetic Demo / Developer Workstation (Same-User Storage)
- Suitable for offline demos, unit tests, and local development where the child is a trusted local fixture.
- Uses `FileSupervisor` (`--supervisor-state <path>`), a stdlib SQLite database in WAL mode with `PRAGMA synchronous=FULL`. The examples name the file `state.json` for historical reasons, but it is a SQLite file, not JSON. Legacy flat-JSON checkpoints written by earlier builds can be read, inspected and verified but not resumed for writing (`SUPERVISOR_LEGACY_STATE_READ_ONLY`); start a new run with a fresh SQLite state file. The state file is created atomically: it is built under a temporary `.<name>.*.creating` file in the same directory and published without replacing an existing file, so a crash during creation leaves no file at the state path; a leftover `.creating` file is never read, is harmless and may be deleted. Every write is a compare-and-swap inside `BEGIN IMMEDIATE`: if another writer changed the state file since this instance last read or wrote it, the write is refused (`SUPERVISOR_CONCURRENT_WRITER`) and taint can never be cleared (`SUPERVISOR_TAINT_REGRESSION`). `supervisor status` and `verify` open the file read-only (SQLite may still create `-wal` / `-shm` side files). On POSIX the journal, trace and state files are created with mode `0o600` and the parent directory is fsynced on first creation; this is implemented but UNVERIFIED (not run on Linux or macOS).
- **Limitation**: A malicious child running as the same OS user could modify `state.json`, `decisions.jsonl`, or `trace.jsonl`. Do not treat same-user storage as adversarial tamper resistance.

### 2. Recommended Production / CI Isolation (Separate OS Identity + Socket Supervisor)
Run three distinct privilege boundaries:
1. **Trusted Supervisor Account (`af-supervisor`)**:
   - Initializes the run once, before serving: `python -m agent_firewall supervisor init --state /var/lib/af-supervisor/run.json --policy policy.json --lock mcp-tools.lock.json --run-id <run-id>`. `serve` loads an existing state file and does not create one.
   - Runs `python -m agent_firewall supervisor serve --state /var/lib/af-supervisor/run.json --host 127.0.0.1 --port <port> --token-file /run/af-supervisor/token`
   - The token is at least 32 characters without control characters (`SUPERVISOR_INVALID_TOKEN` otherwise). Generate one with `python -c "import secrets; print(secrets.token_hex(32))"`. A token file may be UTF-8 with or without BOM, or UTF-16 with BOM; a missing or undecodable file is `SUPERVISOR_TOKEN_UNREADABLE`.
   - Owns `/var/lib/af-supervisor/` (`chmod 0700`, owned by `af-supervisor`) and writes the authoritative checkpoint.
   - Also holds read-only copies of `policy.json`, `mcp-tools.lock.json`, `evidence-policy.json`, `baseline.jsonl`, and `claims.json`.
2. **Proxy Account (`af-proxy`)**:
   - Runs `agent-firewall` connected to the supervisor via `--supervisor-url tcp://127.0.0.1:<port>` with the per-run token supplied via `--supervisor-token-file` or `--supervisor-token-env` (an operator-controlled file or environment variable) that is **stripped** from the child environment (`launch.env` contains only explicit non-secret variables).
   - Cannot overwrite supervisor state directly; can only submit strictly monotonic `intent` -> `terminal` -> `output` -> `close` transitions.
3. **Child MCP Server Account (`af-child`) / Sandbox**:
   - Spawned via an OS wrapper (e.g., `systemd-run`, container runtime, AppArmor/SELinux profile, or restricted user) with:
     - No write access to `policy.json`, `mcp-tools.lock.json`, `decisions.jsonl`, `trace.jsonl`, or supervisor storage.
     - No access to the supervisor auth token or signing keys.
     - Minimal filesystem view and restricted outbound networking.

## Operator Run Lifecycle

1. Initialize run state on the trusted supervisor with an operator-assigned `run_id`, `policy_sha256`, and `lock_sha256` (never model-selected).
2. Run one or more proxy sessions against that `run_id`. If `untrusted_read` is attempted, taint is acknowledged before child dispatch and persists across proxy restarts.
3. After all sessions complete cleanly (`output_written` for every admitted call), issue operator close on the supervisor host with `python -m agent_firewall supervisor close --state <state> --journal <decisions.jsonl>` (it first replays the journal and requires its head and record count to match the checkpoint, then appends the final `close` record and seals the checkpoint; it refuses a run with work in flight or failed or suppressed outputs, a missing journal (`JOURNAL_MISSING`), a journal that does not match the checkpoint (`CLOSE_JOURNAL_MISMATCH`) and a checkpoint that changed between validation and append because a proxy is still writing (`SUPERVISOR_CONCURRENT_WRITER`), the last three with exit 2 and nothing written; a retry after a lost acknowledgement acknowledges the existing close record instead of appending another). A proxy run directly against a local `--supervisor-state` closes the run itself on exit unless `--keep-run-open` is given.
4. Pin inputs with `agent-evidence commit` at capture time. Run the [combined check](EVIDENCE.md#single-run-release-check) in the trusted collector. Require exit 0 and release_allowed=true.
5. Start-up check and refused runs. Every `proxy` start (fresh or resumed) first replays the journal and compares it and the trace with the checkpoint, before opening files or spawning the child: journal head and record count must equal the checkpoint (`JOURNAL_CHECKPOINT_MISMATCH`), the trace's last row must match it (`TRACE_CHECKPOINT_MISMATCH`), and a fresh run needs an absent or empty journal and trace. On a mismatch the CLI exits 2 and nothing is spawned or written. The journal is never truncated automatically, and each append is guarded by an OS lock and size check (`JOURNAL_CONCURRENT_WRITER` / `TRACE_CONCURRENT_WRITER`; see [EVIDENCE.md](EVIDENCE.md)). If a crash happened between a journal append and the supervisor acknowledgement, the journal holds an orphan record: the run cannot be resumed or sealed. Do not edit or truncate the files. Keep them as evidence and start a new run id with new supervisor state, journal and trace paths. The same applies to a reused trace or journal path.
6. Keep `agent-evidence` signing keys (`--signing-key` / `--signing-key-file`) strictly in the trusted CI/collector environment—never inside the proxy or child process.

## Socket supervisor protocol (`af-supervisor-ipc/2`)

- Loopback TCP, one request per connection. The client and server authenticate each other with a nonce challenge and HMAC-SHA256 keyed by the token; the token is never sent on the wire and nonces are fresh per connection, so recorded traffic cannot be replayed in either direction.
- The client rejects a response that is not authenticated (`SUPERVISOR_RESPONSE_UNAUTHENTICATED`). A peer speaking another protocol version is refused (`SUPERVISOR_PROTOCOL_MISMATCH`) and a wrong token fails with `SUPERVISOR_AUTH_FAILED`. This protocol is incompatible with earlier builds: upgrade client and server together.
- The server's `client_timeout` is an overall per-connection deadline (`SUPERVISOR_IPC_TIMEOUT`). A shorter handshake deadline (default 1 s, never more than `client_timeout`; Python API parameter `handshake_timeout`, no CLI flag) bounds the hello and authentication. At most 16 connections are served at once by default; a connection over the cap waits up to the handshake deadline for a free slot instead of being dropped immediately, and is closed if none frees up, so idle unauthenticated peers cannot hold slots for long. On Windows the listener sets `SO_EXCLUSIVEADDRUSE` so another process cannot bind the same port.
- Authentication proves possession of the token, not the identity of the process. Anyone who can read the token file can act as the proxy, so keep it readable only by the proxy account.
- Example sequence (Windows PowerShell form; run on Windows 11 / CPython 3.12 with a generated token; not run on Linux or macOS):

```powershell
python -c "import secrets; print(secrets.token_hex(32))" | Out-File -Encoding ascii token.txt
python -m agent_firewall supervisor init --state sup/state.db --policy policy.json --lock mcp-tools.lock.json --run-id r1
python -m agent_firewall supervisor serve --state sup/state.db --port 47831 --token-file token.txt     # separate terminal; prints {"listening": "tcp://127.0.0.1:47831"}
python -m agent_firewall proxy --policy policy.json --lock mcp-tools.lock.json --run-id r1 --trace-out sup/trace.jsonl --journal-out sup/decisions.jsonl `
  --supervisor-url tcp://127.0.0.1:47831 --supervisor-token-file token.txt --keep-run-open -- <server command>
python -m agent_firewall supervisor close --state sup/state.db --journal sup/decisions.jsonl
python -m agent_firewall verify --journal sup/decisions.jsonl --trace sup/trace.jsonl --supervisor-state sup/state.db
```

Without `--keep-run-open` the proxy closes the run itself on a clean exit and the `supervisor close` step is not needed. `--supervisor-token-env <NAME>` reads the token from an environment variable instead of a file.
