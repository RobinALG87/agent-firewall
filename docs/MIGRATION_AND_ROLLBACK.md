# Migration and Rollback Guide

## Policy & Lock Compatibility Matrix

| Policy Version | Lock Version | Capabilities | Status |
|---|---|---|---|
| `1` (`contracts/policy.schema.json`) | `1` (`contracts/mcp-tools.lock.schema.json`) | Closed tool allowlist (`read_only`, `restricted`), NDJSON framing, 3-field tool descriptors, run-scoped taint, `credentials_v1` + optional `entropy_v1` | Frozen for v1.0 |
| `2` (`contracts/policy.v2.schema.json`) | `2` (`contracts/mcp-tools.lock.v2.schema.json`) | Everything in v1 + opt-in reviewed literal `resources` (`resources/list`, `resources/read`) | Opt-in extension |

`policy.version` and `lock.version` must always match. Cross-version mixing fails closed at startup.

## Upgrading from 1.0.0rc2 to 1.0.0rc3

Policy and lock files do not change. Nothing was published before, so this applies to local builds only. Checked on Windows 11 / CPython 3.12 only.

- **Socket supervisor**: the wire protocol is now `af-supervisor-ipc/2`. Upgrade `supervisor serve` and every proxy that uses `--supervisor-url` together; a mixed pair fails with `SUPERVISOR_PROTOCOL_MISMATCH`.
- **Tokens**: replace tokens shorter than 32 characters (`SUPERVISOR_INVALID_TOKEN`). Generate one with `python -c "import secrets; print(secrets.token_hex(32))"`.
- **State files**: a legacy flat-JSON supervisor state can still be read, inspected and verified, but cannot be resumed for writing (`SUPERVISOR_LEGACY_STATE_READ_ONLY`). Finish or abandon such a run and start new runs with a new run id and a fresh state file.
- **`inspect --out`** refuses an existing path (`INSPECT_OUT_EXISTS`) and the `--diff` lock itself (`INSPECT_OUT_IS_DIFF_LOCK`). Write the candidate to a new path and move it into place after review.
- **`verify`** exits 2, not 1, when the journal or trace file is missing or unreadable. Scripts that treat exit 1 as "missing" need updating; exit 1 still means an existing run failed verification.
- **`supervisor close`** now needs the journal to exist and to match the checkpoint (`JOURNAL_MISSING`, `CLOSE_JOURNAL_MISMATCH`), and refuses if the checkpoint changed while it ran (`SUPERVISOR_CONCURRENT_WRITER`).
- **Reused trace and journal paths** are refused at start (exit 2: `JOURNAL_CHECKPOINT_MISMATCH`, `TRACE_CHECKPOINT_MISMATCH`, `RUN_ID_MISMATCH`), where earlier builds appended silently. Launchers with fixed `--trace-out` / `--journal-out` need per-run paths (see the wrapper in the README). Journal and trace appends are also guarded against a second writer (`JOURNAL_CONCURRENT_WRITER`, `TRACE_CONCURRENT_WRITER`). After a crash between a journal append and the supervisor acknowledgement, the run cannot be resumed or sealed: keep its files and start a new run id with new state, journal and trace paths.
- **Socket supervisor timing**: hello and authentication now have a 1 s handshake deadline, and connections over the cap wait up to that long for a slot instead of being dropped. A leftover `.<name>.*.creating` file next to a supervisor state file (crash during creation) is harmless and may be deleted.
- **Arguments**: `entropy_v1` no longer scans values concatenated without a separator; credential patterns still do.
- **Results**: tool servers whose result text contains control characters (for example ANSI colour codes) are now denied (`UNSAFE_RESULT_UNICODE`, `UNSAFE_RESOURCE_TEXT`). A lock whose approved descriptors contain them can no longer be produced or used (`DESCRIPTOR_UNSAFE_TEXT`).
- **Redaction**: `credentials_v1` now also matches camelCase, PascalCase and ALLCAPS field names such as `accessToken`, so result fields such as `nextPageToken` are redacted. Bearer boundaries and CR/LF around credential assignments are covered as well. Re-test servers that return such fields.
- **Discovery EOF**: EOF with queued client input during discovery now aborts before those requests are answered or dispatched. Keep stdin open until pipelined responses arrive; EOF with no queued input retains the clean-close path.
- **Inspect containment**: secret-bearing initialize instructions, hidden tool names and resource URIs are rejected before review (`DESCRIPTOR_SECRET_DETECTED`). Inspect also enforces a bounded stdout queue and total byte budget (`UPSTREAM_BYTES_EXCEEDED`).
- **Literal URIs**: query dot-segments and nested percent-encoded traversal are rejected in addition to the earlier path checks. Re-review any existing v2 URI that uses these forms.
- **Budgets**: malformed `tools/call` and `resources/read` requests now count against `session_calls` and `calls_per_minute`.
- **Unsealed runs**: a run that cannot be sealed now exits 1 with `AF_REASON:CLOSE_REFUSED` on stderr, where it previously reported a clean close.
- **Python API on Windows**: the proxy no longer installs an event-loop policy.

## Migrating from Policy v1 to Policy v2 (Opt-In Literal Resources)

1. Copy your reviewed `policy.json` to a staging path and update `"version": 1` to `"version": 2`.
2. Add the `"resources"` array listing exact literal URIs and byte caps:
   ```json
   "resources": [
     { "uri": "note://public/readme.txt", "max_bytes": 16384 }
   ]
   ```
3. Run the offline operator review ceremony to inspect every tool and resource descriptor and generate a candidate v2 lock:
   ```sh
   python -m agent_firewall inspect --policy policy.v2.json --out candidate.lock.v2.json \
     --cwd /abs/work --env KEY=VALUE -- /abs/path/to/server
   ```
   The child starts with an empty environment: only the `--env` pairs are set (on Windows add `--env "SYSTEMROOT=$env:SYSTEMROOT"` in PowerShell, or `--env SYSTEMROOT=%SYSTEMROOT%` in cmd). The working directory, environment and resolved executable are hashed into the lock, so pass the same `--cwd`, `--env` and executable to the proxy later. `AF_ERROR:UPSTREAM_EOF` during inspect usually means the child could not start (child stderr is discarded).
4. Review the rendered escaped metadata, code point highlights, and diffs offline.
5. Validate offline before installing:
   ```sh
   python -m agent_firewall validate --policy policy.v2.json --lock candidate.lock.v2.json
   ```
6. Atomically install the reviewed policy and v2 lock under operator-owned read-only permissions.

## Updating an Approved Tool or Server Binary

Because `mcp-tools.lock.json` binds `policy_sha256`, `launch_sha256`, and every approved tool's exact 3-field `af-json-v1+sha256` digest:
1. Run `python -m agent_firewall inspect --policy policy.json --diff mcp-tools.lock.json --out candidate.lock.json --cwd /abs/work --env KEY=VALUE -- /abs/path/to/server` with the same `--cwd`, `--env` and executable as the proxy uses (otherwise the new lock's launch hash will not match the proxy's, `LOCK_LAUNCH_HASH_MISMATCH`). `--out` must be a new path: an existing file is never overwritten (`INSPECT_OUT_EXISTS`), nor is the `--diff` lock (`INSPECT_OUT_IS_DIFF_LOCK`).
2. Verify why each changed digest differs (never rubber-stamp unexpected description or schema diffs).
3. Install `candidate.lock.json` only after review. Never hot-repin inside an active run.

## Rollback Procedure

Package installation holds no state. Runtime state lives in the files you pass to the CLI: policy, lock, trace, journal and the supervisor state file. The supervisor state file is a SQLite database (WAL mode, `synchronous=FULL`) in current builds; legacy flat-JSON checkpoints from earlier builds are read-only (they can be inspected and verified, not resumed).

1. **Rollback Policy/Lock**: Restore the previous immutable pair (`policy.json` + matching `mcp-tools.lock.json`) from version control. Re-run `python -m agent_firewall validate --policy policy.json --lock mcp-tools.lock.json`.
2. **Rollback Package Version**: Nothing is published on PyPI and there is no previous release, so `pip install agent-firewall==<version>` does not work. Install the earlier build from a wheel or sdist you kept, or from a git tag, by path or URL:
   ```sh
   python -m pip install --no-deps --force-reinstall ./agent_firewall-<previous-version>-py3-none-any.whl
   # or: python -m pip install --no-deps --force-reinstall "git+https://github.com/RobinALG87/agent-firewall@<tag>"
   ```
   A build that predates the SQLite supervisor state cannot read the current supervisor state file, and a socket supervisor and its proxies must run the same IPC protocol (`af-supervisor-ipc/2` from 1.0.0rc3). Never roll the package back in the middle of a run across a supervisor-state format change: finish and close the run first, or abandon it, and start a new run id with fresh journal, trace and supervisor state files under the older build.
3. **Rollback From Active Tainted Run**: Do **not** edit or truncate the supervisor state file, `decisions.jsonl` or `trace.jsonl` to "clear" taint or recover from a crash (the proxy refuses to start on files that no longer match the checkpoint). Dispose of the tainted agent context completely, archive the failed run's journal/trace for audit, and initialize a brand-new operator `run_id` with fresh journal, trace, and supervisor state files.
