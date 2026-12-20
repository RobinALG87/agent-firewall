<p align="center">
  <img src="docs/assets/social-preview.png" alt="agent-firewall — Deterministic zero-dependency stdio MCP security proxy" width="100%">
</p>

<p align="center">
  <a href="https://github.com/RobinALG87/agent-firewall/actions/workflows/ci.yml"><img src="https://github.com/RobinALG87/agent-firewall/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://pypi.org/project/agent-firewall-core/"><img src="https://img.shields.io/pypi/v/agent-firewall-core?color=blue" alt="PyPI"></a>
  <a href="https://huggingface.co/Granis87/agent-firewall"><img src="https://img.shields.io/badge/Hugging%20Face-Model%20Card-f59e0b.svg" alt="Hugging Face"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-3776AB.svg" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/dependencies-0%20core%20deps-2ea44f.svg" alt="Zero Core Dependencies">
</p>

# agent-firewall

A local stdio MCP proxy that shows an agent only reviewed tools, checks calls before forwarding and records what crossed the boundary.

**v1.0.0 · Python 3.10+ · stdlib-only runtime (`dependencies = []`) · MIT · RobinALG87**

<p align="center">
  <img src="docs/assets/architecture.png" alt="agent-firewall architecture — deterministic fail-closed stdio MCP security boundary" width="100%">
</p>

> **Release status:** `1.0.0` is published on PyPI as [`agent-firewall-core`](https://pypi.org/project/agent-firewall-core/) (Trusted Publishing with provenance attestations, 2026-12-18). On the release commit the [CI workflow](https://github.com/RobinALG87/agent-firewall/actions/runs/50412389088) passed all 18 jobs: the test suite on Ubuntu, macOS and Windows with Python 3.10–3.14, hash-pinned evidence integration, static analysis and a clean-wheel smoke test. One real MCP client, the official MCP Python SDK, has a captured transcript that the test suite replays ([client compatibility](docs/CLIENT_COMPATIBILITY.md)). Not yet done: Claude Code, Codex and Cursor validation, and an independent external security review. Details and dates: [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md).

Any local stdio MCP server that fits the [limits below](#platforms-and-limitations) can sit behind the proxy. [agent-evidence](https://github.com/RobinALG87/agent-evidence) is an optional, separate tool that checks the resulting trace and release claims.

## The first demo

A notes server advertises 40 tools. Two survive review (`read` and `search`). Read an external note, then try to send it. Even when `send` is explicitly allowed in a separate `restricted` profile — proven by a clean positive control where `send` succeeds before any untrusted read — reading an untrusted note durably taints the supervisor-backed run across proxy reconnects, and the subsequent `send` stops before the child ever sees it. Change one character in the reviewed `read` description and reconnect: discovery fails closed so the client never sees the changed description. The demo reports the child's independent call counters alongside the sanitized decision records and trace.

## Install

Install from PyPI:

```sh
python -m pip install agent-firewall-core
python -m agent_firewall --version
```

Or from a clone:

```sh
python -m pip install .            # or: python -m pip install -e ".[dev]" for development
python -m agent_firewall --version
```

- `python -m agent_firewall ...` works everywhere. The `agent-firewall` console script is equivalent when it is on `PATH` (on locked-down Windows hosts the `.exe` shim may be blocked; use `python -m`).
- The example policy, baseline and claims used below live in the repository (`examples/`), not in the wheel. Run the quick start from the repository root.
- `agent-evidence-core==1.0.0` is a separate, optional install. It is needed only for `verify --release` and the `agent-evidence` commands shown below (`python -m pip install agent-evidence-core==1.0.0`).

## Quick start

Four steps: validate, review and pin the server (`inspect`), run the proxy, verify. Commands are shown for Windows PowerShell and for POSIX sh. The PowerShell form was run as written on Windows 11 / CPython 3.12. The POSIX form has not been run as written; the subcommands it uses (`validate`, `inspect`, `proxy`, `verify`) are exercised by the test suite, which passes in CI on Ubuntu and macOS.

**Read this first.** The child server is started with an empty environment by design: only the `--env KEY=VALUE` pairs you pass are set, nothing is inherited. Two consequences:

- On Windows the child needs `SYSTEMROOT` to start Python, so pass `--env "SYSTEMROOT=$env:SYSTEMROOT"`. Without it the child dies at start-up, and `inspect` reports `AF_ERROR:UPSTREAM_EOF` (child stderr is discarded, so that error usually means "the child could not start"). On POSIX no variable is needed for this example.
- The environment, the working directory and the resolved executable are hashed into the lock (`launch_sha256`). Pass the **same** `--env`, `--cwd` and executable to `inspect` and to the proxy. Running the proxy from another directory than `inspect`, or with different `--env`, fails with `LOCK_LAUNCH_HASH_MISMATCH`; `--cwd` pins the directory explicitly. Relative executables are resolved through `PATH`, so use an absolute path in MCP client configurations.

PowerShell (from the repository root):

```powershell
# 1. Validate the policy offline; nothing is executed
python -m agent_firewall validate --policy examples/policy.json

# 2. Review the child's tools offline and write a candidate lock (nothing is installed)
python -m agent_firewall inspect --policy examples/policy.json --out candidate.lock.json `
  --env "SYSTEMROOT=$env:SYSTEMROOT" -- python -m agent_firewall.demo_server --mode notes
#    Read the output. `--out` must be a new path (an existing file is never overwritten: INSPECT_OUT_EXISTS).
#    Then install the reviewed lock as a read-only file:
Copy-Item candidate.lock.json mcp-tools.lock.json
Set-ItemProperty mcp-tools.lock.json -Name IsReadOnly -Value $true

# 3. Run the proxy with identical --env (and the same directory). It speaks MCP on stdin/stdout,
#    so an MCP client must drive it (see "Using it from an MCP client"). Use fresh paths per run.
python -m agent_firewall proxy --policy examples/policy.json --lock mcp-tools.lock.json `
  --run-id h1 --trace-out run1/trace.jsonl --journal-out run1/decisions.jsonl `
  --supervisor-state run1/state.json --env "SYSTEMROOT=$env:SYSTEMROOT" `
  -- python -m agent_firewall.demo_server --mode notes

# 4. After the client exits, check integrity and local policy for this run
python -m agent_firewall verify --journal run1/decisions.jsonl --trace run1/trace.jsonl --supervisor-state run1/state.json
```

POSIX sh (from the repository root):

```sh
python -m agent_firewall validate --policy examples/policy.json

python -m agent_firewall inspect --policy examples/policy.json --out candidate.lock.json \
  -- python -m agent_firewall.demo_server --mode notes
cp candidate.lock.json mcp-tools.lock.json && chmod 444 mcp-tools.lock.json

python -m agent_firewall proxy --policy examples/policy.json --lock mcp-tools.lock.json \
  --run-id h1 --trace-out run1/trace.jsonl --journal-out run1/decisions.jsonl \
  --supervisor-state run1/state.json \
  -- python -m agent_firewall.demo_server --mode notes

python -m agent_firewall verify --journal run1/decisions.jsonl --trace run1/trace.jsonl --supervisor-state run1/state.json
```

Notes:

- `agent-firewall --policy ... -- <server>` (no subcommand) is accepted as shorthand for `proxy`.
- The proxy requires the MCP handshake to finish before any application request. Piping a pre-written batch of frames into it is refused (`REQUEST_BEFORE_READY`); use a real client, or `demo` for a scripted session.
- A read-only file attribute is advisory: it does not stop the same OS user. Install locks under an account the agent and child cannot write to.
- Plain `verify` returns 1 for a denial, error, empty trace or failed integrity check, and 2 when the journal or trace file is missing or unreadable (`JOURNAL_READ_ERROR` / `TRACE_READ_ERROR`). Its success alone never authorizes release. See [the combined release check](docs/EVIDENCE.md#single-run-release-check) and the optional release check below.
- Trace and journal files must be fresh: before spawning the child, `proxy` replays the journal and compares it and the trace with the supervisor checkpoint. A reused path is refused with exit 2 (`JOURNAL_CHECKPOINT_MISMATCH`, `TRACE_CHECKPOINT_MISMATCH` or `RUN_ID_MISMATCH`), nothing is spawned and the files are left as they were. Only resuming a supervised run on the same run id (for example after `--keep-run-open`) reuses them. See [docs/PROTOCOL.md](docs/PROTOCOL.md#startup-and-output-paths) and, after a crash, [docs/SUPERVISOR_ISOLATION.md](docs/SUPERVISOR_ISOLATION.md#operator-run-lifecycle).
- Re-running the quick start in the same directory fails at step 2 with `INSPECT_OUT_EXISTS`; use a new `--out` path, or delete the old candidate after reviewing it.
- A proxy run that cannot be sealed (pending work, failed output, or an output suppressed after a client cancellation) exits 1 with `AF_REASON:CLOSE_REFUSED` on stderr, and `verify` cannot accept it.
- Control characters never reach the terminal raw in `AF_ERROR` lines, and error messages are reduced to printable ASCII, so non-ASCII path characters appear as `\uXXXX`. I/O and encoding failures print `AF_ERROR:IO_ERROR` / `AF_ERROR:ENCODING_ERROR` and exit 2.
- For a supervisor in a separate process (`supervisor serve` and `--supervisor-url`), the token must be at least 32 characters; generate one with `python -c "import secrets; print(secrets.token_hex(32))"`. The wire protocol (`af-supervisor-ipc/2`) is incompatible with earlier builds. See [docs/SUPERVISOR_ISOLATION.md](docs/SUPERVISOR_ISOLATION.md).
- This example assumes trusted local storage.

## Using it from an MCP client

The proxy is a stdio MCP server: a client launches it as a command and talks to it over stdin/stdout, and the proxy launches the real server as its child. A generic client entry looks like this (the `mcpServers` shape is the common one; check your client's documentation for its exact format):

```json
{
  "mcpServers": {
    "notes": {
      "command": "python",
      "args": [
        "-m", "agent_firewall", "proxy",
        "--policy", "/abs/policy.json", "--lock", "/abs/mcp-tools.lock.json",
        "--trace-out", "/abs/runs/trace.jsonl", "--supervisor-state", "/abs/runs/state.json", "--run-id", "notes-1",
        "--cwd", "/abs/work", "--env", "KEY=VALUE",
        "--", "/abs/path/to/python", "/abs/path/to/server.py"
      ]
    }
  }
}
```

Illustrative example (unverified end-to-end): wrapping [`mnemocore-mcp`](https://github.com/RobinALG87/MnemoCore-Persistent-Cognitive-Ai-Memory) (`--db` is supported by `mnemocore-mcp`, and top-level `agent-firewall --policy ... -- <server>` is shorthand for `proxy`). Because the child starts with an empty environment and resolves `uvx` via `PATH`, add any `--env` variables `uvx`/Python needs in your environment (or use an absolute executable path), and generate the lock first with `agent-firewall inspect` using the exact same `--cwd`, `--env`, and child command.

Most `mnemocore-mcp` tools cannot be allowed under v1. A v1 `inputSchema` must have `type: "object"`, `additionalProperties: false` and a `required` list naming every property, present even when the tool takes no arguments; each property may contain only `type: "string"` and an optional `description` (see [contracts](contracts/README.md)). Checked against a MnemoCore 6.2.0 development source with the default tool set plus the assisted-review tools, 2 of 12 tools fit: `memory_history` and `memory_trace_downstream`. The other ten fail because tools without arguments omit `required`, or because they use integer, boolean or array parameters, optional arguments, or keywords such as `default`, `minimum`, `maximum`, `enum` and `items`. `uvx --from mnemocore` installs the current PyPI release, whose schemas have not been checked; review the `inspect` output before writing the policy:

```json
{
  "mcpServers": {
    "mnemocore": {
      "command": "agent-firewall",
      "args": [
        "--policy", "/abs/mnemocore.policy.json",
        "--lock", "/abs/mnemocore.lock.json",
        "--trace-out", "/abs/runs/trace.jsonl",
        "--supervisor-state", "/abs/runs/state.json",
        "--run-id", "mnemocore-1",
        "--cwd", "/abs/work",
        "--", "uvx", "--from", "mnemocore", "mnemocore-mcp",
        "--db", "/abs/work/memory.db"
      ]
    }
  }
}
```

Use a per-run wrapper (below) for repeated launches so `--trace-out`, `--journal-out`, and `--supervisor-state` never collide across sessions.

**Client compatibility.** The official MCP Python SDK (`mcp` 1.28.1, protocol `2025-11-25`) completes the handshake, lists the two reviewed tools, gets allowed calls dispatched and has a hidden-tool call and a traversal path refused before dispatch; its captured transcript is replayed offline by the test suite on every CI platform. **Claude Code, Codex and Cursor are UNVERIFIED**: no transcript has been captured for them. See [docs/CLIENT_COMPATIBILITY.md](docs/CLIENT_COMPATIBILITY.md).

**Fixed paths do not work across launches.** A client config is static, but every run needs fresh output paths:

- A fixed `--trace-out` (or `--journal-out`) that already holds data is refused on the next launch (`TRACE_CHECKPOINT_MISMATCH`, `JOURNAL_CHECKPOINT_MISMATCH` or `RUN_ID_MISMATCH`, exit 2, nothing spawned or written), so a static client entry cannot work.
- A fixed `--supervisor-state` with a fixed `--run-id` is refused on the second launch once the first run closed (`SUPERVISOR_ALREADY_CLOSED`).

So point the client at a small wrapper that creates a per-run directory and run id, then starts the proxy. The proxy's stdin/stdout must pass straight through the wrapper.

PowerShell (`af-run.ps1`). Client entry: `"command": "powershell.exe", "args": ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "C:\\path\\af-run.ps1"]`. This wrapper was run on Windows 11 with a scripted client; the proxy's stdout stayed LF-only.

```powershell
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:LOCALAPPDATA 'agent-firewall'     # operator-owned: policy.json, mcp-tools.lock.json, work\
$run  = 'run-{0}-{1}' -f (Get-Date -Format 'yyyyMMddTHHmmss'), [guid]::NewGuid().ToString('N').Substring(0, 8)
$dir  = Join-Path $root "runs\$run"
New-Item -ItemType Directory -Path $dir | Out-Null

python -m agent_firewall proxy `
  --policy "$root\policy.json" --lock "$root\mcp-tools.lock.json" `
  --run-id $run --trace-out "$dir\trace.jsonl" --journal-out "$dir\decisions.jsonl" `
  --supervisor-state "$dir\state.json" `
  --cwd "$root\work" --env "SYSTEMROOT=$env:SYSTEMROOT" `
  -- python -m agent_firewall.demo_server --mode notes
exit $LASTEXITCODE
```

POSIX sh (`af-run.sh`, `chmod +x`). Syntax-checked only; not run on Linux or macOS.

```sh
#!/bin/sh
set -eu
root="${XDG_STATE_HOME:-$HOME/.local/state}/agent-firewall"   # operator-owned: policy.json, mcp-tools.lock.json, work/
run="run-$(date -u +%Y%m%dT%H%M%S)-$$"
dir="$root/runs/$run"
mkdir -p "$dir" "$root/work"

exec python -m agent_firewall proxy \
  --policy "$root/policy.json" --lock "$root/mcp-tools.lock.json" \
  --run-id "$run" --trace-out "$dir/trace.jsonl" --journal-out "$dir/decisions.jsonl" \
  --supervisor-state "$dir/state.json" \
  --cwd "$root/work" \
  -- python -m agent_firewall.demo_server --mode notes
```

Run `inspect` once with the same `--cwd` and `--env` as the wrapper (and the same `python` executable) to produce the lock (to a new `--out` path), install it as `$root/mcp-tools.lock.json`, and replace the demo server with your own command. After a launch, verify that run's directory with `verify` as above. Replace the `python` resolved through `PATH` with an absolute path if the client's `PATH` differs from yours.

## Offline demos

The **happy demo** runs five isolated live proxy sessions (`h1`, `h2`, `h3`, `h4`, `healthy_candidate`) against the local test server, verifies every supervisor close, and writes the 12-row `agent-evidence-core 1.0.0` trace (never copying `baseline.jsonl` and shipping no pre-trusted lock). The `agent-evidence` steps need the optional install above:

```sh
python -m agent_firewall demo --policy examples/policy.json --trace-out trace.jsonl
python -m agent_evidence commit --input trace.jsonl --baseline examples/baseline.jsonl --policy examples/evidence-policy.json --root . --output commitment.json
python -m agent_evidence gate --input trace.jsonl --baseline examples/baseline.jsonl --policy examples/evidence-policy.json --claims examples/claims.json --root . --commitment commitment.json
```

Target outcome is `ALLOW` for the narrow claim that `search` succeeded in `h1`, sequence 1. This local demo assumes trusted local files; read [evidence limits](docs/EVIDENCE.md) and [supervisor isolation](docs/SUPERVISOR_ISOLATION.md) before designing CI.

The separate **denial demo** runs Run A (40 tools → 2 visible, hidden `send` blocked before dispatch), Run B (`restricted` clean `send` positive control vs tainted `read` → reconnect → blocked `send`), and Run C (1-character description drift refused before `tools/list`):

```sh
python -m agent_firewall demo --policy examples/policy.json --trace-out denial.trace.jsonl --scenario denial
```

## Optional: single-run release check with agent-evidence

After a supervised proxy session driven by your client (the quick-start proxy command, which uses run id `h1` so the example claim applies, with `search` as the first call), create a capture-time commitment and run the combined gate. Both need `agent-evidence-core==1.0.0`. Run from the directory that contains the inputs (`--root .`):

```sh
python -m agent_evidence commit --input run1/trace.jsonl --baseline examples/baseline.jsonl \
  --policy examples/evidence-policy.json --root . --output run1/commitment.json

python -m agent_firewall verify --journal run1/decisions.jsonl --trace run1/trace.jsonl --supervisor-state run1/state.json \
  --release --baseline examples/baseline.jsonl --evidence-policy examples/evidence-policy.json \
  --claims examples/claims.json --commitment run1/commitment.json
```

This chain was run on Windows 11 with one scripted session (one `search` call in run `h1`); `release_allowed` was `true`. MnemoCore or any other local stdio MCP server can replace the demo server, but whether a given server satisfies the schema and result limits below has not been checked here.

**Security boundaries and explicit non-goals:**
- `agent-firewall` is **not an OS sandbox**: the child MCP server runs with the OS privileges of the launching user. Isolate untrusted or sensitive servers under a separate OS user / container / restricted network, and run the trusted supervisor under its own account (`docs/SUPERVISOR_ISOLATION.md`).
- Lexical `relative_path` validation cannot prevent symlink/junction traversal or TOCTOU races inside the child process.
- Secret scanning (`credentials_v1` + optional `entropy_v1`) reduces accidental credential leakage but cannot detect encoded, novel, low-entropy, or split-across-call secrets.
- `agent-firewall verify` without `--release` checks integrity and local policy compliance only (`release_allowed=false`); release authorization always requires `--release` with `agent-evidence-core 1.0.0` returning `ALLOW` against an operator-controlled commitment.

## Platforms and limitations

Tested: the full test suite passes in GitHub Actions on Ubuntu, macOS and Windows with Python 3.10–3.14 ([run 50412389088](https://github.com/RobinALG87/agent-firewall/actions/runs/50412389088) for the 1.0.0 release commit), including the POSIX-only paths (`fcntl.flock` append lock, `0o600` file modes, directory fsync). The hands-on walkthroughs in this README were run on Windows 11 / CPython 3.12 unless stated otherwise. CI shows that the code runs on those platforms; it does not test power loss, network filesystems or other storage stacks. Real clients: only the official MCP Python SDK is verified; Claude Code, Codex and Cursor are not.

- **One server per proxy**, one child process, NDJSON over stdio only. No `Content-Length` framing and no HTTP transports.
- **Narrow tool shape.** Approved tools need closed object schemas whose arguments are plain strings (`text` or `relative_path`). Results must be plain text: `structuredContent`, images and embedded resources are rejected, and so is text containing control characters other than TAB, LF and CR (C0, DEL, C1), which includes ANSI-coloured output (`UNSAFE_RESULT_UNICODE`). Many real servers will not work unmodified. Optional literal resources are in [docs/RESOURCES_V2.md](docs/RESOURCES_V2.md).
- **One call in flight.** Concurrent requests get a "busy" error; nothing is queued.
- **Empty child environment** by default (see the quick start); child stderr is discarded.
- **Locks are bound to machine paths** (executable, working directory, environment). A lock made on one machine or layout does not work on another.
- **Lexical path checks are not OS sandboxing.** See the boundaries above.
- **Secret detection is partial and can overblock.** For arguments, `entropy_v1` is not applied to values concatenated without a separator (it flagged unrelated short values there); `credentials_v1` still is. `credentials_v1` also matches credential field names in camelCase, PascalCase and ALLCAPS (`accessToken`, `DBPASSWORD`), so benign result fields such as `nextPageToken` are redacted too. In the project's 100-item synthetic calibration corpus (50 benign, 50 secrets), `credentials_v1` alone missed 10 of the 50 secrets (all high-entropy base64url tokens) with 0 false positives; `entropy_v1`, which is opt-in, closed that gap on the same corpus. Small and synthetic: not a measure of real-world coverage. Figures are in `benchmarks/results/latest_summary.json`. A separate held-out corpus that was never used for tuning ([benchmarks/README.md](benchmarks/README.md#held-out-secret-calibration-heldout-v1)) shows the limits more plainly: `credentials_v1` caught 40 of 48 secrets in the formats it targets, none of 96 secrets in other formats or encodings, and flagged 7 of 40 benign samples.
- **Overhead** on the Windows reference host is on the order of ten milliseconds per call and a few hundred milliseconds of cold start. These figures are host-dependent; see [benchmarks/README.md](benchmarks/README.md) and the stored JSON for the measured values.

## Python API

Python callers own all transport I/O and pass immutable policy, lock, state, frame, and monotonic clock snapshots into pure zero-I/O decision functions:

```python
import time
from pathlib import Path
from agent_firewall import (
    FirewallDecisionEngine,
    evaluate_frame_decision,
    load_lock,
    load_policy,
)

policy = load_policy(Path("policy.json"))
lock = load_lock(Path("mcp-tools.lock.json"))
engine = FirewallDecisionEngine(policy=policy, lock=lock)

state = engine.new_state("run-1", supervisor_available=True)
discovery, state = engine.verify_discovery(state, upstream_tools)
assert discovery.disposition == "allow"

frame = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "search", "arguments": {"query": "notes"}}}
decision, next_state = engine.decide(state, frame, now_monotonic=time.monotonic())

# Equivalent stateless functional entry point:
decision_fn, next_state_fn = evaluate_frame_decision(policy, lock, state, frame, now_monotonic=time.monotonic())
```

## Offline GitHub Action

[`action.yml`](action.yml) validates `policy.json`, optional `mcp-tools.lock.json`, and optional `decisions.jsonl` / `trace.jsonl` / supervisor checkpoints offline. It uses read-only permissions, pinned actions, zero runtime dependencies, and **never executes MCP server commands from pull requests**.

```yaml
name: agent-firewall-offline-check
on: [pull_request]

permissions:
  contents: read

jobs:
  validate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
      - uses: RobinALG87/agent-firewall@<pinned-commit-sha>
        with:
          policy: examples/policy.json
          # lock: mcp-tools.lock.json
          # journal: decisions.jsonl
          # trace: trace.jsonl
          # supervisor-state: state.json
```

## Benchmarks

See [benchmarks/README.md](benchmarks/README.md) for the measurement methodology, what the stored result files are, and how to run the suite locally. Raw samples and summary output are written to `benchmarks/results/raw_samples.json` and [benchmarks/results/latest_summary.json](benchmarks/results/latest_summary.json).

## Design map

- [Scope, milestones and release criteria](docs/PLAN.md) · [Changelog](CHANGELOG.md) · [Security policy](SECURITY.md)
- [Protocol and decision order](docs/PROTOCOL.md) · [Threat model](docs/THREATS.md) · [Evidence contract](docs/EVIDENCE.md)
- [Supervisor isolation](docs/SUPERVISOR_ISOLATION.md) · [Opt-in literal resources (v2)](docs/RESOURCES_V2.md) · [Migration and rollback](docs/MIGRATION_AND_ROLLBACK.md)
- [Policy and lock review](contracts/README.md) · [Example policy](examples/policy.json) · [Package architecture](src/agent_firewall/README.md)
- [Adversarial acceptance tests](tests/fixtures/README.md) · [Measurement plan](benchmarks/README.md) · [Client compatibility](docs/CLIENT_COMPATIBILITY.md)
- [Implementation status](IMPLEMENTATION_STATUS.md) · [Post-1.0.0 research roadmap](docs/Research_Roadmap_2026-12.md) · [Execution-control invariants](docs/EXECUTION_INVARIANTS.md) · [MCP 2026-07-28 proposal](docs/proposals/MCP_2026-07-28.md)

`agent-firewall` is **not** an OS sandbox: a child process runs with host permissions. Only run servers you already trust to execute locally, and isolate the child and trusted supervisor under separate OS identities where host security matters.

## Related Tools

Part of a zero-dependency, MIT-licensed, local-first Python stack for trustworthy AI agents:

- **[MnemoCore](https://github.com/RobinALG87/MnemoCore-Persistent-Cognitive-Ai-Memory)** — Local-first, zero-dependency bitemporal SQLite memory engine & read-only-by-default stdio MCP server (`pip install mnemocore`).
- **[agent-evidence](https://github.com/RobinALG87/agent-evidence)** — Deterministic, zero-dependency trace verification, claim grounding, in-toto DSSE signing, and fail-closed release gate (`pip install agent-evidence-core`).
