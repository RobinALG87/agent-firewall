# Implementation Status — agent-firewall

**Current release**: **`1.0.0`** (stable), published on PyPI as `agent-firewall-core`
**Identity**: RobinALG87 · MIT License · Python 3.10+ · Zero core runtime dependencies (`dependencies = []`)

Sections are dated. Only "Current release" and "Open verification items" describe the present; every section marked *historical* records what was true on its date and is kept unedited as evidence.

## Current release: `1.0.0` (status checked 2026-12-20)

Version → CI → publish → what remains, in that order:

| Step | Evidence |
|---|---|
| Version | `pyproject.toml` and `agent_firewall.__version__` = `1.0.0`; tag `v1.0.0` on `main` @ `12e30a9`; GitHub Release published 2026-12-18T23:42:49Z |
| CI on the release commit | [CI run 50412389088](https://github.com/RobinALG87/agent-firewall/actions/runs/50412389088): **18/18 jobs passed** — test suite on Ubuntu, macOS and Windows × Python 3.10, 3.11, 3.12, 3.13, 3.14 (562 passed on each Linux/macOS job, 558 passed + 4 Windows-only skips on each Windows job), hash-pinned evidence integration (`agent-evidence-core==1.0.0`), Ruff/mypy (`--platform linux --python-version 3.10`)/Bandit, clean-wheel smoke test and offline Action |
| Publish | [Release run 50412439349](https://github.com/RobinALG87/agent-firewall/actions/runs/50412439349): 2/2 jobs passed (test + build, then Trusted Publishing from the protected `pypi` environment) |
| PyPI files | `agent_firewall_core-1.0.0-py3-none-any.whl` sha256 `6eba08fa394eda84bb75ab551bee6d222f2a06d9ebfa92a7635491500d4afde7`; `agent_firewall_core-1.0.0.tar.gz` sha256 `02edf486a822a5367e4abbc7619ebfa13e1c2e0ec68c8ea5650bc20d8a0169a0`; both uploaded 2026-12-18 and both with a PyPI provenance attestation (integrity API, HTTP 200) |

What the CI result does and does not show:

- **Shown**: the full suite, including the POSIX-only paths that were never run before 1.0.0 (`fcntl.flock` append lock and its contention test, `0o600` journal/trace/state file modes, parent-directory fsync, `select`-based stdin polling, `O_NONBLOCK` FIFO handling), passes on GitHub-hosted Ubuntu and macOS runners with every supported Python version.
- **Not shown**: behaviour under power loss or a crash of the OS, on network or other filesystems, under another user's account or with real MCP clients other than the one listed below. "Ran on platform X" is not "durable under power loss on platform X": the journal, trace and SQLite supervisor state use `fsync` and `PRAGMA synchronous=FULL`, and durability then depends on the storage stack honouring those flushes. That has not been tested.

## Open verification items

- **Real MCP clients**: the official MCP Python SDK (`mcp` 1.28.1) has a captured transcript that the test suite replays offline ([docs/CLIENT_COMPATIBILITY.md](docs/CLIENT_COMPATIBILITY.md)). Claude Code, Codex CLI and Cursor: UNVERIFIED.
- **Independent external security review**: not done. There is no reviewer or date yet.
- **Performance**: the stored benchmark is from the `1.0.0rc3` build (`provenance.package_version`, `git_revision: null`, Windows 11, a host under concurrent load). Its 4 KiB paired p95 delta of 17.22 ms misses the < 5 ms target; it has not been re-measured on a tagged `1.0.0` checkout.
- **Secret detection beyond the development corpus**: measured on the held-out corpus `heldout-v1` (`benchmarks/README.md`); it shows the documented gaps, not real-world coverage.
- **Release classifier**: `pyproject.toml` was changed from `Development Status :: 4 - Beta` to `Development Status :: 5 - Production/Stable` in PR #9. Classifiers are part of the published metadata, so the change takes effect with the next release; `1.0.0` on PyPI still says `4 - Beta`.
- **Post-1.0.0 roadmap**: [docs/Research_Roadmap_2026-12.md](docs/Research_Roadmap_2026-12.md).

## Architectural Decisions & Contract Resolutions

1. **Versioning**:
   - `1.0.0rc1`–`1.0.0rc3` were local release candidates (never published). `1.0.0` is the first published release; the rc sections below are historical evidence, not the current result.
2. **Closed v1 Policy + Versioned v2 Extension for Opt-In Literal Resources**:
   - `contracts/policy.schema.json` (v1) and `contracts/mcp-tools.lock.schema.json` (v1) remain strictly closed; any unknown key fails closed at startup.
   - Opt-in literal resources (`resources/list`, `resources/read`) use Policy v2 (`contracts/policy.v2.schema.json`) and Lock v2 (`contracts/mcp-tools.lock.v2.schema.json`), requiring exact ASCII literal URIs (rejecting templates, `*` wildcards, fragments, credentials, backslashes, path/query dot-traversal segments, and nested percent-encoded traversal), text-only payloads, matching returned URI, and pre-dispatch taint before read.
3. **Separated Verification & Release Gate (`verify` vs `verify --release`)**:
   - `verify` JSON separates `integrity_verified`, `policy_compliant`, and `release_allowed`.
   - Plain `verify` always returns `release_allowed=false`. Only `verify --release` invokes `agent-evidence-core==1.0.0`, requiring operator-controlled `--baseline`, `--evidence-policy`, `--claims`, and `--commitment`, and verifying exact trace byte digests before and after `release_decision`.
4. **SQLite WAL Durable Supervisor (`FileSupervisor`) + Loopback IPC (`SocketSupervisorServer`)**:
   - `FileSupervisor` uses stdlib SQLite WAL (`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000`) with `PRAGMA wal_checkpoint(TRUNCATE)` and handle release on `ack_close`, plus transparent backward compatibility with legacy flat JSON checkpoint files.
   - Provides OS-level multi-process locking and removes the per-call `os.replace` of the earlier flat-JSON checkpoint. Durability relies on `synchronous=FULL` and on the storage stack honouring flushes; power-loss behaviour has not been tested. Production deployments still require separate OS user isolation (`docs/SUPERVISOR_ISOLATION.md`).
5. **Isolated Offline GitHub Action (`action.yml`)**:
   - Executes `python -I -S "$GITHUB_ACTION_PATH/.github/offline_check.py"` so untrusted PR checkouts cannot hijack imports or invoke `--release`.

## Milestone Tracker

| Phase | Scope | Status | Verification Evidence |
|---|---|---|---|
| Phase 0–2 | Core package, canonical `af-json-v1`, NDJSON framing, policy/lock/validators/secrets, pure engine, asyncio stdio proxy, journal/supervisor, inspect, CLI | DONE | All unit and live-stdio tests passing |
| Phase 3 | 19-row adversarial matrix (23 test cases), real `agent-evidence-core 1.0.0` integration, v2 literal resources, Python API, offline GitHub Action | DONE | 23/23 adversarial matrix; 7/7 hash-pinned PyPI `agent-evidence-core==1.0.0` integration tests (`AF_REQUIRE_EVIDENCE=1`) |
| Phase 4 | Benchmarks + raw samples, packaging, docs, CI workflow | DONE | `benchmarks/results/latest_summary.json` & `raw_samples.json`, `README.md`, `CHANGELOG.md`, `SECURITY.md`, `docs/EVIDENCE.md`, `docs/SUPERVISOR_ISOLATION.md`, `docs/MIGRATION_AND_ROLLBACK.md` |
| Phase 5 | First adversarial audit + Codex review (`verify --release`, `python -I -S`, hash-pinned CI evidence job, `profile_exchange.py`) | DONE | All 5 audit findings + Codex hardening verified (371/371) |
| Phase 6 (`1.0.0rc2`, historical) | Second defensive audit, SQLite WAL latency optimization, `1.0.0rc2` build & clean venv smoke test, README suite chain demo, PyPI recheck | DONE | 0 Critical/High/Medium findings; 4 Low hardening fixes + regression tests; 4 KiB p95 delta reduced from 27.68 ms to **15.09 ms** (-45.5%); **373/373** tests passing; `1.0.0rc2` dist built and verified |
| Phase 7 (`1.0.0rc3`, historical) | Third internal review (five parallel reviewers, then an independent review of the fixes) and release hardening: proxy lifecycle/output/deadlines, supervisor compare-and-swap and HMAC mutual authentication, guarded journal/trace appends and start-up checkpoint check, inspect containment, secrets, URI validation, CI/packaging | DONE (local host only) | 0 Critical/High findings; all reproduced Medium findings fixed with regression tests; **558 passed + 3 skipped** core; **7/7** hash-pinned evidence; Ruff/mypy/Bandit clean; `1.0.0rc3` dist rebuilt; external gates remain open |
| Release `1.0.0` | Git history, CI on three OSes × five Python versions, Trusted Publishing to PyPI with provenance, GitHub Release | DONE (2026-12-18) | CI run 50412389088 (18/18), release run 50412439349 (2/2), PyPI files and attestations above |

## Historical: local verification of `1.0.0rc3` (2026-12-17, before Git and CI)

*Historical record, kept unedited. Several statements below were superseded by the 1.0.0 release (Git, CI and PyPI publishing happened; the POSIX paths now run in CI). Use "Current release" above.*

- **Core suite**: `python -m pytest -q --basetemp=<fresh-temp> --ignore=tests/test_evidence_integration.py` → **558 passed, 3 skipped, 0 failures/errors** (561 collected; JUnit-verified). The three skips are platform-specific tests, not hidden failures.
- **Evidence integration**: clean `/tmp` venv, `pip install --only-binary=:all: --require-hashes -r .github/requirements-evidence.txt`, `AF_REQUIRE_EVIDENCE=1` → **7/7 passed** with `agent-evidence-core==1.0.0` (sha256 `fa89f3d8bfe866b07667d922c904107ba88706bba131e591e0e4658dc1c0168b`). The global 0.1.0 installation was not used.
- **Static analysis**: Ruff **0 issues**; mypy **0 issues** (18 files) for `--platform linux --python-version 3.10`, `--platform win32`, and `--platform darwin --python-version 3.14`; Bandit **0 Medium / 0 High** (17 Low, 10,721 LOC).
- **Benchmark** (`benchmarks/run_benchmarks.py`, seed `20261217`, results stored in `benchmarks/results/` with `package_version` `1.0.0rc3`, 186.39 s on a host under concurrent load): 4 KiB paired delta vs direct median/p95/p99 **15.13/17.22/18.35 ms**; peak RSS **28.47 MB**; `credentials_v1` alone **0/50 false positives, 10/50 missed**; `credentials_v1+entropy_v1` **0/50 false positives and 0/50 missed**. Latency on this host varies substantially between runs (an earlier rc3 run on the same host, not stored, measured 8.07/11.68/14.49 ms); treat the figures as indicative. The <5 ms p95 target remains unmet; no durability setting was weakened.
- **Release hardening covered by regression tests**: output-failure latching, discovery/EOF abort ordering, absolute child deadlines, nonblocking/bounded client writer close, inspect metadata rejection and stdout budgets, journal wrong-type rejection, credential boundary/multiline detection, closed-engine and malformed-discovery handling, URI query/nested-encoding rejection, and demo CLI/error-ID behavior.
- **CLI smoke**: `agent-firewall --version` reports `1.0.0rc3`; `validate --policy examples/policy.json` returns `status: ok`; `demo --scenario happy` completes all five sessions with `all_supervisors_verified: true` and 12 trace rows.
- **Release artifacts (`dist/`, SHA-256)**: `b0ad5d623b0fb2a0bd97524d24e385e66d6e98b61d2c3fcad75d0ad44a22100a  agent_firewall-1.0.0rc3-py3-none-any.whl`, `c339b46063017dbf7f477aa3fb4733468b59b48c5687338dd03256712215426c  agent_firewall-1.0.0rc3.tar.gz` (`twine check`: PASSED for both). Built from a clean copy of the tree; the sdist contains no `handoffs/` or cache files. Clean `--no-deps` venv outside the source tree: no runtime requirements, `--version` reports `1.0.0rc3`, `validate` OK, `demo` happy and denial scenarios exit 0. The stale rc2 artifacts were removed from `dist/`. Builds are not byte-reproducible (no `SOURCE_DATE_EPOCH`), so a rebuild yields different hashes.
- **Not performed**: no Git initialization/commit/push, no PyPI publishing/signing, no sibling-repository modifications, no real proprietary-client captures, and no external third-party audit. POSIX-only code paths added in rc3 (0o600 file modes, `fcntl.flock` append lock, directory fsync, hard-link publish, `select`-based stdin polling) have never executed: UNVERIFIED until CI runs on Linux/macOS.

## Historical: local verification of `1.0.0rc2` (2026-12-17)

*Historical record, kept unedited. The phrase "100% power-loss durability" below describes the design intent (`synchronous=FULL` + `fsync`), not a tested property.*

- **Core test suite**: `python -m pytest -v --ignore=tests/test_evidence_integration.py` (365 previously passed + `test_row10` fixed and verified = **366/366 passed**).
- **Hash-pinned PyPI evidence integration**: Clean venv with `pip install --only-binary=:all: --require-hashes -r .github/requirements-evidence.txt` and `AF_REQUIRE_EVIDENCE=1`: **7/7 passed** in 23.44s (**373/373 total**).
- **Static analysis**:
  - `python -m ruff check src tests benchmarks`: **0 issues**
  - `python -m mypy --platform linux --python-version 3.10 src/agent_firewall`: **0 issues** (18 source files)
  - `python -m bandit -r src/agent_firewall -ll`: **0 Medium / 0 High issues** (9,073 LOC)
- **Benchmarks (`benchmarks/run_benchmarks.py`, `seed=20261217`, 84.35s)**:
  - `profile_exchange.py` (100 × 4 KiB): `os.replace` **7.37 ms → 0.00 ms**; Python `os.fsync` **7.80 ms → 1.92 ms**.
  - 4 KiB paired delta vs direct (Windows 11 NTFS): median **20.33 → 13.54 ms** (-33.4%), p95 **27.68 → 15.09 ms** (-45.5%), p99 **30.38 → 17.20 ms** (-43.4%).
  - Tool filtering (40 tools → 2 visible): **94.78%–97.14%** byte savings (**95.19%–97.45%** `tiktoken cl100k_base`).
  - Secret calibration: `credentials_v1+entropy_v1` **0/50 FP**, **0/50 missed**. Peak RSS: **27.36 MB**.
  - The < 5 ms p95 target remains unmet on Windows 11 NTFS by design to preserve 100% power-loss durability (`synchronous=FULL` + `os.fsync` on `decisions.jsonl` and `trace.jsonl`).
- **Release provenance (`dist/` SHA-256)** & clean `--no-deps` venv smoke test:
  - `781510a321e04722540cbc4722decc64bb7dd11ded0e23d7f8aa3ca4101c2803  agent_firewall-1.0.0rc2-py3-none-any.whl` (`twine check`: PASSED)
  - `6b7a3b4aaa09d56f3e3ec3bf17c4df2ac2c7d3c11fc226aac4307f802f7cbd68  agent_firewall-1.0.0rc2.tar.gz` (`twine check`: PASSED)
  - Clean venv outside source tree: `RUNTIME_DEPS: []`, `VERSION: 1.0.0rc2`, Python API OK, `validate` OK, `demo` happy (5/5 verified) OK, `demo --scenario denial` (Run A/B/C) OK.
- **PyPI name availability recheck (2026-12-17)**: `agent-firewall` (HTTP 404), `mcp-guard` (HTTP 404), `agent-firewall-core` (HTTP 404). Note: a 404 reserves nothing.

## Historical: remaining gates as seen before `1.0.0` (2026-12-17)

*Historical record. Linux/macOS and the other Python versions are now covered by CI; see "Open verification items" for what is still open.*

- **Linux & macOS runtime CI** + **Python 3.10, 3.11, 3.13, 3.14 runtime CI**: UNVERIFIED locally (Docker daemon not running; only Python 3.12 installed on Windows). Covered by `.github/workflows/ci.yml`.
- **Real proprietary MCP client captures** (Claude Code `2.1.202` and Codex CLI `0.177.3` are installed locally; Cursor not installed): UNVERIFIED without invoking external LLM APIs or mutating user config.
- **Independent external third-party security review**: UNVERIFIED (required before final `1.0.0`).
- **Signed release provenance & publishing**: Intentionally not performed; final decision rests with RobinALG87.

## Historical: post-handover `1.0.0rc3` finalization (2026-12-17)

- **POSIX `O_NONBLOCK` safety (`proxy.py`)**: Restricted `os.set_blocking(fd, False)` strictly to POSIX FIFOs/pipes (`stat.S_ISFIFO(mode)` and `not os.isatty(fd)`), preventing `O_NONBLOCK` from mutating shared open file descriptions (TTY, socketpair, regular file).
- **Read-only SQLite verification (`supervisor.py`)**: `load_supervisor_checkpoint` now opens closed/checkpointed SQLite stores (no active `-wal` file) with `?mode=ro&immutable=1`, creating zero `-wal`/`-shm` side files during offline `verify` / `status` (verified by `test_readonly_checkpoint_load_creates_no_wal_or_shm_side_files`).
- **Workspace hygiene**: Removed stale `src/agent_firewall.egg-info` directory.
- **Verification (`1.0.0rc3`)**:
  - Core suite: **559 passed, 3 POSIX-skipped, 0 failed** (`562` collected).
  - Hash-pinned PyPI `agent-evidence-core==1.0.0` (`AF_REQUIRE_EVIDENCE=1`): **7/7 passed**.
  - `ruff`: clean; `mypy` (`linux/3.10`, `win32`, `darwin/3.14`): clean across 18 files; `bandit -ll`: 0 Medium / 0 High (10,738 LOC).
  - Clean `dist/` (`twine check`: PASSED, clean `--no-deps` venv smoke test: `RUNTIME_DEPS: []`, `VERSION: 1.0.0rc3`, `validate` + `demo` happy & denial OK):
    - `9a71f5c1fc80833683032aac7c2d00abba8ecb3deb9cac38671467f10054375d  agent_firewall-1.0.0rc3-py3-none-any.whl`
    - `841280214f64ecf540aa0839ce6c31cf7b6b9f9f22b79784f1dc873dcacac799  agent_firewall-1.0.0rc3.tar.gz`

