# Reproducible measurements

Compare direct child, pass-through measurement harness and full policy with the same local scripted child. Freeze seed, corpus digest, OS, CPU, Python, transport, configuration and revisions. Use 2, 40 and 200 tools with 2 visible, small and nested schemas. Record raw and visible compact UTF-8 bytes and tool counts. Savings = 1 − visible / original for nonempty lists. Report tokens separately using an optional pinned offline tokenizer on identical serialization. No inference about per-turn billing or caching.

Run 30 cold launches, then 5 independent sessions of 20 warmups and 100 measured exchanges per size (128 B, 4 KiB, 32 KiB). Use a declared benchmark-only profile and varied inputs, respect rate windows and exclude pacing sleeps. Publish paired latency deltas in ms, median, p95, p99, peak RSS, startup to first verified list, false positives and missed synthetic secrets. Separate denied, redacted, oversized and normal calls. Retain raw samples. Investigate p95 incremental latency above 5 ms at 4 KiB on the named reference host (latest Windows 11 NTFS results are recorded in `benchmarks/results/latest_summary.json` and `benchmarks/results/raw_samples.json`).

## Stored results

`benchmarks/results/latest_summary.json` and `benchmarks/results/raw_samples.json` are the output of one run of `benchmarks/run_benchmarks.py` on one host (Windows 11 NTFS, CPython 3.12). The authoritative numbers, host metadata and the exact version string they were produced with (`provenance.package_version`) are in those files. They record whatever build was benchmarked at the time, which is not necessarily the version in `pyproject.toml`; check `provenance.package_version` and `provenance.source_sha256` before quoting any figure as belonging to a release. Latency and start-up times are host-dependent (disk, antivirus, CPU, Python build); do not expect another machine to reproduce them.

Per-call overhead is dominated by durable audit writes: the journal, trace and supervisor checkpoint are `fsync`ed on every call. The target of p95 incremental latency below 5 ms at 4 KiB is **not met** on the reference host. Reaching it would require dropping `synchronous=FULL` in the SQLite supervisor state or skipping `os.fsync()` on `decisions.jsonl` and `trace.jsonl`, which would weaken the crash and power-loss guarantees in [docs/EVIDENCE.md](../docs/EVIDENCE.md). That trade-off is deliberate.

### Historical comparison (not reproducible from this repository)

An earlier build kept the supervisor checkpoint as a flat JSON file replaced with `os.replace` on every update. Switching `FileSupervisor` to SQLite WAL (`synchronous=FULL`) was measured at the time to lower 4 KiB overhead (paired median delta vs direct of roughly 20 ms before, on the same host; the current figure is in the JSON). The "before" figures were measured on a previous build and are **not stored anywhere in this repository**: neither result file contains them and the old implementation is not kept, so they cannot be re-derived. Treat them as historical notes only. Only the stored result files describe the current measurements.

## Held-out secret calibration (`heldout-v1`)

The 100-item corpus inside `run_benchmarks.py` was used while `credentials_v1` and `entropy_v1` were developed, so its figures (for example `credentials_v1` missing 10 of 50) only describe that development corpus. `benchmarks/heldout_secrets.py` builds a separate synthetic corpus, written after both profiles were frozen at 1.0.0 and never used to tune them: 23 categories of 8 items (144 secrets, 40 benign samples), scanned on both surfaces the proxy uses (result text and argument values). Values are generated at run time from a fixed seed; the stored result, `benchmarks/results/heldout_secret_calibration.json`, holds only identifiers, labels and counts. `tests/test_heldout_secret_calibration.py` recomputes it and requires an exact match, so a detector change has to update the stored numbers on purpose.

Categories are grouped by kind: `detectable` (a frozen pattern of at least one profile targets the format), `known_gap` (common credential formats no frozen pattern targets), `evasion` (encodings and splits the documentation already lists as undetected) and `benign`. Result-surface figures for 1.0.0 (the argument surface gives the same counts on this corpus):

| Kind (items) | `credentials_v1` flagged | `credentials_v1+entropy_v1` flagged |
|---|---|---|
| detectable (48) | 40 | 48 |
| known_gap (48): cloud key IDs and named secret keys, chat bot tokens, JWTs, passwords in URLs, low-entropy passwords in prose | 0 | 18 |
| evasion (48): base64 or hex wrapping, homoglyph prefix, zero-width insertion, spaced chunks, split across calls | 0 | 20 |
| benign (40): multilingual prose, prose with credential words, pagination tokens, opaque IDs, content digests | 7 false positives | 11 false positives |

What this shows, and what it does not:

- `credentials_v1` alone catches only the formats it names; every `known_gap` and `evasion` item passes. Its false positives are documentation-style lines such as `Password: requirements are listed in section 4.2` (3 of 8 in `keyword_prose`) and `nextPageToken` fields (4 of 8 in `pagination_token`, documented overblocking).
- The `evasion` and `known_gap` items that `entropy_v1` flags (8 of 8 base64-wrapped keys, homoglyph prefixes and JWTs, 7 of 8 chat bot tokens, 4 of 8 zero-width insertions, 3 of 8 named cloud secret keys) are caught because the remaining characters happen to form a long high-entropy run, not because anything is decoded or normalized. Hex wrapping, spaced chunks, cloud key IDs, passwords in URLs, low-entropy passwords and secrets split across calls pass both profiles (0 of 8 each). `entropy_v1` adds false positives on base64 content digests (4 of 8 in `content_digest`).
- The corpus is synthetic and small (8 items per category). It measures these formats only and is not an estimate of real-world coverage. Do not tune a profile on it: a profile tuned here needs a new held-out corpus.

Run it with `PYTHONPATH=src python benchmarks/heldout_secrets.py` (add `--write` to refresh the stored JSON).

## Running the benchmark suite

Use `python benchmarks/profile_exchange.py` for a separate diagnostic session of 100 real 4 KiB calls. It reports proxy main-thread self time grouped by source module and filesystem operation. Counts include startup and close. Values exclude nested calls and unclassified work, include profiler overhead and are neither end-to-end deltas nor percentiles. Keep this output separate from uninstrumented measurements. Both tools record a source digest even outside Git.

Run the benchmark harness from the repository root (without requiring installation into site-packages):

```sh
PYTHONPATH=src python benchmarks/run_benchmarks.py
```

On Windows PowerShell:

```powershell
$env:PYTHONPATH = "src"
python benchmarks/run_benchmarks.py
```

Install optional measurement extras (`python -m pip install -e ".[bench]"`) if you want `psutil` peak RSS sampling or `tiktoken` offline token counts alongside exact UTF-8 byte measurements.

Outputs written by the runner:
- **Raw samples:** `benchmarks/results/raw_samples.json`
- **Summary report:** `benchmarks/results/latest_summary.json`

Inspect those generated artifacts directly for host metadata, revision pins, and measured values rather than relying on hand-copied summary numbers.
