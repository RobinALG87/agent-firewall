"""Separate diagnostic run. Never mix profiled calls into latency percentiles."""

import json
import platform
import pstats
import sys
import tempfile
from pathlib import Path

import run_benchmarks as bench


def profile(work: Path) -> dict[str, object]:
    from agent_firewall.journal import verify_journal_and_trace
    from agent_firewall.policy import validate_policy_dict
    from agent_firewall.supervisor import load_supervisor_checkpoint

    policy = validate_policy_dict(bench.BENCHMARK_POLICY_DOC)
    config, lock = work / "policy.json", work / "lock.json"
    config.write_text(json.dumps(bench.BENCHMARK_POLICY_DOC), encoding="utf-8")
    trace, journal, state = work / "trace", work / "journal", work / "state"
    child = bench._child_cmd(tool_count=40, schema_shape="small", payload_bytes=4096)
    bench._generate_lock_file(policy=policy, child_cmd=child, lock_path=lock)
    cmd = bench._full_policy_cmd(
        policy_path=config, lock_path=lock, trace_path=trace, journal_path=journal,
        supervisor_path=state, run_id="profile", child_cmd=child,
    )
    stats = work / "proxy.prof"
    cmd[1:1] = ["-m", "cProfile", "-o", str(stats)]
    bench._run_exchange_session(
        cmd=cmd, env=bench._proxy_env(), payload_bytes=4096, session_idx=0,
        warmups=0, measured=100, expected_tools=2, psutil_mod=None,
    )
    result = verify_journal_and_trace(journal, trace, load_supervisor_checkpoint(state))
    if not result.policy_compliant or result.trace_count != 100:
        raise RuntimeError("Profile session did not pass verification")
    groups = {
        "protocol_policy": ("framing.py", "engine.py", "validators.py", "policy.py"),
        "scan_serialization": ("secrets.py", "canonical.py"),
        "audit": ("journal.py", "supervisor.py"),
    }
    times = dict.fromkeys([*groups, "fsync", "replace"], 0.0)
    counts = {"fsync": 0, "replace": 0}
    for (file, _, name), (_, calls, own, _, _) in pstats.Stats(str(stats)).stats.items():
        path = Path(file)
        if path.parent.name == "agent_firewall":
            for group, files in groups.items():
                if path.name in files:
                    times[group] += own
        if file == "~":
            for op in counts:
                if name.endswith(f".{op}>"):
                    times[op] += own
                    counts[op] += calls
    return {"source_sha256": bench.source_digest(), "platform": platform.platform(),
            "python": platform.python_version(), "calls": result.trace_count, "payload_bytes": 4096,
            "session_operation_counts": counts,
            "self_ms_per_call": {k: round(v * 1000 / result.trace_count, 4) for k, v in times.items()}}


if __name__ == "__main__":
    sys.path.insert(0, str(bench.SRC_DIR))
    with tempfile.TemporaryDirectory() as directory:
        print(json.dumps(profile(Path(directory)), indent=2))
