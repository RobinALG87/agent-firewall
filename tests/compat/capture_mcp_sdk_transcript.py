"""Capture a sanitized transcript of the official MCP Python SDK driving the proxy.

Usage (from the repository root, with ``mcp`` installed in a separate environment):

    python tests/compat/capture_mcp_sdk_transcript.py --out tests/fixtures/transcripts/<name>.json

The script:

1. writes a candidate lock with ``agent-firewall inspect`` for the local demo notes
   server and ``examples/policy.json`` in a fresh temporary directory;
2. launches ``agent-firewall proxy`` through ``stdio_recorder.py`` with the SDK's own
   ``stdio_client`` / ``ClientSession`` (no hand-written frames);
3. runs a fixed scenario: initialize, tools/list, an allowed ``search``, an allowed
   ``read`` (an ``untrusted_read`` that taints the run), a call to the hidden ``send``
   tool and a ``read`` with a traversal path (both must be denied before dispatch),
   then closes the client;
4. records the child's independent call counters and the result of
   ``agent-firewall verify`` for the run;
5. refuses to write the fixture if any frame contains the temporary directory, the
   user's home directory or the repository path (sanitization check).

Only synthetic data is used. The SDK is never a dependency of the package or of the
default test environment: the offline replay test in ``tests/test_proxy.py`` needs only
the stored fixture. Development tool only.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import subprocess  # nosec B404 - developer tool launching the local proxy and demo server
import sys
import tempfile
from datetime import date
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
RECORDER = Path(__file__).resolve().parent / "stdio_recorder.py"
POLICY = REPO / "examples" / "policy.json"

SCENARIO = (
    "demo notes server behind examples/policy.json (read_only preset, 40 advertised tools, "
    "2 reviewed); initialize; tools/list; tools/call search (allowed); tools/call read "
    "(allowed untrusted_read, taints the run); tools/call send (hidden tool, denied before "
    "dispatch); tools/call read with path '../outside.txt' (denied before dispatch); client close"
)


def _child_env() -> list[str]:
    pairs = ["--env", f"PYTHONPATH={REPO / 'src'}"]
    if sys.platform == "win32":
        pairs += ["--env", f"SYSTEMROOT={os.environ['SYSTEMROOT']}"]
    return pairs


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "PYTHONPATH": str(REPO / "src")}
    return subprocess.run(cmd, capture_output=True, text=True, env=env, check=False)  # nosec B603


async def _drive(proxy_cmd: list[str], record: Path) -> list[dict[str, Any]]:
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client
    from mcp.shared.exceptions import McpError

    observations: list[dict[str, Any]] = []
    params = StdioServerParameters(
        command=sys.executable,
        args=[str(RECORDER), str(record), "--", *proxy_cmd],
        env={**os.environ, "PYTHONPATH": str(REPO / "src")},
    )
    async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
        init = await session.initialize()
        observations.append({"step": "initialize", "protocolVersion": init.protocolVersion})
        tools = await session.list_tools()
        observations.append({"step": "tools/list", "tools": [t.name for t in tools.tools]})
        for name, arguments in (
            ("search", {"query": "alpha"}),
            ("read", {"path": "notes/alpha.txt"}),
            ("send", {"body": "synthetic outbound body"}),
            ("read", {"path": "../outside.txt"}),
        ):
            try:
                result = await session.call_tool(name, arguments)
                observations.append({"step": f"tools/call {name}", "isError": result.isError})
            except McpError as exc:
                observations.append({"step": f"tools/call {name}", "error_code": exc.error.code})
    return observations


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", required=True, type=Path)
    ns = parser.parse_args()
    if ns.out.exists():
        sys.stderr.write(f"refusing to overwrite {ns.out}\n")
        return 2

    import importlib.metadata as md

    sys.path.insert(0, str(REPO / "src"))
    import agent_firewall

    sdk_version = md.version("mcp")
    from mcp.types import LATEST_PROTOCOL_VERSION

    work = Path(tempfile.mkdtemp(prefix="af-sdk-capture-"))
    counter = work / "counter.json"
    server = [sys.executable, "-m", "agent_firewall.demo_server", "--mode", "notes", "--counter-file", str(counter)]
    base = [sys.executable, "-m", "agent_firewall"]
    lock = work / "lock.json"
    inspected = _run([*base, "inspect", "--policy", str(POLICY), "--out", str(lock), "--cwd", str(work),
                      *_child_env(), "--", *server])
    if inspected.returncode != 0:
        sys.stderr.write(inspected.stderr)
        return 1
    run_dir = work / "run"
    proxy_cmd = [*base, "proxy", "--policy", str(POLICY), "--lock", str(lock), "--run-id", "sdk-compat-1",
                 "--trace-out", str(run_dir / "trace.jsonl"), "--journal-out", str(run_dir / "decisions.jsonl"),
                 "--supervisor-state", str(run_dir / "state.json"), "--cwd", str(work), *_child_env(),
                 "--", *server]
    record = work / "wire.jsonl"
    observations = asyncio.run(_drive(proxy_cmd, record))

    verified = _run([*base, "verify", "--journal", str(run_dir / "decisions.jsonl"),
                     "--trace", str(run_dir / "trace.jsonl"), "--supervisor-state", str(run_dir / "state.json")])
    verify_json = json.loads(verified.stdout)

    wire = [json.loads(line) for line in record.read_text(encoding="utf-8").splitlines()]
    if any("line" not in entry for entry in wire):
        sys.stderr.write("undecodable or unterminated frame recorded; not writing a fixture\n")
        return 1
    blob = json.dumps(wire)
    for needle in {str(work), str(Path.home()), str(REPO), str(work).replace("\\", "\\\\"),
                   str(Path.home()).replace("\\", "\\\\"), str(REPO).replace("\\", "\\\\")}:
        if needle and needle in blob:
            sys.stderr.write("a recorded frame contains a local path; not writing a fixture\n")
            return 1

    fixture = {
        "schema": "af-client-transcript/1",
        "captured_on": date.today().isoformat(),
        "client": {
            "name": "MCP Python SDK (mcp)",
            "version": sdk_version,
            "latest_protocol_version": LATEST_PROTOCOL_VERSION,
            "api": "mcp.client.stdio.stdio_client + mcp.ClientSession",
        },
        "proxy": {"package": "agent-firewall-core", "version": agent_firewall.__version__},
        "host": {"os": platform.system(), "release": platform.release(),
                 "python": platform.python_version()},
        "scenario": SCENARIO,
        "observations": observations,
        "wire": wire,
        "child_counters": json.loads(counter.read_text(encoding="utf-8")),
        "verify": {key: verify_json.get(key) for key in (
            "closed", "integrity_verified", "policy_compliant", "release_allowed", "reason_code",
            "record_count", "trace_count", "tainted")},
        "verify_exit_code": verified.returncode,
    }
    ns.out.parent.mkdir(parents=True, exist_ok=True)
    with open(ns.out, "x", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(fixture, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps({"written": str(ns.out), "observations": observations,
                      "child_counters": fixture["child_counters"], "verify": fixture["verify"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
