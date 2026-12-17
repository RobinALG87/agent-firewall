"""Regression tests for proxy hardening: shutdown with open stdin, sealing, output stalls, handshake."""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from agent_firewall.errors import (
    ERR_BUDGET_EXCEEDED,
    ERR_INVALID_PARAMS,
    ERR_INVALID_REQUEST,
    MCP_PROTOCOL_VERSION,
)
from agent_firewall.framing import (
    NdjsonFrameReader,
    build_jsonrpc_notification,
    build_jsonrpc_request,
    encode_ndjson_frame,
)
from agent_firewall.journal import verify_journal_and_trace
from agent_firewall.lock import compute_launch_sha256, compute_tool_sha256, load_lock_bytes
from agent_firewall.models import LaunchSpec, Policy, ToolLock
from agent_firewall.policy import validate_policy_dict
from agent_firewall.proxy import ProxyConfig, ProxyResult, run_proxy
from agent_firewall.supervisor import FileSupervisor

_SRC_DIR = str(Path(__file__).resolve().parents[1] / "src")

SEARCH_DESCRIPTOR: dict[str, Any] = {
    "name": "search",
    "description": "Search local notes by query string.",
    "inputSchema": {
        "type": "object",
        "properties": {"query": {"type": "string", "description": "Search query string."}},
        "required": ["query"],
        "additionalProperties": False,
    },
}

# Stdlib-only scriptable MCP child. Modes:
#   normal               answer every request immediately
#   exit_after_discovery exit shortly after answering tools/list
#   reply_on_cancel      hold tools/call until notifications/cancelled, then answer it
#   slow_call            sleep 30 s before answering tools/call
#   slow_init            sleep 0.5 s before answering initialize
_CHILD_SCRIPT = r'''
import json, os, sys, time
MODE = sys.argv[1]
SEARCH = json.loads(sys.argv[2])
out = sys.stdout.buffer
def send(obj):
    out.write(json.dumps(obj, separators=(",", ":")).encode("utf-8") + b"\n")
    out.flush()
def result(mid, text):
    return {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": text}]}}
pending = None
for line in sys.stdin.buffer:
    msg = json.loads(line)
    method = msg.get("method")
    mid = msg.get("id")
    if method == "initialize":
        if MODE == "slow_init":
            time.sleep(0.5)
        send({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2025-11-25",
              "capabilities": {"tools": {}}, "serverInfo": {"name": "child", "version": "1"}}})
    elif method == "tools/list":
        if MODE == "slow_discovery":
            time.sleep(0.75)
        send({"jsonrpc": "2.0", "id": mid, "result": {"tools": [SEARCH]}})
        if MODE == "exit_after_discovery":
            time.sleep(0.2)
            os._exit(0)
    elif method == "tools/call":
        if MODE == "reply_on_cancel":
            pending = mid
        elif MODE == "slow_call":
            time.sleep(30)
            send(result(mid, "late"))
        else:
            send(result(mid, "ok"))
    elif method == "notifications/cancelled" and pending is not None:
        send(result(pending, "cancelled-but-answered"))
        pending = None
'''


def _policy_dict(timeout_ms: int, *, session_calls: int = 50) -> dict[str, Any]:
    return {
        "version": 1,
        "server": "notes",
        "default": "deny",
        "preset": "read_only",
        "tools": [
            {"name": "search", "class": "read", "arguments": {"query": {"kind": "text", "max_bytes": 256}}},
        ],
        "secrets": {"rules": ["credentials_v1"], "arguments": "deny", "response_text": "redact"},
        "taint": {"on": "untrusted_read", "block": ["network_egress", "write"]},
        "limits": {
            "frame_bytes": 65_536,
            "result_bytes": 16_384,
            "timeout_ms": timeout_ms,
            "calls_per_minute": 60,
            "max_consecutive": 5,
            "session_calls": session_calls,
        },
    }


def _child_env() -> dict[str, str]:
    env: dict[str, str] = {}
    if "SYSTEMROOT" in os.environ:
        env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
    return env


def _write_child(tmp_path: Path) -> Path:
    child = tmp_path / "child_server.py"
    child.write_text(_CHILD_SCRIPT, encoding="utf-8")
    return child.resolve()


def _child_argv(child: Path, mode: str) -> tuple[str, ...]:
    return (str(child), mode, json.dumps(SEARCH_DESCRIPTOR, separators=(",", ":")))


def _lock_doc(policy: Policy, launch: LaunchSpec) -> dict[str, Any]:
    return {
        "version": 1,
        "server": "notes",
        "launch_sha256": compute_launch_sha256(launch),
        "policy_sha256": policy.policy_sha256,
        "algorithm": "af-json-v1+sha256",
        "tools": [{"name": "search", "sha256": compute_tool_sha256(SEARCH_DESCRIPTOR)}],
    }


def _make(
    tmp_path: Path, mode: str, *, timeout_ms: int = 5000, session_calls: int = 50
) -> tuple[Policy, ToolLock, LaunchSpec]:
    policy = validate_policy_dict(_policy_dict(timeout_ms, session_calls=session_calls))
    launch = LaunchSpec(
        server="notes",
        executable=str(Path(sys.executable).resolve()),
        argv=_child_argv(_write_child(tmp_path), mode),
        cwd=str(tmp_path.resolve()),
        env=_child_env(),
    )
    lock = load_lock_bytes(json.dumps(_lock_doc(policy, launch)).encode("utf-8"))
    return policy, lock, launch


def _frame(msg: dict[str, Any]) -> bytes:
    return encode_ndjson_frame(msg, max_frame_bytes=65_536)


_INIT = _frame(
    build_jsonrpc_request(
        1,
        "initialize",
        {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "hardening", "version": "1"},
        },
    )
)
_INITIALIZED = _frame(build_jsonrpc_notification("notifications/initialized"))


def _journal_rows(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


class _PipeClient:
    """Runs run_proxy() on a thread over real binary os.pipe() streams."""

    def __init__(self, config: ProxyConfig, *, close_output_on_exit: bool = True) -> None:
        self._close_output_on_exit = close_output_on_exit
        c2p_r, c2p_w = os.pipe()
        p2c_r, p2c_w = os.pipe()
        self.c2p_r = os.fdopen(c2p_r, "rb", buffering=0)
        self.c2p_w = os.fdopen(c2p_w, "wb", buffering=0)
        self.p2c_r = os.fdopen(p2c_r, "rb", buffering=0)
        self.p2c_w = os.fdopen(p2c_w, "wb", buffering=0)
        self.config = ProxyConfig(
            policy=config.policy,
            lock=config.lock,
            launch=config.launch,
            trace_path=config.trace_path,
            journal_path=config.journal_path,
            run_id=config.run_id,
            supervisor=config.supervisor,
            close_run_on_exit=config.close_run_on_exit,
            client_in=self.c2p_r,
            client_out=self.p2c_w,
            log_stderr=config.log_stderr,
        )
        self._reader = NdjsonFrameReader(max_frame_bytes=1_048_576)
        self._buffered: list[dict[str, Any]] = []
        self.result: ProxyResult | None = None
        self.exc: BaseException | None = None
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self) -> None:
        try:
            self.result = run_proxy(self.config)
        except BaseException as exc:  # pragma: no cover - surfaced by finish()
            self.exc = exc
        finally:
            if self._close_output_on_exit:
                with contextlib.suppress(OSError):
                    self.p2c_w.close()

    def send(self, data: bytes) -> None:
        self.c2p_w.write(data)
        self.c2p_w.flush()

    def recv(self) -> dict[str, Any] | None:
        while not self._buffered:
            chunk = self.p2c_r.read(4096)
            if not chunk:
                return None
            self._buffered.extend(self._reader.feed(chunk))
        return self._buffered.pop(0)

    def recv_all(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        while True:
            msg = self.recv()
            if msg is None:
                return out
            out.append(msg)

    def close_input(self) -> None:
        with contextlib.suppress(OSError):
            if not self.c2p_w.closed:
                self.c2p_w.close()

    def finish(self, timeout: float = 30.0) -> ProxyResult:
        self.close_input()
        self.thread.join(timeout)
        alive = self.thread.is_alive()
        if alive:
            # Unblock a proxy stuck writing to an unread client pipe before failing.
            with contextlib.suppress(OSError):
                self.p2c_r.close()
            self.thread.join(10.0)
        for handle in (self.p2c_r, self.c2p_r):
            with contextlib.suppress(OSError):
                if not handle.closed:
                    handle.close()
        assert not alive, "Proxy did not finish in time"
        if self.exc is not None:
            raise self.exc
        assert self.result is not None
        return self.result


def _assert_clean_implies_close_record(result: ProxyResult, journal_path: Path) -> None:
    has_close = any(row["phase"] == "close" for row in _journal_rows(journal_path))
    if result.closed_cleanly:
        assert has_close, "closed_cleanly=True but the journal has no close record"


# ---------------------------------------------------------------------------------------------
# 1. Interpreter shutdown while the client still holds stdin open (real CLI process)
# ---------------------------------------------------------------------------------------------


def test_cli_child_exit_with_client_stdin_open_returns_documented_exit_code(tmp_path: Path) -> None:
    policy_dict = _policy_dict(5000)
    policy = validate_policy_dict(policy_dict)
    child = _write_child(tmp_path)
    env_pairs = _child_env()
    launch = LaunchSpec(
        server="notes",
        executable=str(Path(sys.executable).resolve()),
        argv=_child_argv(child, "exit_after_discovery"),
        cwd=str(tmp_path.resolve()),
        env=env_pairs,
    )
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(json.dumps(policy_dict), encoding="utf-8")
    lock_path = tmp_path / "notes.lock.json"
    lock_path.write_text(json.dumps(_lock_doc(policy, launch)), encoding="utf-8")

    proc_env = {"PYTHONPATH": _SRC_DIR, **_child_env()}
    cmd = [
        sys.executable,
        "-m",
        "agent_firewall",
        "proxy",
        "--policy",
        str(policy_path),
        "--lock",
        str(lock_path),
        "--trace-out",
        str(tmp_path / "trace.jsonl"),
        "--journal-out",
        str(tmp_path / "decisions.jsonl"),
        "--run-id",
        "stdin_open_run",
        "--cwd",
        str(tmp_path),
        *[flag for key, val in env_pairs.items() for flag in ("--env", f"{key}={val}")],
        "--",
        sys.executable,
        *launch.argv,
    ]
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=proc_env,
    )
    killer = threading.Timer(60, proc.kill)
    killer.start()
    try:
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
        proc.stdin.write(_INIT)
        proc.stdin.flush()
        init_line = proc.stdout.readline()
        assert init_line, "Proxy stopped before the initialize response"
        assert json.loads(init_line)["id"] == 1
        proc.stdin.write(_INITIALIZED)
        proc.stdin.flush()
        # Keep stdin open (normal MCP client behaviour) while the child exits.
        returncode = proc.wait(timeout=45)
        stderr_out = proc.stderr.read()
    finally:
        killer.cancel()
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                with contextlib.suppress(OSError):
                    stream.close()

    assert b"Fatal Python error" not in stderr_out, stderr_out
    assert b"AF_REASON:CHILD_EOF" in stderr_out, stderr_out
    assert returncode == 1, f"returncode={returncode:#x} stderr={stderr_out!r}"


# ---------------------------------------------------------------------------------------------
# 2. closed_cleanly must agree with sealing after a client cancellation
# ---------------------------------------------------------------------------------------------


def test_cancelled_call_answered_in_grace_window_never_claims_clean_close(tmp_path: Path) -> None:
    policy, lock, launch = _make(tmp_path, "reply_on_cancel")
    sup_path = tmp_path / "sup.json"
    sup = FileSupervisor(
        sup_path,
        run_id="cancel_run",
        policy_sha256=policy.policy_sha256,
        lock_sha256=lock.lock_sha256,
    )
    log = io.BytesIO()
    journal_path = tmp_path / "decisions.jsonl"
    trace_path = tmp_path / "trace.jsonl"
    client = _PipeClient(
        ProxyConfig(
            policy=policy,
            lock=lock,
            launch=launch,
            trace_path=trace_path,
            journal_path=journal_path,
            run_id="cancel_run",
            supervisor=sup,
            log_stderr=log,
        )
    )
    client.send(_INIT)
    assert client.recv() is not None
    client.send(_INITIALIZED)
    client.send(
        _frame(build_jsonrpc_request(2, "tools/call", {"name": "search", "arguments": {"query": "q"}}))
        + _frame(build_jsonrpc_notification("notifications/cancelled", {"requestId": 2}))
    )
    client.send(_frame(build_jsonrpc_request(3, "ping")))
    assert client.recv() == {"jsonrpc": "2.0", "id": 3, "result": {}}
    result = client.finish()

    rows = _journal_rows(journal_path)
    outputs = [row for row in rows if row["phase"] == "output"]
    terminals = [row for row in rows if row["phase"] == "terminal"]
    assert [t["reason_code"] for t in terminals] == ["CANCELLED"]
    assert [o["output_status"] for o in outputs] == ["output_suppressed"]

    # The verifier never accepts a run with a suppressed output, so it is not sealed ...
    assert not any(row["phase"] == "close" for row in rows)
    assert sup.get_checkpoint().closed is False
    assert verify_journal_and_trace(journal_path, trace_path, sup.get_checkpoint()).ok is False
    # ... and the session result must not claim a clean close (CLI exit code 1).
    assert result.closed_cleanly is False
    assert b"AF_REASON:CLOSE_REFUSED\n" in log.getvalue()
    _assert_clean_implies_close_record(result, journal_path)


def test_clean_session_closed_cleanly_implies_close_record(tmp_path: Path) -> None:
    policy, lock, launch = _make(tmp_path, "normal")
    journal_path = tmp_path / "decisions.jsonl"
    client = _PipeClient(
        ProxyConfig(
            policy=policy,
            lock=lock,
            launch=launch,
            trace_path=tmp_path / "trace.jsonl",
            journal_path=journal_path,
            run_id="clean_run",
        )
    )
    client.send(_INIT)
    assert client.recv() is not None
    client.send(_INITIALIZED)
    client.send(_frame(build_jsonrpc_request(2, "tools/call", {"name": "search", "arguments": {"query": "q"}})))
    reply = client.recv()
    assert reply is not None and reply["id"] == 2 and "result" in reply
    result = client.finish()
    assert result.closed_cleanly is True
    assert _journal_rows(journal_path)[-1]["phase"] == "close"


# ---------------------------------------------------------------------------------------------
# 3. Unexpected exceptions never seal the run
# ---------------------------------------------------------------------------------------------


def test_spawn_failure_never_writes_close_record_or_supervisor_close(tmp_path: Path) -> None:
    policy = validate_policy_dict(_policy_dict(5000))
    not_executable = tmp_path / "not_an_executable.txt"
    not_executable.write_text("not a program", encoding="utf-8")
    launch = LaunchSpec(
        server="notes",
        executable=str(not_executable.resolve()),
        argv=(),
        cwd=str(tmp_path.resolve()),
        env=_child_env(),
    )
    lock = load_lock_bytes(json.dumps(_lock_doc(policy, launch)).encode("utf-8"))
    sup = FileSupervisor(
        tmp_path / "sup.json",
        run_id="spawn_fail",
        policy_sha256=policy.policy_sha256,
        lock_sha256=lock.lock_sha256,
    )
    journal_path = tmp_path / "decisions.jsonl"
    cfg = ProxyConfig(
        policy=policy,
        lock=lock,
        launch=launch,
        trace_path=tmp_path / "trace.jsonl",
        journal_path=journal_path,
        run_id="spawn_fail",
        supervisor=sup,
        client_in=io.BytesIO(_INIT),
        client_out=io.BytesIO(),
    )
    with pytest.raises(OSError):
        run_proxy(cfg)
    assert not any(row["phase"] == "close" for row in _journal_rows(journal_path))
    assert sup.get_checkpoint().closed is False


# ---------------------------------------------------------------------------------------------
# 4. A client that stops reading stdout cannot stall deadlines
# ---------------------------------------------------------------------------------------------


def test_client_that_stops_reading_output_cannot_stall_the_session(tmp_path: Path) -> None:
    # A 10 s call deadline (and client write timeout) leaves a wide margin for the output
    # pipe to fill before the deadline, even on a loaded runner.
    policy, lock, launch = _make(tmp_path, "slow_call", timeout_ms=10_000)
    journal_path = tmp_path / "decisions.jsonl"
    client = _PipeClient(
        ProxyConfig(
            policy=policy,
            lock=lock,
            launch=launch,
            trace_path=tmp_path / "trace.jsonl",
            journal_path=journal_path,
            run_id="stall_run",
        ),
        # An abandoned stalled write keeps a pending write on this pipe; on Windows closing
        # that handle would wait for it, so it is closed only after the read end is closed.
        close_output_on_exit=False,
    )
    client.send(_INIT)
    assert client.recv() is not None
    client.send(_INITIALIZED)

    # From here on the client never reads stdout again. Local ping replies (~0.5 MB) fill
    # the output pipe while the call is BUSY; call and pings are queued in one stream.
    long_id = "p" * 120
    call = _frame(build_jsonrpc_request(2, "tools/call", {"name": "search", "arguments": {"query": "q"}}))
    pings = call + b"".join(_frame(build_jsonrpc_request(f"{long_id}{i}", "ping")) for i in range(3000))

    def _flood() -> None:
        with contextlib.suppress(OSError, ValueError):
            client.send(pings)
        client.close_input()

    flooder = threading.Thread(target=_flood, daemon=True)
    flooder.start()

    t0 = time.monotonic()
    client.thread.join(60.0)
    elapsed = time.monotonic() - t0
    proxy_finished = not client.thread.is_alive()

    # Tear down: closing the read ends unblocks any write still pending on either pipe.
    for handle in (client.p2c_r, client.c2p_r):
        with contextlib.suppress(OSError):
            handle.close()
    flooder.join(10.0)
    client.thread.join(10.0)
    for handle in (client.c2p_w, client.p2c_w):
        with contextlib.suppress(OSError):
            handle.close()

    assert proxy_finished, "Proxy stayed blocked on a client that stopped reading"
    assert elapsed < 55.0
    if client.exc is not None:
        raise client.exc
    result = client.result
    assert result is not None
    assert result.closed_cleanly is False
    assert result.close_reason == "CLIENT_OUTPUT_FAILED"
    assert result.child_returncode is not None

    rows = _journal_rows(journal_path)
    seq1 = [row for row in rows if row.get("sequence") == 1]
    assert [row["phase"] for row in seq1] == ["intent", "terminal", "output"]
    assert seq1[1]["reason_code"] == "CLIENT_OUTPUT_FAILED"
    # Output is recorded as written only after a completed write; here it never completed.
    assert seq1[2]["output_status"] == "output_failed"
    assert not any(row["phase"] == "close" for row in rows)


# ---------------------------------------------------------------------------------------------
# 6. Pipelined initialized and answered initialize on handshake aborts
# ---------------------------------------------------------------------------------------------


def _pipe_client(tmp_path: Path, mode: str, run_id: str) -> tuple[_PipeClient, Path]:
    policy, lock, launch = _make(tmp_path, mode)
    journal_path = tmp_path / "decisions.jsonl"
    client = _PipeClient(
        ProxyConfig(
            policy=policy,
            lock=lock,
            launch=launch,
            trace_path=tmp_path / "trace.jsonl",
            journal_path=journal_path,
            run_id=run_id,
        )
    )
    return client, journal_path


def test_pipelined_initialized_before_upstream_response_is_honoured(tmp_path: Path) -> None:
    client, journal_path = _pipe_client(tmp_path, "slow_init", "pipelined_run")
    # initialized arrives while the (slow) upstream initialize is still pending.
    client.send(_INIT + _INITIALIZED)
    init_resp = client.recv()
    assert init_resp is not None and init_resp["id"] == 1 and "result" in init_resp
    client.send(_frame(build_jsonrpc_request(2, "ping")))
    assert client.recv() == {"jsonrpc": "2.0", "id": 2, "result": {}}
    client.send(_frame(build_jsonrpc_request(3, "tools/list")))
    listing = client.recv()
    assert listing is not None and [t["name"] for t in listing["result"]["tools"]] == ["search"]
    result = client.finish()
    assert result.closed_cleanly is True
    assert result.close_reason == "CLIENT_EOF"
    _assert_clean_implies_close_record(result, journal_path)


def test_request_during_pending_initialize_answers_both_ids(tmp_path: Path) -> None:
    client, _ = _pipe_client(tmp_path, "slow_init", "abort_run")
    client.send(_INIT + _INITIALIZED + _frame(build_jsonrpc_request(2, "tools/list")))
    responses = client.recv_all()
    result = client.finish()
    assert result.close_reason == "REQUEST_BEFORE_READY"
    by_id = {resp["id"]: resp for resp in responses}
    assert set(by_id) == {1, 2}
    assert by_id[1]["error"]["code"] == ERR_INVALID_REQUEST
    assert by_id[2]["error"]["code"] == ERR_INVALID_REQUEST


def test_client_eof_during_pending_initialize_answers_initialize(tmp_path: Path) -> None:
    client, _ = _pipe_client(tmp_path, "slow_init", "eof_run")
    client.send(_INIT)
    client.close_input()
    responses = client.recv_all()
    result = client.finish()
    assert result.close_reason == "CLIENT_EOF"
    assert [resp["id"] for resp in responses] == [1]
    assert responses[0]["error"]["code"] == ERR_INVALID_REQUEST


# ---------------------------------------------------------------------------------------------
# 9. Malformed attempts are charged against budgets without journal or trace records
# ---------------------------------------------------------------------------------------------


def test_repeated_malformed_meta_calls_exhaust_session_budget_without_trace_rows(tmp_path: Path) -> None:
    policy, lock, launch = _make(tmp_path, "normal", session_calls=2)
    journal_path = tmp_path / "decisions.jsonl"
    trace_path = tmp_path / "trace.jsonl"
    client = _PipeClient(
        ProxyConfig(
            policy=policy,
            lock=lock,
            launch=launch,
            trace_path=trace_path,
            journal_path=journal_path,
            run_id="malformed_budget_run",
        )
    )
    client.send(_INIT)
    assert client.recv() is not None
    client.send(_INITIALIZED)
    meta_calls = b"".join(
        _frame(
            build_jsonrpc_request(
                req_id,
                "tools/call",
                {"name": "search", "arguments": {"query": "q"}, "_meta": {"progressToken": req_id}},
            )
        )
        for req_id in (2, 3, 4, 5)
    )
    client.send(meta_calls)
    # Read the local rejections before EOF. EOF racing discovery is covered separately by
    # test_client_call_and_eof_during_discovery_are_never_dispatched.
    responses = [client.recv() for _ in range(3)]
    client.close_input()
    responses.extend(client.recv_all())
    result = client.finish()

    # Two malformed attempts are rejected; the third exhausts session_calls=2 and closes.
    assert [resp["id"] for resp in responses] == [2, 3, 4]
    assert [resp["error"]["code"] for resp in responses] == [
        ERR_INVALID_PARAMS,
        ERR_INVALID_PARAMS,
        ERR_BUDGET_EXCEEDED,
    ]
    assert result.close_reason == "SESSION_BUDGET_EXCEEDED"
    assert result.calls_admitted == 0
    assert result.calls_dispatched == 0
    # Merely malformed attempts never produce trace rows or per-sequence journal records.
    assert not trace_path.exists() or trace_path.read_bytes() == b""
    phases = [row["phase"] for row in _journal_rows(journal_path)]
    assert set(phases) <= {"protocol_fault", "close"}
    assert phases.count("protocol_fault") == 3
    _assert_clean_implies_close_record(result, journal_path)


def test_client_eof_during_pending_initialize_is_not_cleanly_sealed(tmp_path: Path) -> None:
    client, journal_path = _pipe_client(tmp_path, "slow_init", "eof_not_clean")
    client.send(_INIT)
    client.close_input()
    responses = client.recv_all()
    result = client.finish()

    assert [resp["id"] for resp in responses] == [1]
    assert result.close_reason == "CLIENT_EOF"
    assert result.closed_cleanly is False
    _assert_clean_implies_close_record(result, journal_path)


def test_client_call_and_eof_during_discovery_are_never_dispatched(tmp_path: Path) -> None:
    client, journal_path = _pipe_client(tmp_path, "slow_discovery", "discovery_eof")
    client.send(_INIT)
    assert client.recv() is not None
    call = _frame(
        build_jsonrpc_request(2, "tools/call", {"name": "search", "arguments": {"query": "q"}})
    )
    client.send(_INITIALIZED + call)
    client.close_input()
    responses = client.recv_all()
    result = client.finish()

    assert result.calls_admitted == 0
    assert result.calls_dispatched == 0
    assert result.closed_cleanly is False
    assert not any(resp.get("id") == 2 and "result" in resp for resp in responses)
    _assert_clean_implies_close_record(result, journal_path)


def test_child_stdin_drain_is_bounded_by_the_call_deadline(tmp_path: Path) -> None:
    import asyncio
    from types import SimpleNamespace

    from agent_firewall.proxy import _ProxySession

    class _BlockingStdin:
        def write(self, data: bytes) -> int:
            return len(data)

        async def drain(self) -> None:
            await asyncio.sleep(30)

    policy, _, _ = _make(tmp_path, "normal", timeout_ms=50)
    session = object.__new__(_ProxySession)
    session._policy = policy
    session._proc = SimpleNamespace(stdin=_BlockingStdin())

    async def _run() -> tuple[bool, float]:
        started = time.monotonic()
        result = await asyncio.wait_for(
            session._write_child_message({"jsonrpc": "2.0", "id": 1, "method": "ping"}),
            timeout=0.5,
        )
        return result, time.monotonic() - started

    result, elapsed = asyncio.run(_run())
    assert result is False
    assert elapsed < 0.5


def test_stalled_client_writer_cannot_emit_after_close_or_leak_worker() -> None:
    from agent_firewall.proxy import _ClientOutputWriter

    class _GatedStream:
        def __init__(self) -> None:
            self.started = threading.Event()
            self.release = threading.Event()
            self.closed = False
            self.writes: list[bytes] = []

        def write(self, data: bytes) -> int:
            self.started.set()
            self.release.wait(5)
            if self.closed:
                raise OSError("closed while blocked")
            self.writes.append(bytes(data))
            return len(data)

        def flush(self) -> None:
            return None

        def close(self) -> None:
            self.closed = True
            self.release.set()

    stream = _GatedStream()
    writer = _ClientOutputWriter(stream)  # type: ignore[arg-type]
    outcome: list[bool] = []
    caller = threading.Thread(target=lambda: outcome.append(writer.write(b"late-frame\n", 0.05)))
    caller.start()
    assert stream.started.wait(1.0)
    caller.join(1.0)
    assert outcome == [False]

    writer.close(0.1)
    stream.release.set()
    caller.join(1.0)
    if writer._thread is not None:
        writer._thread.join(1.0)

    assert stream.writes == []
    assert writer._thread is not None
    assert not writer._thread.is_alive()


def test_real_pipe_writer_close_does_not_wait_for_reader() -> None:
    from agent_firewall.proxy import _ClientOutputWriter

    read_fd, write_fd = os.pipe()
    read = os.fdopen(read_fd, "rb", buffering=0)
    write = os.fdopen(write_fd, "wb", buffering=0)
    writer = _ClientOutputWriter(write)
    if writer._fd is None:
        writer.close(0.1)
        read.close()
        write.close()
        pytest.skip("platform does not support nonblocking pipe descriptors")

    try:
        # Fill the pipe without changing the descriptor mode selected by the writer.
        for _ in range(4096):
            try:
                os.write(write_fd, b"x" * 4096)
            except (BlockingIOError, OSError):
                break

        outcome: list[bool] = []
        caller = threading.Thread(target=lambda: outcome.append(writer.write(b"late\n", 0.05)))
        caller.start()
        caller.join(2.0)
        assert outcome == [False]

        writer.close(0.2)
        assert writer._thread is not None
        assert not writer._thread.is_alive()
    finally:
        writer.close(0.1)
        read.close()
        write.close()


# ---------------------------------------------------------------------------------------------
# Resume consistency of the audit files and concurrent writers on them
# ---------------------------------------------------------------------------------------------

_CALL = _frame(build_jsonrpc_request(2, "tools/call", {"name": "search", "arguments": {"query": "q"}}))


def _sup_for(path: Path, run_id: str, policy: Policy, lock: ToolLock) -> FileSupervisor:
    return FileSupervisor(path, run_id=run_id, policy_sha256=policy.policy_sha256, lock_sha256=lock.lock_sha256)


def _kept_open_run(tmp_path: Path, run_id: str) -> tuple[Policy, ToolLock, LaunchSpec, Path, Path, Path]:
    """One complete call through a real proxy with --keep-run-open; returns paths for resume."""
    policy, lock, launch = _make(tmp_path, "normal")
    sup_path, journal_path, trace_path = tmp_path / "sup.db", tmp_path / "decisions.jsonl", tmp_path / "trace.jsonl"
    sup = _sup_for(sup_path, run_id, policy, lock)
    try:
        client = _PipeClient(
            ProxyConfig(policy=policy, lock=lock, launch=launch, trace_path=trace_path,
                        journal_path=journal_path, run_id=run_id, supervisor=sup, close_run_on_exit=False)
        )
        client.send(_INIT)
        assert client.recv() is not None
        client.send(_INITIALIZED)
        client.send(_CALL)
        reply = client.recv()
        assert reply is not None and reply["id"] == 2 and "result" in reply
        assert client.finish().closed_cleanly is True
    finally:
        sup.close()
    return policy, lock, launch, sup_path, journal_path, trace_path


def _resume_config(policy: Policy, lock: ToolLock, launch: LaunchSpec, journal_path: Path, trace_path: Path,
                   run_id: str, sup: FileSupervisor | None, out: io.BytesIO) -> ProxyConfig:
    return ProxyConfig(policy=policy, lock=lock, launch=launch, trace_path=trace_path,
                       journal_path=journal_path, run_id=run_id, supervisor=sup,
                       client_in=io.BytesIO(_INIT + _INITIALIZED + _CALL), client_out=out)


def test_resume_refuses_journal_with_unacknowledged_orphan_record(tmp_path: Path) -> None:
    from agent_firewall.errors import AuditError
    from agent_firewall.journal import JournalWriter

    run_id = "orphan_run"
    policy, lock, launch, sup_path, journal_path, trace_path = _kept_open_run(tmp_path, run_id)
    with _sup_for(sup_path, run_id, policy, lock) as sup:
        cp = sup.get_checkpoint()
    # Crash between the journal append and the supervisor acknowledgement.
    with JournalWriter(journal_path, run_id=run_id, policy_sha256=policy.policy_sha256,
                       lock_sha256=lock.lock_sha256, initial_head=cp.head,
                       initial_record_count=cp.record_count) as journal:
        journal.append_intent(sequence=cp.sequence + 1, tool_name="search", tool_class="read",
                              disposition="allow", reason_code="ALLOWED")
    before_j, before_t = journal_path.read_bytes(), trace_path.read_bytes()

    sup2 = _sup_for(sup_path, run_id, policy, lock)
    out = io.BytesIO()
    try:
        # Before the fix the resumed proxy appended at the checkpoint head and forked the chain.
        with pytest.raises(AuditError) as exc:
            run_proxy(_resume_config(policy, lock, launch, journal_path, trace_path, run_id, sup2, out))
        assert exc.value.reason_code == "JOURNAL_CHECKPOINT_MISMATCH"
        assert "never acknowledged" in exc.value.message
        assert out.getvalue() == b""  # nothing spawned or served
        assert journal_path.read_bytes() == before_j  # never truncated or appended
        assert trace_path.read_bytes() == before_t
        assert sup2.get_checkpoint() == cp
    finally:
        sup2.close()

    # The CLI refuses the same resume with exit code 2.
    policy_path, lock_path = tmp_path / "policy.json", tmp_path / "lock.json"
    policy_path.write_text(json.dumps(_policy_dict(5000)), encoding="utf-8")
    lock_path.write_text(json.dumps(_lock_doc(policy, launch)), encoding="utf-8")
    from agent_firewall.cli import main

    rc = main([
        "proxy", "--policy", str(policy_path), "--lock", str(lock_path),
        "--trace-out", str(trace_path), "--journal-out", str(journal_path), "--run-id", run_id,
        "--supervisor-state", str(sup_path), "--cwd", str(tmp_path),
        *[flag for key, val in _child_env().items() for flag in ("--env", f"{key}={val}")],
        "--", sys.executable, *launch.argv,
    ])
    assert rc == 2
    assert journal_path.read_bytes() == before_j


def test_resume_refuses_trace_with_unacknowledged_row(tmp_path: Path) -> None:
    from agent_firewall.errors import AuditError
    from agent_firewall.journal import TraceWriter
    from agent_firewall.models import TraceRow

    run_id = "trace_orphan_run"
    policy, lock, launch, sup_path, journal_path, trace_path = _kept_open_run(tmp_path, run_id)
    with TraceWriter(trace_path) as trace:
        trace.append_row(TraceRow(run_id=run_id, sequence=2, event_type="tool_call", tool_name="search", status="ok"))
    before_j, before_t = journal_path.read_bytes(), trace_path.read_bytes()
    sup = _sup_for(sup_path, run_id, policy, lock)
    out = io.BytesIO()
    try:
        with pytest.raises(AuditError) as exc:
            run_proxy(_resume_config(policy, lock, launch, journal_path, trace_path, run_id, sup, out))
        assert exc.value.reason_code == "TRACE_CHECKPOINT_MISMATCH"
    finally:
        sup.close()
    assert out.getvalue() == b""
    assert journal_path.read_bytes() == before_j and trace_path.read_bytes() == before_t


def test_fresh_run_refuses_existing_non_empty_journal(tmp_path: Path) -> None:
    from agent_firewall.errors import AuditError
    from agent_firewall.journal import JournalWriter

    policy, lock, launch = _make(tmp_path, "normal")
    run_id = "fresh_run"
    journal_path, trace_path = tmp_path / "decisions.jsonl", tmp_path / "trace.jsonl"
    with JournalWriter(journal_path, run_id=run_id, policy_sha256=policy.policy_sha256,
                       lock_sha256=lock.lock_sha256) as journal:
        journal.append_protocol_fault(reason_code="EARLIER_RUN")
    before = journal_path.read_bytes()
    out = io.BytesIO()
    with pytest.raises(AuditError) as exc:
        run_proxy(_resume_config(policy, lock, launch, journal_path, trace_path, run_id, None, out))
    assert exc.value.reason_code == "JOURNAL_CHECKPOINT_MISMATCH"
    assert out.getvalue() == b""
    assert journal_path.read_bytes() == before
    assert not trace_path.exists()


def test_journal_changed_by_another_writer_mid_session_fails_closed(tmp_path: Path) -> None:
    policy, lock, launch = _make(tmp_path, "normal")
    run_id = "concurrent_run"
    journal_path, trace_path = tmp_path / "decisions.jsonl", tmp_path / "trace.jsonl"
    sup = _sup_for(tmp_path / "sup.db", run_id, policy, lock)
    log = io.BytesIO()
    try:
        client = _PipeClient(
            ProxyConfig(policy=policy, lock=lock, launch=launch, trace_path=trace_path,
                        journal_path=journal_path, run_id=run_id, supervisor=sup, log_stderr=log)
        )
        client.send(_INIT)
        assert client.recv() is not None
        client.send(_INITIALIZED)
        # Another writer appends to the journal this session opened.
        with open(journal_path, "ab") as other:
            other.write(b"{}\n")
        client.send(_CALL)
        replies = client.recv_all()
        result = client.finish()
        assert not any(r.get("id") == 2 and "result" in r for r in replies)
        assert result.closed_cleanly is False
        assert result.close_reason == "JOURNAL_CONCURRENT_WRITER"
        assert result.calls_dispatched == 0
        # Not a byte was written by the proxy after the foreign append; the run is not sealed.
        assert journal_path.read_bytes() == b"{}\n"
        assert sup.get_checkpoint().record_count == 0
        assert sup.get_checkpoint().closed is False
    finally:
        sup.close()


class _StopsReadingAfter:
    """Non-file client output that accepts ``n`` writes and then blocks (client stopped reading)."""

    def __init__(self, n: int) -> None:
        self.n = n
        self.frames: list[bytes] = []
        self.release = threading.Event()

    def write(self, data: bytes) -> int:
        if len(self.frames) >= self.n:
            self.release.wait(60)
        self.frames.append(bytes(data))
        return len(data)

    def flush(self) -> None:
        return None


def test_client_write_wait_is_capped_by_the_active_call_deadline(tmp_path: Path) -> None:
    policy, lock, launch = _make(tmp_path, "slow_call", timeout_ms=3000)
    r_fd, w_fd = os.pipe()
    cin, cw = os.fdopen(r_fd, "rb", buffering=0), os.fdopen(w_fd, "wb", buffering=0)
    out = _StopsReadingAfter(1)  # the initialize response passes, the next write blocks
    cfg = ProxyConfig(policy=policy, lock=lock, launch=launch, trace_path=tmp_path / "trace.jsonl",
                      journal_path=tmp_path / "decisions.jsonl", run_id="capped_run",
                      client_in=cin, client_out=out)  # type: ignore[arg-type]
    box: dict[str, ProxyResult] = {}
    thread = threading.Thread(target=lambda: box.setdefault("r", run_proxy(cfg)), daemon=True)
    cw.write(_INIT + _INITIALIZED)
    thread.start()
    try:
        deadline = time.monotonic() + 20
        while not out.frames and time.monotonic() < deadline:
            time.sleep(0.02)
        assert out.frames, "initialize response never arrived"
        time.sleep(0.3)
        t_call = time.monotonic()
        cw.write(_CALL)
        time.sleep(2.5)
        cw.write(_frame(build_jsonrpc_request(3, "ping")))  # local reply while BUSY blocks
        thread.join(30)
        elapsed = time.monotonic() - t_call
        assert not thread.is_alive()
    finally:
        out.release.set()
        with contextlib.suppress(OSError):
            cw.close()
        thread.join(10)
        with contextlib.suppress(OSError):
            cin.close()
    result = box["r"]
    assert result.closed_cleanly is False
    assert result.close_reason == "CLIENT_OUTPUT_FAILED"
    # Before the fix the blocked reply waited a full extra timeout: about 2.5 s + 3.0 s.
    assert elapsed < 4.5, f"call ran {elapsed:.2f}s against a 3.0 s deadline"


@pytest.mark.skipif(sys.platform == "win32", reason="Windows cannot wake a reader blocked in read()")
def test_stdin_reader_thread_does_not_outlive_the_session(tmp_path: Path) -> None:
    policy, lock, launch = _make(tmp_path, "exit_after_discovery")
    r_fd, w_fd = os.pipe()
    cin, cw = os.fdopen(r_fd, "rb", buffering=0), os.fdopen(w_fd, "wb", buffering=0)
    before = set(threading.enumerate())
    cw.write(_INIT + _INITIALIZED)
    try:
        # The child exits after discovery while the client keeps stdin open.
        run_proxy(ProxyConfig(policy=policy, lock=lock, launch=launch, trace_path=tmp_path / "trace.jsonl",
                              journal_path=tmp_path / "decisions.jsonl", run_id="reader_run",
                              client_in=cin, client_out=io.BytesIO()))
        leftovers = [t for t in set(threading.enumerate()) - before
                     if t.name == "agent-firewall-client-stdin" and t.is_alive()]
        assert leftovers == []
    finally:
        cw.close()
        cin.close()
