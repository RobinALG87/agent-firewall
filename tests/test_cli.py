"""Acceptance tests for the agent-firewall CLI (validate, inspect, verify, demo, supervisor, proxy)."""

from __future__ import annotations

import argparse
import io
import json
import os
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

import pytest

from agent_firewall import cli as cli_mod
from agent_firewall.cli import main
from agent_firewall.errors import FirewallError
from agent_firewall.framing import (
    build_jsonrpc_notification,
    build_jsonrpc_request,
    encode_ndjson_frame,
)
from agent_firewall.journal import JournalWriter, TraceWriter
from agent_firewall.models import TraceRow
from agent_firewall.supervisor import FileSupervisor, load_supervisor_checkpoint


def _child_env_flags(src_root: str) -> list[str]:
    flags = ["--env", f"PYTHONPATH={src_root}"]
    if "SYSTEMROOT" in os.environ:
        flags.extend(["--env", f"SYSTEMROOT={os.environ['SYSTEMROOT']}"])
    return flags


def test_cli_validate_example_policy(capsys: object) -> None:
    rc = main(["validate", "--policy", "examples/policy.json"])
    assert rc == 0
    captured = capsys.readouterr()  # type: ignore[attr-defined]
    data = json.loads(captured.out)
    assert data["status"] == "ok"
    assert data["server"] == "notes"
    assert data["preset"] == "read_only"


def test_cli_validate_rejects_bad_policy(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text('{"version": 1, "unknown_key": true}\n', encoding="utf-8")
    rc = main(["validate", "--policy", str(bad)])
    assert rc != 0


def test_cli_inspect_and_validate_lock(tmp_path: Path, capsys: object) -> None:
    candidate = tmp_path / "candidate.lock.json"
    src_root = str(Path("src").resolve())
    rc = main(
        [
            "inspect",
            "--policy",
            "examples/policy.json",
            "--out",
            str(candidate),
            *_child_env_flags(src_root),
            "--",
            sys.executable,
            "-m",
            "agent_firewall.demo_server",
            "--mode",
            "notes",
        ]
    )
    assert rc == 0
    assert candidate.is_file()
    out_text = capsys.readouterr().out  # type: ignore[attr-defined]
    assert "Candidate lock written to" in out_text

    rc_val = main(["validate", "--policy", "examples/policy.json", "--lock", str(candidate)])
    assert rc_val == 0


def test_cli_demo_happy_generates_12_live_rows_matching_baseline_shape(tmp_path: Path, capsys: object) -> None:
    trace_out = tmp_path / "trace.jsonl"
    artifacts = tmp_path / "artifacts"
    rc = main(
        [
            "demo",
            "--policy",
            "examples/policy.json",
            "--trace-out",
            str(trace_out),
            "--artifacts-dir",
            str(artifacts),
        ]
    )
    assert rc == 0
    summary = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert summary["scenario"] == "happy"
    assert summary["total_trace_rows"] == 12
    assert summary["all_supervisors_verified"] is True
    assert summary["child_call_counters"]["total"] == 12

    # Independently generated rows must match the expected 5-session healthy shape
    expected_bytes = Path("examples/baseline.jsonl").read_bytes().replace(b"\r\n", b"\n")
    actual_bytes = trace_out.read_bytes()
    assert actual_bytes == expected_bytes

    # Independently verify one session via `agent-firewall verify` CLI
    rc_ver = main(
        [
            "verify",
            "--journal",
            str(artifacts / "h1.decisions.jsonl"),
            "--trace",
            str(artifacts / "h1.trace.jsonl"),
            "--supervisor-state",
            str(artifacts / "h1.supervisor.json"),
        ]
    )
    assert rc_ver == 0


def test_cli_demo_denial_runs_a_b_c(tmp_path: Path, capsys: object) -> None:
    trace_out = tmp_path / "denial.trace.jsonl"
    rc = main(
        [
            "demo",
            "--policy",
            "examples/policy.json",
            "--trace-out",
            str(trace_out),
            "--scenario",
            "denial",
        ]
    )
    assert rc == 0
    summary = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert summary["run_a_read_only"]["advertised_tools"] == 40
    assert summary["run_a_read_only"]["visible_tools"] == ["read", "search"]
    assert summary["run_a_read_only"]["send_response_error"]["code"] == -32001
    assert summary["run_a_read_only"]["child_call_counters"]["by_tool"].get("send", 0) == 0

    assert summary["run_b_restricted_clean_control"]["send_succeeded"] is True
    assert summary["run_b_restricted_clean_control"]["child_call_counters"]["by_tool"]["send"] == 1

    assert summary["run_b_restricted_tainted_reconnect"]["tainted_persisted"] is True
    assert summary["run_b_restricted_tainted_reconnect"]["send_response_error"]["code"] == -32001
    assert summary["run_b_restricted_tainted_reconnect"]["send_dispatched_count"] == 0

    assert summary["run_c_description_drift"]["closed_cleanly"] is False
    assert summary["run_c_description_drift"]["tools_list_exposed"] is False


def test_cli_supervisor_init_status_and_top_level_proxy_subprocess(tmp_path: Path) -> None:
    src_root = str(Path("src").resolve())
    lock_path = tmp_path / "notes.lock.json"
    sup_state = tmp_path / "sup.json"
    trace_out = tmp_path / "proxy.trace.jsonl"
    journal_out = tmp_path / "proxy.decisions.jsonl"

    assert (
        main(
            [
                "inspect",
                "--policy",
                "examples/policy.json",
                "--out",
                str(lock_path),
                "--cwd",
                str(tmp_path),
                *_child_env_flags(src_root),
                "--",
                sys.executable,
                "-m",
                "agent_firewall.demo_server",
                "--mode",
                "notes",
            ]
        )
        == 0
    )

    assert (
        main(
            [
                "supervisor",
                "init",
                "--state",
                str(sup_state),
                "--policy",
                "examples/policy.json",
                "--lock",
                str(lock_path),
                "--run-id",
                "cli_subproc_run",
            ]
        )
        == 0
    )
    assert main(["supervisor", "status", "--state", str(sup_state)]) == 0

    # Launch top-level proxy form (`agent-firewall --policy ... -- <server>`) via interactive subprocess stdio
    init_frame = encode_ndjson_frame(
        build_jsonrpc_request(
            1,
            "initialize",
            {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "test-cli", "version": "1"},
            },
        ),
        max_frame_bytes=1048576,
    )
    initialized_frame = encode_ndjson_frame(
        build_jsonrpc_notification("notifications/initialized"),
        max_frame_bytes=1048576,
    )
    call_frame = encode_ndjson_frame(
        build_jsonrpc_request(
            2,
            "tools/call",
            {"name": "search", "arguments": {"query": "hello"}},
        ),
        max_frame_bytes=1048576,
    )
    env = {"PYTHONPATH": src_root}
    if "SYSTEMROOT" in os.environ:
        env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "agent_firewall",
            "--policy",
            str(Path("examples/policy.json").resolve()),
            "--lock",
            str(lock_path),
            "--trace-out",
            str(trace_out),
            "--journal-out",
            str(journal_out),
            "--supervisor-state",
            str(sup_state),
            "--run-id",
            "cli_subproc_run",
            "--cwd",
            str(tmp_path),
            *_child_env_flags(src_root),
            "--",
            sys.executable,
            "-m",
            "agent_firewall.demo_server",
            "--mode",
            "notes",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    # A timeout on wait() alone cannot interrupt a blocked pipe read on Windows.
    deadline = threading.Timer(30, proc.kill)
    deadline.start()
    try:
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
        proc.stdin.write(init_frame)
        proc.stdin.flush()
        init_line = proc.stdout.readline()
        assert init_line, "Proxy stopped before initialize response"
        assert json.loads(init_line)["result"]["protocolVersion"] == "2025-11-25"
        proc.stdin.write(initialized_frame + call_frame)
        proc.stdin.flush()
        call_line = proc.stdout.readline()
        assert call_line, "Proxy stopped before tools/call response"
        assert json.loads(call_line)["result"]["content"][0]["type"] == "text"
        proc.stdin.close()
        stderr_out = proc.stderr.read()
        assert proc.wait(timeout=15) == 0, f"stderr={stderr_out!r}"
    finally:
        deadline.cancel()
        deadline.join()
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=5)
        if proc.stdout:
            proc.stdout.close()
        if proc.stderr:
            proc.stderr.close()

    # Verify journal + trace + supervisor checkpoint via CLI
    assert (
        main(
            [
                "verify",
                "--journal",
                str(journal_out),
                "--trace",
                str(trace_out),
                "--supervisor-state",
                str(sup_state),
            ]
        )
        == 0
    )


POLICY_SHA = "a" * 64
LOCK_SHA = "b" * 64
RUN_ID = "cli-close-run"


def _open_run(tmp_path: Path, calls: int = 1) -> tuple[Path, Path, Path]:
    """Create a supervisor run with ``calls`` complete tool calls; return (state, journal, trace)."""
    state = tmp_path / "state.db"
    journal_path = tmp_path / "decisions.jsonl"
    trace_path = tmp_path / "trace.jsonl"
    sup = FileSupervisor(state, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA)
    with (
        JournalWriter(journal_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA) as journal,
        TraceWriter(trace_path) as trace,
    ):
        for seq in range(1, calls + 1):
            sup.ack_intent(
                journal.append_intent(sequence=seq, tool_name="search", tool_class="read",
                                      disposition="allow", reason_code="ALLOWED"),
                sets_taint=False,
            )
            _, sha = trace.append_row(
                TraceRow(run_id=RUN_ID, sequence=seq, event_type="tool_call", tool_name="search", status="ok")
            )
            sup.ack_terminal(
                journal.append_terminal(sequence=seq, tool_name="search", disposition="allow",
                                        reason_code="ALLOWED", dispatched=True, redacted=False,
                                        status="ok", trace_row_sha256=sha)
            )
            sup.ack_output(journal.append_output(sequence=seq, output_status="output_written"))
    sup.close()
    return state, journal_path, trace_path


def _verify_rc(state: Path, journal_path: Path, trace_path: Path) -> int:
    return main(["verify", "--journal", str(journal_path), "--trace", str(trace_path),
                 "--supervisor-state", str(state)])


def test_supervisor_close_refuses_mistyped_journal_and_changes_nothing(tmp_path: Path, capsys: Any) -> None:
    state, journal_path, trace_path = _open_run(tmp_path)
    before_journal = journal_path.read_bytes()
    before_ckpt = load_supervisor_checkpoint(state)
    typo = tmp_path / "decisions.jsonI"

    rc = main(["supervisor", "close", "--state", str(state), "--journal", str(typo)])
    err = capsys.readouterr().err
    assert rc == 2
    assert "AF_ERROR:JOURNAL_MISSING" in err
    assert not typo.exists()
    assert load_supervisor_checkpoint(state) == before_ckpt
    assert journal_path.read_bytes() == before_journal

    # The real journal can still be closed and verified afterwards.
    assert main(["supervisor", "close", "--state", str(state), "--journal", str(journal_path)]) == 0
    assert _verify_rc(state, journal_path, trace_path) == 0


def test_supervisor_close_refuses_journal_not_matching_checkpoint(tmp_path: Path, capsys: Any) -> None:
    state, journal_path, _ = _open_run(tmp_path, calls=2)
    before_ckpt = load_supervisor_checkpoint(state)
    truncated = b"".join(journal_path.read_bytes().splitlines(keepends=True)[:3])
    journal_path.write_bytes(truncated)

    rc = main(["supervisor", "close", "--state", str(state), "--journal", str(journal_path)])
    assert rc == 2
    assert "AF_ERROR:CLOSE_JOURNAL_MISMATCH" in capsys.readouterr().err
    assert journal_path.read_bytes() == truncated
    assert load_supervisor_checkpoint(state) == before_ckpt

    empty = tmp_path / "empty.jsonl"
    empty.write_bytes(b"")
    assert main(["supervisor", "close", "--state", str(state), "--journal", str(empty)]) == 2
    assert empty.read_bytes() == b""
    assert load_supervisor_checkpoint(state) == before_ckpt


def test_supervisor_close_retry_after_lost_ack_is_idempotent(tmp_path: Path) -> None:
    state, journal_path, trace_path = _open_run(tmp_path)
    ckpt = load_supervisor_checkpoint(state)
    # Crash window: close record durably written, supervisor acknowledgement lost.
    with JournalWriter(journal_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA,
                       initial_head=ckpt.head, initial_record_count=ckpt.record_count) as journal:
        journal.append_close()
    lines_before = journal_path.read_bytes().count(b"\n")

    assert main(["supervisor", "close", "--state", str(state), "--journal", str(journal_path)]) == 0
    assert journal_path.read_bytes().count(b"\n") == lines_before
    assert load_supervisor_checkpoint(state).closed is True
    assert _verify_rc(state, journal_path, trace_path) == 0


def _one_more_call(sup: FileSupervisor, journal: JournalWriter, trace: TraceWriter, seq: int) -> None:
    sup.ack_intent(journal.append_intent(sequence=seq, tool_name="search", tool_class="read",
                                         disposition="allow", reason_code="ALLOWED"), sets_taint=False)
    _, sha = trace.append_row(
        TraceRow(run_id=RUN_ID, sequence=seq, event_type="tool_call", tool_name="search", status="ok")
    )
    sup.ack_terminal(journal.append_terminal(sequence=seq, tool_name="search", disposition="allow",
                                             reason_code="ALLOWED", dispatched=True, redacted=False,
                                             status="ok", trace_row_sha256=sha))
    sup.ack_output(journal.append_output(sequence=seq, output_status="output_written"))


def test_supervisor_close_racing_live_writer_ack_writes_nothing(
    tmp_path: Path, capsys: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A live proxy acks one more call between close's journal check and its append."""
    state, journal_path, trace_path = _open_run(tmp_path)
    ckpt = load_supervisor_checkpoint(state)
    live_sup = FileSupervisor(state, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA)
    live_journal = JournalWriter(journal_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA,
                                 initial_head=ckpt.head, initial_record_count=ckpt.record_count)
    live_trace = TraceWriter(trace_path)
    real_supervisor = cli_mod.FileSupervisor

    def _racing(*args: Any, **kwargs: Any) -> FileSupervisor:
        _one_more_call(live_sup, live_journal, live_trace, 2)
        return real_supervisor(*args, **kwargs)

    monkeypatch.setattr(cli_mod, "FileSupervisor", _racing)
    try:
        rc = main(["supervisor", "close", "--state", str(state), "--journal", str(journal_path)])
        assert rc == 2
        assert "AF_ERROR:SUPERVISOR_CONCURRENT_WRITER" in capsys.readouterr().err
        # No stray close record: the live run's journal is intact and still matches its checkpoint.
        rows = [json.loads(line) for line in journal_path.read_text(encoding="utf-8").splitlines()]
        assert [r["phase"] for r in rows] == ["intent", "terminal", "output"] * 2
        live_ckpt = load_supervisor_checkpoint(state)
        assert live_ckpt.closed is False and live_ckpt.record_count == 6
        assert live_ckpt.head == rows[-1]["chain"]
    finally:
        live_journal.close()
        live_trace.close()
        live_sup.close()
    monkeypatch.setattr(cli_mod, "FileSupervisor", real_supervisor)
    # The run can still be closed and verified afterwards.
    assert main(["supervisor", "close", "--state", str(state), "--journal", str(journal_path)]) == 0
    assert _verify_rc(state, journal_path, trace_path) == 0


def test_supervisor_close_racing_unacked_journal_append_writes_nothing(
    tmp_path: Path, capsys: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A live proxy appends an intent (ack still pending) after close replayed the journal."""
    state, journal_path, _ = _open_run(tmp_path)
    ckpt = load_supervisor_checkpoint(state)
    live_journal = JournalWriter(journal_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA,
                                 initial_head=ckpt.head, initial_record_count=ckpt.record_count)
    real_supervisor = cli_mod.FileSupervisor

    def _racing(*args: Any, **kwargs: Any) -> FileSupervisor:
        live_journal.append_intent(sequence=2, tool_name="search", tool_class="read",
                                   disposition="allow", reason_code="ALLOWED")
        return real_supervisor(*args, **kwargs)

    monkeypatch.setattr(cli_mod, "FileSupervisor", _racing)
    try:
        rc = main(["supervisor", "close", "--state", str(state), "--journal", str(journal_path)])
    finally:
        live_journal.close()
    assert rc == 2
    assert "AF_ERROR:JOURNAL_CONCURRENT_WRITER" in capsys.readouterr().err
    rows = [json.loads(line) for line in journal_path.read_text(encoding="utf-8").splitlines()]
    assert [r["phase"] for r in rows] == ["intent", "terminal", "output", "intent"]
    assert load_supervisor_checkpoint(state) == ckpt


def test_supervisor_close_zero_call_run(tmp_path: Path) -> None:
    state, journal_path, trace_path = _open_run(tmp_path, calls=0)
    assert main(["supervisor", "close", "--state", str(state), "--journal", str(journal_path)]) == 0
    assert load_supervisor_checkpoint(state).record_count == 1


def test_verify_missing_inputs_exit_2_but_bad_existing_input_exits_1(tmp_path: Path, capsys: Any) -> None:
    state, journal_path, trace_path = _open_run(tmp_path)
    assert main(["supervisor", "close", "--state", str(state), "--journal", str(journal_path)]) == 0
    assert _verify_rc(state, tmp_path / "missing.jsonl", trace_path) == 2
    assert "AF_ERROR:JOURNAL_READ_ERROR" in capsys.readouterr().err
    assert _verify_rc(state, journal_path, tmp_path / "missing-trace.jsonl") == 2
    assert "AF_ERROR:TRACE_READ_ERROR" in capsys.readouterr().err
    assert _verify_rc(tmp_path / "missing.db", journal_path, trace_path) == 2

    trace_path.write_bytes(trace_path.read_bytes().replace(b"search", b"searcH"))
    assert _verify_rc(state, journal_path, trace_path) == 1


def test_token_files_missing_short_and_bom(tmp_path: Path, capsys: Any) -> None:
    state, _, _ = _open_run(tmp_path)
    rc = main(["supervisor", "serve", "--state", str(state), "--token-file", str(tmp_path / "nope.txt")])
    err = capsys.readouterr().err
    assert rc == 2
    assert "AF_ERROR:SUPERVISOR_TOKEN_UNREADABLE" in err
    assert "Traceback" not in err

    short = tmp_path / "short.txt"
    short.write_text("too-short\n", encoding="utf-8")
    assert main(["supervisor", "serve", "--state", str(state), "--token-file", str(short)]) == 2
    assert "AF_ERROR:SUPERVISOR_INVALID_TOKEN" in capsys.readouterr().err

    token = "0123456789abcdef" * 4
    bom = tmp_path / "bom.txt"
    bom.write_bytes(b"\xef\xbb\xbf" + token.encode("ascii") + b"\r\n")
    assert cli_mod._read_token_file(str(bom)) == token
    utf16 = tmp_path / "utf16.txt"
    utf16.write_bytes((token + "\r\n").encode("utf-16"))
    assert cli_mod._read_token_file(str(utf16)) == token

    args = argparse.Namespace(
        supervisor_state=None,
        supervisor_url="tcp://127.0.0.1:9",
        supervisor_token_file=str(tmp_path / "missing-token"),
        supervisor_token_env=None,
    )
    with pytest.raises(FirewallError) as exc:
        cli_mod._build_supervisor_from_args(args, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA)
    assert exc.value.reason_code == "SUPERVISOR_TOKEN_UNREADABLE"


def test_main_maps_os_and_unicode_errors_and_escapes_controls(
    monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    def _raise_firewall(_args: Any) -> int:
        raise FirewallError("EVIL\x1b[2J", "peer says \x1b]0;pwned\x07 ‮gnp.exe\x9b31m\x7f\nnext")

    monkeypatch.setattr(cli_mod, "_cmd_validate", _raise_firewall)
    assert main(["validate", "--policy", "x.json"]) == 2
    err = capsys.readouterr().err
    assert err.startswith("AF_ERROR:EVIL\\x1b[2J: ")
    assert err.count("\n") == 1
    for raw in ("\x1b", "\x07", "‮", "\x9b", "\x7f"):
        assert raw not in err
    assert "\\u202e" in err

    def _raise_os(_args: Any) -> int:
        raise FileNotFoundError(2, "No such file or directory", "bad\x1bname")

    monkeypatch.setattr(cli_mod, "_cmd_validate", _raise_os)
    assert main(["validate", "--policy", "x.json"]) == 2
    err = capsys.readouterr().err
    assert err.startswith("AF_ERROR:IO_ERROR: No such file or directory: bad\\x1bname")

    def _raise_unicode(_args: Any) -> int:
        raise UnicodeEncodeError("cp1252", "日", 0, 1, "character maps to <undefined>")

    monkeypatch.setattr(cli_mod, "_cmd_validate", _raise_unicode)
    assert main(["validate", "--policy", "x.json"]) == 2
    assert "AF_ERROR:ENCODING_ERROR" in capsys.readouterr().err


def _inspect_args(out: Path, *extra: str) -> list[str]:
    src_root = str(Path("src").resolve())
    return [
        "inspect", "--policy", "examples/policy.json", "--out", str(out), *extra,
        *_child_env_flags(src_root), "--", sys.executable, "-m", "agent_firewall.demo_server", "--mode", "notes",
    ]


def test_inspect_out_refuses_existing_file_and_diff_target(tmp_path: Path, capsys: Any) -> None:
    live = tmp_path / "mcp-tools.lock.json"
    assert main(_inspect_args(live)) == 0
    capsys.readouterr()
    live_bytes = live.read_bytes()

    assert main(_inspect_args(live)) == 2
    assert "AF_ERROR:INSPECT_OUT_EXISTS" in capsys.readouterr().err
    assert live.read_bytes() == live_bytes

    assert main(_inspect_args(live, "--diff", str(live))) == 2
    assert "AF_ERROR:INSPECT_OUT_IS_DIFF_LOCK" in capsys.readouterr().err
    assert live.read_bytes() == live_bytes


def test_inspect_prints_review_before_writing_and_handles_narrow_console(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = tmp_path / "日本.json"
    buf = io.BytesIO()
    fake_stdout = io.TextIOWrapper(buf, encoding="cp1252", newline="\n")
    monkeypatch.setattr(sys, "stdout", fake_stdout)
    real_write = cli_mod.write_candidate_lock
    seen_before_write: list[bytes] = []

    def _spy(report: Any, path: Path) -> None:
        fake_stdout.flush()
        seen_before_write.append(buf.getvalue())
        real_write(report, path)

    monkeypatch.setattr(cli_mod, "write_candidate_lock", _spy)
    rc = main(_inspect_args(out))
    fake_stdout.flush()
    assert rc == 0
    assert out.is_file()
    assert seen_before_write and len(seen_before_write[0]) > 0
    text = buf.getvalue().decode("cp1252")
    assert "Candidate lock written to:" in text
    assert "\\u65e5\\u672c.json" in text


def test_cli_housekeeping_strings() -> None:
    assert "Fable" not in (cli_mod._run_denial_demo.__doc__ or "")
    help_text = cli_mod._build_parser().format_help()
    assert "agent-firewall" in help_text
    assert "SQLite" in cli_mod._STATE_HELP and "legacy JSON" in cli_mod._STATE_HELP


def test_cli_disables_flag_abbreviation(tmp_path: Path) -> None:
    """Abbreviated --rel must be rejected (allow_abbrev=False) so --release cannot be bypassed."""
    rc = main(
        [
            "verify",
            "--journal",
            str(tmp_path / "j.jsonl"),
            "--trace",
            str(tmp_path / "t.jsonl"),
            "--supervisor-state",
            str(tmp_path / "s.json"),
            "--rel",
        ]
    )
    assert rc == 2
