"""Acceptance tests for tamper-evident journal, trace, and independent supervisor."""

from __future__ import annotations

import errno
import hashlib
import os
from pathlib import Path
from typing import Any

import pytest

from agent_firewall.canonical import canonical_json_bytes
from agent_firewall.errors import AuditError
from agent_firewall.journal import (
    GENESIS_HEAD,
    JournalWriter,
    TraceWriter,
    VerificationResult,
    compute_chain_hash,
    verify_journal_and_trace,
)
from agent_firewall.models import SupervisorCheckpoint, TraceRow
from agent_firewall.supervisor import (
    FileSupervisor,
    SocketSupervisorClient,
    SocketSupervisorServer,
    SupervisorProtocol,
    create_or_resume_supervisor,
    load_supervisor_checkpoint,
)

POLICY_SHA = "a" * 64
LOCK_SHA = "b" * 64
RUN_ID = "run-001"
GOOD_TOKEN = "t" * 32


def _run_complete_call(
    journal: JournalWriter,
    trace: TraceWriter,
    supervisor: SupervisorProtocol,
    *,
    run_id: str = RUN_ID,
    sequence: int,
    tool_name: str,
    tool_class: str | None = "read",
    disposition: str = "allow",
    reason_code: str = "ALLOWED",
    dispatched: bool = True,
    redacted: bool = False,
    status: str = "ok",
    sets_taint: bool = False,
    output_status: str = "output_written",
) -> SupervisorCheckpoint:
    intent = journal.append_intent(
        sequence=sequence,
        tool_name=tool_name,
        tool_class=tool_class,
        disposition=disposition,  # type: ignore[arg-type]
        reason_code=reason_code,
    )
    supervisor.ack_intent(intent, sets_taint=sets_taint)

    row = TraceRow(
        run_id=run_id,
        sequence=sequence,
        event_type="tool_call",
        tool_name=tool_name,
        status=status,  # type: ignore[arg-type]
    )
    _, row_sha = trace.append_row(row)

    terminal = journal.append_terminal(
        sequence=sequence,
        tool_name=tool_name,
        disposition=disposition,  # type: ignore[arg-type]
        reason_code=reason_code,
        dispatched=dispatched,
        redacted=redacted,
        status=status,  # type: ignore[arg-type]
        trace_row_sha256=row_sha,
    )
    supervisor.ack_terminal(terminal)

    output = journal.append_output(
        sequence=sequence,
        output_status=output_status,  # type: ignore[arg-type]
    )
    return supervisor.ack_output(output)


def test_compute_chain_hash_matches_spec() -> None:
    record_without_chain = {
        "run_id": RUN_ID,
        "phase": "protocol_fault",
        "reason_code": "INVALID_FRAME",
        "policy_sha256": POLICY_SHA,
        "lock_sha256": LOCK_SHA,
    }
    expected = hashlib.sha256(
        bytes.fromhex(GENESIS_HEAD) + canonical_json_bytes(record_without_chain)
    ).hexdigest()
    assert len(GENESIS_HEAD) == 64
    assert GENESIS_HEAD == "00" * 32
    assert compute_chain_hash(GENESIS_HEAD, record_without_chain) == expected


def test_happy_path_full_lifecycle_and_verification(tmp_path: Path) -> None:
    journal_path = tmp_path / "decisions.jsonl"
    trace_path = tmp_path / "trace.jsonl"
    state_path = tmp_path / "supervisor.json"

    sup = create_or_resume_supervisor(
        state_path,
        run_id=RUN_ID,
        policy_sha256=POLICY_SHA,
        lock_sha256=LOCK_SHA,
    )
    assert isinstance(sup, SupervisorProtocol)

    with (
        JournalWriter(
            journal_path,
            run_id=RUN_ID,
            policy_sha256=POLICY_SHA,
            lock_sha256=LOCK_SHA,
        ) as journal,
        TraceWriter(trace_path) as trace,
    ):
        _run_complete_call(
            journal,
            trace,
            sup,
            sequence=1,
            tool_name="search",
            tool_class="read",
            disposition="allow",
            reason_code="ALLOWED",
            dispatched=True,
            status="ok",
        )
        fault = journal.append_protocol_fault(reason_code="UNKNOWN_METHOD")
        sup.ack_protocol_fault(fault)

        _run_complete_call(
            journal,
            trace,
            sup,
            sequence=2,
            tool_name="send",
            tool_class="network_egress",
            disposition="deny",
            reason_code="POLICY_DENIED",
            dispatched=False,
            status="error",
        )

        close_rec = journal.append_close()
        final_cp = sup.ack_close(close_rec)

    assert final_cp.closed is True
    assert final_cp.sequence == 2
    assert final_cp.record_count == 8  # 3 + 1 fault + 3 + 1 close
    assert final_cp.outstanding_phase == "idle"
    assert final_cp.output_failed_count == 0

    # Verify strict LF-only binary encoding (no CRLF)
    assert b"\r\n" not in journal_path.read_bytes()
    assert b"\r\n" not in trace_path.read_bytes()

    # Verify loaded checkpoint matches in-memory checkpoint
    loaded_cp = load_supervisor_checkpoint(state_path)
    assert loaded_cp == final_cp

    result = verify_journal_and_trace(journal_path, trace_path, loaded_cp)
    assert isinstance(result, VerificationResult)
    assert result.ok is True
    assert result.reason_code == "OK"
    assert result.record_count == 8
    assert result.trace_count == 2
    assert result.head == final_cp.head


def test_crash_after_intent_refuses_close_and_fails_verification(tmp_path: Path) -> None:
    journal_path = tmp_path / "decisions.jsonl"
    trace_path = tmp_path / "trace.jsonl"
    state_path = tmp_path / "supervisor.json"

    sup = create_or_resume_supervisor(
        state_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA
    )
    with (
        JournalWriter(
            journal_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA
        ) as journal,
        TraceWriter(trace_path),
    ):
        intent = journal.append_intent(
            sequence=1,
            tool_name="search",
            tool_class="read",
            disposition="allow",
            reason_code="ALLOWED",
        )
        cp = sup.ack_intent(intent, sets_taint=False)
        assert cp.outstanding_phase == "intent"

        # Supervisor must refuse next admission while intent is outstanding
        next_intent_body: dict[str, Any] = {
            "run_id": RUN_ID,
            "sequence": 2,
            "phase": "intent",
            "tool_name": "search",
            "tool_class": "read",
            "disposition": "allow",
            "reason_code": "ALLOWED",
            "dispatched": False,
            "redacted": False,
            "policy_sha256": POLICY_SHA,
            "lock_sha256": LOCK_SHA,
        }
        next_intent = dict(next_intent_body)
        next_intent["chain"] = compute_chain_hash(cp.head, next_intent_body)
        with pytest.raises(AuditError):
            sup.ack_intent(next_intent, sets_taint=False)

        # Supervisor must refuse close while intent is pending
        close_body: dict[str, Any] = {
            "run_id": RUN_ID,
            "phase": "close",
            "record_count": cp.record_count,
            "policy_sha256": POLICY_SHA,
            "lock_sha256": LOCK_SHA,
        }
        close_rec = dict(close_body)
        close_rec["chain"] = compute_chain_hash(cp.head, close_body)
        with pytest.raises(AuditError):
            sup.ack_close(close_rec)

    # Reconnect must fail because state is uncertain (outstanding_phase == "intent")
    with pytest.raises(AuditError):
        create_or_resume_supervisor(
            state_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA
        )

    # Verification must fail release
    result = verify_journal_and_trace(journal_path, trace_path, load_supervisor_checkpoint(state_path))
    assert result.ok is False


def test_crash_after_trace_and_terminal_before_output(tmp_path: Path) -> None:
    journal_path = tmp_path / "decisions.jsonl"
    trace_path = tmp_path / "trace.jsonl"
    state_path = tmp_path / "supervisor.json"

    sup = create_or_resume_supervisor(
        state_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA
    )
    with (
        JournalWriter(
            journal_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA
        ) as journal,
        TraceWriter(trace_path) as trace,
    ):
        intent = journal.append_intent(
            sequence=1,
            tool_name="search",
            tool_class="read",
            disposition="allow",
            reason_code="ALLOWED",
        )
        sup.ack_intent(intent, sets_taint=False)

        row = TraceRow(
            run_id=RUN_ID,
            sequence=1,
            event_type="tool_call",
            tool_name="search",
            status="ok",
        )
        _, row_sha = trace.append_row(row)

        terminal = journal.append_terminal(
            sequence=1,
            tool_name="search",
            disposition="allow",
            reason_code="ALLOWED",
            dispatched=True,
            redacted=False,
            status="ok",
            trace_row_sha256=row_sha,
        )
        cp = sup.ack_terminal(terminal)
        assert cp.outstanding_phase == "terminal"

        # Supervisor refuses next admission before output record
        next_intent_body: dict[str, Any] = {
            "run_id": RUN_ID,
            "sequence": 2,
            "phase": "intent",
            "tool_name": "search",
            "tool_class": "read",
            "disposition": "allow",
            "reason_code": "ALLOWED",
            "dispatched": False,
            "redacted": False,
            "policy_sha256": POLICY_SHA,
            "lock_sha256": LOCK_SHA,
        }
        next_intent = dict(next_intent_body)
        next_intent["chain"] = compute_chain_hash(cp.head, next_intent_body)
        with pytest.raises(AuditError):
            sup.ack_intent(next_intent, sets_taint=False)

        # Supervisor refuses close before output record
        close_body: dict[str, Any] = {
            "run_id": RUN_ID,
            "phase": "close",
            "record_count": cp.record_count,
            "policy_sha256": POLICY_SHA,
            "lock_sha256": LOCK_SHA,
        }
        close_rec = dict(close_body)
        close_rec["chain"] = compute_chain_hash(cp.head, close_body)
        with pytest.raises(AuditError):
            sup.ack_close(close_rec)

    # Reconnect must fail because state is uncertain (outstanding_phase == "terminal")
    with pytest.raises(AuditError):
        create_or_resume_supervisor(
            state_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA
        )

    # Verification must fail release
    result = verify_journal_and_trace(journal_path, trace_path, load_supervisor_checkpoint(state_path))
    assert result.ok is False


@pytest.mark.parametrize("bad_output_status", ["output_failed", "output_suppressed"])
def test_output_not_written_refuses_clean_close_and_release(
    tmp_path: Path, bad_output_status: str
) -> None:
    journal_path = tmp_path / "decisions.jsonl"
    trace_path = tmp_path / "trace.jsonl"
    state_path = tmp_path / "supervisor.json"

    sup = create_or_resume_supervisor(
        state_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA
    )
    with (
        JournalWriter(
            journal_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA
        ) as journal,
        TraceWriter(trace_path) as trace,
    ):
        cp = _run_complete_call(
            journal,
            trace,
            sup,
            sequence=1,
            tool_name="search",
            output_status=bad_output_status,
        )
        assert cp.outstanding_phase == "idle"
        assert cp.output_failed_count == 1

        # Supervisor must refuse clean release close
        close_rec = journal.append_close()
        with pytest.raises(AuditError):
            sup.ack_close(close_rec)

    # Even if someone forges a closed checkpoint, verify_journal_and_trace must reject non-output_written
    forged_cp = SupervisorCheckpoint(
        run_id=RUN_ID,
        policy_sha256=POLICY_SHA,
        lock_sha256=LOCK_SHA,
        sequence=1,
        tainted=False,
        head=close_rec["chain"],
        record_count=4,
        outstanding_phase="idle",
        output_failed_count=0,
        closed=True,
        last_trace_sha256=cp.last_trace_sha256,
    )
    result = verify_journal_and_trace(journal_path, trace_path, forged_cp)
    assert result.ok is False


def test_missing_close_record_fails_release(tmp_path: Path) -> None:
    journal_path = tmp_path / "decisions.jsonl"
    trace_path = tmp_path / "trace.jsonl"
    state_path = tmp_path / "supervisor.json"

    sup = create_or_resume_supervisor(
        state_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA
    )
    with (
        JournalWriter(
            journal_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA
        ) as journal,
        TraceWriter(trace_path) as trace,
    ):
        cp = _run_complete_call(journal, trace, sup, sequence=1, tool_name="search")

    assert cp.closed is False
    result = verify_journal_and_trace(journal_path, trace_path, cp)
    assert result.ok is False


def test_duplicate_close_record_refused_by_supervisor_and_verifier(tmp_path: Path) -> None:
    journal_path = tmp_path / "decisions.jsonl"
    trace_path = tmp_path / "trace.jsonl"
    state_path = tmp_path / "supervisor.json"

    sup = create_or_resume_supervisor(
        state_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA
    )
    with (
        JournalWriter(
            journal_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA
        ) as journal,
        TraceWriter(trace_path) as trace,
    ):
        _run_complete_call(journal, trace, sup, sequence=1, tool_name="search")
        close1 = journal.append_close()
        final_cp = sup.ack_close(close1)

        # Second close must be refused by supervisor
        close2 = journal.append_close()
        with pytest.raises(AuditError):
            sup.ack_close(close2)

    # Journal now has a duplicate close record -> verifier must reject
    result = verify_journal_and_trace(journal_path, trace_path, final_cp)
    assert result.ok is False


def test_delete_event_group_and_recompute_local_hashes_fails_verification(tmp_path: Path) -> None:
    """Deleting sequence 2 and recomputing local chain hashes fails against supervisor checkpoint."""
    journal_path = tmp_path / "decisions.jsonl"
    trace_path = tmp_path / "trace.jsonl"
    state_path = tmp_path / "supervisor.json"

    sup = create_or_resume_supervisor(
        state_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA
    )
    with (
        JournalWriter(
            journal_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA
        ) as journal,
        TraceWriter(trace_path) as trace,
    ):
        _run_complete_call(journal, trace, sup, sequence=1, tool_name="search")
        _run_complete_call(
            journal,
            trace,
            sup,
            sequence=2,
            tool_name="send",
            tool_class="network_egress",
            disposition="deny",
            reason_code="TAINTED",
            dispatched=False,
            status="error",
        )
        close_rec = journal.append_close()
        trusted_cp = sup.ack_close(close_rec)

    # Attacker rewrites journal & trace with only sequence 1 and fresh valid local chain + close
    tampered_journal = tmp_path / "tampered_decisions.jsonl"
    tampered_trace = tmp_path / "tampered_trace.jsonl"
    with (
        JournalWriter(
            tampered_journal, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA
        ) as tj,
        TraceWriter(tampered_trace) as tt,
    ):
        tj.append_intent(
            sequence=1,
            tool_name="search",
            tool_class="read",
            disposition="allow",
            reason_code="ALLOWED",
        )
        _, r1_sha = tt.append_row(
            TraceRow(run_id=RUN_ID, sequence=1, event_type="tool_call", tool_name="search", status="ok")
        )
        tj.append_terminal(
            sequence=1,
            tool_name="search",
            disposition="allow",
            reason_code="ALLOWED",
            dispatched=True,
            redacted=False,
            status="ok",
            trace_row_sha256=r1_sha,
        )
        tj.append_output(sequence=1, output_status="output_written")
        tj.append_close()

    # Overwrite original files with attacker's self-consistent rewritten files
    journal_path.write_bytes(tampered_journal.read_bytes())
    trace_path.write_bytes(tampered_trace.read_bytes())

    # Against the independently retained supervisor checkpoint, verification MUST fail!
    result = verify_journal_and_trace(journal_path, trace_path, trusted_cp)
    assert result.ok is False


def test_truncate_suffix_before_close_and_attempt_reseal_refused(tmp_path: Path) -> None:
    """Truncating journal suffix before close and attempting reseal is refused by supervisor."""
    journal_path = tmp_path / "decisions.jsonl"
    trace_path = tmp_path / "trace.jsonl"
    state_path = tmp_path / "supervisor.json"

    sup = create_or_resume_supervisor(
        state_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA
    )
    with (
        JournalWriter(
            journal_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA
        ) as journal,
        TraceWriter(trace_path) as trace,
    ):
        cp_after_1 = _run_complete_call(journal, trace, sup, sequence=1, tool_name="search")
        cp_after_2 = _run_complete_call(
            journal,
            trace,
            sup,
            sequence=2,
            tool_name="read",
            tool_class="untrusted_read",
            sets_taint=True,
        )

    assert cp_after_1.record_count == 3
    assert cp_after_2.record_count == 6

    # Attacker truncates journal to first 3 lines and trace to first 1 line
    journal_lines = journal_path.read_bytes().splitlines(keepends=True)
    trace_lines = trace_path.read_bytes().splitlines(keepends=True)
    journal_path.write_bytes(b"".join(journal_lines[:3]))
    trace_path.write_bytes(b"".join(trace_lines[:1]))

    # Attacker computes a close record chained from cp_after_1.head with record_count=3
    reseal_body: dict[str, Any] = {
        "run_id": RUN_ID,
        "phase": "close",
        "record_count": 3,
        "policy_sha256": POLICY_SHA,
        "lock_sha256": LOCK_SHA,
    }
    reseal_rec = dict(reseal_body)
    reseal_rec["chain"] = compute_chain_hash(cp_after_1.head, reseal_body)

    # Supervisor MUST refuse reseal (count 3 != 6 and head mismatch)
    with pytest.raises(AuditError):
        sup.ack_close(reseal_rec)

    # Even if attacker tries record_count=6 chained from truncated head, supervisor MUST refuse (head mismatch)
    reseal_body_6 = dict(reseal_body, record_count=6)
    reseal_rec_6 = dict(reseal_body_6)
    reseal_rec_6["chain"] = compute_chain_hash(cp_after_1.head, reseal_body_6)
    with pytest.raises(AuditError):
        sup.ack_close(reseal_rec_6)


def test_tamper_single_byte_in_trace_fails_verification(tmp_path: Path) -> None:
    journal_path = tmp_path / "decisions.jsonl"
    trace_path = tmp_path / "trace.jsonl"
    state_path = tmp_path / "supervisor.json"

    sup = create_or_resume_supervisor(
        state_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA
    )
    with (
        JournalWriter(
            journal_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA
        ) as journal,
        TraceWriter(trace_path) as trace,
    ):
        _run_complete_call(journal, trace, sup, sequence=1, tool_name="search")
        close_rec = journal.append_close()
        final_cp = sup.ack_close(close_rec)

    # Tamper a single byte in trace.jsonl (e.g. "search" -> "searcH")
    original_trace = trace_path.read_bytes()
    tampered_trace = original_trace.replace(b'"search"', b'"searcH"', 1)
    assert tampered_trace != original_trace
    trace_path.write_bytes(tampered_trace)

    result = verify_journal_and_trace(journal_path, trace_path, final_cp)
    assert result.ok is False

    # Also test extra trace row appended
    trace_path.write_bytes(original_trace + original_trace)
    result_extra = verify_journal_and_trace(journal_path, trace_path, final_cp)
    assert result_extra.ok is False


def test_reconnect_preserves_taint_and_contiguous_sequence(tmp_path: Path) -> None:
    journal_path = tmp_path / "decisions.jsonl"
    trace_path = tmp_path / "trace.jsonl"
    state_path = tmp_path / "supervisor.json"

    # Session 1: untrusted_read sets taint=True
    sup1 = create_or_resume_supervisor(
        state_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA
    )
    with (
        JournalWriter(
            journal_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA
        ) as journal1,
        TraceWriter(trace_path) as trace1,
    ):
        cp1 = _run_complete_call(
            journal1,
            trace1,
            sup1,
            sequence=1,
            tool_name="read",
            tool_class="untrusted_read",
            sets_taint=True,
        )
    assert cp1.tainted is True
    assert cp1.sequence == 1

    # Session 2: proxy restarts and reconnects to same supervisor state
    sup2 = create_or_resume_supervisor(
        state_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA
    )
    resumed_cp = sup2.get_checkpoint()
    assert resumed_cp.tainted is True
    assert resumed_cp.sequence == 1
    assert resumed_cp.head == cp1.head
    assert resumed_cp.record_count == cp1.record_count

    with (
        JournalWriter(
            journal_path,
            run_id=RUN_ID,
            policy_sha256=POLICY_SHA,
            lock_sha256=LOCK_SHA,
            initial_head=resumed_cp.head,
            initial_record_count=resumed_cp.record_count,
        ) as journal2,
        TraceWriter(trace_path) as trace2,
    ):
        # Subsequent denied sink call with sets_taint=False must NEVER clear taint
        cp2 = _run_complete_call(
            journal2,
            trace2,
            sup2,
            sequence=2,
            tool_name="send",
            tool_class="network_egress",
            disposition="deny",
            reason_code="TAINTED",
            dispatched=False,
            status="error",
            sets_taint=False,
        )
        assert cp2.tainted is True
        assert cp2.sequence == 2

        close_rec = journal2.append_close()
        final_cp = sup2.ack_close(close_rec)

    assert final_cp.tainted is True
    assert final_cp.closed is True
    result = verify_journal_and_trace(journal_path, trace_path, final_cp)
    assert result.ok is True
    assert result.policy_compliant is False
    from agent_firewall.cli import main

    assert main(["verify", "--journal", str(journal_path), "--trace", str(trace_path),
                 "--supervisor-state", str(state_path)]) == 1
    assert result.trace_count == 2


def test_substitute_foreign_run_id_on_reconnect_refused(tmp_path: Path) -> None:
    state_path = tmp_path / "supervisor.json"
    create_or_resume_supervisor(
        state_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA
    )

    with pytest.raises(AuditError):
        create_or_resume_supervisor(
            state_path,
            run_id="foreign-run-id",
            policy_sha256=POLICY_SHA,
            lock_sha256=LOCK_SHA,
        )

    with pytest.raises(AuditError):
        create_or_resume_supervisor(
            state_path,
            run_id=RUN_ID,
            policy_sha256="c" * 64,
            lock_sha256=LOCK_SHA,
        )

    with pytest.raises(AuditError):
        create_or_resume_supervisor(
            state_path,
            run_id=RUN_ID,
            policy_sha256=POLICY_SHA,
            lock_sha256="d" * 64,
        )


def test_disk_full_io_error_raises_audit_error_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    journal_path = tmp_path / "decisions.jsonl"
    trace_path = tmp_path / "trace.jsonl"
    state_path = tmp_path / "supervisor.json"

    sup = create_or_resume_supervisor(
        state_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA
    )
    initial_cp = sup.get_checkpoint()

    orig_fsync = os.fsync

    def _fail_fsync(_fd: int) -> None:
        raise OSError(errno.ENOSPC, "No space left on device")

    # 1. JournalWriter fails closed on disk full
    with JournalWriter(
        journal_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA
    ) as journal:
        monkeypatch.setattr(os, "fsync", _fail_fsync)
        with pytest.raises(AuditError) as exc_j:
            journal.append_intent(
                sequence=1,
                tool_name="search",
                tool_class="read",
                disposition="allow",
                reason_code="ALLOWED",
            )
        assert exc_j.value.reason_code == "AUDIT_WRITE_FAILED"
        # Internal writer head/count must NOT advance on failed fsync
        assert journal.head == GENESIS_HEAD
        assert journal.record_count == 0

    # 2. TraceWriter fails closed on disk full
    monkeypatch.setattr(os, "fsync", orig_fsync)
    with TraceWriter(trace_path) as trace:
        monkeypatch.setattr(os, "fsync", _fail_fsync)
        with pytest.raises(AuditError) as exc_t:
            trace.append_row(
                TraceRow(
                    run_id=RUN_ID,
                    sequence=1,
                    event_type="tool_call",
                    tool_name="search",
                    status="ok",
                )
            )
        assert exc_t.value.reason_code == "AUDIT_WRITE_FAILED"

    # 3. FileSupervisor fails closed on disk full (SQLite WAL OperationalError) and preserves prior checkpoint
    import sqlite3

    class _FailingConn:
        def execute(self, *_args: Any, **_kwargs: Any) -> Any:
            raise sqlite3.OperationalError("database or disk is full")

    orig_conn = sup._conn
    monkeypatch.setattr(sup, "_conn", _FailingConn())
    intent_body: dict[str, Any] = {
        "run_id": RUN_ID,
        "sequence": 1,
        "phase": "intent",
        "tool_name": "search",
        "tool_class": "read",
        "disposition": "allow",
        "reason_code": "ALLOWED",
        "dispatched": False,
        "redacted": False,
        "policy_sha256": POLICY_SHA,
        "lock_sha256": LOCK_SHA,
    }
    intent_rec = dict(intent_body)
    intent_rec["chain"] = compute_chain_hash(GENESIS_HEAD, intent_body)
    with pytest.raises(AuditError) as exc_s:
        sup.ack_intent(intent_rec, sets_taint=True)
    assert exc_s.value.reason_code == "SUPERVISOR_PERSIST_FAILED"
    monkeypatch.setattr(sup, "_conn", orig_conn)
    sup.close()

    # In-memory checkpoint must remain unchanged after failed durable persist
    assert sup.get_checkpoint() == initial_cp


def test_verifier_rejects_intent_terminal_disposition_mismatch(tmp_path: Path) -> None:
    """Forged journal with intent=deny followed by terminal=allow must fail integrity verification."""
    journal_path = tmp_path / "decisions.jsonl"
    trace_path = tmp_path / "trace.jsonl"
    state_path = tmp_path / "supervisor.json"

    sup = FileSupervisor(state_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA)
    with (
        JournalWriter(journal_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA) as journal,
        TraceWriter(trace_path) as trace,
    ):
        i_rec = journal.append_intent(
            sequence=1, tool_name="search", tool_class="read", disposition="deny", reason_code="POLICY_DENIED"
        )
        sup.ack_intent(i_rec, sets_taint=False)
        _, t_sha = trace.append_row(
            TraceRow(run_id=RUN_ID, sequence=1, event_type="tool_call", tool_name="search", status="ok")
        )
        term_rec = journal.append_terminal(
            sequence=1,
            tool_name="search",
            disposition="allow",
            reason_code="OK",
            dispatched=True,
            redacted=False,
            status="ok",
            trace_row_sha256=t_sha,
        )
        sup.ack_terminal(term_rec)
        out_rec = journal.append_output(sequence=1, output_status="output_written")
        sup.ack_output(out_rec)
        close_rec = journal.append_close()
        sup.ack_close(close_rec)

    res = verify_journal_and_trace(journal_path, trace_path, load_supervisor_checkpoint(state_path))
    assert not res.ok
    assert res.reason_code == "DISPOSITION_MISMATCH"


def test_socket_supervisor_round_trip_and_auth_rejection(tmp_path: Path) -> None:
    journal_path = tmp_path / "decisions.jsonl"
    trace_path = tmp_path / "trace.jsonl"
    state_path = tmp_path / "supervisor.json"
    token = "secret-per-run-token-0123456789abcdef"

    file_sup = FileSupervisor(
        state_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA
    )

    with SocketSupervisorServer(file_sup, auth_token=token) as server:
        host, port = server.address
        assert host == "127.0.0.1"
        assert port > 0

        # Invalid auth token must be rejected
        bad_client = SocketSupervisorClient(host, port, auth_token="wrong-token-0123456789abcdef0123456789")
        with pytest.raises(AuditError) as exc_auth:
            bad_client.get_checkpoint()
        assert exc_auth.value.reason_code == "SUPERVISOR_AUTH_FAILED"

        # Valid client round-trip
        client = SocketSupervisorClient(host, port, auth_token=token)
        assert isinstance(client, SupervisorProtocol)

        cp0 = client.get_checkpoint()
        assert cp0.run_id == RUN_ID
        assert cp0.sequence == 0
        assert cp0.head == GENESIS_HEAD

        with (
            JournalWriter(
                journal_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA
            ) as journal,
            TraceWriter(trace_path) as trace,
        ):
            cp1 = _run_complete_call(
                journal,
                trace,
                client,
                sequence=1,
                tool_name="read",
                tool_class="untrusted_read",
                sets_taint=True,
            )
            assert cp1.tainted is True
            assert cp1.sequence == 1

            fault = journal.append_protocol_fault(reason_code="MALFORMED_ENVELOPE")
            cp_fault = client.ack_protocol_fault(fault)
            assert cp_fault.record_count == 4

            close_rec = journal.append_close()
            final_cp = client.ack_close(close_rec)
            assert final_cp.closed is True
            assert final_cp.record_count == 5

    # Verify journal and trace against the checkpoint returned by the socket client
    result = verify_journal_and_trace(journal_path, trace_path, final_cp)
    assert result.ok is True
    assert result.record_count == 5
    assert result.trace_count == 1
    assert result.head == final_cp.head


def test_zero_call_clean_close_passes_verification(tmp_path: Path) -> None:
    journal_path = tmp_path / "decisions.jsonl"
    trace_path = tmp_path / "trace.jsonl"
    state_path = tmp_path / "supervisor.json"

    sup = create_or_resume_supervisor(
        state_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA
    )
    with (
        JournalWriter(
            journal_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA
        ) as journal,
        TraceWriter(trace_path),
    ):
        close_rec = journal.append_close()
        final_cp = sup.ack_close(close_rec)

    assert final_cp.closed is True
    assert final_cp.record_count == 1
    assert final_cp.sequence == 0
    assert final_cp.last_trace_sha256 is None

    result = verify_journal_and_trace(journal_path, trace_path, final_cp)
    assert result.ok is True
    assert result.record_count == 1
    assert result.trace_count == 0


def test_extra_sensitive_fields_and_crlf_rejected(tmp_path: Path) -> None:
    journal_path = tmp_path / "decisions.jsonl"
    trace_path = tmp_path / "trace.jsonl"
    state_path = tmp_path / "supervisor.json"

    sup = create_or_resume_supervisor(
        state_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA
    )

    # Extra field (e.g. raw arguments or timing) must be rejected by supervisor
    bad_body: dict[str, Any] = {
        "run_id": RUN_ID,
        "sequence": 1,
        "phase": "intent",
        "tool_name": "search",
        "tool_class": "read",
        "disposition": "allow",
        "reason_code": "ALLOWED",
        "dispatched": False,
        "redacted": False,
        "policy_sha256": POLICY_SHA,
        "lock_sha256": LOCK_SHA,
        "raw_arguments": "SECRET",
    }
    bad_rec = dict(bad_body)
    bad_rec["chain"] = compute_chain_hash(GENESIS_HEAD, bad_body)
    with pytest.raises(AuditError):
        sup.ack_intent(bad_rec, sets_taint=False)

    # Denied call with status="ok" must be rejected by JournalWriter
    with (
        JournalWriter(
            journal_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA
        ) as journal,
        TraceWriter(trace_path) as trace,
    ):
        intent = journal.append_intent(
            sequence=1,
            tool_name="send",
            tool_class="network_egress",
            disposition="deny",
            reason_code="POLICY_DENIED",
        )
        sup.ack_intent(intent, sets_taint=False)
        _, row_sha = trace.append_row(
            TraceRow(run_id=RUN_ID, sequence=1, event_type="tool_call", tool_name="send", status="error")
        )
        with pytest.raises(AuditError):
            journal.append_terminal(
                sequence=1,
                tool_name="send",
                disposition="deny",
                reason_code="POLICY_DENIED",
                dispatched=False,
                redacted=False,
                status="ok",
                trace_row_sha256=row_sha,
            )

        # Complete validly and then inject CRLF on disk to verify verifier rejects CRLF
        term = journal.append_terminal(
            sequence=1,
            tool_name="send",
            disposition="deny",
            reason_code="POLICY_DENIED",
            dispatched=False,
            redacted=False,
            status="error",
            trace_row_sha256=row_sha,
        )
        sup.ack_terminal(term)
        out = journal.append_output(sequence=1, output_status="output_written")
        sup.ack_output(out)
        close_rec = journal.append_close()
        final_cp = sup.ack_close(close_rec)

    assert verify_journal_and_trace(journal_path, trace_path, final_cp).ok is True

    # Convert LF to CRLF -> verifier must reject
    journal_path.write_bytes(journal_path.read_bytes().replace(b"\n", b"\r\n"))
    crlf_result = verify_journal_and_trace(journal_path, trace_path, final_cp)
    assert crlf_result.ok is False
    assert crlf_result.reason_code == "JOURNAL_INVALID_LINE_ENDING"


def test_corrupt_state_and_no_resume_and_socket_guards(tmp_path: Path) -> None:
    state_path = tmp_path / "supervisor.json"
    create_or_resume_supervisor(
        state_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA
    )

    # allow_resume=False must refuse existing state file
    with pytest.raises(AuditError) as exc_exists:
        create_or_resume_supervisor(
            state_path,
            run_id=RUN_ID,
            policy_sha256=POLICY_SHA,
            lock_sha256=LOCK_SHA,
            allow_resume=False,
        )
    assert exc_exists.value.reason_code == "SUPERVISOR_STATE_EXISTS"

    # Corrupt state file must fail closed (never rebuild from journal)
    state_path.write_bytes(b'{"corrupt":true}\n')
    with pytest.raises(AuditError) as exc_corrupt:
        create_or_resume_supervisor(
            state_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA
        )
    assert exc_corrupt.value.reason_code == "SUPERVISOR_STATE_CORRUPT"

    # Non-loopback host rejected for socket server and client
    fresh_sup = create_or_resume_supervisor(
        tmp_path / "fresh.json", run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA
    )
    with pytest.raises(AuditError):
        SocketSupervisorServer(fresh_sup, auth_token=GOOD_TOKEN, host="0.0.0.0")
    with pytest.raises(AuditError):
        SocketSupervisorClient("0.0.0.0", 9999, auth_token=GOOD_TOKEN)

    # Socket server propagates supervisor rejection reason codes cleanly
    with SocketSupervisorServer(fresh_sup, auth_token=GOOD_TOKEN) as server:
        host, port = server.address
        client = SocketSupervisorClient(host, port, auth_token=GOOD_TOKEN)
        close_body: dict[str, Any] = {
            "run_id": RUN_ID,
            "phase": "close",
            "record_count": 0,
            "policy_sha256": POLICY_SHA,
            "lock_sha256": LOCK_SHA,
        }
        close_rec = dict(close_body, chain=compute_chain_hash(GENESIS_HEAD, close_body))
        closed_cp = client.ack_close(close_rec)
        assert closed_cp.closed is True

        # Second close over socket must propagate SUPERVISOR_ALREADY_CLOSED
        with pytest.raises(AuditError) as exc_dup:
            client.ack_close(close_rec)
        assert exc_dup.value.reason_code == "SUPERVISOR_ALREADY_CLOSED"


@pytest.mark.parametrize(
    ("phase", "field"),
    [
        ("intent", "disposition"),
        ("terminal", "disposition"),
        ("terminal", "status"),
        ("output", "output_status"),
    ],
)
def test_journal_enum_fields_reject_wrong_types_without_traceback(phase: str, field: str) -> None:
    from agent_firewall.journal import validate_journal_record_structure

    record: dict[str, Any] = {
        "run_id": RUN_ID,
        "sequence": 1,
        "phase": phase,
        "policy_sha256": POLICY_SHA,
        "lock_sha256": LOCK_SHA,
        "chain": "d" * 64,
    }
    if phase == "intent":
        record.update(
            tool_name="search",
            tool_class="read",
            disposition="allow",
            reason_code="RESULT_OK",
            dispatched=False,
            redacted=False,
        )
    elif phase == "terminal":
        record.update(
            tool_name="search",
            disposition="allow",
            reason_code="RESULT_OK",
            dispatched=True,
            redacted=False,
            status="ok",
            trace_row_sha256="c" * 64,
        )
    else:
        record.update(output_status="output_written")

    record[field] = []
    with pytest.raises(AuditError):
        validate_journal_record_structure(record)


def test_readonly_checkpoint_load_creates_no_wal_or_shm_side_files(tmp_path: Path) -> None:
    """Offline read of a closed checkpoint must not create SQLite -wal/-shm side files."""
    state_path = tmp_path / "closed.db"
    journal_path = tmp_path / "decisions.jsonl"
    sup = FileSupervisor(state_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA)
    with JournalWriter(journal_path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA) as j:
        close_rec = j.append_close()
        sup.ack_close(close_rec)

    wal_path = state_path.with_name(state_path.name + "-wal")
    shm_path = state_path.with_name(state_path.name + "-shm")
    for side in (wal_path, shm_path):
        side.unlink(missing_ok=True)

    loaded = load_supervisor_checkpoint(state_path)
    assert loaded.closed is True
    assert not wal_path.exists()
    assert not shm_path.exists()

