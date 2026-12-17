"""Regression tests for supervisor hardening: concurrent writers, IPC mutual auth, deadlines, file modes."""

from __future__ import annotations

import contextlib
import os
import secrets
import socket
import sqlite3
import stat
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from agent_firewall import journal as journal_mod
from agent_firewall import supervisor as supervisor_mod
from agent_firewall.canonical import canonical_json_bytes, parse_strict_json_bytes
from agent_firewall.errors import AuditError, CanonicalJsonError
from agent_firewall.journal import GENESIS_HEAD, JournalWriter, TraceWriter, compute_chain_hash
from agent_firewall.models import TraceRow
from agent_firewall.supervisor import (
    MIN_AUTH_TOKEN_CHARS,
    SUPERVISOR_IPC_VERSION,
    FileSupervisor,
    SocketSupervisorClient,
    SocketSupervisorServer,
    checkpoint_to_dict,
    load_supervisor_checkpoint,
)

POLICY_SHA = "a" * 64
LOCK_SHA = "b" * 64
RUN_ID = "run-hardening"


def _token() -> str:
    return secrets.token_hex(32)


def _intent(head: str, *, sequence: int, tool_name: str, tool_class: str | None) -> dict[str, Any]:
    body: dict[str, Any] = {
        "run_id": RUN_ID,
        "sequence": sequence,
        "phase": "intent",
        "tool_name": tool_name,
        "tool_class": tool_class,
        "disposition": "allow",
        "reason_code": "ALLOWED",
        "dispatched": False,
        "redacted": False,
        "policy_sha256": POLICY_SHA,
        "lock_sha256": LOCK_SHA,
    }
    return dict(body, chain=compute_chain_hash(head, body))


def _new_sup(path: Path) -> FileSupervisor:
    return FileSupervisor(path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA)


# ---------------------------------------------------------------------------
# Item 1: concurrent FileSupervisor writers
# ---------------------------------------------------------------------------


def test_second_writer_cannot_reset_taint_or_fork_run(tmp_path: Path) -> None:
    state = tmp_path / "state.db"
    _new_sup(state).close()
    a = _new_sup(state)
    b = _new_sup(state)  # resumed from the same checkpoint before A writes
    try:
        cp_a = a.ack_intent(_intent(GENESIS_HEAD, sequence=1, tool_name="read", tool_class="untrusted_read"),
                            sets_taint=True)
        assert cp_a.tainted is True

        with pytest.raises(AuditError) as exc:
            b.ack_intent(_intent(GENESIS_HEAD, sequence=1, tool_name="send", tool_class="network_egress"),
                         sets_taint=False)
        assert exc.value.reason_code == "SUPERVISOR_CONCURRENT_WRITER"

        persisted = load_supervisor_checkpoint(state)
        assert persisted == cp_a
        assert persisted.tainted is True

        # The stale instance also refuses to report its stale (untainted) view.
        with pytest.raises(AuditError) as exc_get:
            b.get_checkpoint()
        assert exc_get.value.reason_code == "SUPERVISOR_CONCURRENT_WRITER"
        assert a.get_checkpoint() == cp_a
    finally:
        a.close()
        b.close()


@pytest.mark.parametrize("first_tainted", [True, False])
def test_concurrent_writers_never_clear_taint_under_any_interleaving(tmp_path: Path, first_tainted: bool) -> None:
    state = tmp_path / "state.db"
    _new_sup(state).close()
    writers = [_new_sup(state), _new_sup(state)]
    results: dict[int, Any] = {}
    barrier = threading.Barrier(2)

    def _run(idx: int, sup: FileSupervisor) -> None:
        tainted = first_tainted if idx == 0 else not first_tainted
        rec = _intent(
            GENESIS_HEAD,
            sequence=1,
            tool_name="read" if tainted else "send",
            tool_class="untrusted_read" if tainted else "network_egress",
        )
        barrier.wait()
        try:
            results[idx] = sup.ack_intent(rec, sets_taint=tainted)
        except AuditError as exc:
            results[idx] = exc.reason_code

    threads = [threading.Thread(target=_run, args=(i, s)) for i, s in enumerate(writers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    for w in writers:
        w.close()

    winners = [v for v in results.values() if not isinstance(v, str)]
    losers = [v for v in results.values() if isinstance(v, str)]
    assert len(winners) == 1
    assert losers == ["SUPERVISOR_CONCURRENT_WRITER"]
    assert load_supervisor_checkpoint(state) == winners[0]


def _complete_call(sup: FileSupervisor, *, sequence: int, tool_class: str) -> Any:
    jdir = sup.state_path.parent
    cp = sup.get_checkpoint()
    with (
        JournalWriter(jdir / "j.jsonl", run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA,
                      initial_head=cp.head, initial_record_count=cp.record_count) as journal,
        TraceWriter(jdir / "t.jsonl") as trace,
    ):
        from agent_firewall.models import TraceRow

        sup.ack_intent(journal.append_intent(sequence=sequence, tool_name="read", tool_class=tool_class,
                                             disposition="allow", reason_code="ALLOWED"), sets_taint=False)
        _, sha = trace.append_row(TraceRow(run_id=RUN_ID, sequence=sequence, event_type="tool_call",
                                           tool_name="read", status="ok"))
        sup.ack_terminal(journal.append_terminal(sequence=sequence, tool_name="read", disposition="allow",
                                                 reason_code="ALLOWED", dispatched=True, redacted=False,
                                                 status="ok", trace_row_sha256=sha))
        return sup.ack_output(journal.append_output(sequence=sequence, output_status="output_written"))


def test_sequential_resume_while_earlier_idle_instance_open(tmp_path: Path) -> None:
    """The reconnect pattern (leg 1 left open but idle, leg 2 resumes) keeps working; leg 1 goes stale."""
    state = tmp_path / "state.db"
    leg1 = _new_sup(state)
    cp1 = _complete_call(leg1, sequence=1, tool_class="untrusted_read")
    assert cp1.tainted is True
    leg2 = _new_sup(state)
    try:
        cp2 = _complete_call(leg2, sequence=2, tool_class="read")
        assert cp2.tainted is True and cp2.sequence == 2
        with pytest.raises(AuditError) as exc:
            leg1.ack_intent(_intent(cp1.head, sequence=2, tool_name="send", tool_class="network_egress"),
                            sets_taint=False)
        assert exc.value.reason_code == "SUPERVISOR_CONCURRENT_WRITER"
        assert load_supervisor_checkpoint(state) == cp2
    finally:
        leg1.close()
        leg2.close()


def test_resume_refused_while_other_instance_has_work_in_flight(tmp_path: Path) -> None:
    state = tmp_path / "state.db"
    leg1 = _new_sup(state)
    cp1 = leg1.ack_intent(_intent(GENESIS_HEAD, sequence=1, tool_name="read", tool_class="untrusted_read"),
                          sets_taint=True)
    with pytest.raises(AuditError) as exc_uncertain:
        _new_sup(state)
    assert exc_uncertain.value.reason_code == "SUPERVISOR_UNCERTAIN_STATE"
    assert load_supervisor_checkpoint(state) == cp1
    leg1.close()


def test_status_reads_while_writer_holds_state(tmp_path: Path) -> None:
    state = tmp_path / "state.db"
    sup = _new_sup(state)
    try:
        cp = sup.ack_intent(_intent(GENESIS_HEAD, sequence=1, tool_name="read", tool_class="read"), sets_taint=False)
        assert load_supervisor_checkpoint(state) == cp
    finally:
        sup.close()


def test_concurrent_creation_of_new_state_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    state = tmp_path / "state.db"
    first = _new_sup(state)
    first.close()
    before = load_supervisor_checkpoint(state)
    # Simulate losing the exists()/create race: the file appears after the existence check.
    monkeypatch.setattr(Path, "exists", lambda self: False)
    with pytest.raises(AuditError) as exc:
        _new_sup(state)
    assert exc.value.reason_code == "SUPERVISOR_CONCURRENT_WRITER"
    monkeypatch.undo()
    assert load_supervisor_checkpoint(state) == before


def test_legacy_json_checkpoint_is_read_only(tmp_path: Path) -> None:
    sqlite_state = tmp_path / "state.db"
    _new_sup(sqlite_state).close()
    cp = load_supervisor_checkpoint(sqlite_state)
    legacy = tmp_path / "legacy.json"
    legacy.write_bytes(canonical_json_bytes(checkpoint_to_dict(cp)) + b"\n")

    assert load_supervisor_checkpoint(legacy) == cp
    with pytest.raises(AuditError) as exc:
        _new_sup(legacy)
    assert exc.value.reason_code == "SUPERVISOR_LEGACY_STATE_READ_ONLY"
    assert legacy.read_bytes() == canonical_json_bytes(checkpoint_to_dict(cp)) + b"\n"


# ---------------------------------------------------------------------------
# Item 9: verification opens the SQLite state read-only
# ---------------------------------------------------------------------------


def test_load_checkpoint_uses_read_only_connection(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    state = tmp_path / "dir with space" / "stäte.db"
    _new_sup(state).close()
    calls: list[tuple[Any, dict[str, Any]]] = []
    real_connect = sqlite3.connect

    def _spy(*args: Any, **kwargs: Any) -> Any:
        calls.append((args, kwargs))
        return real_connect(*args, **kwargs)

    monkeypatch.setattr(supervisor_mod.sqlite3, "connect", _spy)
    load_supervisor_checkpoint(state)
    assert len(calls) == 1
    args, kwargs = calls[0]
    assert kwargs.get("uri") is True
    assert str(args[0]).startswith("file:") and (
        str(args[0]).endswith("?mode=ro") or str(args[0]).endswith("?mode=ro&immutable=1")
    )


def test_load_checkpoint_from_read_only_state_file(tmp_path: Path) -> None:
    state = tmp_path / "state.db"
    sup = _new_sup(state)
    cp = sup.get_checkpoint()
    sup.close()
    before = state.read_bytes()
    os.chmod(state, stat.S_IREAD)
    try:
        assert load_supervisor_checkpoint(state) == cp
        assert state.read_bytes() == before
    finally:
        os.chmod(state, stat.S_IREAD | stat.S_IWRITE)


# ---------------------------------------------------------------------------
# Item 2: mutual authentication, token never on the wire, replay protection
# ---------------------------------------------------------------------------


class _FakePeer:
    """Loopback listener running ``handler(conn, captured)`` for each accepted connection."""

    def __init__(self, handler: Any) -> None:
        self.captured = bytearray()
        self._handler = handler
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(4)
        self._sock.settimeout(5.0)
        self.port = int(self._sock.getsockname()[1])
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._stop = False
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            with conn, contextlib.suppress(OSError):
                conn.settimeout(5.0)
                self._handler(conn, self)

    def read_line(self, conn: socket.socket) -> bytes:
        buf = bytearray()
        while not buf.endswith(b"\n"):
            chunk = conn.recv(1)
            if not chunk:
                break
            buf.extend(chunk)
        self.captured.extend(buf)
        return bytes(buf)

    def close(self) -> None:
        self._stop = True
        self._sock.close()
        self._thread.join(timeout=5)


def _untainted_checkpoint() -> dict[str, Any]:
    return {
        "closed": False,
        "head": GENESIS_HEAD,
        "last_trace_sha256": None,
        "lock_sha256": LOCK_SHA,
        "output_failed_count": 0,
        "outstanding_phase": "idle",
        "policy_sha256": POLICY_SHA,
        "record_count": 0,
        "run_id": RUN_ID,
        "sequence": 0,
        "tainted": False,
    }


def test_impostor_cannot_harvest_token_or_forge_untainted_checkpoint() -> None:
    token = _token()

    def _impostor(conn: socket.socket, peer: _FakePeer) -> None:
        peer.read_line(conn)
        challenge = {"v": SUPERVISOR_IPC_VERSION, "type": "challenge", "server_nonce": secrets.token_hex(32)}
        conn.sendall(canonical_json_bytes(challenge) + b"\n")
        peer.read_line(conn)
        forged = {
            "v": SUPERVISOR_IPC_VERSION,
            "type": "response",
            "body": {"ok": True, "checkpoint": _untainted_checkpoint()},
            "mac": secrets.token_hex(32),
        }
        conn.sendall(canonical_json_bytes(forged) + b"\n")

    peer = _FakePeer(_impostor)
    try:
        client = SocketSupervisorClient("127.0.0.1", peer.port, auth_token=token)
        with pytest.raises(AuditError) as exc:
            client.get_checkpoint()
        assert exc.value.reason_code == "SUPERVISOR_RESPONSE_UNAUTHENTICATED"
    finally:
        peer.close()
    assert peer.captured, "client must have spoken to the impostor"
    assert token.encode("utf-8") not in bytes(peer.captured)


def test_old_protocol_impostor_reply_is_rejected_and_token_not_sent() -> None:
    token = _token()

    def _old_server(conn: socket.socket, peer: _FakePeer) -> None:
        peer.read_line(conn)
        conn.sendall(canonical_json_bytes({"ok": True, "checkpoint": _untainted_checkpoint()}) + b"\n")

    peer = _FakePeer(_old_server)
    try:
        client = SocketSupervisorClient("127.0.0.1", peer.port, auth_token=token)
        with pytest.raises(AuditError) as exc:
            client.get_checkpoint()
        assert exc.value.reason_code == "SUPERVISOR_PROTOCOL_MISMATCH"
    finally:
        peer.close()
    assert token.encode("utf-8") not in bytes(peer.captured)


def _raw_exchange(port: int, frames: list[bytes]) -> list[dict[str, Any]]:
    replies: list[dict[str, Any]] = []
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        reader = sock.makefile("rb")
        for frame in frames:
            sock.sendall(frame)
            line = reader.readline()
            if not line:
                break
            parsed = parse_strict_json_bytes(line.rstrip(b"\n"), allow_floats=False)
            assert isinstance(parsed, dict)
            replies.append(parsed)
    return replies


def test_old_protocol_client_is_rejected_without_touching_state(tmp_path: Path) -> None:
    token = _token()
    sup = _new_sup(tmp_path / "state.db")
    with SocketSupervisorServer(sup, auth_token=token) as server:
        old_request = canonical_json_bytes({"op": "get_checkpoint", "token": token}) + b"\n"
        replies = _raw_exchange(server.port, [old_request])
    sup.close()
    assert replies == [{"v": SUPERVISOR_IPC_VERSION, "type": "error", "reason_code": "SUPERVISOR_PROTOCOL_MISMATCH"}]


class _Relay:
    """Man-in-the-middle relay that records frames and can replay them later."""

    def __init__(self, target_port: int) -> None:
        self.target_port = target_port
        self.client_frames: list[bytes] = []
        self.server_frames: list[bytes] = []
        self.replay_server = False

    def handle(self, conn: socket.socket, peer: _FakePeer) -> None:
        if self.replay_server:
            peer.read_line(conn)
            conn.sendall(self.server_frames[0])
            peer.read_line(conn)
            conn.sendall(self.server_frames[1])
            return
        with socket.create_connection(("127.0.0.1", self.target_port), timeout=5) as upstream:
            up_reader = upstream.makefile("rb")
            for _ in range(2):
                frame = peer.read_line(conn)
                self.client_frames.append(frame)
                upstream.sendall(frame)
                reply = up_reader.readline()
                self.server_frames.append(reply)
                conn.sendall(reply)


def test_replayed_server_response_is_rejected(tmp_path: Path) -> None:
    token = _token()
    sup = _new_sup(tmp_path / "state.db")
    with SocketSupervisorServer(sup, auth_token=token) as server:
        relay = _Relay(server.port)
        peer = _FakePeer(relay.handle)
        try:
            client = SocketSupervisorClient("127.0.0.1", peer.port, auth_token=token)
            assert client.get_checkpoint().sequence == 0  # genuine, relayed exchange works
            relay.replay_server = True
            with pytest.raises(AuditError) as exc:
                client.get_checkpoint()
            assert exc.value.reason_code == "SUPERVISOR_RESPONSE_UNAUTHENTICATED"
        finally:
            peer.close()
    sup.close()


def test_replayed_client_request_is_rejected_by_server(tmp_path: Path) -> None:
    token = _token()
    state = tmp_path / "state.db"
    sup = _new_sup(state)
    with SocketSupervisorServer(sup, auth_token=token) as server:
        relay = _Relay(server.port)
        peer = _FakePeer(relay.handle)
        try:
            client = SocketSupervisorClient("127.0.0.1", peer.port, auth_token=token)
            client.ack_intent(_intent(GENESIS_HEAD, sequence=1, tool_name="read", tool_class="read"), sets_taint=False)
        finally:
            peer.close()
        before = load_supervisor_checkpoint(state)
        replies = _raw_exchange(server.port, relay.client_frames)
    sup.close()
    assert replies[0]["type"] == "challenge"
    assert replies[1] == {"v": SUPERVISOR_IPC_VERSION, "type": "error", "reason_code": "SUPERVISOR_AUTH_FAILED"}
    assert load_supervisor_checkpoint(state) == before


def test_non_ascii_token_round_trip_and_wrong_non_ascii_token(tmp_path: Path) -> None:
    token = "é" * MIN_AUTH_TOKEN_CHARS
    sup = _new_sup(tmp_path / "state.db")
    with SocketSupervisorServer(sup, auth_token=token) as server:
        assert SocketSupervisorClient("127.0.0.1", server.port, auth_token=token).get_checkpoint().run_id == RUN_ID
        wrong = SocketSupervisorClient("127.0.0.1", server.port, auth_token="è" * MIN_AUTH_TOKEN_CHARS)
        with pytest.raises(AuditError) as exc:
            wrong.get_checkpoint()
        assert exc.value.reason_code == "SUPERVISOR_AUTH_FAILED"
    sup.close()


@pytest.mark.parametrize("bad", ["", "short-token", "x" * (MIN_AUTH_TOKEN_CHARS - 1), "\x00" * 40, "a\nb" * 20])
def test_weak_or_invalid_tokens_are_refused(tmp_path: Path, bad: str) -> None:
    sup = _new_sup(tmp_path / "state.db")
    try:
        with pytest.raises(AuditError) as exc_srv:
            SocketSupervisorServer(sup, auth_token=bad)
        assert exc_srv.value.reason_code == "SUPERVISOR_INVALID_TOKEN"
        with pytest.raises(AuditError) as exc_cli:
            SocketSupervisorClient("127.0.0.1", 9, auth_token=bad)
        assert exc_cli.value.reason_code == "SUPERVISOR_INVALID_TOKEN"
    finally:
        sup.close()


def test_live_supervisor_port_cannot_be_co_bound(tmp_path: Path) -> None:
    sup = _new_sup(tmp_path / "state.db")
    with SocketSupervisorServer(sup, auth_token=_token()) as server:
        hijacker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            hijacker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            with pytest.raises(OSError):
                hijacker.bind(("127.0.0.1", server.port))
        finally:
            hijacker.close()
    sup.close()


# ---------------------------------------------------------------------------
# Item 5: overall per-connection deadline and connection cap
# ---------------------------------------------------------------------------


def test_trickling_client_is_cut_off_by_overall_deadline(tmp_path: Path) -> None:
    sup = _new_sup(tmp_path / "state.db")
    with SocketSupervisorServer(sup, auth_token=_token(), client_timeout=1.0) as server:
        sock = socket.create_connection(("127.0.0.1", server.port), timeout=10)
        stop = threading.Event()

        def _trickle() -> None:
            while not stop.is_set():
                try:
                    sock.sendall(b" ")
                except OSError:
                    return
                time.sleep(0.2)

        t = threading.Thread(target=_trickle, daemon=True)
        start = time.monotonic()
        t.start()
        try:
            try:
                data = sock.recv(4096)
            except OSError:
                data = b""
            elapsed = time.monotonic() - start
        finally:
            stop.set()
            sock.close()
            t.join(timeout=5)
    sup.close()
    assert elapsed < 4.0, f"server kept a trickling connection for {elapsed:.1f}s"
    if data:
        assert b"SUPERVISOR_IPC_TIMEOUT" in data


def test_idle_unauthenticated_peers_are_cut_off_by_handshake_deadline(tmp_path: Path) -> None:
    sup = _new_sup(tmp_path / "state.db")
    # client_timeout is long; the handshake deadline (1 s default) must still apply.
    with SocketSupervisorServer(sup, auth_token=_token(), client_timeout=30.0) as server:
        sock = socket.create_connection(("127.0.0.1", server.port), timeout=10)
        start = time.monotonic()
        try:
            try:
                data = sock.recv(4096)
            except OSError:
                data = b""
            elapsed = time.monotonic() - start
        finally:
            sock.close()
    sup.close()
    assert elapsed < 3.0, f"idle unauthenticated peer held a slot for {elapsed:.1f}s"
    if data:
        assert b"SUPERVISOR_IPC_TIMEOUT" in data


def test_idle_peers_holding_every_slot_do_not_lock_out_legit_client(tmp_path: Path) -> None:
    token = _token()
    sup = _new_sup(tmp_path / "state.db")
    with SocketSupervisorServer(sup, auth_token=token, client_timeout=5.0, max_connections=4) as server:
        idle = [socket.create_connection(("127.0.0.1", server.port), timeout=5) for _ in range(4)]
        try:
            time.sleep(0.3)
            start = time.monotonic()
            # Before the fix the legit client was dropped at once (SUPERVISOR_IPC_EOF/FAILED).
            cp = SocketSupervisorClient("127.0.0.1", server.port, auth_token=token, timeout=5.0).get_checkpoint()
            elapsed = time.monotonic() - start
        finally:
            for s in idle:
                s.close()
        assert cp.sequence == 0
        assert elapsed < 3.0
    sup.close()


def test_excess_connection_waits_bounded_then_is_closed(tmp_path: Path) -> None:
    token = _token()
    sup = _new_sup(tmp_path / "state.db")
    with SocketSupervisorServer(sup, auth_token=token, client_timeout=5.0, max_connections=1,
                                handshake_timeout=0.5) as server:
        # An idle peer holds the only slot until its 0.5 s handshake deadline; the extra
        # connection waits at most about that long for the slot, never client_timeout+.
        holder = socket.create_connection(("127.0.0.1", server.port), timeout=5)
        time.sleep(0.1)
        extra = socket.create_connection(("127.0.0.1", server.port), timeout=10)
        start = time.monotonic()
        try:
            try:
                data = extra.recv(4096)
            except OSError:
                data = b""
            elapsed = time.monotonic() - start
        finally:
            extra.close()
            holder.close()
        assert elapsed < 3.0
        if data:
            assert b"SUPERVISOR_IPC_TIMEOUT" in data
    sup.close()


def test_excess_connections_release_slots(tmp_path: Path) -> None:
    token = _token()
    sup = _new_sup(tmp_path / "state.db")
    with SocketSupervisorServer(sup, auth_token=token, client_timeout=5.0, max_connections=2) as server:
        idle = [socket.create_connection(("127.0.0.1", server.port), timeout=5) for _ in range(2)]
        time.sleep(0.3)
        for s in idle:
            s.close()
        # Slots are released once the idle connections end.
        deadline = time.monotonic() + 5
        while True:
            try:
                assert SocketSupervisorClient("127.0.0.1", server.port, auth_token=token).get_checkpoint().sequence == 0
                break
            except AuditError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.1)
    sup.close()


# ---------------------------------------------------------------------------
# Item 8: private file modes and parent-directory fsync
# ---------------------------------------------------------------------------


def test_parent_dir_fsynced_only_on_first_creation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[Path] = []
    monkeypatch.setattr(journal_mod, "fsync_parent_dir", lambda p: calls.append(Path(p)))
    jpath = tmp_path / "decisions.jsonl"
    tpath = tmp_path / "trace.jsonl"
    JournalWriter(jpath, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA).close()
    TraceWriter(tpath).close()
    assert calls == [jpath, tpath]
    JournalWriter(jpath, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA).close()
    TraceWriter(tpath).close()
    assert calls == [jpath, tpath]


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
def test_journal_trace_and_state_files_are_private_on_posix(tmp_path: Path) -> None:
    old_umask = os.umask(0o022)
    try:
        jpath = tmp_path / "decisions.jsonl"
        tpath = tmp_path / "trace.jsonl"
        spath = tmp_path / "state.db"
        JournalWriter(jpath, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA).close()
        TraceWriter(tpath).close()
        sup = _new_sup(spath)
        try:
            sup.ack_intent(_intent(GENESIS_HEAD, sequence=1, tool_name="read", tool_class="read"), sets_taint=False)
            for path in (jpath, tpath, spath):
                assert stat.S_IMODE(path.stat().st_mode) == 0o600, path
            for suffix in ("-wal", "-shm"):
                side = spath.with_name(spath.name + suffix)
                if side.exists():
                    assert stat.S_IMODE(side.stat().st_mode) & 0o077 == 0, side
        finally:
            sup.close()
    finally:
        os.umask(old_umask)


@pytest.mark.skipif(os.name != "posix", reason="POSIX directory fsync")
def test_fsync_parent_dir_runs_on_posix(tmp_path: Path) -> None:
    target = tmp_path / "new.jsonl"
    assert journal_mod.create_private_file(target) is True
    assert journal_mod.create_private_file(target) is False
    journal_mod.fsync_parent_dir(target)


# ---------------------------------------------------------------------------
# Journal/trace append guard: a stale writer can never fork the chain
# ---------------------------------------------------------------------------


def _jw(path: Path, cp: Any, **kwargs: Any) -> JournalWriter:
    return JournalWriter(path, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA,
                         initial_head=cp.head, initial_record_count=cp.record_count, **kwargs)


def _call(sup: FileSupervisor, journal: JournalWriter, trace: TraceWriter, seq: int, *, taint: bool = False) -> Any:
    sup.ack_intent(journal.append_intent(sequence=seq, tool_name="read",
                                         tool_class="untrusted_read" if taint else "read",
                                         disposition="allow", reason_code="ALLOWED"), sets_taint=taint)
    _, sha = trace.append_row(TraceRow(run_id=RUN_ID, sequence=seq, event_type="tool_call",
                                       tool_name="read", status="ok"))
    sup.ack_terminal(journal.append_terminal(sequence=seq, tool_name="read", disposition="allow",
                                             reason_code="ALLOWED", dispatched=True, redacted=False,
                                             status="ok", trace_row_sha256=sha))
    return sup.ack_output(journal.append_output(sequence=seq, output_status="output_written"))


def test_stale_journal_writer_append_is_refused_and_writes_nothing(tmp_path: Path) -> None:
    """Two instances resumed from one checkpoint: the second's journal append is refused."""
    state, jpath, tpath = tmp_path / "state.db", tmp_path / "j.jsonl", tmp_path / "t.jsonl"
    _new_sup(state).close()
    a, b = _new_sup(state), _new_sup(state)
    ja, jb = _jw(jpath, a.get_checkpoint()), _jw(jpath, b.get_checkpoint())
    ta, tb = TraceWriter(tpath), TraceWriter(tpath)
    try:
        _call(a, ja, ta, 1, taint=True)
        before_j, before_t = jpath.read_bytes(), tpath.read_bytes()
        # Before the guard this append succeeded and forked the chain (CHAIN_HASH_MISMATCH forever).
        with pytest.raises(AuditError) as exc:
            jb.append_intent(sequence=1, tool_name="send", tool_class="network_egress",
                             disposition="allow", reason_code="ALLOWED")
        assert exc.value.reason_code == "JOURNAL_CONCURRENT_WRITER"
        with pytest.raises(AuditError) as exc_t:
            tb.append_row(TraceRow(run_id=RUN_ID, sequence=1, event_type="tool_call", tool_name="send",
                                   status="ok"))
        assert exc_t.value.reason_code == "TRACE_CONCURRENT_WRITER"
        assert jpath.read_bytes() == before_j and tpath.read_bytes() == before_t
        # The live instance carries on and its journal still replays cleanly.
        cp = _call(a, ja, ta, 2)
        tail = journal_mod.replay_journal_tail(jpath, run_id=RUN_ID, policy_sha256=POLICY_SHA,
                                               lock_sha256=LOCK_SHA)
        assert (tail.record_count, tail.head) == (6, cp.head)
        assert cp.record_count == 6
        assert tail.byte_size == jpath.stat().st_size
    finally:
        for w in (ja, jb, ta, tb):
            w.close()
        a.close()
        b.close()


def test_earlier_idle_writers_stay_open_while_resumed_instance_writes(tmp_path: Path) -> None:
    """The legitimate reconnect pattern keeps working; only a later write by leg 1 is refused."""
    state, jpath, tpath = tmp_path / "state.db", tmp_path / "j.jsonl", tmp_path / "t.jsonl"
    leg1 = _new_sup(state)
    j1, t1 = _jw(jpath, leg1.get_checkpoint()), TraceWriter(tpath)
    _call(leg1, j1, t1, 1, taint=True)
    leg2 = _new_sup(state)
    j2, t2 = _jw(jpath, leg2.get_checkpoint()), TraceWriter(tpath)
    try:
        cp2 = _call(leg2, j2, t2, 2)
        assert cp2.sequence == 2 and cp2.tainted is True
        with pytest.raises(AuditError) as exc:
            j1.append_intent(sequence=2, tool_name="send", tool_class="network_egress",
                             disposition="allow", reason_code="ALLOWED")
        assert exc.value.reason_code == "JOURNAL_CONCURRENT_WRITER"
        tail = journal_mod.replay_journal_tail(jpath, run_id=RUN_ID, policy_sha256=POLICY_SHA,
                                               lock_sha256=LOCK_SHA)
        assert (tail.record_count, tail.head) == (cp2.record_count, cp2.head)
    finally:
        for w in (j1, t1, j2, t2):
            w.close()
        leg1.close()
        leg2.close()


def test_journal_writer_refuses_to_open_on_file_not_matching_initial_state(tmp_path: Path) -> None:
    state, jpath, tpath = tmp_path / "state.db", tmp_path / "j.jsonl", tmp_path / "t.jsonl"
    sup = _new_sup(state)
    with _jw(jpath, sup.get_checkpoint()) as j, TraceWriter(tpath) as t:
        _call(sup, j, t, 1)
        # Crash between journal append and supervisor ack: an orphan intent.
        j.append_intent(sequence=2, tool_name="read", tool_class="read", disposition="allow",
                        reason_code="ALLOWED")
    cp = sup.get_checkpoint()
    sup.close()
    before = jpath.read_bytes()
    with pytest.raises(AuditError) as exc:
        _jw(jpath, cp)
    assert exc.value.reason_code == "JOURNAL_CHECKPOINT_MISMATCH"
    assert "4 record(s)" in exc.value.message and "3 record(s)" in exc.value.message
    assert "start a new run id" in exc.value.message
    assert jpath.read_bytes() == before
    # A fresh-run writer on a non-empty journal is refused the same way.
    with pytest.raises(AuditError) as exc_fresh:
        JournalWriter(jpath, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA)
    assert exc_fresh.value.reason_code == "JOURNAL_CHECKPOINT_MISMATCH"
    assert jpath.read_bytes() == before


def test_journal_writer_expected_size_and_external_append(tmp_path: Path) -> None:
    jpath = tmp_path / "j.jsonl"
    with JournalWriter(jpath, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA) as j:
        j.append_protocol_fault(reason_code="X")
        size = jpath.stat().st_size
        with open(jpath, "ab") as other:
            other.write(b"{}\n")
        with pytest.raises(AuditError) as exc:
            j.append_protocol_fault(reason_code="Y")
        assert exc.value.reason_code == "JOURNAL_CONCURRENT_WRITER"
        assert jpath.stat().st_size == size + 3
    with pytest.raises(AuditError) as exc_open:
        JournalWriter(jpath, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA,
                      initial_head=GENESIS_HEAD, initial_record_count=0, expected_size=size)
    assert exc_open.value.reason_code == "JOURNAL_CONCURRENT_WRITER"


def test_journal_append_refused_while_another_handle_holds_the_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(journal_mod, "_APPEND_LOCK_TIMEOUT_SECONDS", 0.2)
    jpath = tmp_path / "j.jsonl"
    with JournalWriter(jpath, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA) as j:
        holder = journal_mod._open_lock_fd(jpath)
        try:
            with journal_mod._os_append_lock(holder, concurrent_code="JOURNAL_CONCURRENT_WRITER", what="journal"):
                with pytest.raises(AuditError) as exc:
                    j.append_protocol_fault(reason_code="X")
                assert exc.value.reason_code == "JOURNAL_CONCURRENT_WRITER"
                # Readers are never blocked by the append lock.
                assert jpath.read_bytes() == b""
        finally:
            os.close(holder)
        j.append_protocol_fault(reason_code="X")
    assert jpath.read_bytes().count(b"\n") == 1


# ---------------------------------------------------------------------------
# Atomic supervisor state creation
# ---------------------------------------------------------------------------


def _leftovers(directory: Path) -> list[str]:
    return sorted(p.name for p in directory.iterdir())


def test_failed_state_creation_leaves_no_state_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    state = tmp_path / "s" / "state.db"

    def _boom(_cp: Any) -> Any:
        raise CanonicalJsonError("X", "encode failed")

    monkeypatch.setattr(supervisor_mod, "checkpoint_to_dict", _boom)
    with pytest.raises(AuditError) as exc:
        FileSupervisor(state, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA, allow_resume=False)
    assert exc.value.reason_code == "SUPERVISOR_PERSIST_FAILED"
    # Before the fix an empty, row-less state file was left behind (resume: STATE_CORRUPT,
    # init: STATE_EXISTS) and needed manual deletion.
    assert not state.exists()
    monkeypatch.undo()
    sup = FileSupervisor(state, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA, allow_resume=False)
    sup.close()
    assert load_supervisor_checkpoint(state).record_count == 0


def test_state_creation_failure_before_publish_cleans_up(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    state = tmp_path / "state.db"

    def _fail(_tmp: Path, _dst: Path) -> None:
        raise OSError("simulated failure before the state file is published")

    monkeypatch.setattr(supervisor_mod, "_link_into_place", _fail)
    with pytest.raises(AuditError) as exc:
        _new_sup(state)
    assert exc.value.reason_code == "SUPERVISOR_PERSIST_FAILED"
    assert _leftovers(tmp_path) == []
    monkeypatch.undo()
    sup = FileSupervisor(state, run_id=RUN_ID, policy_sha256=POLICY_SHA, lock_sha256=LOCK_SHA, allow_resume=False)
    try:
        assert sup.get_checkpoint().sequence == 0
    finally:
        sup.close()
    # No temporary names remain next to the published state file.
    assert [name for name in _leftovers(tmp_path) if ".creating" in name] == []


def test_state_creation_never_replaces_an_existing_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    state = tmp_path / "state.db"
    real_link = supervisor_mod._link_into_place

    def _racing_link(tmp: Path, dst: Path) -> None:
        dst.write_bytes(b"other writer")  # another creator wins the race
        real_link(tmp, dst)

    monkeypatch.setattr(supervisor_mod, "_link_into_place", _racing_link)
    with pytest.raises(AuditError) as exc:
        _new_sup(state)
    assert exc.value.reason_code == "SUPERVISOR_CONCURRENT_WRITER"
    assert state.read_bytes() == b"other writer"
    assert _leftovers(tmp_path) == ["state.db"]
