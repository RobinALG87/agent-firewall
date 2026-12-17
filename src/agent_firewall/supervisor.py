"""Independent trusted supervisor for run continuity, taint, and journal checkpoints.

Record-count convention (matching ``agent_firewall.journal``):
- ``checkpoint.record_count`` counts every acknowledged journal record.
- Before ``ack_close``, ``checkpoint.record_count`` equals the exact number of
  preceding journal records; the ``close`` record's ``record_count`` field must
  match that exact value.
- After ``ack_close``, ``checkpoint.record_count`` is incremented by 1 to match
  the total number of records in ``decisions.jsonl`` including the ``close``
  record, and ``checkpoint.closed`` becomes ``True``.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import os
import secrets
import socket
import socketserver
import sqlite3
import threading
import time
import weakref
from pathlib import Path
from typing import Any, Protocol, cast, runtime_checkable

from agent_firewall.canonical import (
    canonical_json_bytes,
    contains_surrogate,
    parse_strict_json_bytes,
)
from agent_firewall.errors import AuditError, CanonicalJsonError
from agent_firewall.journal import (
    GENESIS_HEAD,
    PRIVATE_FILE_MODE,
    compute_chain_hash,
    fsync_parent_dir,
    is_sha256_hex,
    validate_journal_record_structure,
)
from agent_firewall.models import SupervisorCheckpoint, SupervisorPhase

MAX_IPC_FRAME_BYTES = 65_536

_CHECKPOINT_KEYS: frozenset[str] = frozenset(
    {
        "run_id",
        "policy_sha256",
        "lock_sha256",
        "sequence",
        "tainted",
        "head",
        "record_count",
        "outstanding_phase",
        "output_failed_count",
        "closed",
        "last_trace_sha256",
    }
)

_VALID_PHASES: frozenset[str] = frozenset({"idle", "intent", "terminal"})


def _is_non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and len(value) > 0 and not contains_surrogate(value)


def _is_strict_non_neg_int(value: Any) -> bool:
    return type(value) is int and value >= 0


@runtime_checkable
class SupervisorProtocol(Protocol):
    """Contract for an independent trusted supervisor outside child write control."""

    def get_checkpoint(self) -> SupervisorCheckpoint: ...

    def ack_intent(self, record: dict[str, Any], *, sets_taint: bool) -> SupervisorCheckpoint: ...

    def ack_terminal(self, record: dict[str, Any]) -> SupervisorCheckpoint: ...

    def ack_output(self, record: dict[str, Any]) -> SupervisorCheckpoint: ...

    def ack_protocol_fault(self, record: dict[str, Any]) -> SupervisorCheckpoint: ...

    def ack_close(self, record: dict[str, Any]) -> SupervisorCheckpoint: ...


def checkpoint_to_dict(checkpoint: SupervisorCheckpoint) -> dict[str, Any]:
    """Convert a SupervisorCheckpoint into a canonical JSON-serializable dictionary."""
    return {
        "closed": checkpoint.closed,
        "head": checkpoint.head,
        "last_trace_sha256": checkpoint.last_trace_sha256,
        "lock_sha256": checkpoint.lock_sha256,
        "output_failed_count": checkpoint.output_failed_count,
        "outstanding_phase": checkpoint.outstanding_phase,
        "policy_sha256": checkpoint.policy_sha256,
        "record_count": checkpoint.record_count,
        "run_id": checkpoint.run_id,
        "sequence": checkpoint.sequence,
        "tainted": checkpoint.tainted,
    }


def checkpoint_from_dict(data: Any) -> SupervisorCheckpoint:
    """Strictly validate and deserialize a SupervisorCheckpoint dictionary."""
    if not isinstance(data, dict):
        raise AuditError("SUPERVISOR_STATE_CORRUPT", "Supervisor checkpoint must be a JSON object")
    if frozenset(data.keys()) != _CHECKPOINT_KEYS:
        raise AuditError("SUPERVISOR_STATE_CORRUPT", "Supervisor checkpoint keys do not match schema")

    run_id = data["run_id"]
    policy_sha256 = data["policy_sha256"]
    lock_sha256 = data["lock_sha256"]
    sequence = data["sequence"]
    tainted = data["tainted"]
    head = data["head"]
    record_count = data["record_count"]
    outstanding_phase = data["outstanding_phase"]
    output_failed_count = data["output_failed_count"]
    closed = data["closed"]
    last_trace_sha256 = data["last_trace_sha256"]

    if not _is_non_empty_str(run_id):
        raise AuditError("SUPERVISOR_STATE_CORRUPT", "Invalid run_id in supervisor checkpoint")
    if not is_sha256_hex(policy_sha256):
        raise AuditError("SUPERVISOR_STATE_CORRUPT", "Invalid policy_sha256 in supervisor checkpoint")
    if not is_sha256_hex(lock_sha256):
        raise AuditError("SUPERVISOR_STATE_CORRUPT", "Invalid lock_sha256 in supervisor checkpoint")
    if not _is_strict_non_neg_int(sequence):
        raise AuditError("SUPERVISOR_STATE_CORRUPT", "Invalid sequence in supervisor checkpoint")
    if type(tainted) is not bool:
        raise AuditError("SUPERVISOR_STATE_CORRUPT", "Invalid tainted flag in supervisor checkpoint")
    if not is_sha256_hex(head):
        raise AuditError("SUPERVISOR_STATE_CORRUPT", "Invalid head digest in supervisor checkpoint")
    if not _is_strict_non_neg_int(record_count):
        raise AuditError("SUPERVISOR_STATE_CORRUPT", "Invalid record_count in supervisor checkpoint")
    if not isinstance(outstanding_phase, str) or outstanding_phase not in _VALID_PHASES:
        raise AuditError("SUPERVISOR_STATE_CORRUPT", "Invalid outstanding_phase in supervisor checkpoint")
    if not _is_strict_non_neg_int(output_failed_count):
        raise AuditError("SUPERVISOR_STATE_CORRUPT", "Invalid output_failed_count in supervisor checkpoint")
    if type(closed) is not bool:
        raise AuditError("SUPERVISOR_STATE_CORRUPT", "Invalid closed flag in supervisor checkpoint")
    if last_trace_sha256 is not None and not is_sha256_hex(last_trace_sha256):
        raise AuditError("SUPERVISOR_STATE_CORRUPT", "Invalid last_trace_sha256 in supervisor checkpoint")
    if closed and (outstanding_phase != "idle" or output_failed_count != 0):
        raise AuditError(
            "SUPERVISOR_STATE_CORRUPT",
            "Closed supervisor checkpoint cannot have pending work or failed outputs",
        )

    return SupervisorCheckpoint(
        run_id=run_id,
        policy_sha256=policy_sha256,
        lock_sha256=lock_sha256,
        sequence=sequence,
        tainted=tainted,
        head=head,
        record_count=record_count,
        outstanding_phase=cast(SupervisorPhase, outstanding_phase),
        output_failed_count=output_failed_count,
        closed=closed,
        last_trace_sha256=last_trace_sha256,
    )


_SQLITE_HEADER = b"SQLite format 3\x00"


def _close_sqlite_conn(conn: sqlite3.Connection) -> None:
    with contextlib.suppress(sqlite3.Error):
        conn.close()


def _tighten_sqlite_side_files(state_path: Path) -> None:
    """Restrict SQLite ``-wal``/``-shm`` side files to the owner on POSIX (no-op on Windows).

    SQLite already creates side files with the main database file's mode; this is a
    belt-and-braces pass for side files left by older versions or other tools.
    """
    if os.name != "posix":
        return
    for suffix in ("-wal", "-shm"):
        side = state_path.with_name(state_path.name + suffix)
        with contextlib.suppress(OSError):
            os.chmod(str(side), PRIVATE_FILE_MODE)


def _open_sqlite_wal(state_path: Path) -> sqlite3.Connection:
    """Open an existing power-loss durable SQLite WAL store (WAL, synchronous=FULL)."""
    conn = sqlite3.connect(str(state_path), timeout=5.0, isolation_level=None, check_same_thread=False)
    try:
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS checkpoint ("
            "id INTEGER PRIMARY KEY CHECK (id = 1), "
            "payload BLOB NOT NULL)"
        )
    except sqlite3.Error as exc:
        _close_sqlite_conn(conn)
        raise AuditError("SUPERVISOR_PERSIST_FAILED", "Failed to initialize SQLite WAL supervisor store") from exc
    _tighten_sqlite_side_files(state_path)
    return conn


def _remove_quietly(path: Path) -> None:
    with contextlib.suppress(OSError):
        os.unlink(str(path))


def _link_into_place(tmp_path: Path, state_path: Path) -> None:
    """Publish ``tmp_path`` as ``state_path`` without ever replacing an existing file.

    Windows ``os.rename`` refuses an existing target; POSIX uses ``os.link`` (which
    refuses an existing target) and then removes the temporary name. Raises
    ``FileExistsError`` when ``state_path`` already exists.
    """
    if os.name == "nt":
        os.rename(str(tmp_path), str(state_path))
    else:
        os.link(str(tmp_path), str(state_path))
        _remove_quietly(tmp_path)


def _create_sqlite_state(state_path: Path, initial_payload: bytes) -> None:
    """Create the SQLite WAL state with its first checkpoint row, atomically for operators.

    The database is built under a unique temporary name in the same directory (mode
    0o600 on POSIX): first checkpoint row committed with synchronous=FULL, WAL folded
    into the main file, file fsynced, then linked into place without replacing an
    existing file and the directory entry fsynced. A crash or failure part-way leaves no
    file at ``state_path`` (at worst a ``.<name>.*.creating`` leftover, never read),
    so ``supervisor init`` and resume keep working without manual cleanup.
    """
    parent = state_path.parent
    try:
        parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise AuditError("SUPERVISOR_PERSIST_FAILED", "Failed to create supervisor state directory") from exc
    tmp_path = parent / f".{state_path.name}.{secrets.token_hex(8)}.creating"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    try:
        os.close(os.open(str(tmp_path), flags, PRIVATE_FILE_MODE))
    except OSError as exc:
        raise AuditError("SUPERVISOR_PERSIST_FAILED", "Failed to create supervisor state file") from exc
    try:
        conn = _open_sqlite_wal(tmp_path)
        try:
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("INSERT INTO checkpoint (id, payload) VALUES (1, ?)", (initial_payload,))
                conn.execute("COMMIT")
                busy = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            except sqlite3.Error as exc:
                raise AuditError(
                    "SUPERVISOR_PERSIST_FAILED",
                    "Failed to durably persist the initial supervisor checkpoint",
                ) from exc
            if busy is None or busy[0] != 0:
                raise AuditError(
                    "SUPERVISOR_PERSIST_FAILED",
                    "Failed to fold the initial supervisor checkpoint into the state file",
                )
        finally:
            _close_sqlite_conn(conn)
        try:
            fd = os.open(str(tmp_path), os.O_RDWR | getattr(os, "O_BINARY", 0))
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError as exc:
            raise AuditError("SUPERVISOR_PERSIST_FAILED", "Failed to fsync supervisor state file") from exc
        try:
            _link_into_place(tmp_path, state_path)
        except FileExistsError as exc:
            raise AuditError(
                "SUPERVISOR_CONCURRENT_WRITER",
                "Supervisor state file was created concurrently by another writer",
            ) from exc
        except OSError as exc:
            raise AuditError("SUPERVISOR_PERSIST_FAILED", "Failed to move supervisor state file into place") from exc
        try:
            fsync_parent_dir(state_path)
        except OSError as exc:
            raise AuditError("SUPERVISOR_PERSIST_FAILED", "Failed to fsync supervisor state directory") from exc
    finally:
        for suffix in ("", "-wal", "-shm", "-journal"):
            _remove_quietly(tmp_path.with_name(tmp_path.name + suffix))


def _decode_checkpoint_payload(payload: Any) -> SupervisorCheckpoint:
    if not isinstance(payload, (bytes, bytearray)):
        raise AuditError("SUPERVISOR_STATE_CORRUPT", "Supervisor SQLite state missing checkpoint row")
    try:
        parsed = parse_strict_json_bytes(bytes(payload), allow_floats=False)
    except CanonicalJsonError as exc:
        raise AuditError("SUPERVISOR_STATE_CORRUPT", "Supervisor state file contains invalid JSON") from exc
    return checkpoint_from_dict(parsed)


def _read_stored_checkpoint(conn: sqlite3.Connection) -> SupervisorCheckpoint | None:
    """Return the stored checkpoint (None when the row is absent). Raises sqlite3.Error on I/O errors."""
    # fetchall() fully steps and resets the statement so no read snapshot stays open.
    rows = conn.execute("SELECT payload FROM checkpoint WHERE id = 1").fetchall()
    if not rows:
        return None
    return _decode_checkpoint_payload(rows[0][0])


def _has_active_wal_side_file(state_path: Path) -> bool:
    wal_path = state_path.with_name(state_path.name + "-wal")
    try:
        return wal_path.exists() and wal_path.stat().st_size > 0
    except OSError:
        return True


def _sqlite_readonly_uri(state_path: Path, *, immutable: bool = False) -> str:
    suffix = "?mode=ro&immutable=1" if immutable else "?mode=ro"
    return state_path.resolve().as_uri() + suffix


def _read_sqlite_checkpoint_payload(state_path: Path) -> bytes:
    """Read raw canonical JSON checkpoint bytes from a SQLite WAL store through a read-only connection.

    When no active ``-wal`` side file is present (e.g., after a clean close), opens
    with ``immutable=1`` so offline verification never creates ``-wal``/``-shm`` side
    files and succeeds even on strictly read-only filesystems.
    """
    use_immutable = not _has_active_wal_side_file(state_path)
    try:
        uri = _sqlite_readonly_uri(state_path, immutable=use_immutable)
        with contextlib.closing(sqlite3.connect(uri, uri=True, timeout=5.0)) as conn:
            conn.execute("PRAGMA busy_timeout=5000")
            rows = conn.execute("SELECT payload FROM checkpoint WHERE id = 1").fetchall()
    except (sqlite3.Error, OSError, ValueError) as exc:
        raise AuditError("SUPERVISOR_STATE_CORRUPT", "Supervisor SQLite state is corrupt or unreadable") from exc
    if not rows or not isinstance(rows[0][0], (bytes, bytearray)):
        raise AuditError("SUPERVISOR_STATE_CORRUPT", "Supervisor SQLite state missing checkpoint row")
    return bytes(rows[0][0])


def _state_is_sqlite(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            header = handle.read(len(_SQLITE_HEADER))
    except OSError as exc:
        raise AuditError("SUPERVISOR_STATE_UNREADABLE", "Failed to read supervisor state file") from exc
    return header == _SQLITE_HEADER


def load_supervisor_checkpoint(state_path: Path) -> SupervisorCheckpoint:
    """Read and strictly validate a persisted SupervisorCheckpoint (SQLite WAL or legacy JSON).

    SQLite state is opened through a read-only connection (``mode=ro``), so
    inspection and verification never write to the trusted database file.
    """
    path = Path(state_path)
    if _state_is_sqlite(path):
        payload = _read_sqlite_checkpoint_payload(path)
    else:
        try:
            raw = path.read_bytes()
        except OSError as exc:
            raise AuditError("SUPERVISOR_STATE_UNREADABLE", "Failed to read supervisor state file") from exc
        if raw.endswith(b"\r\n"):
            raise AuditError("SUPERVISOR_STATE_CORRUPT", "Supervisor state file must use LF line ending")
        payload = raw[:-1] if raw.endswith(b"\n") else raw

    try:
        parsed = parse_strict_json_bytes(payload, allow_floats=False)
    except CanonicalJsonError as exc:
        raise AuditError("SUPERVISOR_STATE_CORRUPT", "Supervisor state file contains invalid JSON") from exc

    return checkpoint_from_dict(parsed)


class FileSupervisor:
    """Durable SQLite-WAL supervisor enforcing monotonic run state.

    Every state change runs inside ``BEGIN IMMEDIATE`` and is a compare-and-swap
    against the stored checkpoint: if any other writer changed the state since this
    instance last read or wrote it, the write is refused with
    ``SUPERVISOR_CONCURRENT_WRITER`` and nothing is persisted. Taint can therefore
    never go from True to False, and two resumed instances cannot fork a run.

    Single-writer ownership is deliberately not held for the instance lifetime (no
    ``locking_mode=EXCLUSIVE``): that would block read-only ``status``/``verify``
    while a proxy or ``supervisor serve`` holds the state, and would block a resumed
    instance while an idle earlier instance is still open.

    Legacy flat-JSON checkpoints are read-only: they can be loaded, inspected and
    verified, but resuming one for writing is refused with
    ``SUPERVISOR_LEGACY_STATE_READ_ONLY`` because a JSON file cannot be protected
    against concurrent writers with the standard library alone.
    """

    def __init__(
        self,
        state_path: Path,
        *,
        run_id: str,
        policy_sha256: str,
        lock_sha256: str,
        allow_resume: bool = True,
    ) -> None:
        if not _is_non_empty_str(run_id):
            raise AuditError("INVALID_SUPERVISOR_CONFIG", "run_id must be a non-empty string")
        if not is_sha256_hex(policy_sha256):
            raise AuditError("INVALID_SUPERVISOR_CONFIG", "policy_sha256 must be 64 lowercase hex chars")
        if not is_sha256_hex(lock_sha256):
            raise AuditError("INVALID_SUPERVISOR_CONFIG", "lock_sha256 must be 64 lowercase hex chars")

        self._state_path = Path(state_path)
        self._lock = threading.Lock()
        self._pending_tool_name: str | None = None
        self._conn: sqlite3.Connection | None = None
        self._finalizer: weakref.finalize | None = None

        if self._state_path.exists():
            if not allow_resume:
                raise AuditError(
                    "SUPERVISOR_STATE_EXISTS",
                    "Supervisor state already exists and resume is disabled",
                )
            existing = load_supervisor_checkpoint(self._state_path)
            self._check_resumable(existing, run_id=run_id, policy_sha256=policy_sha256, lock_sha256=lock_sha256)
            if not _state_is_sqlite(self._state_path):
                raise AuditError(
                    "SUPERVISOR_LEGACY_STATE_READ_ONLY",
                    "Legacy JSON supervisor checkpoints are read-only; inspect or verify them, "
                    "but start new runs with SQLite state",
                )
            conn = _open_sqlite_wal(self._state_path)
            try:
                stored = _read_stored_checkpoint(conn)
            except sqlite3.Error as exc:
                _close_sqlite_conn(conn)
                raise AuditError("SUPERVISOR_STATE_UNREADABLE", "Failed to read supervisor SQLite state") from exc
            except AuditError:
                _close_sqlite_conn(conn)
                raise
            if stored != existing:
                _close_sqlite_conn(conn)
                raise AuditError(
                    "SUPERVISOR_CONCURRENT_WRITER",
                    "Supervisor state changed while it was being resumed",
                )
            self._conn = conn
            self._finalizer = weakref.finalize(self, _close_sqlite_conn, conn)
            self._checkpoint = existing
        else:
            initial = SupervisorCheckpoint(
                run_id=run_id,
                policy_sha256=policy_sha256,
                lock_sha256=lock_sha256,
                sequence=0,
                tainted=False,
                head=GENESIS_HEAD,
                record_count=0,
                outstanding_phase="idle",
                output_failed_count=0,
                closed=False,
                last_trace_sha256=None,
            )
            try:
                initial_payload = canonical_json_bytes(checkpoint_to_dict(initial))
            except CanonicalJsonError as exc:
                raise AuditError("SUPERVISOR_PERSIST_FAILED", "Failed to encode supervisor checkpoint") from exc
            _create_sqlite_state(self._state_path, initial_payload)
            conn = _open_sqlite_wal(self._state_path)
            try:
                stored = _read_stored_checkpoint(conn)
            except sqlite3.Error as exc:
                _close_sqlite_conn(conn)
                raise AuditError("SUPERVISOR_STATE_UNREADABLE", "Failed to read supervisor SQLite state") from exc
            except AuditError:
                _close_sqlite_conn(conn)
                raise
            if stored != initial:
                _close_sqlite_conn(conn)
                raise AuditError(
                    "SUPERVISOR_CONCURRENT_WRITER",
                    "Supervisor state changed while it was being created",
                )
            self._conn = conn
            self._finalizer = weakref.finalize(self, _close_sqlite_conn, conn)
            self._checkpoint = initial

    @staticmethod
    def _check_resumable(
        existing: SupervisorCheckpoint,
        *,
        run_id: str,
        policy_sha256: str,
        lock_sha256: str,
    ) -> None:
        if existing.run_id != run_id:
            raise AuditError(
                "SUPERVISOR_RUN_ID_MISMATCH",
                "Cannot resume supervisor state with a different run_id",
            )
        if existing.policy_sha256 != policy_sha256:
            raise AuditError(
                "SUPERVISOR_POLICY_MISMATCH",
                "Cannot resume supervisor state with a different policy_sha256",
            )
        if existing.lock_sha256 != lock_sha256:
            raise AuditError(
                "SUPERVISOR_LOCK_MISMATCH",
                "Cannot resume supervisor state with a different lock_sha256",
            )
        if existing.closed:
            raise AuditError(
                "SUPERVISOR_ALREADY_CLOSED",
                "Cannot resume a run that is already closed",
            )
        if existing.outstanding_phase != "idle":
            raise AuditError(
                "SUPERVISOR_UNCERTAIN_STATE",
                "Cannot resume a run interrupted with incomplete in-flight work",
            )

    @property
    def state_path(self) -> Path:
        return self._state_path

    def close(self) -> None:
        """Flush WAL checkpoint and release the SQLite connection if open."""
        with self._lock:
            conn = self._conn
            self._conn = None
            if conn is not None:
                with contextlib.suppress(sqlite3.Error):
                    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                _close_sqlite_conn(conn)
            if self._finalizer is not None:
                self._finalizer.detach()
                self._finalizer = None

    def __enter__(self) -> FileSupervisor:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def _persist_atomic(
        self,
        checkpoint: SupervisorCheckpoint,
        *,
        expected: SupervisorCheckpoint | None,
        checkpoint_wal: bool = False,
    ) -> None:
        """Compare-and-swap ``checkpoint`` into SQLite WAL (synchronous=FULL) inside BEGIN IMMEDIATE.

        ``expected`` is the checkpoint this instance believes is stored (None only
        when creating a new run). Any difference means another writer touched the
        state and the write is refused without changing anything.
        """
        try:
            payload_bytes = canonical_json_bytes(checkpoint_to_dict(checkpoint))
        except CanonicalJsonError as exc:
            raise AuditError("SUPERVISOR_PERSIST_FAILED", "Failed to encode supervisor checkpoint") from exc

        conn = self._conn
        if conn is None:
            raise AuditError("SUPERVISOR_PERSIST_FAILED", "Supervisor SQLite store is closed")
        try:
            conn.execute("BEGIN IMMEDIATE")
        except sqlite3.Error as exc:
            raise AuditError(
                "SUPERVISOR_PERSIST_FAILED",
                "Failed to start an exclusive supervisor write transaction",
            ) from exc
        committed = False
        try:
            stored = _read_stored_checkpoint(conn)
            if stored != expected:
                raise AuditError(
                    "SUPERVISOR_CONCURRENT_WRITER",
                    "Supervisor state was changed by another writer; refusing to overwrite it",
                )
            if stored is not None and stored.tainted and not checkpoint.tainted:
                raise AuditError("SUPERVISOR_TAINT_REGRESSION", "Supervisor taint can never be cleared")
            if stored is None:
                conn.execute("INSERT INTO checkpoint (id, payload) VALUES (1, ?)", (payload_bytes,))
            else:
                conn.execute("UPDATE checkpoint SET payload = ? WHERE id = 1", (payload_bytes,))
            conn.execute("COMMIT")
            committed = True
        except sqlite3.Error as exc:
            raise AuditError(
                "SUPERVISOR_PERSIST_FAILED",
                "Failed to durably persist supervisor checkpoint in SQLite WAL",
            ) from exc
        finally:
            if not committed:
                with contextlib.suppress(sqlite3.Error):
                    conn.execute("ROLLBACK")
        if checkpoint_wal:
            # The commit above is already durable (WAL + synchronous=FULL); folding the
            # WAL into the main file is an optimisation whose failure must not desync
            # the in-memory checkpoint from the committed one.
            with contextlib.suppress(sqlite3.Error):
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    def _verify_common(self, record: dict[str, Any], *, expected_phase: str) -> str:
        """Validate open state, schema, run/policy/lock digests, and chain head."""
        cp = self._checkpoint
        if cp.closed:
            raise AuditError("SUPERVISOR_ALREADY_CLOSED", "Supervisor run is already closed")

        validate_journal_record_structure(record, expected_phase=expected_phase)

        if record["run_id"] != cp.run_id:
            raise AuditError("SUPERVISOR_RUN_ID_MISMATCH", "Record run_id does not match supervisor")
        if record["policy_sha256"] != cp.policy_sha256:
            raise AuditError("SUPERVISOR_POLICY_MISMATCH", "Record policy_sha256 does not match supervisor")
        if record["lock_sha256"] != cp.lock_sha256:
            raise AuditError("SUPERVISOR_LOCK_MISMATCH", "Record lock_sha256 does not match supervisor")

        without_chain = {k: v for k, v in record.items() if k != "chain"}
        expected_chain = compute_chain_hash(cp.head, without_chain)
        actual_chain = cast(str, record["chain"])
        if actual_chain != expected_chain:
            raise AuditError("SUPERVISOR_CHAIN_MISMATCH", "Record chain hash does not match supervisor head")
        return actual_chain

    def get_checkpoint(self) -> SupervisorCheckpoint:
        """Return the checkpoint, refusing if another writer changed the stored state."""
        with self._lock:
            conn = self._conn
            if conn is not None:
                try:
                    stored = _read_stored_checkpoint(conn)
                except sqlite3.Error as exc:
                    raise AuditError(
                        "SUPERVISOR_STATE_UNREADABLE",
                        "Failed to read supervisor SQLite state",
                    ) from exc
                if stored != self._checkpoint:
                    raise AuditError(
                        "SUPERVISOR_CONCURRENT_WRITER",
                        "Supervisor state was changed by another writer",
                    )
            return self._checkpoint

    def ack_intent(self, record: dict[str, Any], *, sets_taint: bool) -> SupervisorCheckpoint:
        if type(sets_taint) is not bool:
            raise AuditError("INVALID_SUPERVISOR_INPUT", "sets_taint must be a boolean")

        with self._lock:
            cp = self._checkpoint
            if cp.closed:
                raise AuditError("SUPERVISOR_ALREADY_CLOSED", "Supervisor run is already closed")
            if cp.outstanding_phase != "idle":
                raise AuditError(
                    "SUPERVISOR_PHASE_VIOLATION",
                    f"Cannot admit intent while outstanding_phase is {cp.outstanding_phase}",
                )

            new_head = self._verify_common(record, expected_phase="intent")
            expected_seq = cp.sequence + 1
            if record["sequence"] != expected_seq:
                raise AuditError(
                    "SUPERVISOR_SEQUENCE_MISMATCH",
                    f"Expected intent sequence {expected_seq}, got {record['sequence']}",
                )

            next_cp = SupervisorCheckpoint(
                run_id=cp.run_id,
                policy_sha256=cp.policy_sha256,
                lock_sha256=cp.lock_sha256,
                sequence=expected_seq,
                tainted=cp.tainted or sets_taint or (record.get("tool_class") == "untrusted_read"),
                head=new_head,
                record_count=cp.record_count + 1,
                outstanding_phase="intent",
                output_failed_count=cp.output_failed_count,
                closed=False,
                last_trace_sha256=cp.last_trace_sha256,
            )
            self._persist_atomic(next_cp, expected=cp)
            self._checkpoint = next_cp
            self._pending_tool_name = cast(str, record["tool_name"])
            return next_cp

    def ack_terminal(self, record: dict[str, Any]) -> SupervisorCheckpoint:
        with self._lock:
            cp = self._checkpoint
            if cp.closed:
                raise AuditError("SUPERVISOR_ALREADY_CLOSED", "Supervisor run is already closed")
            if cp.outstanding_phase != "intent":
                raise AuditError(
                    "SUPERVISOR_PHASE_VIOLATION",
                    f"Cannot acknowledge terminal while outstanding_phase is {cp.outstanding_phase}",
                )

            new_head = self._verify_common(record, expected_phase="terminal")
            if record["sequence"] != cp.sequence:
                raise AuditError(
                    "SUPERVISOR_SEQUENCE_MISMATCH",
                    f"Expected terminal sequence {cp.sequence}, got {record['sequence']}",
                )
            if self._pending_tool_name is not None and record["tool_name"] != self._pending_tool_name:
                raise AuditError(
                    "SUPERVISOR_TOOL_MISMATCH",
                    "Terminal tool_name does not match acknowledged intent",
                )

            next_cp = SupervisorCheckpoint(
                run_id=cp.run_id,
                policy_sha256=cp.policy_sha256,
                lock_sha256=cp.lock_sha256,
                sequence=cp.sequence,
                tainted=cp.tainted,
                head=new_head,
                record_count=cp.record_count + 1,
                outstanding_phase="terminal",
                output_failed_count=cp.output_failed_count,
                closed=False,
                last_trace_sha256=cast(str, record["trace_row_sha256"]),
            )
            self._persist_atomic(next_cp, expected=cp)
            self._checkpoint = next_cp
            return next_cp

    def ack_output(self, record: dict[str, Any]) -> SupervisorCheckpoint:
        with self._lock:
            cp = self._checkpoint
            if cp.closed:
                raise AuditError("SUPERVISOR_ALREADY_CLOSED", "Supervisor run is already closed")
            if cp.outstanding_phase != "terminal":
                raise AuditError(
                    "SUPERVISOR_PHASE_VIOLATION",
                    f"Cannot acknowledge output while outstanding_phase is {cp.outstanding_phase}",
                )

            new_head = self._verify_common(record, expected_phase="output")
            if record["sequence"] != cp.sequence:
                raise AuditError(
                    "SUPERVISOR_SEQUENCE_MISMATCH",
                    f"Expected output sequence {cp.sequence}, got {record['sequence']}",
                )

            failed_inc = 0 if record["output_status"] == "output_written" else 1
            next_cp = SupervisorCheckpoint(
                run_id=cp.run_id,
                policy_sha256=cp.policy_sha256,
                lock_sha256=cp.lock_sha256,
                sequence=cp.sequence,
                tainted=cp.tainted,
                head=new_head,
                record_count=cp.record_count + 1,
                outstanding_phase="idle",
                output_failed_count=cp.output_failed_count + failed_inc,
                closed=False,
                last_trace_sha256=cp.last_trace_sha256,
            )
            self._persist_atomic(next_cp, expected=cp)
            self._checkpoint = next_cp
            self._pending_tool_name = None
            return next_cp

    def ack_protocol_fault(self, record: dict[str, Any]) -> SupervisorCheckpoint:
        with self._lock:
            cp = self._checkpoint
            new_head = self._verify_common(record, expected_phase="protocol_fault")
            next_cp = SupervisorCheckpoint(
                run_id=cp.run_id,
                policy_sha256=cp.policy_sha256,
                lock_sha256=cp.lock_sha256,
                sequence=cp.sequence,
                tainted=cp.tainted,
                head=new_head,
                record_count=cp.record_count + 1,
                outstanding_phase=cp.outstanding_phase,
                output_failed_count=cp.output_failed_count,
                closed=False,
                last_trace_sha256=cp.last_trace_sha256,
            )
            self._persist_atomic(next_cp, expected=cp)
            self._checkpoint = next_cp
            return next_cp

    def ack_close(self, record: dict[str, Any]) -> SupervisorCheckpoint:
        with self._lock:
            cp = self._checkpoint
            if cp.closed:
                raise AuditError("SUPERVISOR_ALREADY_CLOSED", "Duplicate close refused")
            if cp.outstanding_phase != "idle":
                raise AuditError(
                    "SUPERVISOR_PENDING_WORK",
                    f"Cannot close run while outstanding_phase is {cp.outstanding_phase}",
                )
            if cp.output_failed_count > 0:
                raise AuditError(
                    "SUPERVISOR_OUTPUT_FAILED",
                    "Cannot close run cleanly after failed or suppressed output",
                )

            validate_journal_record_structure(record, expected_phase="close")
            if record["record_count"] != cp.record_count:
                raise AuditError(
                    "SUPERVISOR_COUNT_MISMATCH",
                    f"Close record_count={record['record_count']} does not match supervisor count {cp.record_count}",
                )

            new_head = self._verify_common(record, expected_phase="close")
            next_cp = SupervisorCheckpoint(
                run_id=cp.run_id,
                policy_sha256=cp.policy_sha256,
                lock_sha256=cp.lock_sha256,
                sequence=cp.sequence,
                tainted=cp.tainted,
                head=new_head,
                record_count=cp.record_count + 1,
                outstanding_phase="idle",
                output_failed_count=0,
                closed=True,
                last_trace_sha256=cp.last_trace_sha256,
            )
            self._persist_atomic(next_cp, expected=cp, checkpoint_wal=True)
            self._checkpoint = next_cp
            # Run is permanently closed; release SQLite file handles immediately.
            conn = self._conn
            self._conn = None
            if conn is not None:
                _close_sqlite_conn(conn)
            if self._finalizer is not None:
                self._finalizer.detach()
                self._finalizer = None
            return next_cp


def create_or_resume_supervisor(
    state_path: Path,
    *,
    run_id: str,
    policy_sha256: str,
    lock_sha256: str,
    allow_resume: bool = True,
) -> FileSupervisor:
    """Create a fresh FileSupervisor or safely resume an existing idle, unclosed run."""
    return FileSupervisor(
        state_path,
        run_id=run_id,
        policy_sha256=policy_sha256,
        lock_sha256=lock_sha256,
        allow_resume=allow_resume,
    )


# ---------------------------------------------------------------------------
# Loopback IPC, protocol "af-supervisor-ipc/2"
#
# One request per TCP connection, LF-delimited canonical JSON frames of at most
# MAX_IPC_FRAME_BYTES each:
#   client -> server  {"v":V,"type":"hello","client_nonce":<32 random bytes, hex>}
#   server -> client  {"v":V,"type":"challenge","server_nonce":<32 random bytes, hex>}
#   client -> server  {"v":V,"type":"request","body":{...},"mac":hex(MAC_req)}
#   server -> client  {"v":V,"type":"response","body":{...},"mac":hex(MAC_resp)}
# HMAC-SHA256 keyed with the UTF-8 token bytes:
#   MAC_req  = HMAC(token, REQ_TAG  || client_nonce || server_nonce || canonical(request body))
#   MAC_resp = HMAC(token, RESP_TAG || client_nonce || server_nonce
#                          || SHA256(canonical(request body)) || canonical(response body))
# The token never crosses the wire. Fresh nonces on both sides give replay
# protection in both directions. Before authentication the server may only send
# {"v":V,"type":"error","reason_code":...}; clients treat it as a refusal, never as
# state. Old-protocol peers are rejected in both directions.
# ---------------------------------------------------------------------------

SUPERVISOR_IPC_VERSION = "af-supervisor-ipc/2"
MIN_AUTH_TOKEN_CHARS = 32
DEFAULT_MAX_CONNECTIONS = 16
DEFAULT_HANDSHAKE_TIMEOUT_SECONDS = 1.0
_IPC_NONCE_BYTES = 32
_IPC_REQUEST_TAG = b"agent-firewall supervisor-ipc/2 request\x00"
_IPC_RESPONSE_TAG = b"agent-firewall supervisor-ipc/2 response\x00"
_HELLO_KEYS: frozenset[str] = frozenset({"v", "type", "client_nonce"})
_CHALLENGE_KEYS: frozenset[str] = frozenset({"v", "type", "server_nonce"})
_AUTHED_FRAME_KEYS: frozenset[str] = frozenset({"v", "type", "body", "mac"})
_ERROR_FRAME_KEYS: frozenset[str] = frozenset({"v", "type", "reason_code"})
_PRE_AUTH_ERROR_CODES: frozenset[str] = frozenset(
    {
        "SUPERVISOR_AUTH_FAILED",
        "SUPERVISOR_PROTOCOL_MISMATCH",
        "SUPERVISOR_IPC_MALFORMED",
        "SUPERVISOR_IPC_TIMEOUT",
    }
)


def validate_auth_token(token: Any) -> bytes:
    """Validate a supervisor auth token and return its UTF-8 key bytes.

    Tokens must be text of at least ``MIN_AUTH_TOKEN_CHARS`` characters without
    control characters or lone surrogates.
    """
    if not isinstance(token, str) or contains_surrogate(token):
        raise AuditError("SUPERVISOR_INVALID_TOKEN", "Supervisor auth token must be a text string")
    if len(token) < MIN_AUTH_TOKEN_CHARS:
        raise AuditError(
            "SUPERVISOR_INVALID_TOKEN",
            f"Supervisor auth token must be at least {MIN_AUTH_TOKEN_CHARS} characters "
            "(for example: python -c \"import secrets; print(secrets.token_hex(32))\")",
        )
    if any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in token):
        raise AuditError("SUPERVISOR_INVALID_TOKEN", "Supervisor auth token must not contain control characters")
    return token.encode("utf-8")


def _ipc_request_mac(key: bytes, client_nonce: bytes, server_nonce: bytes, body_bytes: bytes) -> bytes:
    return hmac.new(key, _IPC_REQUEST_TAG + client_nonce + server_nonce + body_bytes, hashlib.sha256).digest()


def _ipc_response_mac(
    key: bytes,
    client_nonce: bytes,
    server_nonce: bytes,
    request_bytes: bytes,
    body_bytes: bytes,
) -> bytes:
    material = (
        _IPC_RESPONSE_TAG
        + client_nonce
        + server_nonce
        + hashlib.sha256(request_bytes).digest()
        + body_bytes
    )
    return hmac.new(key, material, hashlib.sha256).digest()


def _decode_hex32(value: Any) -> bytes | None:
    """Decode a 64-char lowercase hex string (32 bytes) or return None."""
    if not is_sha256_hex(value):
        return None
    return bytes.fromhex(cast(str, value))


def _set_remaining_timeout(sock: socket.socket, deadline: float | None) -> None:
    if deadline is None:
        return
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise AuditError("SUPERVISOR_IPC_TIMEOUT", "Supervisor IPC deadline exceeded")
    sock.settimeout(remaining)


def _read_bounded_ndjson_line(
    sock: socket.socket,
    *,
    max_bytes: int = MAX_IPC_FRAME_BYTES,
    deadline: float | None = None,
) -> bytes:
    """Read one LF-terminated NDJSON line up to max_bytes before an overall monotonic deadline."""
    buf = bytearray()
    while True:
        _set_remaining_timeout(sock, deadline)
        try:
            chunk = sock.recv(4096)
        except TimeoutError as exc:
            raise AuditError("SUPERVISOR_IPC_TIMEOUT", "Supervisor IPC deadline exceeded") from exc
        if not chunk:
            raise AuditError("SUPERVISOR_IPC_EOF", "Unexpected EOF on supervisor IPC socket")
        nl_idx = chunk.find(b"\n")
        if nl_idx != -1:
            buf.extend(chunk[:nl_idx])
            if len(buf) > max_bytes:
                raise AuditError("SUPERVISOR_IPC_OVERSIZE", "Supervisor IPC frame exceeds byte limit")
            if nl_idx + 1 < len(chunk):
                raise AuditError("SUPERVISOR_IPC_TRAILING", "Unexpected trailing bytes after IPC frame")
            if buf.endswith(b"\r"):
                raise AuditError("SUPERVISOR_IPC_CRLF", "Supervisor IPC requires LF-only framing")
            return bytes(buf)
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise AuditError("SUPERVISOR_IPC_OVERSIZE", "Supervisor IPC frame exceeds byte limit")


def _encode_frame(obj: dict[str, Any]) -> bytes:
    try:
        data = canonical_json_bytes(obj)
    except CanonicalJsonError as exc:
        raise AuditError("SUPERVISOR_IPC_ENCODE_FAILED", "Failed to encode supervisor IPC frame") from exc
    if len(data) > MAX_IPC_FRAME_BYTES:
        raise AuditError("SUPERVISOR_IPC_OVERSIZE", "Supervisor IPC frame exceeds byte limit")
    return data + b"\n"


def _send_frame(sock: socket.socket, frame: bytes, deadline: float | None) -> None:
    _set_remaining_timeout(sock, deadline)
    try:
        sock.sendall(frame)
    except TimeoutError as exc:
        raise AuditError("SUPERVISOR_IPC_TIMEOUT", "Supervisor IPC deadline exceeded") from exc


def _recv_frame(sock: socket.socket, deadline: float | None) -> dict[str, Any]:
    raw = _read_bounded_ndjson_line(sock, deadline=deadline)
    try:
        parsed = parse_strict_json_bytes(raw, allow_floats=False)
    except CanonicalJsonError as exc:
        raise AuditError("SUPERVISOR_IPC_MALFORMED", "Supervisor IPC frame is invalid JSON") from exc
    if not isinstance(parsed, dict):
        raise AuditError("SUPERVISOR_IPC_MALFORMED", "Supervisor IPC frame must be a JSON object")
    return parsed


def _error_frame(reason_code: str) -> bytes:
    return _encode_frame({"v": SUPERVISOR_IPC_VERSION, "type": "error", "reason_code": reason_code})


def _dispatch_supervisor_op(sup: SupervisorProtocol, body: dict[str, Any]) -> dict[str, Any]:
    op = body.get("op")
    if not isinstance(op, str):
        return {"ok": False, "reason_code": "SUPERVISOR_UNKNOWN_OP", "message": "Missing supervisor operation"}
    try:
        if op == "get_checkpoint":
            cp = sup.get_checkpoint()
        elif op == "ack_intent":
            record = body.get("record")
            sets_taint = body.get("sets_taint")
            if not isinstance(record, dict) or type(sets_taint) is not bool:
                raise AuditError("INVALID_SUPERVISOR_INPUT", "ack_intent requires record and sets_taint")
            cp = sup.ack_intent(record, sets_taint=sets_taint)
        elif op in ("ack_terminal", "ack_output", "ack_protocol_fault", "ack_close"):
            record = body.get("record")
            if not isinstance(record, dict):
                raise AuditError("INVALID_SUPERVISOR_INPUT", f"{op} requires record")
            cp = getattr(sup, op)(record)
        else:
            return {"ok": False, "reason_code": "SUPERVISOR_UNKNOWN_OP", "message": "Unknown supervisor operation"}
    except AuditError as exc:
        return {"ok": False, "reason_code": exc.reason_code, "message": exc.message}
    except (TypeError, ValueError, KeyError):
        return {"ok": False, "reason_code": "INVALID_SUPERVISOR_INPUT", "message": "Invalid supervisor input"}
    return {"ok": True, "checkpoint": checkpoint_to_dict(cp)}


class _SupervisorTCPServer(socketserver.ThreadingTCPServer):
    # On Windows SO_REUSEADDR lets another socket bind the live port; use
    # SO_EXCLUSIVEADDRUSE there instead. POSIX keeps the usual SO_REUSEADDR.
    allow_reuse_address = os.name != "nt"
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        supervisor: SupervisorProtocol,
        auth_key: bytes,
        client_timeout: float,
        max_connections: int,
        handshake_timeout: float,
    ) -> None:
        self.supervisor = supervisor
        self.auth_key = auth_key
        self.client_timeout = client_timeout
        self.handshake_timeout = min(handshake_timeout, client_timeout)
        self._slots = threading.BoundedSemaphore(max_connections)
        super().__init__(server_address, _SupervisorRequestHandler)

    def server_bind(self) -> None:
        if os.name == "nt":
            exclusive = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
            if exclusive is not None:
                self.socket.setsockopt(socket.SOL_SOCKET, exclusive, 1)
        super().server_bind()

    def process_request(self, request: Any, client_address: Any) -> None:
        # The connection cap is kept: an arriving connection waits (bounded by the
        # handshake deadline) for a slot, and is closed if none frees up. Slots held by
        # idle unauthenticated peers free within the handshake deadline, so such peers
        # cannot lock legitimate clients out for the whole client_timeout. Further
        # connections queue in the listen backlog meanwhile; no extra thread is spawned.
        if not self._slots.acquire(timeout=self.handshake_timeout):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


def _pre_auth_code(exc: AuditError) -> str:
    return "SUPERVISOR_IPC_TIMEOUT" if exc.reason_code == "SUPERVISOR_IPC_TIMEOUT" else "SUPERVISOR_IPC_MALFORMED"


class _SupervisorRequestHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        tcp_server = cast(_SupervisorTCPServer, self.server)
        conn = cast(socket.socket, self.request)
        start = time.monotonic()
        deadline = start + tcp_server.client_timeout
        handshake_deadline = min(deadline, start + tcp_server.handshake_timeout)
        with contextlib.suppress(AuditError, OSError):
            self._serve(conn, tcp_server, handshake_deadline)

    @staticmethod
    def _refuse(conn: socket.socket, reason_code: str) -> None:
        with contextlib.suppress(AuditError, OSError):
            _send_frame(conn, _error_frame(reason_code), time.monotonic() + 1.0)

    def _serve(self, conn: socket.socket, tcp_server: _SupervisorTCPServer, deadline: float) -> None:
        # ``deadline`` is the short handshake deadline: the hello, the challenge and the
        # authenticated request must all arrive before it. Only an authenticated request
        # gets the longer client_timeout window (for the durable commit and the reply).
        try:
            hello = _recv_frame(conn, deadline)
        except AuditError as exc:
            if exc.reason_code != "SUPERVISOR_IPC_EOF":
                self._refuse(conn, _pre_auth_code(exc))
            return
        client_nonce = _decode_hex32(hello.get("client_nonce"))
        if (
            frozenset(hello.keys()) != _HELLO_KEYS
            or hello.get("v") != SUPERVISOR_IPC_VERSION
            or hello.get("type") != "hello"
            or client_nonce is None
        ):
            # Old-protocol clients ({"op":..., "token":...}) land here; the frame is not
            # inspected further and nothing about the state is revealed.
            self._refuse(conn, "SUPERVISOR_PROTOCOL_MISMATCH")
            return

        server_nonce = secrets.token_bytes(_IPC_NONCE_BYTES)
        _send_frame(
            conn,
            _encode_frame({"v": SUPERVISOR_IPC_VERSION, "type": "challenge", "server_nonce": server_nonce.hex()}),
            deadline,
        )

        try:
            request = _recv_frame(conn, deadline)
        except AuditError as exc:
            if exc.reason_code != "SUPERVISOR_IPC_EOF":
                self._refuse(conn, _pre_auth_code(exc))
            return
        body = request.get("body")
        mac = _decode_hex32(request.get("mac"))
        if (
            frozenset(request.keys()) != _AUTHED_FRAME_KEYS
            or request.get("v") != SUPERVISOR_IPC_VERSION
            or request.get("type") != "request"
            or not isinstance(body, dict)
            or mac is None
        ):
            self._refuse(conn, "SUPERVISOR_PROTOCOL_MISMATCH")
            return
        try:
            body_bytes = canonical_json_bytes(body)
        except CanonicalJsonError:
            self._refuse(conn, "SUPERVISOR_IPC_MALFORMED")
            return
        expected_mac = _ipc_request_mac(tcp_server.auth_key, client_nonce, server_nonce, body_bytes)
        if not hmac.compare_digest(expected_mac, mac):
            self._refuse(conn, "SUPERVISOR_AUTH_FAILED")
            return

        # Authenticated: only now is supervisor state touched.
        response_body = _dispatch_supervisor_op(tcp_server.supervisor, body)
        try:
            response_bytes = canonical_json_bytes(response_body)
        except CanonicalJsonError:
            response_body = {
                "ok": False,
                "reason_code": "SUPERVISOR_IPC_ENCODE_FAILED",
                "message": "Failed to encode supervisor response",
            }
            response_bytes = canonical_json_bytes(response_body)
        response_mac = _ipc_response_mac(tcp_server.auth_key, client_nonce, server_nonce, body_bytes, response_bytes)
        frame = _encode_frame(
            {
                "v": SUPERVISOR_IPC_VERSION,
                "type": "response",
                "body": response_body,
                "mac": response_mac.hex(),
            }
        )
        # The supervisor operation (a durable SQLite commit) may consume the read
        # deadline; give the reply its own bounded send window.
        _send_frame(conn, frame, time.monotonic() + tcp_server.client_timeout)


def _validate_timeout(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not (0 < float(value) <= 3600):
        raise AuditError("INVALID_SUPERVISOR_CONFIG", f"{name} must be a positive number of seconds")
    return float(value)


class SocketSupervisorServer:
    """Loopback-only (127.0.0.1) mutually authenticated TCP IPC server wrapping a SupervisorProtocol.

    ``handshake_timeout`` (default 1 s, at most ``client_timeout``) bounds receiving the
    hello and completing authentication; only an authenticated request gets the longer
    ``client_timeout`` window for the durable commit and the reply. At most
    ``max_connections`` connections are served concurrently; an excess connection waits
    up to ``handshake_timeout`` for a free slot and is closed if none frees up.
    """

    def __init__(
        self,
        supervisor: SupervisorProtocol,
        *,
        auth_token: str,
        host: str = "127.0.0.1",
        port: int = 0,
        client_timeout: float = 5.0,
        max_connections: int = DEFAULT_MAX_CONNECTIONS,
        handshake_timeout: float = DEFAULT_HANDSHAKE_TIMEOUT_SECONDS,
    ) -> None:
        if host != "127.0.0.1":
            raise AuditError("SUPERVISOR_INVALID_HOST", "SocketSupervisorServer must bind to 127.0.0.1")
        auth_key = validate_auth_token(auth_token)
        if not isinstance(port, int) or isinstance(port, bool) or not (0 <= port <= 65535):
            raise AuditError("SUPERVISOR_INVALID_PORT", "port must be in range 0..65535")
        timeout = _validate_timeout(client_timeout, "client_timeout")
        handshake = _validate_timeout(handshake_timeout, "handshake_timeout")
        if type(max_connections) is not int or not (1 <= max_connections <= 1024):
            raise AuditError("INVALID_SUPERVISOR_CONFIG", "max_connections must be an integer in 1..1024")

        try:
            self._server = _SupervisorTCPServer(
                (host, port), supervisor, auth_key, timeout, max_connections, handshake
            )
        except OSError as exc:
            raise AuditError("SUPERVISOR_BIND_FAILED", "Failed to bind supervisor IPC socket") from exc

        self._thread: threading.Thread | None = None
        self._closed = False

    @property
    def address(self) -> tuple[str, int]:
        addr = self._server.server_address
        return (str(addr[0]), int(addr[1]))

    @property
    def port(self) -> int:
        return self.address[1]

    def start(self) -> None:
        if self._closed:
            raise AuditError("SUPERVISOR_SERVER_CLOSED", "SocketSupervisorServer is already closed")
        if self._thread is None:
            self._thread = threading.Thread(
                target=self._server.serve_forever,
                kwargs={"poll_interval": 0.05},
                name="agent-firewall-supervisor-ipc",
                daemon=True,
            )
            self._thread.start()

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            if self._thread is not None:
                self._server.shutdown()
            self._server.server_close()
            if self._thread is not None:
                self._thread.join(timeout=5.0)
                self._thread = None

    def __enter__(self) -> SocketSupervisorServer:
        self.start()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()


class SocketSupervisorClient:
    """Loopback-only mutually authenticated TCP client implementing SupervisorProtocol.

    The auth token is used only as an HMAC key and is never sent. Any reply without
    a valid response MAC over this request's fresh nonces is rejected fail-closed.
    """

    def __init__(
        self,
        host: str,
        port: int,
        *,
        auth_token: str,
        timeout: float = 5.0,
    ) -> None:
        if host != "127.0.0.1":
            raise AuditError("SUPERVISOR_INVALID_HOST", "SocketSupervisorClient only permits 127.0.0.1")
        if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
            raise AuditError("SUPERVISOR_INVALID_PORT", "port must be in range 1..65535")

        self._host = host
        self._port = port
        self._auth_key = validate_auth_token(auth_token)
        self._timeout = _validate_timeout(timeout, "timeout")

    @staticmethod
    def _raise_pre_auth_error(frame: dict[str, Any]) -> None:
        """Raise for an unauthenticated server error frame; such frames never carry state."""
        if (
            frame.get("type") == "error"
            and frozenset(frame.keys()) == _ERROR_FRAME_KEYS
            and frame.get("v") == SUPERVISOR_IPC_VERSION
        ):
            code = frame.get("reason_code")
            code_str = (
                code if isinstance(code, str) and code in _PRE_AUTH_ERROR_CODES else "SUPERVISOR_PROTOCOL_MISMATCH"
            )
            raise AuditError(code_str, "Supervisor refused the request before authentication completed")

    def _exchange(self, body: dict[str, Any], body_bytes: bytes) -> tuple[bytes, bytes, dict[str, Any]]:
        client_nonce = secrets.token_bytes(_IPC_NONCE_BYTES)
        deadline = time.monotonic() + self._timeout
        hello = _encode_frame({"v": SUPERVISOR_IPC_VERSION, "type": "hello", "client_nonce": client_nonce.hex()})
        with socket.create_connection((self._host, self._port), timeout=self._timeout) as sock:
            _send_frame(sock, hello, deadline)
            challenge = _recv_frame(sock, deadline)
            self._raise_pre_auth_error(challenge)
            server_nonce = _decode_hex32(challenge.get("server_nonce"))
            if (
                frozenset(challenge.keys()) != _CHALLENGE_KEYS
                or challenge.get("v") != SUPERVISOR_IPC_VERSION
                or challenge.get("type") != "challenge"
                or server_nonce is None
            ):
                raise AuditError(
                    "SUPERVISOR_PROTOCOL_MISMATCH",
                    f"Supervisor IPC peer does not speak {SUPERVISOR_IPC_VERSION}",
                )
            request_mac = _ipc_request_mac(self._auth_key, client_nonce, server_nonce, body_bytes)
            frame = _encode_frame(
                {"v": SUPERVISOR_IPC_VERSION, "type": "request", "body": body, "mac": request_mac.hex()}
            )
            _send_frame(sock, frame, deadline)
            response = _recv_frame(sock, deadline)
        return client_nonce, server_nonce, response

    def _request(self, body: dict[str, Any]) -> SupervisorCheckpoint:
        try:
            body_bytes = canonical_json_bytes(body)
        except CanonicalJsonError as exc:
            raise AuditError("SUPERVISOR_IPC_ENCODE_FAILED", "Failed to encode supervisor IPC request") from exc
        # Size check before connecting; the MAC field has a fixed length.
        _encode_frame({"v": SUPERVISOR_IPC_VERSION, "type": "request", "body": body, "mac": "0" * 64})

        try:
            client_nonce, server_nonce, response = self._exchange(body, body_bytes)
        except AuditError:
            raise
        except OSError as exc:
            raise AuditError("SUPERVISOR_IPC_FAILED", "Supervisor IPC connection failed") from exc

        self._raise_pre_auth_error(response)
        resp_body = response.get("body")
        resp_mac = _decode_hex32(response.get("mac"))
        if (
            frozenset(response.keys()) != _AUTHED_FRAME_KEYS
            or response.get("v") != SUPERVISOR_IPC_VERSION
            or response.get("type") != "response"
            or not isinstance(resp_body, dict)
            or resp_mac is None
        ):
            raise AuditError(
                "SUPERVISOR_PROTOCOL_MISMATCH",
                f"Supervisor IPC peer does not speak {SUPERVISOR_IPC_VERSION}",
            )
        try:
            resp_bytes = canonical_json_bytes(resp_body)
        except CanonicalJsonError as exc:
            raise AuditError("SUPERVISOR_IPC_MALFORMED", "Supervisor IPC response is not canonical JSON") from exc
        expected_mac = _ipc_response_mac(self._auth_key, client_nonce, server_nonce, body_bytes, resp_bytes)
        if not hmac.compare_digest(expected_mac, resp_mac):
            raise AuditError(
                "SUPERVISOR_RESPONSE_UNAUTHENTICATED",
                "Supervisor IPC response failed authentication; refusing to trust it",
            )

        if resp_body.get("ok") is True and frozenset(resp_body.keys()) == frozenset({"ok", "checkpoint"}):
            return checkpoint_from_dict(resp_body.get("checkpoint"))
        if resp_body.get("ok") is not False:
            raise AuditError("SUPERVISOR_IPC_MALFORMED", "Supervisor IPC response body is malformed")
        reason_code = resp_body.get("reason_code")
        message = resp_body.get("message")
        code_str = reason_code if isinstance(reason_code, str) and reason_code else "SUPERVISOR_REJECTED"
        msg_str = message if isinstance(message, str) and message else "Supervisor rejected operation"
        raise AuditError(code_str, msg_str)

    def get_checkpoint(self) -> SupervisorCheckpoint:
        return self._request({"op": "get_checkpoint"})

    def ack_intent(self, record: dict[str, Any], *, sets_taint: bool) -> SupervisorCheckpoint:
        if type(sets_taint) is not bool:
            raise AuditError("INVALID_SUPERVISOR_INPUT", "sets_taint must be a boolean")
        return self._request({"op": "ack_intent", "record": record, "sets_taint": sets_taint})

    def ack_terminal(self, record: dict[str, Any]) -> SupervisorCheckpoint:
        return self._request({"op": "ack_terminal", "record": record})

    def ack_output(self, record: dict[str, Any]) -> SupervisorCheckpoint:
        return self._request({"op": "ack_output", "record": record})

    def ack_protocol_fault(self, record: dict[str, Any]) -> SupervisorCheckpoint:
        return self._request({"op": "ack_protocol_fault", "record": record})

    def ack_close(self, record: dict[str, Any]) -> SupervisorCheckpoint:
        return self._request({"op": "ack_close", "record": record})
