"""Tamper-evident append-only journal and trace writers and verifier.

Record-count convention:
- Every record appended to ``decisions.jsonl`` (``intent``, ``terminal``,
  ``output``, ``protocol_fault``, and ``close``) increments the journal and
  supervisor ``record_count`` by 1.
- The ``close`` record's ``record_count`` field holds the exact number of
  preceding records written BEFORE the ``close`` record itself (matching
  ``SupervisorCheckpoint.record_count`` immediately prior to ``ack_close``).
- After ``ack_close`` succeeds, ``SupervisorCheckpoint.record_count`` equals
  the total number of records in ``decisions.jsonl`` including the ``close``
  record (``preceding_count + 1``).
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import os
import sys
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any

from agent_firewall.canonical import (
    canonical_json_bytes,
    contains_surrogate,
    parse_strict_json_bytes,
)
from agent_firewall.errors import AuditError, CanonicalJsonError
from agent_firewall.models import (
    Disposition,
    OutputStatus,
    SupervisorCheckpoint,
    TraceRow,
    TraceStatus,
)

GENESIS_HEAD: str = "00" * 32

_HEX_CHARS: frozenset[str] = frozenset("0123456789abcdef")

VALID_DISPOSITIONS: frozenset[str] = frozenset({"allow", "deny"})
VALID_TRACE_STATUSES: frozenset[str] = frozenset({"ok", "error"})
VALID_OUTPUT_STATUSES: frozenset[str] = frozenset(
    {"output_written", "output_failed", "output_suppressed"}
)

INTENT_KEYS: frozenset[str] = frozenset(
    {
        "run_id",
        "sequence",
        "phase",
        "tool_name",
        "tool_class",
        "disposition",
        "reason_code",
        "dispatched",
        "redacted",
        "policy_sha256",
        "lock_sha256",
        "chain",
    }
)

TERMINAL_KEYS: frozenset[str] = frozenset(
    {
        "run_id",
        "sequence",
        "phase",
        "tool_name",
        "disposition",
        "reason_code",
        "dispatched",
        "redacted",
        "status",
        "trace_row_sha256",
        "policy_sha256",
        "lock_sha256",
        "chain",
    }
)

OUTPUT_KEYS: frozenset[str] = frozenset(
    {
        "run_id",
        "sequence",
        "phase",
        "output_status",
        "policy_sha256",
        "lock_sha256",
        "chain",
    }
)

PROTOCOL_FAULT_KEYS: frozenset[str] = frozenset(
    {
        "run_id",
        "phase",
        "reason_code",
        "policy_sha256",
        "lock_sha256",
        "chain",
    }
)

CLOSE_KEYS: frozenset[str] = frozenset(
    {
        "run_id",
        "phase",
        "record_count",
        "policy_sha256",
        "lock_sha256",
        "chain",
    }
)

TRACE_KEYS: frozenset[str] = frozenset(
    {
        "run_id",
        "sequence",
        "event_type",
        "tool_name",
        "status",
        "approval_state",
    }
)


def is_sha256_hex(value: Any) -> bool:
    """Return True if value is a 64-character lowercase hexadecimal SHA-256 digest."""
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX_CHARS for ch in value)


def _is_non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and len(value) > 0 and not contains_surrogate(value)


def _is_strict_int(value: Any) -> bool:
    return type(value) is int


def compute_chain_hash(prev_head_hex: str, record_without_chain: dict[str, Any]) -> str:
    """Compute SHA-256(bytes.fromhex(prev_head_hex) + canonical_json_bytes(record_without_chain)).

    Follows docs/EVIDENCE.md: start with 32 zero bytes; for each journal record
    hash the previous 32 bytes concatenated with af-json-v1 record bytes excluding
    the ``chain`` field.
    """
    if not is_sha256_hex(prev_head_hex):
        raise AuditError("INVALID_CHAIN_HEAD", "Previous chain head must be 64 lowercase hex chars")
    if not isinstance(record_without_chain, dict):
        raise AuditError("INVALID_JOURNAL_RECORD", "Journal record must be a dict")
    if "chain" in record_without_chain:
        raise AuditError("INVALID_JOURNAL_RECORD", "record_without_chain must exclude the chain field")

    try:
        canonical_bytes = canonical_json_bytes(record_without_chain)
    except CanonicalJsonError as exc:
        raise AuditError("AUDIT_CANONICAL_ERROR", "Journal record failed canonicalization") from exc

    prev_bytes = bytes.fromhex(prev_head_hex)
    return hashlib.sha256(prev_bytes + canonical_bytes).hexdigest()


def validate_journal_record_structure(record: dict[str, Any], *, expected_phase: str | None = None) -> str:
    """Validate strict schema and field types for a journal record.

    Returns the validated ``phase`` string or raises ``AuditError``.
    """
    if not isinstance(record, dict):
        raise AuditError("INVALID_JOURNAL_RECORD", "Journal record must be an object")

    phase = record.get("phase")
    if not isinstance(phase, str):
        raise AuditError("INVALID_JOURNAL_RECORD", "Journal record missing string phase")
    if expected_phase is not None and phase != expected_phase:
        raise AuditError(
            "INVALID_JOURNAL_PHASE",
            f"Expected phase {expected_phase}, got {phase}",
        )

    keys = frozenset(record.keys())
    if phase == "intent":
        if keys != INTENT_KEYS:
            raise AuditError("INVALID_JOURNAL_SCHEMA", "Intent record keys do not match contract")
        if not _is_strict_int(record["sequence"]) or record["sequence"] < 1:
            raise AuditError("INVALID_JOURNAL_SCHEMA", "Intent sequence must be a positive integer")
        if not _is_non_empty_str(record["tool_name"]):
            raise AuditError("INVALID_JOURNAL_SCHEMA", "Intent tool_name must be a non-empty string")
        tool_class = record["tool_class"]
        if tool_class is not None and not _is_non_empty_str(tool_class):
            raise AuditError("INVALID_JOURNAL_SCHEMA", "Intent tool_class must be None or non-empty string")
        if type(record["disposition"]) is not str or record["disposition"] not in VALID_DISPOSITIONS:
            raise AuditError("INVALID_JOURNAL_SCHEMA", "Invalid intent disposition")
        if not _is_non_empty_str(record["reason_code"]):
            raise AuditError("INVALID_JOURNAL_SCHEMA", "Intent reason_code must be a non-empty string")
        if record["dispatched"] is not False:
            raise AuditError("INVALID_JOURNAL_SCHEMA", "Intent dispatched must be False")
        if record["redacted"] is not False:
            raise AuditError("INVALID_JOURNAL_SCHEMA", "Intent redacted must be False")
    elif phase == "terminal":
        if keys != TERMINAL_KEYS:
            raise AuditError("INVALID_JOURNAL_SCHEMA", "Terminal record keys do not match contract")
        if not _is_strict_int(record["sequence"]) or record["sequence"] < 1:
            raise AuditError("INVALID_JOURNAL_SCHEMA", "Terminal sequence must be a positive integer")
        if not _is_non_empty_str(record["tool_name"]):
            raise AuditError("INVALID_JOURNAL_SCHEMA", "Terminal tool_name must be a non-empty string")
        if type(record["disposition"]) is not str or record["disposition"] not in VALID_DISPOSITIONS:
            raise AuditError("INVALID_JOURNAL_SCHEMA", "Invalid terminal disposition")
        if not _is_non_empty_str(record["reason_code"]):
            raise AuditError("INVALID_JOURNAL_SCHEMA", "Terminal reason_code must be a non-empty string")
        if type(record["dispatched"]) is not bool:
            raise AuditError("INVALID_JOURNAL_SCHEMA", "Terminal dispatched must be a bool")
        if type(record["redacted"]) is not bool:
            raise AuditError("INVALID_JOURNAL_SCHEMA", "Terminal redacted must be a bool")
        if type(record["status"]) is not str or record["status"] not in VALID_TRACE_STATUSES:
            raise AuditError("INVALID_JOURNAL_SCHEMA", "Invalid terminal status")
        if record["disposition"] == "deny" and record["status"] == "ok":
            raise AuditError("INVALID_JOURNAL_SCHEMA", "Denied call cannot have ok status")
        if record["dispatched"] is False and record["status"] == "ok":
            raise AuditError("INVALID_JOURNAL_SCHEMA", "Undispatched call cannot have ok status")
        if not is_sha256_hex(record["trace_row_sha256"]):
            raise AuditError("INVALID_JOURNAL_SCHEMA", "Invalid terminal trace_row_sha256")
    elif phase == "output":
        if keys != OUTPUT_KEYS:
            raise AuditError("INVALID_JOURNAL_SCHEMA", "Output record keys do not match contract")
        if not _is_strict_int(record["sequence"]) or record["sequence"] < 1:
            raise AuditError("INVALID_JOURNAL_SCHEMA", "Output sequence must be a positive integer")
        if type(record["output_status"]) is not str or record["output_status"] not in VALID_OUTPUT_STATUSES:
            raise AuditError("INVALID_JOURNAL_SCHEMA", "Invalid output_status")
    elif phase == "protocol_fault":
        if keys != PROTOCOL_FAULT_KEYS:
            raise AuditError("INVALID_JOURNAL_SCHEMA", "Protocol fault record keys do not match contract")
        if not _is_non_empty_str(record["reason_code"]):
            raise AuditError("INVALID_JOURNAL_SCHEMA", "Protocol fault reason_code must be non-empty")
    elif phase == "close":
        if keys != CLOSE_KEYS:
            raise AuditError("INVALID_JOURNAL_SCHEMA", "Close record keys do not match contract")
        if not _is_strict_int(record["record_count"]) or record["record_count"] < 0:
            raise AuditError("INVALID_JOURNAL_SCHEMA", "Close record_count must be a non-negative integer")
    else:
        raise AuditError("INVALID_JOURNAL_PHASE", f"Unknown journal phase: {phase}")

    if not _is_non_empty_str(record["run_id"]):
        raise AuditError("INVALID_JOURNAL_SCHEMA", "run_id must be a non-empty string")
    if not is_sha256_hex(record["policy_sha256"]):
        raise AuditError("INVALID_JOURNAL_SCHEMA", "Invalid policy_sha256")
    if not is_sha256_hex(record["lock_sha256"]):
        raise AuditError("INVALID_JOURNAL_SCHEMA", "Invalid lock_sha256")
    if not is_sha256_hex(record["chain"]):
        raise AuditError("INVALID_JOURNAL_SCHEMA", "Invalid chain digest")

    return phase


@dataclass(frozen=True)
class VerificationResult:
    """Structured outcome of verifying decisions.jsonl and trace.jsonl against a checkpoint."""

    ok: bool
    reason_code: str
    details: str
    record_count: int
    trace_count: int
    head: str
    policy_compliant: bool = False
    trace_sha256: str | None = None


PRIVATE_FILE_MODE = 0o600


def fsync_parent_dir(path: Path) -> None:
    """Durably record a newly created directory entry (POSIX only; a no-op on Windows).

    Raises ``OSError`` on failure, except where the filesystem reports that directory
    fsync is unsupported (``EINVAL``), which cannot be repaired by the caller.
    """
    if os.name != "posix":
        return
    dir_fd = os.open(str(Path(path).parent), os.O_RDONLY)
    try:
        try:
            os.fsync(dir_fd)
        except OSError as exc:
            if exc.errno != errno.EINVAL:
                raise
    finally:
        os.close(dir_fd)


def create_private_file(path: Path) -> bool:
    """Create ``path`` exclusively with mode 0o600 (POSIX) if absent; fsync its parent on creation.

    Returns True when this call created the file and False when it already existed.
    On Windows the mode argument is ignored by the OS and the call stays a plain create.
    """
    target = Path(path)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(str(target), flags, PRIVATE_FILE_MODE)
    except FileExistsError:
        return False
    os.close(fd)
    fsync_parent_dir(target)
    return True


def open_private_append(path: Path) -> IO[bytes]:
    """Open ``path`` for binary append, creating it with mode 0o600 on POSIX.

    The parent directory is fsynced after first creation on POSIX so the new
    directory entry survives power loss. ``O_BINARY`` keeps Windows from
    translating LF to CRLF.
    """
    target = Path(path)
    flags = os.O_WRONLY | os.O_APPEND | getattr(os, "O_BINARY", 0)
    created = False
    try:
        fd = os.open(str(target), flags | os.O_CREAT | os.O_EXCL, PRIVATE_FILE_MODE)
        created = True
    except FileExistsError:
        fd = os.open(str(target), flags)
    try:
        fh = os.fdopen(fd, "ab")
    except BaseException:
        os.close(fd)
        raise
    if created:
        try:
            fsync_parent_dir(target)
        except BaseException:
            fh.close()
            raise
    return fh


def _durable_append(fh: IO[bytes], line_bytes: bytes) -> None:
    """Write exact bytes, flush, and fsync; raise AuditError on any I/O failure."""
    try:
        written = fh.write(line_bytes)
        if written != len(line_bytes):
            raise OSError("Short write")
        fh.flush()
        os.fsync(fh.fileno())
    except OSError as exc:
        raise AuditError("AUDIT_WRITE_FAILED", "Failed to durably write audit record") from exc


# ---------------------------------------------------------------------------
# Short OS-level append lock.
#
# Every guarded append takes an exclusive OS lock, checks that the file size is
# exactly the offset this writer last left, appends + fsyncs, and releases the
# lock. The lock is held only for that check-and-append (never across an await
# or a supervisor round trip), so an earlier idle writer may stay open while a
# later one resumes; the earlier one is refused if it ever writes again.
#
# Windows: msvcrt.locking on one sentinel byte far beyond any real data, through
# a separate read-only handle. Windows byte-range locks are mandatory, so the
# sentinel keeps readers (verify, inspect, replay) and the append handle itself
# unaffected while still excluding every other handle, in this or any process.
# POSIX: fcntl.flock on a separate open file description (advisory, whole file).
# ---------------------------------------------------------------------------

_APPEND_LOCK_TIMEOUT_SECONDS = 2.0
_APPEND_LOCK_RETRY_SECONDS = 0.002
_WINDOWS_LOCK_SENTINEL_OFFSET = 1 << 40

if sys.platform == "win32":
    import msvcrt

    def _try_os_lock(fd: int) -> bool:
        os.lseek(fd, _WINDOWS_LOCK_SENTINEL_OFFSET, os.SEEK_SET)
        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            if exc.errno in (errno.EACCES, errno.EDEADLK):
                return False
            raise
        return True

    def _os_unlock(fd: int) -> None:
        os.lseek(fd, _WINDOWS_LOCK_SENTINEL_OFFSET, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)

else:
    import fcntl

    def _try_os_lock(fd: int) -> bool:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EACCES):
                return False
            raise
        return True

    def _os_unlock(fd: int) -> None:
        fcntl.flock(fd, fcntl.LOCK_UN)


def _open_lock_fd(path: Path) -> int:
    return os.open(str(path), os.O_RDONLY | getattr(os, "O_BINARY", 0))


@contextlib.contextmanager
def _os_append_lock(lock_fd: int, *, concurrent_code: str, what: str) -> Iterator[None]:
    """Hold the exclusive OS append lock for the duration of the ``with`` block."""
    deadline = time.monotonic() + _APPEND_LOCK_TIMEOUT_SECONDS
    try:
        while not _try_os_lock(lock_fd):
            if time.monotonic() >= deadline:
                raise AuditError(
                    concurrent_code,
                    f"Another writer holds the {what} append lock; refusing to write",
                )
            time.sleep(_APPEND_LOCK_RETRY_SECONDS)
    except OSError as exc:
        raise AuditError("AUDIT_WRITE_FAILED", f"Failed to lock the {what} file") from exc
    try:
        yield
    finally:
        with contextlib.suppress(OSError):
            _os_unlock(lock_fd)


def _current_size(fh: IO[bytes]) -> int:
    try:
        return os.fstat(fh.fileno()).st_size
    except OSError as exc:
        raise AuditError("AUDIT_WRITE_FAILED", "Failed to stat audit file") from exc


def _guarded_durable_append(
    fh: IO[bytes],
    lock_fd: int,
    line_bytes: bytes,
    *,
    expected_size: int,
    concurrent_code: str,
    what: str,
) -> int:
    """Append + fsync only if the file is exactly ``expected_size`` bytes; return the new size.

    Runs under the short exclusive OS append lock. Any other size means another writer
    (or a partial earlier write) changed the file: nothing is written and
    ``concurrent_code`` is raised.
    """
    with _os_append_lock(lock_fd, concurrent_code=concurrent_code, what=what):
        actual = _current_size(fh)
        if actual != expected_size:
            raise AuditError(
                concurrent_code,
                f"The {what} file was changed by another writer (expected {expected_size} bytes, "
                f"found {actual}); nothing was written",
            )
        _durable_append(fh, line_bytes)
    return expected_size + len(line_bytes)


class TraceWriter:
    """Binary append-only durable writer for the six-field public trace.jsonl.

    Each append is guarded: under a short exclusive OS lock the file must still be
    exactly the size this writer last left (``expected_size`` at open, or the size
    found at open when omitted), otherwise ``TRACE_CONCURRENT_WRITER`` is raised and
    nothing is written.
    """

    def __init__(self, path: Path, *, expected_size: int | None = None) -> None:
        if expected_size is not None and (not _is_strict_int(expected_size) or expected_size < 0):
            raise AuditError("INVALID_TRACE_CONFIG", "expected_size must be a non-negative int")
        self._path = Path(path)
        self._lock = threading.Lock()
        self._closed = False
        self._stack = contextlib.ExitStack()
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            self._fh: IO[bytes] = self._stack.enter_context(open_private_append(self._path))
            self._lock_fd = _open_lock_fd(self._path)
            self._stack.callback(os.close, self._lock_fd)
        except OSError as exc:
            self._stack.close()
            raise AuditError("AUDIT_WRITE_FAILED", "Failed to open trace file") from exc
        try:
            with _os_append_lock(self._lock_fd, concurrent_code="TRACE_CONCURRENT_WRITER", what="trace"):
                size = _current_size(self._fh)
            if expected_size is not None and size != expected_size:
                raise AuditError(
                    "TRACE_CONCURRENT_WRITER",
                    f"The trace file changed since it was checked (expected {expected_size} bytes, "
                    f"found {size}); nothing was written",
                )
        except BaseException:
            with contextlib.suppress(OSError):
                self._stack.close()
            raise
        self._expected_size = size

    @property
    def path(self) -> Path:
        return self._path

    def append_row(self, row: TraceRow) -> tuple[bytes, str]:
        """Durably append one TraceRow and return (exact_line_bytes_with_lf, sha256_hex)."""
        if not isinstance(row, TraceRow):
            raise AuditError("INVALID_TRACE_ROW", "Expected TraceRow instance")
        if not _is_non_empty_str(row.run_id):
            raise AuditError("INVALID_TRACE_ROW", "TraceRow run_id must be a non-empty string")
        if not _is_strict_int(row.sequence) or row.sequence < 1:
            raise AuditError("INVALID_TRACE_ROW", "TraceRow sequence must be a positive integer")
        if row.event_type != "tool_call":
            raise AuditError("INVALID_TRACE_ROW", "TraceRow event_type must be tool_call")
        if not _is_non_empty_str(row.tool_name):
            raise AuditError("INVALID_TRACE_ROW", "TraceRow tool_name must be a non-empty string")
        if row.status not in VALID_TRACE_STATUSES:
            raise AuditError("INVALID_TRACE_ROW", "TraceRow status must be ok or error")
        if row.approval_state != "not_required":
            raise AuditError("INVALID_TRACE_ROW", "TraceRow approval_state must be not_required")

        line_bytes = row.to_json_line_bytes()
        if not line_bytes.endswith(b"\n") or b"\r" in line_bytes or b"\n" in line_bytes[:-1]:
            raise AuditError("INVALID_TRACE_ROW", "TraceRow serialization must be single LF-terminated line")

        with self._lock:
            if self._closed:
                raise AuditError("AUDIT_WRITER_CLOSED", "TraceWriter is closed")
            self._expected_size = _guarded_durable_append(
                self._fh,
                self._lock_fd,
                line_bytes,
                expected_size=self._expected_size,
                concurrent_code="TRACE_CONCURRENT_WRITER",
                what="trace",
            )

        digest = hashlib.sha256(line_bytes).hexdigest()
        return line_bytes, digest

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._closed = True
                try:
                    self._stack.close()
                except OSError as exc:
                    raise AuditError("AUDIT_WRITE_FAILED", "Failed to close trace file") from exc

    def __enter__(self) -> TraceWriter:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()


class JournalWriter:
    """Binary append-only durable writer for canonical hash-chained decisions.jsonl.

    At open the existing file must hold exactly ``initial_record_count`` records ending
    at ``initial_head``: it is replayed under the OS append lock (or, when the caller
    already replayed it, ``expected_size`` must equal the current file size). A mismatch
    raises ``JOURNAL_CHECKPOINT_MISMATCH`` (or ``JOURNAL_CONCURRENT_WRITER`` when the
    size changed after the caller's check) and nothing is written.

    Every later append is guarded the same way: under a short exclusive OS lock the file
    must still be exactly the size this writer last left, otherwise
    ``JOURNAL_CONCURRENT_WRITER`` is raised without writing a byte, so a stale writer
    can never fork the chain of a run another writer has continued.
    """

    def __init__(
        self,
        path: Path,
        *,
        run_id: str,
        policy_sha256: str,
        lock_sha256: str,
        initial_head: str = GENESIS_HEAD,
        initial_record_count: int = 0,
        expected_size: int | None = None,
    ) -> None:
        if not _is_non_empty_str(run_id):
            raise AuditError("INVALID_JOURNAL_CONFIG", "run_id must be a non-empty string")
        if not is_sha256_hex(policy_sha256):
            raise AuditError("INVALID_JOURNAL_CONFIG", "policy_sha256 must be 64 lowercase hex chars")
        if not is_sha256_hex(lock_sha256):
            raise AuditError("INVALID_JOURNAL_CONFIG", "lock_sha256 must be 64 lowercase hex chars")
        if not is_sha256_hex(initial_head):
            raise AuditError("INVALID_JOURNAL_CONFIG", "initial_head must be 64 lowercase hex chars")
        if not _is_strict_int(initial_record_count) or initial_record_count < 0:
            raise AuditError("INVALID_JOURNAL_CONFIG", "initial_record_count must be non-negative int")
        if expected_size is not None and (not _is_strict_int(expected_size) or expected_size < 0):
            raise AuditError("INVALID_JOURNAL_CONFIG", "expected_size must be a non-negative int")

        self._path = Path(path)
        self._run_id = run_id
        self._policy_sha256 = policy_sha256
        self._lock_sha256 = lock_sha256
        self._head = initial_head
        self._record_count = initial_record_count
        self._lock = threading.Lock()
        self._closed = False

        self._stack = contextlib.ExitStack()
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            self._fh: IO[bytes] = self._stack.enter_context(open_private_append(self._path))
            self._lock_fd = _open_lock_fd(self._path)
            self._stack.callback(os.close, self._lock_fd)
        except OSError as exc:
            self._stack.close()
            raise AuditError("AUDIT_WRITE_FAILED", "Failed to open journal file") from exc
        try:
            self._expected_size = self._check_existing(expected_size)
        except BaseException:
            with contextlib.suppress(OSError):
                self._stack.close()
            raise

    def _check_existing(self, expected_size: int | None) -> int:
        """Verify the file matches the initial head/count under the OS lock; return its size."""
        with _os_append_lock(self._lock_fd, concurrent_code="JOURNAL_CONCURRENT_WRITER", what="journal"):
            size = _current_size(self._fh)
            if expected_size is not None:
                if size != expected_size:
                    raise AuditError(
                        "JOURNAL_CONCURRENT_WRITER",
                        f"The journal changed since it was checked (expected {expected_size} bytes, "
                        f"found {size}); nothing was written",
                    )
                return size
            if size == 0 and self._record_count == 0 and self._head == GENESIS_HEAD:
                return 0
            tail = replay_journal_tail(
                self._path,
                run_id=self._run_id,
                policy_sha256=self._policy_sha256,
                lock_sha256=self._lock_sha256,
            )
            if tail.byte_size != size:
                raise AuditError(
                    "JOURNAL_CONCURRENT_WRITER",
                    "The journal changed while it was being checked; nothing was written",
                )
            if tail.record_count != self._record_count or tail.head != self._head:
                raise AuditError(
                    "JOURNAL_CHECKPOINT_MISMATCH",
                    describe_journal_mismatch(
                        journal_records=tail.record_count,
                        journal_head=tail.head,
                        expected_records=self._record_count,
                        expected_head=self._head,
                    ),
                )
            return size

    @property
    def path(self) -> Path:
        return self._path

    @property
    def run_id(self) -> str:
        return self._run_id

    @property
    def policy_sha256(self) -> str:
        return self._policy_sha256

    @property
    def lock_sha256(self) -> str:
        return self._lock_sha256

    @property
    def head(self) -> str:
        with self._lock:
            return self._head

    @property
    def record_count(self) -> int:
        with self._lock:
            return self._record_count

    def _append_record(self, body_without_chain: dict[str, Any], *, expected_phase: str) -> dict[str, Any]:
        with self._lock:
            if self._closed:
                raise AuditError("AUDIT_WRITER_CLOSED", "JournalWriter is closed")
            chain = compute_chain_hash(self._head, body_without_chain)
            record = dict(body_without_chain)
            record["chain"] = chain
            validate_journal_record_structure(record, expected_phase=expected_phase)

            try:
                line_bytes = canonical_json_bytes(record) + b"\n"
            except CanonicalJsonError as exc:
                raise AuditError("AUDIT_CANONICAL_ERROR", "Failed to serialize journal record") from exc

            self._guarded_append(line_bytes)
            self._head = chain
            self._record_count += 1
            return dict(record)

    def _guarded_append(self, line_bytes: bytes) -> None:
        self._expected_size = _guarded_durable_append(
            self._fh,
            self._lock_fd,
            line_bytes,
            expected_size=self._expected_size,
            concurrent_code="JOURNAL_CONCURRENT_WRITER",
            what="journal",
        )

    def append_intent(
        self,
        *,
        sequence: int,
        tool_name: str,
        tool_class: str | None,
        disposition: Disposition,
        reason_code: str,
    ) -> dict[str, Any]:
        """Durably append an ``intent`` journal record prior to dispatch."""
        body: dict[str, Any] = {
            "run_id": self._run_id,
            "sequence": sequence,
            "phase": "intent",
            "tool_name": tool_name,
            "tool_class": tool_class,
            "disposition": disposition,
            "reason_code": reason_code,
            "dispatched": False,
            "redacted": False,
            "policy_sha256": self._policy_sha256,
            "lock_sha256": self._lock_sha256,
        }
        return self._append_record(body, expected_phase="intent")

    def append_terminal(
        self,
        *,
        sequence: int,
        tool_name: str,
        disposition: Disposition,
        reason_code: str,
        dispatched: bool,
        redacted: bool,
        status: TraceStatus,
        trace_row_sha256: str,
    ) -> dict[str, Any]:
        """Durably append a ``terminal`` journal record referencing its trace row SHA-256."""
        body: dict[str, Any] = {
            "run_id": self._run_id,
            "sequence": sequence,
            "phase": "terminal",
            "tool_name": tool_name,
            "disposition": disposition,
            "reason_code": reason_code,
            "dispatched": dispatched,
            "redacted": redacted,
            "status": status,
            "trace_row_sha256": trace_row_sha256,
            "policy_sha256": self._policy_sha256,
            "lock_sha256": self._lock_sha256,
        }
        return self._append_record(body, expected_phase="terminal")

    def append_output(
        self,
        *,
        sequence: int,
        output_status: OutputStatus,
    ) -> dict[str, Any]:
        """Durably append an ``output`` outcome record after attempting local response write."""
        body: dict[str, Any] = {
            "run_id": self._run_id,
            "sequence": sequence,
            "phase": "output",
            "output_status": output_status,
            "policy_sha256": self._policy_sha256,
            "lock_sha256": self._lock_sha256,
        }
        return self._append_record(body, expected_phase="output")

    def append_protocol_fault(self, *, reason_code: str) -> dict[str, Any]:
        """Durably append a non-tool ``protocol_fault`` record (no trace row)."""
        body: dict[str, Any] = {
            "run_id": self._run_id,
            "phase": "protocol_fault",
            "reason_code": reason_code,
            "policy_sha256": self._policy_sha256,
            "lock_sha256": self._lock_sha256,
        }
        return self._append_record(body, expected_phase="protocol_fault")

    def append_close(self, *, record_count: int | None = None) -> dict[str, Any]:
        """Durably append the final ``close`` record with the count of preceding records."""
        with self._lock:
            if self._closed:
                raise AuditError("AUDIT_WRITER_CLOSED", "JournalWriter is closed")
            preceding_count = self._record_count if record_count is None else record_count
            body: dict[str, Any] = {
                "run_id": self._run_id,
                "phase": "close",
                "record_count": preceding_count,
                "policy_sha256": self._policy_sha256,
                "lock_sha256": self._lock_sha256,
            }
            chain = compute_chain_hash(self._head, body)
            record = dict(body)
            record["chain"] = chain
            validate_journal_record_structure(record, expected_phase="close")

            try:
                line_bytes = canonical_json_bytes(record) + b"\n"
            except CanonicalJsonError as exc:
                raise AuditError("AUDIT_CANONICAL_ERROR", "Failed to serialize close record") from exc

            self._guarded_append(line_bytes)
            self._head = chain
            self._record_count += 1
            return dict(record)

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._closed = True
                try:
                    self._stack.close()
                except OSError as exc:
                    raise AuditError("AUDIT_WRITE_FAILED", "Failed to close journal file") from exc

    def __enter__(self) -> JournalWriter:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()


@dataclass(frozen=True)
class JournalTail:
    """Chain state after replaying an existing decisions.jsonl.

    ``head_before_last`` is the chain head that preceded ``last_record`` (equal to
    ``head`` when the journal is empty).
    """

    head: str
    record_count: int
    last_record: dict[str, Any] | None
    head_before_last: str
    byte_size: int = 0


def describe_journal_mismatch(
    *,
    journal_records: int,
    journal_head: str,
    expected_records: int,
    expected_head: str,
) -> str:
    """Operator-facing explanation of a journal that does not match the supervisor checkpoint."""
    found = f"journal has {journal_records} record(s) ending at head {journal_head[:16]}"
    want = f"the supervisor checkpoint expects {expected_records} record(s) ending at head {expected_head[:16]}"
    if journal_records > expected_records:
        cause = (
            f"{journal_records - expected_records} record(s) were written but never acknowledged "
            "by the supervisor (for example an intent written just before a crash) or were "
            "written by another writer"
        )
    elif journal_records < expected_records:
        cause = "the journal is missing records the supervisor acknowledged (truncated, replaced or wrong file)"
    else:
        cause = "the journal diverged from the acknowledged chain (forked or replaced)"
    return (
        f"Journal does not match the supervisor checkpoint: {found}, {want}; {cause}. "
        "Nothing was written and the journal was not modified. This run cannot be resumed "
        "or sealed: keep its files as evidence and start a new run id with new supervisor "
        "state, journal and trace paths"
    )


@dataclass(frozen=True)
class TraceTail:
    """Size and last-row digest of an existing trace.jsonl (``last_row_sha256`` None when empty)."""

    byte_size: int
    last_row_sha256: str | None


def read_trace_tail(trace_path: Path) -> TraceTail:
    """Return the size and SHA-256 of the last LF-terminated row (absent file reads as empty).

    Raises ``TRACE_READ_ERROR`` when the file cannot be read and
    ``TRACE_CHECKPOINT_MISMATCH`` when the file does not end with LF (a partial row).
    """
    path = Path(trace_path)
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return TraceTail(byte_size=0, last_row_sha256=None)
    except OSError as exc:
        raise AuditError("TRACE_READ_ERROR", "Unable to read trace file") from exc
    if not raw:
        return TraceTail(byte_size=0, last_row_sha256=None)
    if not raw.endswith(b"\n"):
        raise AuditError("TRACE_CHECKPOINT_MISMATCH", "Trace file ends with a partial row")
    start = raw.rfind(b"\n", 0, len(raw) - 1) + 1
    return TraceTail(byte_size=len(raw), last_row_sha256=hashlib.sha256(raw[start:]).hexdigest())


def replay_journal_tail(
    journal_path: Path,
    *,
    run_id: str,
    policy_sha256: str,
    lock_sha256: str,
) -> JournalTail:
    """Replay an existing journal's hash chain and bindings without the full release checks.

    Every line must be LF-terminated canonical af-json-v1, pass the strict record
    schema, carry the expected run/policy/lock bindings and chain from the previous
    head. Raises ``AuditError`` (``JOURNAL_MISSING`` when the file does not exist).
    """
    path = Path(journal_path)
    try:
        raw = path.read_bytes()
    except FileNotFoundError as exc:
        raise AuditError("JOURNAL_MISSING", "Journal file does not exist") from exc
    except OSError as exc:
        raise AuditError("JOURNAL_READ_ERROR", "Unable to read journal file") from exc

    head = GENESIS_HEAD
    head_before_last = GENESIS_HEAD
    count = 0
    last: dict[str, Any] | None = None
    for line_no, raw_line in enumerate(raw.splitlines(keepends=True), start=1):
        if not raw_line.endswith(b"\n") or raw_line.endswith(b"\r\n"):
            raise AuditError("JOURNAL_INVALID_LINE_ENDING", f"Journal line {line_no} must terminate with LF only")
        try:
            parsed = parse_strict_json_bytes(raw_line[:-1], allow_floats=False)
        except CanonicalJsonError as exc:
            raise AuditError("JOURNAL_PARSE_ERROR", f"Journal line {line_no} failed strict JSON parsing") from exc
        if not isinstance(parsed, dict):
            raise AuditError("INVALID_JOURNAL_RECORD", f"Journal line {line_no} is not a JSON object")
        validate_journal_record_structure(parsed)
        try:
            canonical_line = canonical_json_bytes(parsed) + b"\n"
        except CanonicalJsonError as exc:
            raise AuditError("JOURNAL_CANONICAL_ERROR", f"Journal line {line_no} failed canonical re-encoding") from exc
        if canonical_line != raw_line:
            raise AuditError("JOURNAL_NON_CANONICAL", f"Journal line {line_no} is not canonical af-json-v1 bytes")
        if parsed["run_id"] != run_id:
            raise AuditError("RUN_ID_MISMATCH", f"Journal line {line_no} run_id does not match checkpoint")
        if parsed["policy_sha256"] != policy_sha256:
            raise AuditError("POLICY_DIGEST_MISMATCH", f"Journal line {line_no} policy_sha256 does not match checkpoint")
        if parsed["lock_sha256"] != lock_sha256:
            raise AuditError("LOCK_DIGEST_MISMATCH", f"Journal line {line_no} lock_sha256 does not match checkpoint")
        without_chain = {k: v for k, v in parsed.items() if k != "chain"}
        if parsed["chain"] != compute_chain_hash(head, without_chain):
            raise AuditError("CHAIN_HASH_MISMATCH", f"Journal line {line_no} chain hash does not match previous head")
        head_before_last = head
        head = parsed["chain"]
        count += 1
        last = parsed
    return JournalTail(
        head=head,
        record_count=count,
        last_record=last,
        head_before_last=head_before_last,
        byte_size=len(raw),
    )


def _fail(
    reason_code: str,
    details: str,
    *,
    record_count: int,
    trace_count: int,
    head: str,
) -> VerificationResult:
    return VerificationResult(
        ok=False,
        reason_code=reason_code,
        details=details,
        record_count=record_count,
        trace_count=trace_count,
        head=head,
    )


def verify_journal_and_trace(
    journal_path: Path,
    trace_path: Path,
    checkpoint: SupervisorCheckpoint,
) -> VerificationResult:
    """Strictly verify decisions.jsonl and trace.jsonl against an independent SupervisorCheckpoint.

    Checks:
    1. Hash chain continuity from GENESIS_HEAD and canonical af-json-v1 + LF encoding.
    2. run_id, policy_sha256, and lock_sha256 consistency on every journal record.
    3. Strict contiguous per-sequence state machine (intent -> terminal -> output)
       with exact trace row SHA-256 and field binding on every terminal record.
    4. Only ``output_written`` qualifies for release (``output_failed``,
       ``output_suppressed``, or missing output fails release).
    5. No pending intent/terminal, no extra trace rows, exact single final ``close``
       record whose ``record_count`` matches the number of preceding records.
    6. Independently retained ``SupervisorCheckpoint`` matches final ``head``,
       total ``record_count`` (including close), ``run_id``, ``sequence``,
       ``closed == True``, ``outstanding_phase == "idle"``, ``output_failed_count == 0``,
       and ``last_trace_sha256``.
    """
    journal_file = Path(journal_path)
    trace_file = Path(trace_path)

    try:
        journal_raw = journal_file.read_bytes()
    except OSError:
        return _fail(
            "JOURNAL_READ_ERROR",
            "Unable to read journal file",
            record_count=0,
            trace_count=0,
            head=GENESIS_HEAD,
        )

    try:
        trace_raw = trace_file.read_bytes()
    except OSError:
        return _fail(
            "TRACE_READ_ERROR",
            "Unable to read trace file",
            record_count=0,
            trace_count=0,
            head=GENESIS_HEAD,
        )

    journal_lines = journal_raw.splitlines(keepends=True)
    trace_lines = trace_raw.splitlines(keepends=True)

    head = GENESIS_HEAD
    record_count = 0
    trace_index = 0
    current_sequence = 0
    compliant = True
    outstanding_phase = "idle"
    pending_tool_name: str | None = None
    pending_disposition: str | None = None
    saw_close = False
    last_trace_sha256: str | None = None

    for line_no, raw_line in enumerate(journal_lines, start=1):
        if saw_close:
            return _fail(
                "RECORD_AFTER_CLOSE",
                f"Journal contains record after close at line {line_no}",
                record_count=record_count,
                trace_count=trace_index,
                head=head,
            )

        if not raw_line.endswith(b"\n") or raw_line.endswith(b"\r\n"):
            return _fail(
                "JOURNAL_INVALID_LINE_ENDING",
                f"Journal line {line_no} must terminate with LF only",
                record_count=record_count,
                trace_count=trace_index,
                head=head,
            )

        payload_bytes = raw_line[:-1]
        try:
            parsed = parse_strict_json_bytes(payload_bytes, allow_floats=False)
        except CanonicalJsonError:
            return _fail(
                "JOURNAL_PARSE_ERROR",
                f"Journal line {line_no} failed strict JSON parsing",
                record_count=record_count,
                trace_count=trace_index,
                head=head,
            )

        if not isinstance(parsed, dict):
            return _fail(
                "INVALID_JOURNAL_RECORD",
                f"Journal line {line_no} is not a JSON object",
                record_count=record_count,
                trace_count=trace_index,
                head=head,
            )

        try:
            phase = validate_journal_record_structure(parsed)
        except AuditError as exc:
            return _fail(
                exc.reason_code,
                f"Journal line {line_no}: {exc.message}",
                record_count=record_count,
                trace_count=trace_index,
                head=head,
            )

        # Enforce exact af-json-v1 canonical bytes on disk
        try:
            canonical_line = canonical_json_bytes(parsed) + b"\n"
        except CanonicalJsonError:
            return _fail(
                "JOURNAL_CANONICAL_ERROR",
                f"Journal line {line_no} failed canonical re-encoding",
                record_count=record_count,
                trace_count=trace_index,
                head=head,
            )
        if canonical_line != raw_line:
            return _fail(
                "JOURNAL_NON_CANONICAL",
                f"Journal line {line_no} is not canonical af-json-v1 bytes",
                record_count=record_count,
                trace_count=trace_index,
                head=head,
            )

        # Check run/policy/lock binding against trusted checkpoint
        if parsed["run_id"] != checkpoint.run_id:
            return _fail(
                "RUN_ID_MISMATCH",
                f"Journal line {line_no} run_id does not match checkpoint",
                record_count=record_count,
                trace_count=trace_index,
                head=head,
            )
        if parsed["policy_sha256"] != checkpoint.policy_sha256:
            return _fail(
                "POLICY_DIGEST_MISMATCH",
                f"Journal line {line_no} policy_sha256 does not match checkpoint",
                record_count=record_count,
                trace_count=trace_index,
                head=head,
            )
        if parsed["lock_sha256"] != checkpoint.lock_sha256:
            return _fail(
                "LOCK_DIGEST_MISMATCH",
                f"Journal line {line_no} lock_sha256 does not match checkpoint",
                record_count=record_count,
                trace_count=trace_index,
                head=head,
            )

        # Verify hash chain continuity
        without_chain = {k: v for k, v in parsed.items() if k != "chain"}
        expected_chain = compute_chain_hash(head, without_chain)
        if parsed["chain"] != expected_chain:
            return _fail(
                "CHAIN_HASH_MISMATCH",
                f"Journal line {line_no} chain hash does not match previous head",
                record_count=record_count,
                trace_count=trace_index,
                head=head,
            )

        # Enforce strict per-sequence state machine
        if phase == "protocol_fault" or parsed.get("disposition") == "deny":
            compliant = False
        if phase == "terminal" and parsed["status"] != "ok":
            compliant = False
        if phase == "intent":
            if outstanding_phase != "idle":
                return _fail(
                    "PHASE_VIOLATION",
                    f"Unexpected intent at line {line_no} while phase is {outstanding_phase}",
                    record_count=record_count,
                    trace_count=trace_index,
                    head=head,
                )
            if parsed["sequence"] != current_sequence + 1:
                return _fail(
                    "SEQUENCE_DISCONTINUITY",
                    f"Expected sequence {current_sequence + 1} at line {line_no}, got {parsed['sequence']}",
                    record_count=record_count,
                    trace_count=trace_index,
                    head=head,
                )
            current_sequence = parsed["sequence"]
            pending_tool_name = parsed["tool_name"]
            pending_disposition = parsed["disposition"]
            outstanding_phase = "intent"

        elif phase == "terminal":
            if outstanding_phase != "intent":
                return _fail(
                    "PHASE_VIOLATION",
                    f"Unexpected terminal at line {line_no} while phase is {outstanding_phase}",
                    record_count=record_count,
                    trace_count=trace_index,
                    head=head,
                )
            if parsed["sequence"] != current_sequence:
                return _fail(
                    "SEQUENCE_MISMATCH",
                    f"Terminal sequence mismatch at line {line_no}",
                    record_count=record_count,
                    trace_count=trace_index,
                    head=head,
                )
            if parsed["tool_name"] != pending_tool_name:
                return _fail(
                    "TOOL_NAME_MISMATCH",
                    f"Terminal tool_name does not match intent at line {line_no}",
                    record_count=record_count,
                    trace_count=trace_index,
                    head=head,
                )
            if pending_disposition is not None and parsed["disposition"] != pending_disposition:
                return _fail(
                    "DISPOSITION_MISMATCH",
                    f"Terminal disposition does not match intent at line {line_no}",
                    record_count=record_count,
                    trace_count=trace_index,
                    head=head,
                )

            if trace_index >= len(trace_lines):
                return _fail(
                    "MISSING_TRACE_ROW",
                    f"No trace row for terminal sequence {current_sequence}",
                    record_count=record_count,
                    trace_count=trace_index,
                    head=head,
                )

            trace_line = trace_lines[trace_index]
            if not trace_line.endswith(b"\n") or trace_line.endswith(b"\r\n"):
                return _fail(
                    "TRACE_INVALID_LINE_ENDING",
                    f"Trace line {trace_index + 1} must terminate with LF only",
                    record_count=record_count,
                    trace_count=trace_index,
                    head=head,
                )

            actual_trace_sha = hashlib.sha256(trace_line).hexdigest()
            if actual_trace_sha != parsed["trace_row_sha256"]:
                return _fail(
                    "TRACE_HASH_MISMATCH",
                    f"Trace row {trace_index + 1} SHA-256 mismatch for sequence {current_sequence}",
                    record_count=record_count,
                    trace_count=trace_index,
                    head=head,
                )

            try:
                trace_obj = parse_strict_json_bytes(trace_line[:-1], allow_floats=False)
            except CanonicalJsonError:
                return _fail(
                    "TRACE_PARSE_ERROR",
                    f"Trace line {trace_index + 1} failed strict JSON parsing",
                    record_count=record_count,
                    trace_count=trace_index,
                    head=head,
                )

            if not isinstance(trace_obj, dict) or frozenset(trace_obj.keys()) != TRACE_KEYS:
                return _fail(
                    "TRACE_SCHEMA_MISMATCH",
                    f"Trace line {trace_index + 1} keys do not match six-field contract",
                    record_count=record_count,
                    trace_count=trace_index,
                    head=head,
                )

            if (
                trace_obj["run_id"] != checkpoint.run_id
                or trace_obj["sequence"] != current_sequence
                or trace_obj["event_type"] != "tool_call"
                or trace_obj["tool_name"] != parsed["tool_name"]
                or trace_obj["status"] != parsed["status"]
                or trace_obj["approval_state"] != "not_required"
            ):
                return _fail(
                    "TRACE_FIELD_MISMATCH",
                    f"Trace line {trace_index + 1} fields do not match terminal record",
                    record_count=record_count,
                    trace_count=trace_index,
                    head=head,
                )

            expected_trace_bytes = TraceRow(
                run_id=trace_obj["run_id"],
                sequence=trace_obj["sequence"],
                event_type="tool_call",
                tool_name=trace_obj["tool_name"],
                status=trace_obj["status"],
                approval_state="not_required",
            ).to_json_line_bytes()
            if trace_line != expected_trace_bytes:
                return _fail(
                    "TRACE_NON_CANONICAL",
                    f"Trace line {trace_index + 1} field order or encoding does not match contract",
                    record_count=record_count,
                    trace_count=trace_index,
                    head=head,
                )

            trace_index += 1
            last_trace_sha256 = actual_trace_sha
            outstanding_phase = "terminal"

        elif phase == "output":
            if outstanding_phase != "terminal":
                return _fail(
                    "PHASE_VIOLATION",
                    f"Unexpected output at line {line_no} while phase is {outstanding_phase}",
                    record_count=record_count,
                    trace_count=trace_index,
                    head=head,
                )
            if parsed["sequence"] != current_sequence:
                return _fail(
                    "SEQUENCE_MISMATCH",
                    f"Output sequence mismatch at line {line_no}",
                    record_count=record_count,
                    trace_count=trace_index,
                    head=head,
                )
            if parsed["output_status"] != "output_written":
                return _fail(
                    "OUTPUT_NOT_WRITTEN",
                    f"Sequence {current_sequence} has output_status={parsed['output_status']}; only output_written qualifies for release",
                    record_count=record_count,
                    trace_count=trace_index,
                    head=head,
                )
            pending_tool_name = None
            outstanding_phase = "idle"

        elif phase == "protocol_fault":
            # Protocol faults carry no sequence and no trace row.
            pass

        elif phase == "close":
            if outstanding_phase != "idle":
                return _fail(
                    "CLOSE_WITH_PENDING_WORK",
                    f"Close record at line {line_no} while phase is {outstanding_phase}",
                    record_count=record_count,
                    trace_count=trace_index,
                    head=head,
                )
            if parsed["record_count"] != record_count:
                return _fail(
                    "CLOSE_RECORD_COUNT_MISMATCH",
                    f"Close record_count={parsed['record_count']} does not match preceding count {record_count}",
                    record_count=record_count,
                    trace_count=trace_index,
                    head=head,
                )
            saw_close = True

        head = parsed["chain"]
        record_count += 1

    # Post-replay completeness checks
    if outstanding_phase == "intent":
        return _fail(
            "INCOMPLETE_INTENT",
            f"Pending intent without terminal record for sequence {current_sequence}",
            record_count=record_count,
            trace_count=trace_index,
            head=head,
        )
    if outstanding_phase == "terminal":
        return _fail(
            "MISSING_OUTPUT_RECORD",
            f"Terminal record without output record for sequence {current_sequence}",
            record_count=record_count,
            trace_count=trace_index,
            head=head,
        )
    if not saw_close:
        return _fail(
            "MISSING_CLOSE",
            "Journal does not end with a clean close record",
            record_count=record_count,
            trace_count=trace_index,
            head=head,
        )
    if trace_index != len(trace_lines):
        return _fail(
            "EXTRA_TRACE_ROWS",
            f"Trace contains {len(trace_lines) - trace_index} unmatched trailing row(s)",
            record_count=record_count,
            trace_count=trace_index,
            head=head,
        )

    # Independent supervisor checkpoint binding checks
    if not checkpoint.closed:
        return _fail(
            "CHECKPOINT_NOT_CLOSED",
            "Supervisor checkpoint is not marked closed",
            record_count=record_count,
            trace_count=trace_index,
            head=head,
        )
    if checkpoint.outstanding_phase != "idle":
        return _fail(
            "CHECKPOINT_NOT_IDLE",
            "Supervisor checkpoint has non-idle outstanding phase",
            record_count=record_count,
            trace_count=trace_index,
            head=head,
        )
    if checkpoint.output_failed_count != 0:
        return _fail(
            "CHECKPOINT_OUTPUT_FAILED",
            "Supervisor checkpoint recorded failed or suppressed outputs",
            record_count=record_count,
            trace_count=trace_index,
            head=head,
        )
    if checkpoint.head != head:
        return _fail(
            "CHECKPOINT_HEAD_MISMATCH",
            "Journal final chain head does not match supervisor checkpoint",
            record_count=record_count,
            trace_count=trace_index,
            head=head,
        )
    if checkpoint.record_count != record_count:
        return _fail(
            "CHECKPOINT_COUNT_MISMATCH",
            "Journal total record count does not match supervisor checkpoint",
            record_count=record_count,
            trace_count=trace_index,
            head=head,
        )
    if checkpoint.sequence != current_sequence:
        return _fail(
            "CHECKPOINT_SEQUENCE_MISMATCH",
            "Journal final sequence does not match supervisor checkpoint",
            record_count=record_count,
            trace_count=trace_index,
            head=head,
        )
    if checkpoint.last_trace_sha256 != last_trace_sha256:
        return _fail(
            "CHECKPOINT_TRACE_HASH_MISMATCH",
            "Journal last trace row SHA-256 does not match supervisor checkpoint",
            record_count=record_count,
            trace_count=trace_index,
            head=head,
        )

    return VerificationResult(
        ok=True,
        reason_code="OK",
        details="Journal, trace, and supervisor checkpoint verified",
        record_count=record_count,
        trace_count=trace_index,
        head=head,
        policy_compliant=compliant and trace_index > 0,
        trace_sha256=hashlib.sha256(trace_raw).hexdigest(),
    )
