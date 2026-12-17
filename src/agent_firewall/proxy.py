"""Async stdio MCP 2025-11-25 proxy with fail-closed policy enforcement and tamper-evident audit."""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
import queue
import re
import select
import stat
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, BinaryIO, Literal, cast

from agent_firewall import __version__
from agent_firewall.engine import (
    evaluate_discovery,
    evaluate_resource_read,
    evaluate_resource_result,
    evaluate_tool_call,
    evaluate_tool_result,
)
from agent_firewall.errors import (
    ERR_AUDIT_FAULT,
    ERR_BUSY,
    ERR_DEADLINE,
    ERR_INVALID_PARAMS,
    ERR_INVALID_REQUEST,
    ERR_METHOD_NOT_FOUND,
    ERR_POLICY_DENIED,
    ERR_UNSAFE_RESULT,
    MAX_DISCOVERY_BYTES,
    MAX_DISCOVERY_PAGES,
    MAX_DISCOVERY_TOOLS,
    MAX_MESSAGES_PER_DIRECTION,
    MCP_PROTOCOL_VERSION,
    RESERVED_UNKNOWN_TOOL,
    AuditError,
    ConfigError,
    FramingError,
)
from agent_firewall.framing import (
    NdjsonFrameReader,
    build_jsonrpc_error,
    build_jsonrpc_notification,
    build_jsonrpc_request,
    build_jsonrpc_result,
    classify_jsonrpc_message,
    encode_ndjson_frame,
)
from agent_firewall.journal import (
    GENESIS_HEAD,
    JournalWriter,
    TraceWriter,
    describe_journal_mismatch,
    read_trace_tail,
    replay_journal_tail,
)
from agent_firewall.lock import verify_lock_binding
from agent_firewall.models import (
    FirewallState,
    LaunchSpec,
    OutputStatus,
    Policy,
    ToolLock,
    TraceRow,
    TraceStatus,
)
from agent_firewall.supervisor import SupervisorProtocol

_RUN_ID_RE = re.compile(r"\A[a-zA-Z0-9_.-]{1,128}\Z", re.ASCII)
_REASON_CODE_RE = re.compile(r"\A[A-Z0-9_]{1,64}\Z", re.ASCII)
_VALID_FAULT_INJECTIONS: frozenset[str] = frozenset(
    {"after_intent", "after_trace", "after_flush_before_output", "before_close"}
)

_CLIENT_QUEUE_MAXSIZE = 32
_READ_CHUNK_BYTES = 4096
_CANCEL_GRACE_SECONDS = 0.2
_SHUTDOWN_WAIT_SECONDS = 1.0
_INIT_MIN_TIMEOUT_SECONDS = 5.0
_CLIENT_WRITE_MIN_TIMEOUT_SECONDS = 1.0
_CLIENT_WRITE_DEADLINE_FLOOR_SECONDS = 0.1
_CLIENT_WRITER_JOIN_SECONDS = 0.5
_STDIN_READER_JOIN_SECONDS = 0.2
_STDIN_POLL_SECONDS = 0.05
_RESOURCE_TRACE_TOOL_NAME = "resources_read"


@dataclass
class ProxyConfig:
    """Configuration for a single local stdio MCP firewall proxy session."""

    policy: Policy
    lock: ToolLock
    launch: LaunchSpec
    trace_path: Path
    journal_path: Path
    run_id: str
    supervisor: SupervisorProtocol | None = None
    close_run_on_exit: bool = True
    clock: Callable[[], float] = time.monotonic
    client_in: BinaryIO | None = None
    client_out: BinaryIO | None = None
    log_stderr: BinaryIO | None = None
    stderr_budget_bytes: int = 65_536
    fault_inject: str | None = None


@dataclass(frozen=True)
class ProxyResult:
    """Outcome summary returned when a proxy session finishes."""

    run_id: str
    closed_cleanly: bool
    close_reason: str
    calls_admitted: int
    calls_dispatched: int
    calls_denied: int
    tainted: bool
    child_returncode: int | None


class _FaultInjected(Exception):
    """Internal control-flow signal for crash-boundary fault injection tests."""

    def __init__(self, fault_name: str) -> None:
        super().__init__(fault_name)
        self.fault_name = fault_name


class _AuditAborted(Exception):
    """Internal control-flow signal when journal, trace, or supervisor fails."""

    def __init__(self, reason_code: str) -> None:
        super().__init__(reason_code)
        self.reason_code = reason_code


def _validate_config(config: ProxyConfig) -> None:
    if type(config.run_id) is not str or _RUN_ID_RE.fullmatch(config.run_id) is None:
        raise ConfigError("INVALID_RUN_ID", "run_id must be a non-empty ASCII identifier (<= 128 chars)")
    if type(config.stderr_budget_bytes) is not int or config.stderr_budget_bytes < 0:
        raise ConfigError("INVALID_STDERR_BUDGET", "stderr_budget_bytes must be a non-negative integer")
    if config.fault_inject is not None and config.fault_inject not in _VALID_FAULT_INJECTIONS:
        raise ConfigError("INVALID_FAULT_INJECT", "Unsupported fault_inject value")
    verify_lock_binding(config.policy, config.lock, config.launch)


def _emit_reason_code(stream: BinaryIO | None, reason_code: str) -> None:
    if stream is None:
        return
    safe = reason_code if _REASON_CODE_RE.fullmatch(reason_code) is not None else "INTERNAL_ERROR"
    with contextlib.suppress(OSError, ValueError):
        stream.write(f"AF_REASON:{safe}\n".encode("ascii"))
        stream.flush()


def _select_unlocked_reader(stream: BinaryIO) -> Callable[[int], bytes | None]:
    """Pick a read function that never blocks while holding a BufferedReader lock.

    A daemon thread blocked inside ``BufferedReader.read1()`` holds the buffer lock, and
    CPython aborts at interpreter shutdown (``_enter_buffered_busy``) when it cannot take that
    lock. Reading from the underlying raw stream avoids the lock. The proxy is the only reader
    of its client input, so nothing is left in the buffered layer.
    """
    if isinstance(stream, io.BufferedReader):
        raw = stream.raw
        if isinstance(raw, io.RawIOBase):
            return raw.read
    read1 = getattr(stream, "read1", None)
    if callable(read1):
        return cast("Callable[[int], bytes | None]", read1)
    return stream.read


def _pollable_fileno(stream: BinaryIO) -> int | None:
    """Return a file descriptor the stdin reader can poll with ``select`` (POSIX only), else None.

    Polling lets the reader thread notice the end of the session and exit instead of
    staying blocked in ``read()`` after ``run_proxy`` returns. Windows ``select`` does not
    support pipes or consoles, so there the reader stays a daemon thread blocked in
    ``read()`` until the caller's stream delivers data or EOF (it holds no proxy locks or
    resources; the caller owns the stream).
    """
    if sys.platform == "win32":
        return None
    if not isinstance(stream, (io.BufferedReader, io.FileIO)):
        return None
    try:
        return stream.fileno()
    except (OSError, ValueError, io.UnsupportedOperation):
        return None


def _wait_readable(fd: int, stop_event: threading.Event) -> bool:
    """Wait until ``fd`` is readable; return False once ``stop_event`` is set.

    A ``select`` failure falls back to a plain blocking read (returns True).
    """
    while not stop_event.is_set():
        try:
            ready, _, _ = select.select([fd], [], [], _STDIN_POLL_SECONDS)
        except (OSError, ValueError):
            return True
        if ready:
            return True
    return False


class _ClientOutputWriter:
    """Single dedicated writer thread for client output with a bounded, one-slot handoff.

    The event loop hands a frame over and waits at most ``timeout`` seconds for the write and
    flush to complete, so a client that stops reading can delay the loop only by that bound
    instead of freezing it. Real descriptors use nonblocking writes with abort-aware retries;
    other streams use the bounded fallback close path. After a timeout the writer is
    ``stalled`` and every later write fails immediately. A write is reported as successful
    only after the complete frame was written and flushed.
    """

    def __init__(self, stream: BinaryIO) -> None:
        self._stream = stream
        self._raw: io.RawIOBase | None = None
        if isinstance(stream, io.BufferedWriter) and isinstance(stream.raw, io.RawIOBase):
            # Write to the raw stream so an abandoned blocked write never holds the
            # BufferedWriter lock that interpreter shutdown needs. Flush first so ordering
            # with anything already buffered is preserved.
            with contextlib.suppress(OSError, ValueError):
                stream.flush()
            self._raw = stream.raw
        self._fd: int | None = None
        self._fd_was_blocking: bool | None = None
        fd_source: Any = self._raw if self._raw is not None else stream
        if os.name == "posix":
            try:
                fd = int(fd_source.fileno())
                # Only switch POSIX FIFOs/pipes to nonblocking: a pipe's write end has its own
                # open file description, whereas a TTY, socketpair, or regular file shares one
                # with the parent process and must never have O_NONBLOCK mutated.
                mode = os.fstat(fd).st_mode
                if not stat.S_ISFIFO(mode) or os.isatty(fd):
                    raise OSError("Non-FIFO descriptor keeps blocking mode")
                was_blocking = bool(getattr(os, "get_blocking")(fd))  # noqa: B009
                getattr(os, "set_blocking")(fd, False)  # noqa: B009
            except (AttributeError, OSError, TypeError, ValueError):
                pass
            else:
                self._fd = fd
                self._fd_was_blocking = was_blocking
        self._requests: queue.Queue[tuple[bytes, threading.Event, list[bool]] | None] = queue.Queue(maxsize=1)
        self._thread: threading.Thread | None = None
        self._closed = False
        self._abort = threading.Event()
        self._closer: threading.Thread | None = None
        self.stalled = False

    def _write_fd_frame(self, frame: bytes) -> bool:
        """Write a real descriptor without ever blocking the worker in the OS."""
        assert self._fd is not None
        view = memoryview(frame)
        offset = 0
        while offset < len(view):
            if self._abort.is_set():
                return False
            try:
                written = os.write(self._fd, view[offset:])
            except BlockingIOError as exc:
                offset += getattr(exc, "characters_written", 0) or 0
                self._abort.wait(0.005)
                continue
            except InterruptedError:
                continue
            except (OSError, ValueError):
                return False
            if written is None or written <= 0:
                return False
            offset += written
        return not self._abort.is_set()

    def _write_frame(self, frame: bytes) -> bool:
        if self._abort.is_set():
            return False
        if self._fd is not None:
            return self._write_fd_frame(frame)
        if self._raw is not None:
            view = memoryview(frame)
            offset = 0
            while offset < len(view):
                if self._abort.is_set():
                    return False
                written = self._raw.write(view[offset:])
                if self._abort.is_set() or written is None or written <= 0:
                    return False
                offset += written
            return not self._abort.is_set()
        if self._abort.is_set():
            return False
        written_total = self._stream.write(frame)
        if self._abort.is_set() or (written_total is not None and written_total != len(frame)):
            return False
        self._stream.flush()
        return not self._abort.is_set()

    def _worker(self) -> None:
        while not self._abort.is_set():
            item = self._requests.get()
            if item is None:
                return
            frame, done, box = item
            if self._abort.is_set():
                box.append(False)
                done.set()
                return
            try:
                ok = self._write_frame(frame)
            except Exception:  # noqa: BLE001 - any write failure is an output failure
                ok = False
            box.append(ok)
            done.set()
            if self._abort.is_set():
                return

    def write(self, frame: bytes, timeout: float) -> bool:
        if self.stalled or self._closed or self._abort.is_set():
            return False
        if self._thread is None:
            self._thread = threading.Thread(
                target=self._worker,
                name="agent-firewall-client-stdout",
                daemon=True,
            )
            self._thread.start()
        done = threading.Event()
        box: list[bool] = []
        try:
            self._requests.put_nowait((frame, done, box))
        except queue.Full:
            self.stalled = True
            self._abort.set()
            return False
        if not done.wait(timeout):
            # The OS write may still be blocked; abort prevents any subsequent frame from
            # starting and close() makes a best-effort attempt to unblock this one.
            self.stalled = True
            self._abort.set()
            return False
        ok = bool(box) and box[0]
        if not ok:
            self.stalled = True
            self._abort.set()
        return ok

    def _close_stream_sync(self) -> None:
        targets = (self._raw, self._stream) if self._raw is not None else (self._stream,)
        for target in targets:
            with contextlib.suppress(OSError, ValueError, AttributeError):
                target.close()

    def _close_blocked_stream(self, timeout: float) -> None:
        """Close on a daemon thread; a Windows pipe close may itself block indefinitely."""
        if self._closer is None:
            self._closer = threading.Thread(
                target=self._close_stream_sync,
                name="agent-firewall-client-stdout-close",
                daemon=True,
            )
            self._closer.start()
        self._closer.join(timeout)

    def _restore_fd_blocking(self) -> None:
        if (
            self._fd is not None
            and self._fd_was_blocking is not None
            and (self._thread is None or not self._thread.is_alive())
        ):
            with contextlib.suppress(AttributeError, OSError, ValueError):
                getattr(os, "set_blocking")(self._fd, self._fd_was_blocking)  # noqa: B009

    def close(self, timeout: float) -> None:
        self._closed = True
        self._abort.set()
        if self._thread is None:
            self._restore_fd_blocking()
            return
        if self.stalled and self._fd is None:
            self._close_blocked_stream(timeout)
        with contextlib.suppress(queue.Full):
            self._requests.put_nowait(None)
        self._thread.join(timeout)
        if self.stalled and self._fd is None and self._thread.is_alive():
            # Fallback streams have no nonblocking descriptor. Never wait indefinitely;
            # daemon threads are a last resort on platforms where close does not wake write.
            self._close_blocked_stream(timeout)
            self._thread.join(timeout)
        self._restore_fd_blocking()


class _ProxySession:
    """Stateful single-session MCP 2025-11-25 proxy coordinator."""

    def __init__(
        self,
        config: ProxyConfig,
        *,
        state: FirewallState,
        trace: TraceWriter,
        journal: JournalWriter,
        client_in: BinaryIO,
        client_out: BinaryIO,
    ) -> None:
        self._config = config
        self._policy = config.policy
        self._lock = config.lock
        self._state = state
        self._trace = trace
        self._journal = journal
        self._client_in = client_in
        self._client_out = client_out
        self._client_writer = _ClientOutputWriter(client_out)
        self._client_write_timeout = max(
            self._policy.limits.timeout_ms / 1000.0, _CLIENT_WRITE_MIN_TIMEOUT_SECONDS
        )
        # Deadline of the upstream call that is still running (None when no child call is
        # outstanding); client writes made meanwhile are capped to it.
        self._active_call_deadline: float | None = None
        # Client initialize request ID that has not been answered yet.
        self._pending_init_client_id: str | int | None = None
        # A notifications/initialized received while the upstream initialize is still pending.
        self._early_initialized: dict[str, Any] | None = None

        self._proc: asyncio.subprocess.Process | None = None
        self._child_returncode: int | None = None

        self._stop_stdin = threading.Event()
        self._stdin_credit = threading.Semaphore(_CLIENT_QUEUE_MAXSIZE)
        self._stdin_thread: threading.Thread | None = None
        self._stdin_pollable = False
        self._client_raw_queue: asyncio.Queue[bytes | None] = asyncio.Queue(
            maxsize=_CLIENT_QUEUE_MAXSIZE + 4
        )
        self._client_events: asyncio.Queue[tuple[str, Any]] = asyncio.Queue(
            maxsize=_CLIENT_QUEUE_MAXSIZE + 4
        )
        # Terminal client events are mirrored here so discovery can observe EOF even when
        # the ordered request queue is full. Normal requests are never consumed by discovery.
        self._client_abort_events: asyncio.Queue[tuple[str, Any]] = asyncio.Queue(maxsize=1)
        self._client_messages_pending = 0
        self._child_events: asyncio.Queue[tuple[str, Any]] = asyncio.Queue(
            maxsize=_CLIENT_QUEUE_MAXSIZE + 4
        )

        self._client_frame_task: asyncio.Task[None] | None = None
        self._child_frame_task: asyncio.Task[None] | None = None
        self._stderr_drain_task: asyncio.Task[None] | None = None
        self._client_waiter: asyncio.Task[tuple[str, Any]] | None = None
        self._client_abort_waiter: asyncio.Task[tuple[str, Any]] | None = None
        self._child_waiter: asyncio.Task[tuple[str, Any]] | None = None

        self._seen_client_ids: set[tuple[type, str | int]] = set()
        self._next_upstream_id = 1

        self._calls_admitted = 0
        self._calls_dispatched = 0
        self._calls_denied = 0

        self._closing = False
        self._clean_shutdown = True
        self._close_reason = "CLIENT_EOF"
        self._force_kill_child = False
        self._has_pending_work = False
        self._output_failed_or_suppressed = False
        self._audit_failed = False
        self._fault_aborted = False

    def _emit_reason(self, reason_code: str) -> None:
        _emit_reason_code(self._config.log_stderr, reason_code)

    def _mark_close(
        self,
        reason_code: str,
        *,
        clean: bool,
        force_kill: bool = False,
    ) -> None:
        if not self._closing:
            self._close_reason = reason_code
            self._clean_shutdown = clean
        elif not clean:
            self._clean_shutdown = False
        if force_kill:
            self._force_kill_child = True
        self._closing = True
        self._state = replace(self._state, closed=True)

    def _record_protocol_fault(self, reason_code: str) -> None:
        self._emit_reason(reason_code)
        try:
            rec = self._journal.append_protocol_fault(reason_code=reason_code)
            if self._config.supervisor is not None:
                self._config.supervisor.ack_protocol_fault(rec)
        except AuditError as exc:
            self._audit_failed = True
            self._mark_close(exc.reason_code, clean=False, force_kill=True)
            raise _AuditAborted(exc.reason_code) from exc

    def _note_client_output_failure(self) -> None:
        """Latch every failed client write; no later path may seal the run cleanly."""
        if not self._output_failed_or_suppressed:
            self._emit_reason("CLIENT_OUTPUT_FAILED")
        self._output_failed_or_suppressed = True
        self._mark_close("CLIENT_OUTPUT_FAILED", clean=False, force_kill=True)

    async def _write_client_bytes(self, frame: bytes) -> bool:
        """Write one complete frame without blocking the asyncio event loop.

        The dedicated writer thread performs the OS write and flush. Waiting for it is
        offloaded so a slow client cannot starve deadlines or stdin/EOF processing. Every
        negative result is latched as an output failure, including an already-closed writer.
        """
        if self._client_writer.stalled:
            self._note_client_output_failure()
            return False
        timeout = self._client_write_timeout
        if self._active_call_deadline is not None:
            # While an upstream call is still running, a write may not push the child past
            # its deadline: a client that stops reading turns into an output failure (and a
            # child kill) at about the call deadline, not up to a whole extra timeout later.
            remaining = self._active_call_deadline - time.monotonic()
            timeout = min(timeout, max(remaining, _CLIENT_WRITE_DEADLINE_FLOOR_SECONDS))
        ok = await asyncio.to_thread(self._client_writer.write, frame, timeout)
        if not ok:
            self._note_client_output_failure()
        return ok

    async def _resolve_pending_initialize(
        self,
        result: dict[str, Any] | None = None,
        *,
        rpc_code: int = ERR_INVALID_REQUEST,
    ) -> bool:
        """Answer the pending client initialize request exactly once (result or error).

        Returns True if there was nothing to answer or the reply was written.
        """
        req_id = self._pending_init_client_id
        if req_id is None:
            return True
        self._pending_init_client_id = None
        if result is not None:
            return await self._write_client_message(build_jsonrpc_result(req_id, result))
        return await self._write_client_message(build_jsonrpc_error(req_id, rpc_code))

    async def _write_client_message(self, msg: dict[str, Any]) -> bool:
        try:
            frame = encode_ndjson_frame(msg, max_frame_bytes=self._policy.limits.frame_bytes)
        except FramingError:
            self._note_client_output_failure()
            return False
        return await self._write_client_bytes(frame)

    async def _write_child_message(
        self,
        msg: dict[str, Any],
        *,
        deadline: float | None = None,
    ) -> bool:
        """Write and drain one child frame within an absolute monotonic deadline."""
        if self._proc is None or self._proc.stdin is None:
            return False
        if deadline is None:
            deadline = time.monotonic() + max(self._policy.limits.timeout_ms / 1000.0, 0.001)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        try:
            frame = encode_ndjson_frame(msg, max_frame_bytes=self._policy.limits.frame_bytes)
            self._proc.stdin.write(frame)
            await asyncio.wait_for(self._proc.stdin.drain(), timeout=remaining)
            return True
        except (asyncio.TimeoutError, FramingError, OSError, ConnectionError, RuntimeError):
            return False

    def _start_stdin_reader(self, loop: asyncio.AbstractEventLoop) -> None:
        client_in = self._client_in
        stop_event = self._stop_stdin
        credit = self._stdin_credit
        raw_queue = self._client_raw_queue

        def _enqueue(item: bytes | None) -> None:
            with contextlib.suppress(asyncio.QueueFull):
                raw_queue.put_nowait(item)

        poll_fd = _pollable_fileno(client_in)
        self._stdin_pollable = poll_fd is not None

        def _reader_worker() -> None:
            read_fn = _select_unlocked_reader(client_in)
            try:
                while not stop_event.is_set():
                    while not stop_event.is_set():
                        if credit.acquire(timeout=0.05):
                            break
                    if stop_event.is_set():
                        return
                    if poll_fd is not None and not _wait_readable(poll_fd, stop_event):
                        return
                    try:
                        chunk = read_fn(_READ_CHUNK_BYTES)
                    except (OSError, ValueError):
                        chunk = b""
                    if chunk is None:
                        # Non-blocking raw stream without data: fail closed as EOF.
                        chunk = b""
                    if stop_event.is_set():
                        return
                    try:
                        if not chunk:
                            loop.call_soon_threadsafe(_enqueue, None)
                            return
                        loop.call_soon_threadsafe(_enqueue, bytes(chunk))
                    except RuntimeError:
                        return
            except BaseException:
                if not stop_event.is_set():
                    with contextlib.suppress(RuntimeError):
                        loop.call_soon_threadsafe(_enqueue, None)

        self._stdin_thread = threading.Thread(
            target=_reader_worker,
            name="agent-firewall-client-stdin",
            daemon=True,
        )
        self._stdin_thread.start()

    async def _emit_client_event(self, ev_kind: str, payload: Any) -> None:
        """Keep ordered delivery, but mirror terminal events for discovery abort watching."""
        if ev_kind == "msg":
            self._client_messages_pending += 1
        if ev_kind in ("eof", "framing_error", "limit_error"):
            # Put the abort signal first: the ordered queue may be full of pipelined requests.
            with contextlib.suppress(asyncio.QueueFull):
                self._client_abort_events.put_nowait((ev_kind, payload))
        await self._client_events.put((ev_kind, payload))

    async def _client_frame_loop(self) -> None:
        reader = NdjsonFrameReader(max_frame_bytes=self._policy.limits.frame_bytes)
        msg_count = 0
        try:
            while True:
                chunk = await self._client_raw_queue.get()
                self._stdin_credit.release()
                if chunk is None:
                    try:
                        reader.eof()
                    except FramingError as exc:
                        await self._emit_client_event("framing_error", exc)
                        return
                    await self._emit_client_event("eof", None)
                    return
                try:
                    frames = reader.feed(chunk)
                except FramingError as exc:
                    await self._emit_client_event("framing_error", exc)
                    return
                for frame in frames:
                    msg_count += 1
                    if msg_count > MAX_MESSAGES_PER_DIRECTION:
                        await self._emit_client_event(
                            "limit_error",
                            FramingError(
                                "MESSAGE_LIMIT_EXCEEDED",
                                "Client message ceiling exceeded",
                                ERR_INVALID_REQUEST,
                            ),
                        )
                        return
                    await self._emit_client_event("msg", frame)
        except asyncio.CancelledError:
            return

    async def _child_frame_loop(self) -> None:
        assert self._proc is not None and self._proc.stdout is not None
        stdout = self._proc.stdout
        reader = NdjsonFrameReader(max_frame_bytes=self._policy.limits.frame_bytes)
        msg_count = 0
        try:
            while True:
                try:
                    chunk = await stdout.read(_READ_CHUNK_BYTES)
                except (OSError, ConnectionError):
                    chunk = b""
                if not chunk:
                    try:
                        reader.eof()
                    except FramingError as exc:
                        await self._child_events.put(("child_framing_error", exc))
                        return
                    await self._child_events.put(("child_eof", None))
                    return
                try:
                    frames = reader.feed(chunk)
                except FramingError as exc:
                    await self._child_events.put(("child_framing_error", exc))
                    return
                for frame in frames:
                    msg_count += 1
                    if msg_count > MAX_MESSAGES_PER_DIRECTION:
                        await self._child_events.put(
                            (
                                "child_framing_error",
                                FramingError(
                                    "UPSTREAM_MESSAGE_LIMIT_EXCEEDED",
                                    "Upstream message ceiling exceeded",
                                    ERR_UNSAFE_RESULT,
                                ),
                            )
                        )
                        return
                    await self._child_events.put(("child_msg", frame))
        except asyncio.CancelledError:
            return

    async def _stderr_drain_loop(self) -> None:
        assert self._proc is not None and self._proc.stderr is not None
        stderr = self._proc.stderr
        budget = self._config.stderr_budget_bytes
        total = 0
        budget_logged = False
        try:
            while True:
                try:
                    chunk = await stderr.read(_READ_CHUNK_BYTES)
                except (OSError, ConnectionError):
                    return
                if not chunk:
                    return
                total += len(chunk)
                if not budget_logged and total > budget:
                    budget_logged = True
                    self._emit_reason("STDERR_BUDGET_EXCEEDED")
        except asyncio.CancelledError:
            return

    def _ensure_client_waiter(self) -> asyncio.Task[tuple[str, Any]]:
        if self._client_waiter is None:
            self._client_waiter = asyncio.create_task(self._client_events.get())
        return self._client_waiter

    def _ensure_child_waiter(self) -> asyncio.Task[tuple[str, Any]]:
        if self._child_waiter is None:
            self._child_waiter = asyncio.create_task(self._child_events.get())
        return self._child_waiter

    def _ensure_client_abort_waiter(self) -> asyncio.Task[tuple[str, Any]]:
        if self._client_abort_waiter is None:
            self._client_abort_waiter = asyncio.create_task(self._client_abort_events.get())
        return self._client_abort_waiter

    async def _next_event(
        self,
        *,
        watch_client: bool,
        watch_child: bool,
        watch_client_abort: bool = False,
        timeout: float | None = None,
    ) -> tuple[Literal["client", "child"], tuple[str, Any]] | None:
        if timeout is not None and timeout <= 0:
            return None

        # During discovery the abort channel deliberately wins over a simultaneous child
        # response: no queued client request may be admitted after EOF.
        if watch_client_abort:
            if self._client_abort_waiter is not None and self._client_abort_waiter.done():
                ev = self._client_abort_waiter.result()
                self._client_abort_waiter = None
                return ("client", ev)
            if self._client_abort_waiter is None and not self._client_abort_events.empty():
                return ("client", self._client_abort_events.get_nowait())

        if watch_child:
            if self._child_waiter is not None and self._child_waiter.done():
                ev = self._child_waiter.result()
                self._child_waiter = None
                return ("child", ev)
            if self._child_waiter is None and not self._child_events.empty():
                return ("child", self._child_events.get_nowait())

        waiters: set[asyncio.Task[tuple[str, Any]]] = set()
        if watch_child:
            waiters.add(self._ensure_child_waiter())
        if watch_client:
            waiters.add(self._ensure_client_waiter())
        if watch_client_abort:
            waiters.add(self._ensure_client_abort_waiter())

        done, _ = await asyncio.wait(
            waiters,
            timeout=timeout,
            return_when=asyncio.FIRST_COMPLETED,
        )
        if not done:
            return None

        if (
            watch_client_abort
            and self._client_abort_waiter is not None
            and self._client_abort_waiter in done
        ):
            ev = self._client_abort_waiter.result()
            self._client_abort_waiter = None
            return ("client", ev)
        if watch_child and self._child_waiter is not None and self._child_waiter in done:
            ev = self._child_waiter.result()
            self._child_waiter = None
            return ("child", ev)
        if watch_client and self._client_waiter is not None and self._client_waiter in done:
            ev = self._client_waiter.result()
            self._client_waiter = None
            if ev[0] == "msg":
                self._client_messages_pending -= 1
            return ("client", ev)
        return None

    def _alloc_upstream_id(self) -> int:
        up_id = self._next_upstream_id
        self._next_upstream_id += 1
        return up_id

    def _register_client_id(self, req_id: str | int) -> bool:
        key: tuple[type, str | int] = (type(req_id), req_id)
        if key in self._seen_client_ids:
            return False
        self._seen_client_ids.add(key)
        return True

    def _check_idle_child_event(self, ev_kind: str, payload: Any) -> bool:
        """Process a child event while not in BUSY. Returns True if session must close."""
        if ev_kind == "child_eof":
            self._record_protocol_fault("CHILD_EOF")
            self._mark_close("CHILD_EOF", clean=False, force_kill=True)
            return True
        if ev_kind == "child_framing_error":
            exc: FramingError = payload
            self._record_protocol_fault(exc.reason_code)
            self._mark_close(exc.reason_code, clean=False, force_kill=True)
            return True
        if ev_kind == "child_msg":
            try:
                ukind = classify_jsonrpc_message(payload)
            except FramingError as exc:
                self._record_protocol_fault(exc.reason_code)
                self._mark_close(exc.reason_code, clean=False, force_kill=True)
                return True
            if ukind == "notification":
                method = payload["method"]
                if method in (
                    "notifications/tools/list_changed",
                    "notifications/resources/list_changed",
                ):
                    self._state = replace(
                        self._state,
                        discovered_tools={},
                        discovered_resources={},
                        closed=True,
                    )
                    self._record_protocol_fault("TOOLS_LIST_CHANGED")
                    self._mark_close("TOOLS_LIST_CHANGED", clean=False, force_kill=True)
                    return True
                # Drop unknown upstream notifications without reply
                return False
            if ukind == "request":
                self._record_protocol_fault("UNSOLICITED_SERVER_REQUEST")
                self._mark_close("UNSOLICITED_SERVER_REQUEST", clean=False, force_kill=True)
                return True
            # Unexpected / late response while idle
            self._record_protocol_fault("UNEXPECTED_UPSTREAM_RESPONSE")
            self._mark_close("UNEXPECTED_UPSTREAM_RESPONSE", clean=False, force_kill=True)
            return True
        return False

    async def _await_internal_upstream_response(
        self,
        expected_id: int,
        *,
        watch_client: bool,
        watch_client_abort: bool = False,
        timeout_seconds: float | None = None,
    ) -> tuple[str, Any]:
        effective_timeout = (
            timeout_seconds if timeout_seconds is not None else (self._policy.limits.timeout_ms / 1000.0)
        )
        deadline = time.monotonic() + effective_timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return ("timeout", None)
            item = await self._next_event(
                watch_client=watch_client,
                watch_client_abort=watch_client_abort,
                watch_child=True,
                timeout=remaining,
            )
            if item is None:
                return ("timeout", None)
            source, (ev_kind, payload) = item
            if source == "client":
                # Client-side aborts while initialize is pending also answer the pending
                # initialize request so the client never waits on an unanswered ID.
                if ev_kind == "eof":
                    if (
                        watch_client_abort
                        and self._pending_init_client_id is None
                        and self._client_messages_pending == 0
                    ):
                        # No request is queued behind this EOF. Let discovery finish and
                        # leave the ordered EOF for the ready loop's normal clean close.
                        continue
                    # EOF with pending input, or during initialize, is an aborted run and
                    # must never be sealed as a clean session.
                    self._mark_close("CLIENT_EOF", clean=False, force_kill=True)
                    await self._resolve_pending_initialize(rpc_code=ERR_INVALID_REQUEST)
                    return ("client_abort", None)
                if ev_kind in ("framing_error", "limit_error"):
                    exc: FramingError = payload
                    self._record_protocol_fault(exc.reason_code)
                    await self._write_client_message(build_jsonrpc_error(None, exc.rpc_code))
                    await self._resolve_pending_initialize(rpc_code=ERR_INVALID_REQUEST)
                    self._mark_close(exc.reason_code, clean=False, force_kill=True)
                    return ("client_abort", None)
                if ev_kind == "msg":
                    try:
                        ckind = classify_jsonrpc_message(payload)
                    except FramingError as exc:
                        self._record_protocol_fault(exc.reason_code)
                        await self._write_client_message(build_jsonrpc_error(None, exc.rpc_code))
                        await self._resolve_pending_initialize(rpc_code=ERR_INVALID_REQUEST)
                        self._mark_close(exc.reason_code, clean=False, force_kill=True)
                        return ("client_abort", None)
                    if ckind == "notification":
                        # Never allow notifications/cancelled to cancel initialize. A pipelined
                        # notifications/initialized is remembered (not forwarded) and honoured
                        # once the initialize response has been sent; drop other notifications.
                        if (
                            payload["method"] == "notifications/initialized"
                            and self._pending_init_client_id is not None
                            and self._early_initialized is None
                        ):
                            self._early_initialized = payload
                        continue
                    if ckind == "request":
                        req_id = payload["id"]
                        self._record_protocol_fault("REQUEST_BEFORE_READY")
                        pending_id = self._pending_init_client_id
                        if pending_id is not None and type(pending_id) is type(req_id) and pending_id == req_id:
                            # Same ID as the pending initialize: answer that ID only once.
                            self._pending_init_client_id = None
                        await self._write_client_message(build_jsonrpc_error(req_id, ERR_INVALID_REQUEST))
                        await self._resolve_pending_initialize(rpc_code=ERR_INVALID_REQUEST)
                        self._mark_close("REQUEST_BEFORE_READY", clean=False, force_kill=True)
                        return ("client_abort", None)
                    self._record_protocol_fault("UNEXPECTED_CLIENT_RESPONSE")
                    await self._resolve_pending_initialize(rpc_code=ERR_INVALID_REQUEST)
                    self._mark_close("UNEXPECTED_CLIENT_RESPONSE", clean=False, force_kill=True)
                    return ("client_abort", None)
                continue

            # Child event
            if ev_kind == "child_eof":
                return ("child_eof", None)
            if ev_kind == "child_framing_error":
                return ("child_framing_error", payload)
            if ev_kind == "child_msg":
                try:
                    ukind = classify_jsonrpc_message(payload)
                except FramingError as exc:
                    return ("child_framing_error", exc)
                if ukind == "notification":
                    method = payload["method"]
                    if method in (
                        "notifications/tools/list_changed",
                        "notifications/resources/list_changed",
                    ):
                        return ("list_changed", None)
                    continue
                if ukind == "request":
                    return ("unsolicited_request", None)
                if payload["id"] != expected_id or type(payload["id"]) is not int:
                    return ("wrong_id", None)
                return ("response", payload)

    async def _run_handshake_and_discovery(self) -> bool:
        """Execute NEW -> NEGOTIATING -> discovery -> READY. Returns True if READY."""
        # 1. Wait for first client message (must be initialize request)
        init_client_id: str | int | None = None
        while not self._closing:
            item = await self._next_event(watch_client=True, watch_child=True)
            if item is None:
                continue
            source, (ev_kind, payload) = item
            if source == "child":
                if self._check_idle_child_event(ev_kind, payload):
                    return False
                continue

            if ev_kind == "eof":
                self._mark_close("CLIENT_EOF", clean=True)
                return False
            if ev_kind in ("framing_error", "limit_error"):
                exc: FramingError = payload
                self._record_protocol_fault(exc.reason_code)
                await self._write_client_message(build_jsonrpc_error(None, exc.rpc_code))
                self._mark_close(exc.reason_code, clean=False, force_kill=True)
                return False

            try:
                ckind = classify_jsonrpc_message(payload)
            except FramingError as exc:
                self._record_protocol_fault(exc.reason_code)
                await self._write_client_message(build_jsonrpc_error(None, exc.rpc_code))
                self._mark_close(exc.reason_code, clean=False, force_kill=True)
                return False

            if ckind == "response":
                self._record_protocol_fault("UNEXPECTED_CLIENT_RESPONSE")
                self._mark_close("UNEXPECTED_CLIENT_RESPONSE", clean=False, force_kill=True)
                return False

            if ckind == "notification":
                self._record_protocol_fault("NOTIFICATION_BEFORE_INITIALIZE")
                self._mark_close("NOTIFICATION_BEFORE_INITIALIZE", clean=False, force_kill=True)
                return False

            req_id: str | int = payload["id"]
            self._register_client_id(req_id)
            if payload["method"] != "initialize":
                self._record_protocol_fault("REQUEST_BEFORE_INITIALIZE")
                await self._write_client_message(build_jsonrpc_error(req_id, ERR_INVALID_REQUEST))
                self._mark_close("REQUEST_BEFORE_INITIALIZE", clean=False, force_kill=True)
                return False

            raw_params = payload.get("params")
            if type(raw_params) is not dict or raw_params.get("protocolVersion") != MCP_PROTOCOL_VERSION:
                self._record_protocol_fault("UNSUPPORTED_PROTOCOL_VERSION")
                await self._write_client_message(build_jsonrpc_error(req_id, ERR_INVALID_PARAMS))
                self._mark_close("UNSUPPORTED_PROTOCOL_VERSION", clean=False, force_kill=True)
                return False

            init_client_id = req_id
            self._pending_init_client_id = req_id
            break

        if init_client_id is None:
            return False

        # 2. Send sanitized fixed initialize upstream
        up_init_id = self._alloc_upstream_id()
        init_req = build_jsonrpc_request(
            up_init_id,
            "initialize",
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "agent-firewall", "version": __version__},
            },
        )
        init_timeout = max(self._policy.limits.timeout_ms / 1000.0, _INIT_MIN_TIMEOUT_SECONDS)
        init_deadline = time.monotonic() + init_timeout
        if not await self._write_child_message(init_req, deadline=init_deadline):
            self._record_protocol_fault("CHILD_WRITE_FAILED")
            await self._resolve_pending_initialize(rpc_code=ERR_UNSAFE_RESULT)
            self._mark_close("CHILD_WRITE_FAILED", clean=False, force_kill=True)
            return False

        status, resp = await self._await_internal_upstream_response(
            up_init_id,
            watch_client=True,
            timeout_seconds=max(0.0, init_deadline - time.monotonic()),
        )
        if status == "client_abort":
            return False
        if status != "response":
            reason_map = {
                "timeout": ("DEADLINE_EXCEEDED", ERR_DEADLINE),
                "child_eof": ("CHILD_EOF", ERR_UNSAFE_RESULT),
                "unsolicited_request": ("UNSOLICITED_SERVER_REQUEST", ERR_UNSAFE_RESULT),
                "wrong_id": ("UNEXPECTED_UPSTREAM_RESPONSE", ERR_UNSAFE_RESULT),
                "list_changed": ("TOOLS_LIST_CHANGED", ERR_UNSAFE_RESULT),
            }
            if status == "child_framing_error" and isinstance(resp, FramingError):
                reason, rpc_code = resp.reason_code, ERR_UNSAFE_RESULT
            else:
                reason, rpc_code = reason_map.get(status, ("UPSTREAM_INIT_FAILED", ERR_UNSAFE_RESULT))
            self._record_protocol_fault(reason)
            await self._resolve_pending_initialize(rpc_code=rpc_code)
            self._mark_close(reason, clean=False, force_kill=True)
            return False

        if "error" in resp or type(resp.get("result")) is not dict:
            self._record_protocol_fault("UPSTREAM_INIT_ERROR")
            await self._resolve_pending_initialize(rpc_code=ERR_UNSAFE_RESULT)
            self._mark_close("UPSTREAM_INIT_ERROR", clean=False, force_kill=True)
            return False

        up_result = resp["result"]
        up_caps = up_result.get("capabilities")
        if (
            up_result.get("protocolVersion") != MCP_PROTOCOL_VERSION
            or type(up_caps) is not dict
            or not isinstance(up_caps.get("tools"), dict)
        ):
            self._record_protocol_fault("UPSTREAM_INIT_INCOMPATIBLE")
            await self._resolve_pending_initialize(rpc_code=ERR_UNSAFE_RESULT)
            self._mark_close("UPSTREAM_INIT_INCOMPATIBLE", clean=False, force_kill=True)
            return False

        if self._policy.resources_enabled and not isinstance(up_caps.get("resources"), dict):
            self._record_protocol_fault("UPSTREAM_MISSING_RESOURCES_CAP")
            await self._resolve_pending_initialize(rpc_code=ERR_UNSAFE_RESULT)
            self._mark_close("UPSTREAM_MISSING_RESOURCES_CAP", clean=False, force_kill=True)
            return False

        # Discard upstream instructions, serverInfo extras, and unsupported capabilities
        downstream_caps: dict[str, Any] = {"tools": {}}
        if self._policy.resources_enabled:
            downstream_caps["resources"] = {}
        sanitized_init: dict[str, Any] = {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": downstream_caps,
            "serverInfo": {"name": self._policy.server, "version": "pinned"},
        }
        if not await self._resolve_pending_initialize(sanitized_init):
            self._mark_close("CLIENT_OUTPUT_FAILED", clean=False, force_kill=True)
            return False

        # 3. Wait for client notifications/initialized (reject requests before initialized).
        # A pipelined initialized that arrived before the upstream initialize response is
        # honoured now, after the initialize response was sent, with the same validation.
        initialized_seen = False
        early_initialized = self._early_initialized
        self._early_initialized = None
        if early_initialized is not None:
            eparams = early_initialized.get("params")
            if eparams is not None and eparams != {}:
                self._record_protocol_fault("INVALID_INITIALIZED_PARAMS")
                self._mark_close("INVALID_INITIALIZED_PARAMS", clean=False, force_kill=True)
                return False
            initialized_seen = True

        while not initialized_seen and not self._closing:
            item = await self._next_event(watch_client=True, watch_child=True)
            if item is None:
                continue
            source, (ev_kind, payload) = item
            if source == "child":
                if self._check_idle_child_event(ev_kind, payload):
                    return False
                continue

            if ev_kind == "eof":
                self._mark_close("CLIENT_EOF", clean=True)
                return False
            if ev_kind in ("framing_error", "limit_error"):
                frame_exc: FramingError = payload
                self._record_protocol_fault(frame_exc.reason_code)
                await self._write_client_message(build_jsonrpc_error(None, frame_exc.rpc_code))
                self._mark_close(frame_exc.reason_code, clean=False, force_kill=True)
                return False

            try:
                ckind = classify_jsonrpc_message(payload)
            except FramingError as exc:
                self._record_protocol_fault(exc.reason_code)
                await self._write_client_message(build_jsonrpc_error(None, exc.rpc_code))
                self._mark_close(exc.reason_code, clean=False, force_kill=True)
                return False

            if ckind == "request":
                req_id = payload["id"]
                self._record_protocol_fault("REQUEST_BEFORE_INITIALIZED")
                await self._write_client_message(build_jsonrpc_error(req_id, ERR_INVALID_REQUEST))
                self._mark_close("REQUEST_BEFORE_INITIALIZED", clean=False, force_kill=True)
                return False

            if ckind == "response":
                self._record_protocol_fault("UNEXPECTED_CLIENT_RESPONSE")
                self._mark_close("UNEXPECTED_CLIENT_RESPONSE", clean=False, force_kill=True)
                return False

            if payload["method"] == "notifications/initialized":
                nparams = payload.get("params")
                if nparams is not None and nparams != {}:
                    self._record_protocol_fault("INVALID_INITIALIZED_PARAMS")
                    self._mark_close("INVALID_INITIALIZED_PARAMS", clean=False, force_kill=True)
                    return False
                initialized_seen = True
                break
            # Drop other notifications before initialized (never cancel initialize)

        if not initialized_seen or self._closing:
            return False

        # 4. Forward notifications/initialized upstream and run bounded discovery BEFORE READY
        if not await self._write_child_message(build_jsonrpc_notification("notifications/initialized")):
            self._record_protocol_fault("CHILD_WRITE_FAILED")
            self._mark_close("CHILD_WRITE_FAILED", clean=False, force_kill=True)
            return False

        all_tools = await self._discover_paginated("tools/list", "tools")
        if all_tools is None:
            return False

        all_resources: list[Any] | None = None
        if self._policy.resources_enabled:
            all_resources = await self._discover_paginated("resources/list", "resources")
            if all_resources is None:
                return False

        decision, next_state = evaluate_discovery(
            self._policy,
            self._lock,
            self._state,
            all_tools,
            all_resources,
        )
        if decision.disposition != "allow":
            self._record_protocol_fault(decision.reason_code)
            self._mark_close(decision.reason_code, clean=False, force_kill=True)
            return False

        self._state = next_state
        return True

    async def _discover_paginated(self, method: str, list_key: str) -> list[Any] | None:
        collected: list[Any] = []
        seen_cursors: set[str] = set()
        total_bytes = 0
        cursor: str | None = None

        for page in range(1, MAX_DISCOVERY_PAGES + 1):
            up_id = self._alloc_upstream_id()
            params: dict[str, Any] = {"cursor": cursor} if cursor is not None else {}
            page_deadline = time.monotonic() + (self._policy.limits.timeout_ms / 1000.0)
            if not await self._write_child_message(
                build_jsonrpc_request(up_id, method, params), deadline=page_deadline
            ):
                self._record_protocol_fault("CHILD_WRITE_FAILED")
                self._mark_close("CHILD_WRITE_FAILED", clean=False, force_kill=True)
                return None

            status, resp = await self._await_internal_upstream_response(
                up_id,
                watch_client=False,
                watch_client_abort=True,
                timeout_seconds=max(0.0, page_deadline - time.monotonic()),
            )
            if status == "client_abort":
                # EOF or a framing abort overtakes queued requests; the closed session can
                # never admit those requests in the ready loop.
                return None
            if status != "response":
                reason_map = {
                    "timeout": "DEADLINE_EXCEEDED",
                    "child_eof": "CHILD_EOF",
                    "unsolicited_request": "UNSOLICITED_SERVER_REQUEST",
                    "wrong_id": "UNEXPECTED_UPSTREAM_RESPONSE",
                    "list_changed": "TOOLS_LIST_CHANGED",
                }
                if status == "child_framing_error" and isinstance(resp, FramingError):
                    reason = resp.reason_code
                else:
                    reason = reason_map.get(status, "DISCOVERY_FAILED")
                self._record_protocol_fault(reason)
                self._mark_close(reason, clean=False, force_kill=True)
                return None

            if "error" in resp or type(resp.get("result")) is not dict:
                self._record_protocol_fault("DISCOVERY_UPSTREAM_ERROR")
                self._mark_close("DISCOVERY_UPSTREAM_ERROR", clean=False, force_kill=True)
                return None

            result = resp["result"]
            entries = result.get(list_key)
            if type(entries) is not list:
                self._record_protocol_fault("DISCOVERY_INVALID_RESPONSE")
                self._mark_close("DISCOVERY_INVALID_RESPONSE", clean=False, force_kill=True)
                return None

            page_bytes = len(
                json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            )
            total_bytes += page_bytes
            if total_bytes > MAX_DISCOVERY_BYTES:
                self._record_protocol_fault("DISCOVERY_BYTES_EXCEEDED")
                self._mark_close("DISCOVERY_BYTES_EXCEEDED", clean=False, force_kill=True)
                return None

            collected.extend(entries)
            if len(collected) > MAX_DISCOVERY_TOOLS:
                self._record_protocol_fault("DISCOVERY_TOOL_LIMIT_EXCEEDED")
                self._mark_close("DISCOVERY_TOOL_LIMIT_EXCEEDED", clean=False, force_kill=True)
                return None

            next_cursor = result.get("nextCursor")
            if next_cursor is None:
                return collected

            if type(next_cursor) is not str or not next_cursor:
                self._record_protocol_fault("INVALID_DISCOVERY_CURSOR")
                self._mark_close("INVALID_DISCOVERY_CURSOR", clean=False, force_kill=True)
                return None

            if next_cursor in seen_cursors:
                self._record_protocol_fault("DISCOVERY_CURSOR_CYCLE")
                self._mark_close("DISCOVERY_CURSOR_CYCLE", clean=False, force_kill=True)
                return None
            seen_cursors.add(next_cursor)

            if page == MAX_DISCOVERY_PAGES:
                self._record_protocol_fault("DISCOVERY_PAGE_LIMIT_EXCEEDED")
                self._mark_close("DISCOVERY_PAGE_LIMIT_EXCEEDED", clean=False, force_kill=True)
                return None

            cursor = next_cursor

        return collected

    def _audit_intent(
        self,
        *,
        sequence: int,
        tool_name: str,
        tool_class: str | None,
        disposition: Literal["allow", "deny"],
        reason_code: str,
        sets_taint: bool,
    ) -> None:
        try:
            rec = self._journal.append_intent(
                sequence=sequence,
                tool_name=tool_name,
                tool_class=tool_class,
                disposition=disposition,
                reason_code=reason_code,
            )
            self._has_pending_work = True
            if self._config.supervisor is not None:
                self._config.supervisor.ack_intent(rec, sets_taint=sets_taint)
        except AuditError as exc:
            self._audit_failed = True
            self._mark_close(exc.reason_code, clean=False, force_kill=True)
            raise _AuditAborted(exc.reason_code) from exc

        if self._config.fault_inject == "after_intent":
            raise _FaultInjected("after_intent")

    def _audit_terminal(
        self,
        *,
        sequence: int,
        tool_name: str,
        disposition: Literal["allow", "deny"],
        reason_code: str,
        dispatched: bool,
        redacted: bool,
        status: TraceStatus,
    ) -> None:
        try:
            row = TraceRow(
                run_id=self._config.run_id,
                sequence=sequence,
                event_type="tool_call",
                tool_name=tool_name,
                status=status,
                approval_state="not_required",
            )
            _, trace_sha = self._trace.append_row(row)
            rec = self._journal.append_terminal(
                sequence=sequence,
                tool_name=tool_name,
                disposition=disposition,
                reason_code=reason_code,
                dispatched=dispatched,
                redacted=redacted,
                status=status,
                trace_row_sha256=trace_sha,
            )
            if self._config.supervisor is not None:
                self._config.supervisor.ack_terminal(rec)
        except AuditError as exc:
            self._audit_failed = True
            self._mark_close(exc.reason_code, clean=False, force_kill=True)
            raise _AuditAborted(exc.reason_code) from exc

        if self._config.fault_inject == "after_trace":
            raise _FaultInjected("after_trace")

    def _audit_output(self, *, sequence: int, output_status: OutputStatus) -> None:
        try:
            rec = self._journal.append_output(sequence=sequence, output_status=output_status)
            if self._config.supervisor is not None:
                self._config.supervisor.ack_output(rec)
            self._has_pending_work = False
            if output_status != "output_written":
                self._output_failed_or_suppressed = True
        except AuditError as exc:
            self._audit_failed = True
            self._mark_close(exc.reason_code, clean=False, force_kill=True)
            raise _AuditAborted(exc.reason_code) from exc

    async def _emit_terminal_and_reply(
        self,
        *,
        req_id: str | int,
        sequence: int,
        tool_name: str,
        disposition: Literal["allow", "deny"],
        reason_code: str,
        dispatched: bool,
        redacted: bool,
        status: TraceStatus,
        response_frame: bytes | None,
        suppress_output: bool = False,
    ) -> bool:
        """Write trace + terminal, send optional local frame, record output outcome.

        Returns True if local output succeeded (or was intentionally suppressed cleanly).
        """
        self._audit_terminal(
            sequence=sequence,
            tool_name=tool_name,
            disposition=disposition,
            reason_code=reason_code,
            dispatched=dispatched,
            redacted=redacted,
            status=status,
        )

        if suppress_output or response_frame is None:
            self._audit_output(sequence=sequence, output_status="output_suppressed")
            if not suppress_output:
                self._mark_close("FRAME_TOO_LARGE", clean=False, force_kill=True)
            return False

        wrote_ok = await self._write_client_bytes(response_frame)
        if self._config.fault_inject == "after_flush_before_output":
            raise _FaultInjected("after_flush_before_output")

        out_status: OutputStatus = "output_written" if wrote_ok else "output_failed"
        self._audit_output(sequence=sequence, output_status=out_status)
        if not wrote_ok:
            self._mark_close("CLIENT_OUTPUT_FAILED", clean=False, force_kill=True)
            return False
        return True

    def _encode_error_frame(self, req_id: str | int | None, rpc_code: int) -> bytes | None:
        try:
            return encode_ndjson_frame(
                build_jsonrpc_error(req_id, rpc_code),
                max_frame_bytes=self._policy.limits.frame_bytes,
            )
        except FramingError:
            return None

    async def _execute_busy_upstream(
        self,
        *,
        req_id: str | int,
        sequence: int,
        tool_name: str,
        upstream_method: str,
        upstream_params: dict[str, Any],
        result_handler: Callable[[Any], tuple[bool, str, bool, bool, dict[str, Any] | None, int]],
    ) -> None:
        """Dispatch one admitted call upstream and enforce BUSY serialization, deadlines, and cancellation.

        ``result_handler(raw_result)`` returns
        ``(allowed, reason_code, redacted, is_error_result, downstream_result_dict, err_rpc_code)``.
        """
        try:
            await self._run_busy_upstream(
                req_id=req_id,
                sequence=sequence,
                tool_name=tool_name,
                upstream_method=upstream_method,
                upstream_params=upstream_params,
                result_handler=result_handler,
            )
        finally:
            self._active_call_deadline = None

    async def _run_busy_upstream(
        self,
        *,
        req_id: str | int,
        sequence: int,
        tool_name: str,
        upstream_method: str,
        upstream_params: dict[str, Any],
        result_handler: Callable[[Any], tuple[bool, str, bool, bool, dict[str, Any] | None, int]],
    ) -> None:
        self._calls_dispatched += 1
        up_id = self._alloc_upstream_id()
        upstream_req = build_jsonrpc_request(up_id, upstream_method, upstream_params)
        deadline = time.monotonic() + (self._policy.limits.timeout_ms / 1000.0)
        self._active_call_deadline = deadline

        if not await self._write_child_message(upstream_req, deadline=deadline):
            self._emit_reason("CHILD_EOF")
            await self._emit_terminal_and_reply(
                req_id=req_id,
                sequence=sequence,
                tool_name=tool_name,
                disposition="allow",
                reason_code="CHILD_EOF",
                dispatched=True,
                redacted=False,
                status="error",
                response_frame=self._encode_error_frame(req_id, ERR_UNSAFE_RESULT),
            )
            self._mark_close("CHILD_EOF", clean=False, force_kill=True)
            return

        cancelled_deadline: float | None = None

        while True:
            self._active_call_deadline = deadline if cancelled_deadline is None else min(deadline, cancelled_deadline)
            if self._client_writer.stalled:
                # Client output stalled (e.g. a local reply while BUSY): the result can no longer
                # be delivered, so finish the call as an output failure and kill the child now.
                await self._emit_terminal_and_reply(
                    req_id=req_id,
                    sequence=sequence,
                    tool_name=tool_name,
                    disposition="allow",
                    reason_code="CLIENT_OUTPUT_FAILED",
                    dispatched=True,
                    redacted=False,
                    status="error",
                    response_frame=self._encode_error_frame(req_id, ERR_UNSAFE_RESULT),
                )
                self._mark_close("CLIENT_OUTPUT_FAILED", clean=False, force_kill=True)
                return

            now = time.monotonic()
            effective_deadline = deadline if cancelled_deadline is None else min(deadline, cancelled_deadline)
            remaining = effective_deadline - now

            if remaining <= 0:
                if cancelled_deadline is not None:
                    # Cancellation grace window elapsed with unresolved child -> kill child, NO taint rollback
                    self._emit_reason("CANCELLED")
                    await self._emit_terminal_and_reply(
                        req_id=req_id,
                        sequence=sequence,
                        tool_name=tool_name,
                        disposition="allow",
                        reason_code="CANCELLED",
                        dispatched=True,
                        redacted=False,
                        status="error",
                        response_frame=None,
                        suppress_output=True,
                    )
                    self._mark_close("CANCELLED", clean=False, force_kill=True)
                    return

                # Normal deadline exceeded -> kill child immediately, reject late replies
                self._emit_reason("DEADLINE_EXCEEDED")
                await self._emit_terminal_and_reply(
                    req_id=req_id,
                    sequence=sequence,
                    tool_name=tool_name,
                    disposition="allow",
                    reason_code="DEADLINE_EXCEEDED",
                    dispatched=True,
                    redacted=False,
                    status="error",
                    response_frame=self._encode_error_frame(req_id, ERR_DEADLINE),
                )
                self._mark_close("DEADLINE_EXCEEDED", clean=False, force_kill=True)
                return

            item = await self._next_event(watch_client=True, watch_child=True, timeout=remaining)
            if item is None:
                continue

            source, (ev_kind, payload) = item

            if source == "client":
                if ev_kind == "eof":
                    reason = "CANCELLED" if cancelled_deadline is not None else "CLIENT_EOF_DURING_WORK"
                    self._emit_reason(reason)
                    await self._emit_terminal_and_reply(
                        req_id=req_id,
                        sequence=sequence,
                        tool_name=tool_name,
                        disposition="allow",
                        reason_code=reason,
                        dispatched=True,
                        redacted=False,
                        status="error",
                        response_frame=None,
                        suppress_output=True,
                    )
                    self._mark_close(reason, clean=False, force_kill=True)
                    return

                if ev_kind in ("framing_error", "limit_error"):
                    frame_exc: FramingError = payload
                    self._record_protocol_fault(frame_exc.reason_code)
                    await self._emit_terminal_and_reply(
                        req_id=req_id,
                        sequence=sequence,
                        tool_name=tool_name,
                        disposition="allow",
                        reason_code=frame_exc.reason_code,
                        dispatched=True,
                        redacted=False,
                        status="error",
                        response_frame=None,
                        suppress_output=True,
                    )
                    await self._write_client_message(build_jsonrpc_error(None, frame_exc.rpc_code))
                    self._mark_close(frame_exc.reason_code, clean=False, force_kill=True)
                    return

                if ev_kind == "msg":
                    try:
                        ckind = classify_jsonrpc_message(payload)
                    except FramingError as exc:
                        self._record_protocol_fault(exc.reason_code)
                        await self._emit_terminal_and_reply(
                            req_id=req_id,
                            sequence=sequence,
                            tool_name=tool_name,
                            disposition="allow",
                            reason_code=exc.reason_code,
                            dispatched=True,
                            redacted=False,
                            status="error",
                            response_frame=None,
                            suppress_output=True,
                        )
                        await self._write_client_message(build_jsonrpc_error(None, exc.rpc_code))
                        self._mark_close(exc.reason_code, clean=False, force_kill=True)
                        return

                    if ckind == "response":
                        self._record_protocol_fault("UNEXPECTED_CLIENT_RESPONSE")
                        await self._emit_terminal_and_reply(
                            req_id=req_id,
                            sequence=sequence,
                            tool_name=tool_name,
                            disposition="allow",
                            reason_code="UNEXPECTED_CLIENT_RESPONSE",
                            dispatched=True,
                            redacted=False,
                            status="error",
                            response_frame=None,
                            suppress_output=True,
                        )
                        self._mark_close("UNEXPECTED_CLIENT_RESPONSE", clean=False, force_kill=True)
                        return

                    if ckind == "request":
                        c_req_id: str | int = payload["id"]
                        if not self._register_client_id(c_req_id):
                            self._record_protocol_fault("DUPLICATE_CLIENT_REQUEST_ID")
                            await self._emit_terminal_and_reply(
                                req_id=req_id,
                                sequence=sequence,
                                tool_name=tool_name,
                                disposition="allow",
                                reason_code="DUPLICATE_CLIENT_REQUEST_ID",
                                dispatched=True,
                                redacted=False,
                                status="error",
                                response_frame=None,
                                suppress_output=True,
                            )
                            await self._write_client_message(
                                build_jsonrpc_error(c_req_id, ERR_INVALID_REQUEST)
                            )
                            self._mark_close("DUPLICATE_CLIENT_REQUEST_ID", clean=False, force_kill=True)
                            return

                        if payload["method"] == "ping":
                            pparams = payload.get("params")
                            if pparams is not None and pparams != {}:
                                await self._write_client_message(
                                    build_jsonrpc_error(c_req_id, ERR_INVALID_PARAMS)
                                )
                            else:
                                await self._write_client_message(build_jsonrpc_result(c_req_id, {}))
                            continue

                        # Extra application request while BUSY -> immediate -32005 without queuing
                        self._record_protocol_fault("BUSY")
                        await self._write_client_message(build_jsonrpc_error(c_req_id, ERR_BUSY))
                        continue

                    # Notification while BUSY
                    if payload["method"] == "notifications/cancelled":
                        cparams = payload.get("params")
                        if (
                            type(cparams) is dict
                            and type(cparams.get("requestId")) is type(req_id)
                            and cparams.get("requestId") == req_id
                            and cancelled_deadline is None
                        ):
                            cancel_write_deadline = min(
                                deadline,
                                time.monotonic() + _CANCEL_GRACE_SECONDS,
                            )
                            if not await self._write_child_message(
                                build_jsonrpc_notification(
                                    "notifications/cancelled",
                                    {"requestId": up_id},
                                ),
                                deadline=cancel_write_deadline,
                            ):
                                await self._emit_terminal_and_reply(
                                    req_id=req_id,
                                    sequence=sequence,
                                    tool_name=tool_name,
                                    disposition="allow",
                                    reason_code="CHILD_EOF",
                                    dispatched=True,
                                    redacted=False,
                                    status="error",
                                    response_frame=None,
                                    suppress_output=True,
                                )
                                self._mark_close("CHILD_EOF", clean=False, force_kill=True)
                                return
                            cancelled_deadline = time.monotonic() + _CANCEL_GRACE_SECONDS
                    continue

            # Child event while BUSY: the child answered (or is gone), so the final reply
            # is no longer racing the call deadline and gets the normal write window.
            self._active_call_deadline = None
            if ev_kind == "child_eof":
                reason = "CANCELLED" if cancelled_deadline is not None else "CHILD_EOF"
                self._emit_reason(reason)
                await self._emit_terminal_and_reply(
                    req_id=req_id,
                    sequence=sequence,
                    tool_name=tool_name,
                    disposition="allow",
                    reason_code=reason,
                    dispatched=True,
                    redacted=False,
                    status="error",
                    response_frame=None if cancelled_deadline is not None else self._encode_error_frame(req_id, ERR_UNSAFE_RESULT),
                    suppress_output=cancelled_deadline is not None,
                )
                self._mark_close(reason, clean=False, force_kill=True)
                return

            if ev_kind == "child_framing_error":
                child_exc: FramingError = payload
                self._emit_reason(child_exc.reason_code)
                await self._emit_terminal_and_reply(
                    req_id=req_id,
                    sequence=sequence,
                    tool_name=tool_name,
                    disposition="allow",
                    reason_code=child_exc.reason_code,
                    dispatched=True,
                    redacted=False,
                    status="error",
                    response_frame=None if cancelled_deadline is not None else self._encode_error_frame(req_id, ERR_UNSAFE_RESULT),
                    suppress_output=cancelled_deadline is not None,
                )
                self._record_protocol_fault(child_exc.reason_code)
                self._mark_close(child_exc.reason_code, clean=False, force_kill=True)
                return

            if ev_kind == "child_msg":
                try:
                    ukind = classify_jsonrpc_message(payload)
                except FramingError as exc:
                    self._emit_reason(exc.reason_code)
                    await self._emit_terminal_and_reply(
                        req_id=req_id,
                        sequence=sequence,
                        tool_name=tool_name,
                        disposition="allow",
                        reason_code=exc.reason_code,
                        dispatched=True,
                        redacted=False,
                        status="error",
                        response_frame=self._encode_error_frame(req_id, ERR_UNSAFE_RESULT),
                    )
                    self._record_protocol_fault(exc.reason_code)
                    self._mark_close(exc.reason_code, clean=False, force_kill=True)
                    return

                if ukind == "notification":
                    method = payload["method"]
                    if method in (
                        "notifications/tools/list_changed",
                        "notifications/resources/list_changed",
                    ):
                        self._state = replace(
                            self._state,
                            discovered_tools={},
                            discovered_resources={},
                            closed=True,
                        )
                        self._emit_reason("TOOLS_LIST_CHANGED")
                        await self._emit_terminal_and_reply(
                            req_id=req_id,
                            sequence=sequence,
                            tool_name=tool_name,
                            disposition="allow",
                            reason_code="TOOLS_LIST_CHANGED",
                            dispatched=True,
                            redacted=False,
                            status="error",
                            response_frame=None,
                            suppress_output=True,
                        )
                        self._mark_close("TOOLS_LIST_CHANGED", clean=False, force_kill=True)
                        return
                    # Drop unknown upstream notifications
                    continue

                if ukind == "request":
                    self._emit_reason("UNSOLICITED_SERVER_REQUEST")
                    await self._emit_terminal_and_reply(
                        req_id=req_id,
                        sequence=sequence,
                        tool_name=tool_name,
                        disposition="allow",
                        reason_code="UNSOLICITED_SERVER_REQUEST",
                        dispatched=True,
                        redacted=False,
                        status="error",
                        response_frame=None,
                        suppress_output=True,
                    )
                    self._record_protocol_fault("UNSOLICITED_SERVER_REQUEST")
                    self._mark_close("UNSOLICITED_SERVER_REQUEST", clean=False, force_kill=True)
                    return

                # Upstream response
                if payload["id"] != up_id or type(payload["id"]) is not int:
                    self._emit_reason("UNEXPECTED_UPSTREAM_RESPONSE")
                    await self._emit_terminal_and_reply(
                        req_id=req_id,
                        sequence=sequence,
                        tool_name=tool_name,
                        disposition="allow",
                        reason_code="UNEXPECTED_UPSTREAM_RESPONSE",
                        dispatched=True,
                        redacted=False,
                        status="error",
                        response_frame=self._encode_error_frame(req_id, ERR_UNSAFE_RESULT),
                    )
                    self._record_protocol_fault("UNEXPECTED_UPSTREAM_RESPONSE")
                    self._mark_close("UNEXPECTED_UPSTREAM_RESPONSE", clean=False, force_kill=True)
                    return

                # Matching upstream reply arrived!
                if cancelled_deadline is not None:
                    # Request was cancelled; discard upstream reply and never roll back taint
                    self._emit_reason("CANCELLED")
                    await self._emit_terminal_and_reply(
                        req_id=req_id,
                        sequence=sequence,
                        tool_name=tool_name,
                        disposition="allow",
                        reason_code="CANCELLED",
                        dispatched=True,
                        redacted=False,
                        status="error",
                        response_frame=None,
                        suppress_output=True,
                    )
                    return

                if "error" in payload:
                    self._emit_reason("UPSTREAM_ERROR")
                    await self._emit_terminal_and_reply(
                        req_id=req_id,
                        sequence=sequence,
                        tool_name=tool_name,
                        disposition="allow",
                        reason_code="UPSTREAM_ERROR",
                        dispatched=True,
                        redacted=False,
                        status="error",
                        response_frame=self._encode_error_frame(req_id, ERR_UNSAFE_RESULT),
                    )
                    return

                allowed, reason_code, redacted, is_err, downstream_res, err_rpc_code = result_handler(
                    payload["result"]
                )
                if not allowed or downstream_res is None:
                    self._emit_reason(reason_code)
                    await self._emit_terminal_and_reply(
                        req_id=req_id,
                        sequence=sequence,
                        tool_name=tool_name,
                        disposition="allow",
                        reason_code=reason_code,
                        dispatched=True,
                        redacted=redacted,
                        status="error",
                        response_frame=self._encode_error_frame(req_id, err_rpc_code),
                    )
                    return

                try:
                    encoded_frame = encode_ndjson_frame(
                        build_jsonrpc_result(req_id, downstream_res),
                        max_frame_bytes=self._policy.limits.frame_bytes,
                    )
                except FramingError:
                    self._emit_reason("FRAME_TOO_LARGE")
                    await self._emit_terminal_and_reply(
                        req_id=req_id,
                        sequence=sequence,
                        tool_name=tool_name,
                        disposition="allow",
                        reason_code="FRAME_TOO_LARGE",
                        dispatched=True,
                        redacted=redacted,
                        status="error",
                        response_frame=self._encode_error_frame(req_id, ERR_UNSAFE_RESULT),
                    )
                    return

                trace_status: TraceStatus = "error" if is_err else "ok"
                await self._emit_terminal_and_reply(
                    req_id=req_id,
                    sequence=sequence,
                    tool_name=tool_name,
                    disposition="allow",
                    reason_code=reason_code,
                    dispatched=True,
                    redacted=redacted,
                    status=trace_status,
                    response_frame=encoded_frame,
                )
                return

    async def _handle_tool_call(self, req_id: str | int, params: Any) -> None:
        decision, next_state = evaluate_tool_call(
            self._policy,
            self._lock,
            self._state,
            params,
            self._config.clock(),
        )
        if next_state.sequence == self._state.sequence:
            # Rejected before sequence assignment (malformed params, _meta, etc.). The engine
            # still charges session/rate budgets for the attempt, so adopt its state; no
            # journal intent/terminal or trace row is written for a merely malformed attempt.
            self._state = next_state
            self._record_protocol_fault(decision.reason_code)
            rpc_code = decision.rpc_code if decision.rpc_code is not None else ERR_INVALID_PARAMS
            if not await self._write_client_message(build_jsonrpc_error(req_id, rpc_code)):
                self._mark_close("CLIENT_OUTPUT_FAILED", clean=False, force_kill=True)
            elif decision.should_close:
                self._mark_close(decision.reason_code, clean=True)
            return

        self._state = next_state
        self._calls_admitted += 1
        seq = next_state.sequence
        tool_name = decision.tool_name or RESERVED_UNKNOWN_TOOL

        self._audit_intent(
            sequence=seq,
            tool_name=tool_name,
            tool_class=decision.tool_class,
            disposition=decision.disposition,
            reason_code=decision.reason_code,
            sets_taint=decision.sets_taint,
        )

        if decision.disposition != "allow":
            self._calls_denied += 1
            self._emit_reason(decision.reason_code)
            rpc_code = decision.rpc_code if decision.rpc_code is not None else ERR_POLICY_DENIED
            wrote_ok = await self._emit_terminal_and_reply(
                req_id=req_id,
                sequence=seq,
                tool_name=tool_name,
                disposition="deny",
                reason_code=decision.reason_code,
                dispatched=False,
                redacted=False,
                status="error",
                response_frame=self._encode_error_frame(req_id, rpc_code),
            )
            if wrote_ok and decision.should_close:
                self._mark_close(decision.reason_code, clean=True)
            return

        def _evaluate_upstream_tool_res(
            raw_result: Any,
        ) -> tuple[bool, str, bool, bool, dict[str, Any] | None, int]:
            res_dec = evaluate_tool_result(self._policy, raw_result)
            if res_dec.disposition != "allow":
                return (
                    False,
                    res_dec.reason_code,
                    res_dec.redacted,
                    False,
                    None,
                    res_dec.rpc_code if res_dec.rpc_code is not None else ERR_UNSAFE_RESULT,
                )
            downstream: dict[str, Any] = {
                "content": [{"type": "text", "text": res_dec.sanitized_text or ""}],
            }
            if res_dec.is_error_result:
                downstream["isError"] = True
            return (
                True,
                res_dec.reason_code,
                res_dec.redacted,
                res_dec.is_error_result,
                downstream,
                ERR_UNSAFE_RESULT,
            )

        await self._execute_busy_upstream(
            req_id=req_id,
            sequence=seq,
            tool_name=tool_name,
            upstream_method="tools/call",
            upstream_params={
                "name": tool_name,
                "arguments": dict(decision.sanitized_arguments or {}),
            },
            result_handler=_evaluate_upstream_tool_res,
        )

    async def _handle_resource_read(self, req_id: str | int, params: Any) -> None:
        decision, next_state = evaluate_resource_read(
            self._policy,
            self._lock,
            self._state,
            params,
            self._config.clock(),
        )
        if next_state.sequence == self._state.sequence:
            # Malformed attempt: adopt the budget-charged state (see _handle_tool_call).
            self._state = next_state
            self._record_protocol_fault(decision.reason_code)
            rpc_code = decision.rpc_code if decision.rpc_code is not None else ERR_INVALID_PARAMS
            if not await self._write_client_message(build_jsonrpc_error(req_id, rpc_code)):
                self._mark_close("CLIENT_OUTPUT_FAILED", clean=False, force_kill=True)
            elif decision.should_close:
                self._mark_close(decision.reason_code, clean=True)
            return

        self._state = next_state
        self._calls_admitted += 1
        seq = next_state.sequence
        tool_name = _RESOURCE_TRACE_TOOL_NAME

        self._audit_intent(
            sequence=seq,
            tool_name=tool_name,
            tool_class=decision.tool_class,
            disposition=decision.disposition,
            reason_code=decision.reason_code,
            sets_taint=decision.sets_taint,
        )

        if decision.disposition != "allow":
            self._calls_denied += 1
            self._emit_reason(decision.reason_code)
            rpc_code = decision.rpc_code if decision.rpc_code is not None else ERR_POLICY_DENIED
            wrote_ok = await self._emit_terminal_and_reply(
                req_id=req_id,
                sequence=seq,
                tool_name=tool_name,
                disposition="deny",
                reason_code=decision.reason_code,
                dispatched=False,
                redacted=False,
                status="error",
                response_frame=self._encode_error_frame(req_id, rpc_code),
            )
            if wrote_ok and decision.should_close:
                self._mark_close(decision.reason_code, clean=True)
            return

        target_uri = (decision.sanitized_arguments or {})["uri"]
        res_meta = self._state.discovered_resources.get(target_uri, {})

        def _evaluate_upstream_resource_res(
            raw_result: Any,
        ) -> tuple[bool, str, bool, bool, dict[str, Any] | None, int]:
            res_dec = evaluate_resource_result(self._policy, target_uri, raw_result)
            if res_dec.disposition != "allow":
                return (
                    False,
                    res_dec.reason_code,
                    res_dec.redacted,
                    False,
                    None,
                    res_dec.rpc_code if res_dec.rpc_code is not None else ERR_UNSAFE_RESULT,
                )
            item: dict[str, Any] = {
                "uri": target_uri,
                "text": res_dec.sanitized_text or "",
            }
            if isinstance(res_meta.get("mimeType"), str):
                item["mimeType"] = res_meta["mimeType"]
            return (
                True,
                res_dec.reason_code,
                res_dec.redacted,
                False,
                {"contents": [item]},
                ERR_UNSAFE_RESULT,
            )

        await self._execute_busy_upstream(
            req_id=req_id,
            sequence=seq,
            tool_name=tool_name,
            upstream_method="resources/read",
            upstream_params={"uri": target_uri},
            result_handler=_evaluate_upstream_resource_res,
        )

    async def _run_ready_loop(self) -> None:
        while not self._closing:
            item = await self._next_event(watch_client=True, watch_child=True)
            if item is None:
                continue
            source, (ev_kind, payload) = item
            if source == "child":
                if self._check_idle_child_event(ev_kind, payload):
                    break
                continue

            if ev_kind == "eof":
                self._mark_close("CLIENT_EOF", clean=True)
                break
            if ev_kind in ("framing_error", "limit_error"):
                exc: FramingError = payload
                self._record_protocol_fault(exc.reason_code)
                await self._write_client_message(build_jsonrpc_error(None, exc.rpc_code))
                self._mark_close(exc.reason_code, clean=False, force_kill=True)
                break

            try:
                ckind = classify_jsonrpc_message(payload)
            except FramingError as exc:
                self._record_protocol_fault(exc.reason_code)
                await self._write_client_message(build_jsonrpc_error(None, exc.rpc_code))
                self._mark_close(exc.reason_code, clean=False, force_kill=True)
                break

            if ckind == "response":
                self._record_protocol_fault("UNEXPECTED_CLIENT_RESPONSE")
                self._mark_close("UNEXPECTED_CLIENT_RESPONSE", clean=False, force_kill=True)
                break

            if ckind == "notification":
                # Drop unknown or idle notifications without reply
                continue

            req_id: str | int = payload["id"]
            if not self._register_client_id(req_id):
                self._record_protocol_fault("DUPLICATE_CLIENT_REQUEST_ID")
                await self._write_client_message(build_jsonrpc_error(req_id, ERR_INVALID_REQUEST))
                self._mark_close("DUPLICATE_CLIENT_REQUEST_ID", clean=False, force_kill=True)
                break

            method = payload["method"]
            if method == "ping":
                pparams = payload.get("params")
                if pparams is not None and pparams != {}:
                    if not await self._write_client_message(build_jsonrpc_error(req_id, ERR_INVALID_PARAMS)):
                        self._mark_close("CLIENT_OUTPUT_FAILED", clean=False, force_kill=True)
                        break
                elif not await self._write_client_message(build_jsonrpc_result(req_id, {})):
                    self._mark_close("CLIENT_OUTPUT_FAILED", clean=False, force_kill=True)
                    break
                continue

            if method == "initialize":
                self._record_protocol_fault("DUPLICATE_INITIALIZE")
                await self._write_client_message(build_jsonrpc_error(req_id, ERR_INVALID_REQUEST))
                self._mark_close("DUPLICATE_INITIALIZE", clean=False, force_kill=True)
                break

            if method == "tools/list":
                lparams = payload.get("params")
                if lparams is not None and lparams != {}:
                    self._record_protocol_fault("UNSUPPORTED_CLIENT_CURSOR")
                    if not await self._write_client_message(build_jsonrpc_error(req_id, ERR_INVALID_PARAMS)):
                        self._mark_close("CLIENT_OUTPUT_FAILED", clean=False, force_kill=True)
                        break
                    continue
                if not await self._write_client_message(
                    build_jsonrpc_result(req_id, {"tools": list(self._state.discovered_tools.values())})
                ):
                    self._mark_close("CLIENT_OUTPUT_FAILED", clean=False, force_kill=True)
                    break
                continue

            if method == "resources/list":
                if not self._policy.resources_enabled:
                    self._record_protocol_fault("METHOD_DISABLED")
                    if not await self._write_client_message(build_jsonrpc_error(req_id, ERR_METHOD_NOT_FOUND)):
                        self._mark_close("CLIENT_OUTPUT_FAILED", clean=False, force_kill=True)
                        break
                    continue
                rparams = payload.get("params")
                if rparams is not None and rparams != {}:
                    self._record_protocol_fault("UNSUPPORTED_CLIENT_CURSOR")
                    if not await self._write_client_message(build_jsonrpc_error(req_id, ERR_INVALID_PARAMS)):
                        self._mark_close("CLIENT_OUTPUT_FAILED", clean=False, force_kill=True)
                        break
                    continue
                if not await self._write_client_message(
                    build_jsonrpc_result(
                        req_id, {"resources": list(self._state.discovered_resources.values())}
                    )
                ):
                    self._mark_close("CLIENT_OUTPUT_FAILED", clean=False, force_kill=True)
                    break
                continue

            if method == "tools/call":
                await self._handle_tool_call(req_id, payload.get("params"))
                continue

            if method == "resources/read":
                if not self._policy.resources_enabled:
                    self._record_protocol_fault("METHOD_DISABLED")
                    if not await self._write_client_message(build_jsonrpc_error(req_id, ERR_METHOD_NOT_FOUND)):
                        self._mark_close("CLIENT_OUTPUT_FAILED", clean=False, force_kill=True)
                        break
                    continue
                await self._handle_resource_read(req_id, payload.get("params"))
                continue

            self._record_protocol_fault("METHOD_DISABLED")
            if not await self._write_client_message(build_jsonrpc_error(req_id, ERR_METHOD_NOT_FOUND)):
                self._mark_close("CLIENT_OUTPUT_FAILED", clean=False, force_kill=True)
                break

    async def _shutdown_child_and_tasks(self) -> None:
        self._stop_stdin.set()
        self._stdin_credit.release()

        for waiter in (self._client_waiter, self._client_abort_waiter, self._child_waiter):
            if waiter is not None and not waiter.done():
                waiter.cancel()
        for waiter in (self._client_waiter, self._client_abort_waiter, self._child_waiter):
            if waiter is not None:
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await waiter
        self._client_waiter = None
        self._client_abort_waiter = None
        self._child_waiter = None

        if self._client_frame_task is not None and not self._client_frame_task.done():
            self._client_frame_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._client_frame_task

        if self._proc is not None:
            if self._proc.stdin is not None:
                with contextlib.suppress(OSError, RuntimeError):
                    self._proc.stdin.close()
                with contextlib.suppress(OSError, RuntimeError, asyncio.TimeoutError):
                    await asyncio.wait_for(self._proc.stdin.wait_closed(), timeout=0.5)

            if self._proc.returncode is None:
                if not self._force_kill_child:
                    with contextlib.suppress(asyncio.TimeoutError):
                        await asyncio.wait_for(self._proc.wait(), timeout=_SHUTDOWN_WAIT_SECONDS)
                if self._proc.returncode is None:
                    with contextlib.suppress(ProcessLookupError, OSError):
                        self._proc.terminate()
                    with contextlib.suppress(asyncio.TimeoutError):
                        await asyncio.wait_for(self._proc.wait(), timeout=_SHUTDOWN_WAIT_SECONDS)
                if self._proc.returncode is None:
                    with contextlib.suppress(ProcessLookupError, OSError):
                        self._proc.kill()
                    with contextlib.suppress(asyncio.TimeoutError):
                        await asyncio.wait_for(self._proc.wait(), timeout=_SHUTDOWN_WAIT_SECONDS)

            self._child_returncode = self._proc.returncode

        for task in (self._child_frame_task, self._stderr_drain_task):
            if task is not None:
                if not task.done():
                    with contextlib.suppress(asyncio.TimeoutError):
                        await asyncio.wait_for(asyncio.shield(task), timeout=0.5)
                if not task.done():
                    task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await task

        # Stop the client writer thread; a stalled writer is abandoned (daemon, holds no locks).
        self._client_writer.close(_CLIENT_WRITER_JOIN_SECONDS)
        # Where the reader polls (POSIX), it sees the stop flag within one poll interval and
        # exits; join it so it does not outlive the session. A reader blocked in read() on
        # Windows cannot be woken without closing the caller's stream and stays a daemon.
        if self._stdin_thread is not None and self._stdin_pollable:
            self._stdin_thread.join(_STDIN_READER_JOIN_SECONDS)

        # Yield once so Windows Proactor pipe transport callbacks finalize cleanly before loop close
        await asyncio.sleep(0)

    def _finalize_journal_and_supervisor(self) -> None:
        if self._config.fault_inject == "before_close":
            self._clean_shutdown = False
            self._close_reason = "FAULT_INJECT_BEFORE_CLOSE"
            return

        # The verifier rejects any run with pending work, a non-written output outcome
        # (output_failed or output_suppressed) or an audit fault, so such a run is never
        # sealed. The session result must then not claim a clean close either:
        # closed_cleanly=True always implies the run can be (or was) sealed with a close record.
        seal_blocked = (
            self._fault_aborted
            or self._has_pending_work
            or self._output_failed_or_suppressed
            or self._audit_failed
        )
        if seal_blocked:
            if self._clean_shutdown:
                self._clean_shutdown = False
                self._emit_reason("CLOSE_REFUSED")
            return
        if not self._config.close_run_on_exit or not self._clean_shutdown:
            return

        try:
            if self._config.supervisor is not None:
                ckpt = self._config.supervisor.get_checkpoint()
                if ckpt.closed or ckpt.outstanding_phase != "idle" or ckpt.output_failed_count != 0:
                    self._clean_shutdown = False
                    return
            close_rec = self._journal.append_close()
            if self._config.supervisor is not None:
                self._config.supervisor.ack_close(close_rec)
        except AuditError as exc:
            self._audit_failed = True
            self._clean_shutdown = False
            self._close_reason = exc.reason_code
            self._emit_reason(exc.reason_code)

    async def run(self) -> ProxyResult:
        loop = asyncio.get_running_loop()
        launch = self._config.launch
        try:
            self._proc = await asyncio.create_subprocess_exec(
                launch.executable,
                *launch.argv,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=launch.cwd,
                env=dict(launch.env),
            )
            self._start_stdin_reader(loop)
            self._client_frame_task = asyncio.create_task(self._client_frame_loop())
            self._child_frame_task = asyncio.create_task(self._child_frame_loop())
            self._stderr_drain_task = asyncio.create_task(self._stderr_drain_loop())

            ready = await self._run_handshake_and_discovery()
            if not ready:
                # Safety net: every handshake abort answers a still-pending initialize ID.
                await self._resolve_pending_initialize(rpc_code=ERR_INVALID_REQUEST)
            if ready and not self._closing:
                await self._run_ready_loop()
        except _FaultInjected as fault:
            self._fault_aborted = True
            self._mark_close(f"FAULT_INJECT_{fault.fault_name.upper()}", clean=False, force_kill=True)
        except _AuditAborted as exc:
            self._audit_failed = True
            self._mark_close(exc.reason_code, clean=False, force_kill=True)
            await self._resolve_pending_initialize(rpc_code=ERR_AUDIT_FAULT)
            await self._write_client_message(build_jsonrpc_error(None, ERR_AUDIT_FAULT))
        except BaseException:
            # Any other failure (spawn OSError, cancellation, internal bug) is never a clean
            # close: no close record and no supervisor close acknowledgement.
            self._mark_close("INTERNAL_ERROR", clean=False, force_kill=True)
            raise
        finally:
            await self._shutdown_child_and_tasks()
            self._finalize_journal_and_supervisor()
            with contextlib.suppress(AuditError):
                self._trace.close()
            with contextlib.suppress(AuditError):
                self._journal.close()

        return ProxyResult(
            run_id=self._config.run_id,
            closed_cleanly=self._clean_shutdown,
            close_reason=self._close_reason,
            calls_admitted=self._calls_admitted,
            calls_dispatched=self._calls_dispatched,
            calls_denied=self._calls_denied,
            tainted=self._state.tainted,
            child_returncode=self._child_returncode,
        )


def _check_audit_files_match_checkpoint(
    config: ProxyConfig,
    *,
    head: str,
    record_count: int,
    last_trace_sha256: str | None,
) -> tuple[int, int]:
    """Refuse to start unless the journal and trace are exactly what the checkpoint acknowledged.

    A fresh run (no supervisor, or a checkpoint with zero records) needs an absent or empty
    journal and trace. A resumed run needs a journal whose replayed head and record count
    equal the checkpoint's, and a trace whose last row digest equals the checkpoint's
    ``last_trace_sha256``. Nothing is created, written or spawned before this check; the
    journal is never truncated. Returns the verified (journal, trace) byte sizes that the
    writers must still find when they open.
    """
    if not config.journal_path.exists():
        if record_count != 0:
            raise AuditError(
                "JOURNAL_CHECKPOINT_MISMATCH",
                describe_journal_mismatch(
                    journal_records=0,
                    journal_head=GENESIS_HEAD,
                    expected_records=record_count,
                    expected_head=head,
                )
                + " (the journal file does not exist)",
            )
        journal_size = 0
    else:
        tail = replay_journal_tail(
            config.journal_path,
            run_id=config.run_id,
            policy_sha256=config.policy.policy_sha256,
            lock_sha256=config.lock.lock_sha256,
        )
        if tail.record_count != record_count or tail.head != head:
            raise AuditError(
                "JOURNAL_CHECKPOINT_MISMATCH",
                describe_journal_mismatch(
                    journal_records=tail.record_count,
                    journal_head=tail.head,
                    expected_records=record_count,
                    expected_head=head,
                ),
            )
        journal_size = tail.byte_size

    trace_tail = read_trace_tail(config.trace_path)
    if trace_tail.last_row_sha256 != last_trace_sha256:
        found = "no rows" if trace_tail.last_row_sha256 is None else f"last row {trace_tail.last_row_sha256[:16]}"
        want = "no rows" if last_trace_sha256 is None else f"last row {last_trace_sha256[:16]}"
        raise AuditError(
            "TRACE_CHECKPOINT_MISMATCH",
            f"Trace does not match the supervisor checkpoint: trace has {found}, the checkpoint "
            f"expects {want}. Nothing was written and the trace was not modified. This run cannot "
            "be resumed or sealed: keep its files as evidence and start a new run id with new "
            "supervisor state, journal and trace paths",
        )
    return journal_size, trace_tail.byte_size


async def run_proxy_async(config: ProxyConfig) -> ProxyResult:
    """Validate startup bindings, spawn child MCP server, and run the firewall proxy loop."""
    _validate_config(config)

    initial_head = GENESIS_HEAD
    initial_count = 0
    initial_seq = 0
    initial_tainted = False
    supervisor_available = False

    if config.supervisor is not None:
        ckpt = config.supervisor.get_checkpoint()
        if ckpt.run_id != config.run_id:
            raise AuditError("SUPERVISOR_RUN_ID_MISMATCH", "Supervisor run_id does not match ProxyConfig")
        if ckpt.policy_sha256 != config.policy.policy_sha256:
            raise AuditError("SUPERVISOR_POLICY_MISMATCH", "Supervisor policy_sha256 does not match policy")
        if ckpt.lock_sha256 != config.lock.lock_sha256:
            raise AuditError("SUPERVISOR_LOCK_MISMATCH", "Supervisor lock_sha256 does not match lock")
        if ckpt.closed:
            raise AuditError("SUPERVISOR_ALREADY_CLOSED", "Supervisor run is already closed")
        if ckpt.outstanding_phase != "idle":
            raise AuditError(
                "SUPERVISOR_UNCERTAIN_STATE",
                "Supervisor checkpoint has non-idle outstanding phase",
            )
        initial_head = ckpt.head
        initial_count = ckpt.record_count
        initial_seq = ckpt.sequence
        initial_tainted = ckpt.tainted
        initial_last_trace = ckpt.last_trace_sha256
        supervisor_available = True
    else:
        initial_last_trace = None

    journal_size, trace_size = _check_audit_files_match_checkpoint(
        config,
        head=initial_head,
        record_count=initial_count,
        last_trace_sha256=initial_last_trace,
    )

    trace = TraceWriter(config.trace_path, expected_size=trace_size)
    try:
        journal = JournalWriter(
            config.journal_path,
            run_id=config.run_id,
            policy_sha256=config.policy.policy_sha256,
            lock_sha256=config.lock.lock_sha256,
            initial_head=initial_head,
            initial_record_count=initial_count,
            expected_size=journal_size,
        )
    except Exception:
        with contextlib.suppress(AuditError):
            trace.close()
        raise

    state = FirewallState(
        run_id=config.run_id,
        sequence=initial_seq,
        tainted=initial_tainted,
        supervisor_available=supervisor_available,
    )
    client_in: BinaryIO = config.client_in if config.client_in is not None else sys.stdin.buffer
    client_out: BinaryIO = config.client_out if config.client_out is not None else sys.stdout.buffer

    session = _ProxySession(
        config,
        state=state,
        trace=trace,
        journal=journal,
        client_in=client_in,
        client_out=client_out,
    )
    return await session.run()


def run_proxy(config: ProxyConfig) -> ProxyResult:
    """Synchronous entry point running the asyncio firewall proxy session.

    On Windows the default event loop is the Proactor loop (since Python 3.8), which supports
    subprocess pipes; no event loop policy is installed here.
    """
    return asyncio.run(run_proxy_async(config))


def _frame_expects_response(raw_frame: bytes) -> bool:
    """Return False only for well-formed JSON-RPC notifications (no 'id'); True otherwise."""
    try:
        parsed = json.loads(raw_frame.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return True
    return not (isinstance(parsed, dict) and "method" in parsed and "id" not in parsed)


def run_scripted_session(
    config: ProxyConfig,
    client_messages: list[bytes],
) -> tuple[ProxyResult, list[dict[str, Any]]]:
    """Run a real proxy session over binary os.pipe() streams with scripted client NDJSON frames."""
    c2p_r_fd, c2p_w_fd = os.pipe()
    p2c_r_fd, p2c_w_fd = os.pipe()

    c2p_r = os.fdopen(c2p_r_fd, "rb", buffering=0)
    c2p_w = os.fdopen(c2p_w_fd, "wb", buffering=0)
    p2c_r = os.fdopen(p2c_r_fd, "rb", buffering=0)
    p2c_w = os.fdopen(p2c_w_fd, "wb", buffering=0)

    responses: list[dict[str, Any]] = []
    reader = NdjsonFrameReader(max_frame_bytes=config.policy.limits.frame_bytes)
    buffered: list[dict[str, Any]] = []

    def _read_next_response() -> bool:
        while not buffered:
            try:
                chunk = p2c_r.read(_READ_CHUNK_BYTES)
            except OSError:
                return False
            if not chunk:
                with contextlib.suppress(FramingError):
                    reader.eof()
                return False
            try:
                buffered.extend(reader.feed(chunk))
            except FramingError:
                return False
        responses.append(buffered.pop(0))
        return True

    def _feeder() -> None:
        try:
            for msg_bytes in client_messages:
                try:
                    c2p_w.write(msg_bytes)
                    c2p_w.flush()
                except OSError:
                    break
                if _frame_expects_response(msg_bytes) and not _read_next_response():
                    break
        finally:
            with contextlib.suppress(OSError):
                if not c2p_w.closed:
                    c2p_w.close()
            while _read_next_response():
                pass
            with contextlib.suppress(OSError):
                if not p2c_r.closed:
                    p2c_r.close()

    session_config = ProxyConfig(
        policy=config.policy,
        lock=config.lock,
        launch=config.launch,
        trace_path=config.trace_path,
        journal_path=config.journal_path,
        run_id=config.run_id,
        supervisor=config.supervisor,
        close_run_on_exit=config.close_run_on_exit,
        clock=config.clock,
        client_in=c2p_r,
        client_out=p2c_w,
        log_stderr=config.log_stderr,
        stderr_budget_bytes=config.stderr_budget_bytes,
        fault_inject=config.fault_inject,
    )

    feeder = threading.Thread(target=_feeder, name="agent-firewall-scripted-client", daemon=True)
    feeder.start()
    try:
        result = run_proxy(session_config)
    finally:
        with contextlib.suppress(OSError):
            if not p2c_w.closed:
                p2c_w.close()
        feeder.join(timeout=15.0)
        for handle in (c2p_w, p2c_r, c2p_r):
            with contextlib.suppress(OSError):
                if not handle.closed:
                    handle.close()

    return result, responses
