"""Binary NDJSON wire framing and strict JSON-RPC 2.0 envelope helpers.

Implements the wire profile in docs/PROTOCOL.md:
- Binary NDJSON only through 1.0 (Content-Length explicitly rejected).
- Payload octets counted before UTF-8 decoding, excluding LF and its single
  optional preceding CR, with delimiter lookahead bounded to 2 bytes.
- Immediate rejection of raw 0x1A (SUB), UTF-8 BOM, empty lines, truncated
  frames at EOF, batches, and strict JSON / JSON-RPC envelope violations.
"""

from __future__ import annotations

import json
import math
from typing import Any, Literal

from agent_firewall.canonical import contains_surrogate, parse_strict_json_bytes
from agent_firewall.errors import (
    ERR_INVALID_REQUEST,
    ERR_PARSE,
    FIXED_ERROR_MESSAGES,
    MAX_JSON_DEPTH,
    MAX_JSON_VALUES,
    MAX_REQUEST_ID_BYTES,
    MAX_SAFE_INT,
    MIN_SAFE_INT,
    CanonicalJsonError,
    FramingError,
)

MessageKind = Literal["request", "notification", "response"]

_SUB_BYTE = 0x1A
_CR_BYTE = 0x0D
_LF_BYTE = 0x0A
_UTF8_BOM = b"\xef\xbb\xbf"
_HEADER_PREFIXES: tuple[bytes, ...] = (b"content-length:", b"content-type:")
_HEADER_PREFIX_MAX = max(len(p) for p in _HEADER_PREFIXES)


def _is_unsupported_header_prefix(payload: bytes | bytearray) -> bool:
    """Return True if bytes look like a rejected Content-Length / LSP header line."""
    head = bytes(payload).lstrip(b" \t")[:_HEADER_PREFIX_MAX].lower()
    return any(head.startswith(prefix) for prefix in _HEADER_PREFIXES)


def _could_become_header_prefix(head: bytes) -> bool:
    """Return True if a lowercased partial prefix could still grow into a rejected header."""
    return any(prefix.startswith(head) for prefix in _HEADER_PREFIXES)


def _validate_wire_tree(
    value: Any,
    *,
    max_depth: int,
    max_values: int,
) -> None:
    """Iteratively validate an outgoing wire JSON tree for bounds and safe values."""
    stack: list[tuple[Any, int]] = [(value, 0)]
    count = 0

    while stack:
        current, depth = stack.pop()
        count += 1
        if count > max_values:
            raise FramingError("JSON_TOO_MANY_VALUES", f"JSON exceeds {max_values} values", ERR_PARSE)
        if depth > max_depth:
            raise FramingError("JSON_DEPTH_EXCEEDED", f"JSON nesting exceeds {max_depth}", ERR_PARSE)

        if current is None or type(current) is bool:
            continue
        if type(current) is int:
            if current < MIN_SAFE_INT or current > MAX_SAFE_INT:
                raise FramingError(
                    "JSON_INT_OUT_OF_RANGE",
                    "Integer exceeds safe +-(2^53-1) range",
                    ERR_PARSE,
                )
            continue
        if type(current) is float:
            if not math.isfinite(current):
                raise FramingError("JSON_NONFINITE", "Nonfinite numbers are forbidden", ERR_PARSE)
            continue
        if type(current) is str:
            if contains_surrogate(current):
                raise FramingError("JSON_UNPAIRED_SURROGATE", "Unpaired surrogate in string", ERR_PARSE)
            continue
        if type(current) is list:
            if depth + 1 > max_depth:
                raise FramingError("JSON_DEPTH_EXCEEDED", f"JSON nesting exceeds {max_depth}", ERR_PARSE)
            for item in current:
                stack.append((item, depth + 1))
            continue
        if type(current) is dict:
            if depth + 1 > max_depth:
                raise FramingError("JSON_DEPTH_EXCEEDED", f"JSON nesting exceeds {max_depth}", ERR_PARSE)
            for k, v in current.items():
                if type(k) is not str:
                    raise FramingError("JSON_INVALID_KEY", "Object keys must be strings", ERR_PARSE)
                if contains_surrogate(k):
                    raise FramingError("JSON_UNPAIRED_SURROGATE", "Unpaired surrogate in key", ERR_PARSE)
                stack.append((v, depth + 1))
            continue
        raise FramingError(
            "JSON_UNSUPPORTED_TYPE",
            f"Unsupported JSON type: {type(current).__name__}",
            ERR_PARSE,
        )


class NdjsonFrameReader:
    """Incremental binary NDJSON parser with bounded payload and 2-byte delimiter lookahead."""

    def __init__(
        self,
        *,
        max_frame_bytes: int,
        max_depth: int = MAX_JSON_DEPTH,
        max_values: int = MAX_JSON_VALUES,
    ) -> None:
        if max_frame_bytes <= 0:
            raise ValueError("max_frame_bytes must be positive")
        if max_depth <= 0:
            raise ValueError("max_depth must be positive")
        if max_values <= 0:
            raise ValueError("max_values must be positive")
        self._max_frame_bytes = max_frame_bytes
        self._max_depth = max_depth
        self._max_values = max_values
        self._buf = bytearray()
        self._pending_cr = False
        self._failed = False
        # Incremental early-prefix state for the frame currently being buffered, so that
        # every feed() inspects only a bounded prefix instead of rescanning the whole buffer.
        self._prefix_decided = False
        self._blank_prefix_len = 0

    def _reset_frame_state(self) -> None:
        self._buf.clear()
        self._prefix_decided = False
        self._blank_prefix_len = 0

    def _fail(self, reason_code: str, message: str, rpc_code: int = ERR_PARSE) -> FramingError:
        self._failed = True
        self._reset_frame_state()
        self._pending_cr = False
        return FramingError(reason_code, message, rpc_code)

    def _check_early_prefix(self) -> None:
        """Reject a BOM or Content-Length/Content-Type header as soon as its prefix is buffered.

        Only the leading BOM bytes and the first header-sized bytes after leading blanks are
        inspected. Once the outcome for the current frame is settled the check is skipped, so
        the cost per frame stays linear regardless of chunk size.
        """
        if self._prefix_decided:
            return
        buf = self._buf
        n = len(buf)
        if buf.startswith(_UTF8_BOM):
            raise self._fail("BOM_FORBIDDEN", "UTF-8 BOM is forbidden", ERR_PARSE)
        bom_decided = n >= len(_UTF8_BOM) or not _UTF8_BOM.startswith(bytes(buf))

        start = self._blank_prefix_len
        if start < n:
            tail = bytes(buf[start:])
            start += len(tail) - len(tail.lstrip(b" \t"))
            self._blank_prefix_len = start
        if start >= n:
            # Only blanks so far: a header could still follow.
            return

        head = bytes(buf[start : start + _HEADER_PREFIX_MAX]).lower()
        if any(head.startswith(prefix) for prefix in _HEADER_PREFIXES):
            raise self._fail(
                "UNSUPPORTED_FRAMING",
                "Content-Length framing is not supported; use NDJSON",
                ERR_PARSE,
            )
        header_decided = len(head) >= _HEADER_PREFIX_MAX or not _could_become_header_prefix(head)
        if bom_decided and header_decided:
            self._prefix_decided = True

    def _finish_frame(self) -> dict[str, Any]:
        payload = bytes(self._buf)
        self._reset_frame_state()

        if payload.startswith(_UTF8_BOM):
            raise self._fail("BOM_FORBIDDEN", "UTF-8 BOM is forbidden", ERR_PARSE)

        if _is_unsupported_header_prefix(payload):
            raise self._fail(
                "UNSUPPORTED_FRAMING",
                "Content-Length framing is not supported; use NDJSON",
                ERR_PARSE,
            )

        if not payload or not payload.strip(b" \t\r"):
            raise self._fail("EMPTY_FRAME", "Empty NDJSON frame", ERR_PARSE)

        try:
            parsed = parse_strict_json_bytes(
                payload,
                allow_floats=True,
                max_bytes=self._max_frame_bytes,
                max_depth=self._max_depth,
                max_values=self._max_values,
            )
        except CanonicalJsonError as exc:
            raise self._fail(exc.reason_code, exc.message, ERR_PARSE) from exc

        if type(parsed) is not dict:
            if type(parsed) is list:
                raise self._fail(
                    "INVALID_ENVELOPE",
                    "JSON-RPC batches are not supported",
                    ERR_INVALID_REQUEST,
                )
            raise self._fail(
                "INVALID_ENVELOPE",
                "JSON-RPC message must be a JSON object",
                ERR_INVALID_REQUEST,
            )

        return parsed

    def feed(self, chunk: bytes | bytearray | memoryview) -> list[dict[str, Any]]:
        """Feed raw bytes into the parser and return any completed JSON-RPC object dicts."""
        if self._failed:
            raise FramingError("FRAMING_CLOSED", "Frame reader is closed after framing error", ERR_PARSE)

        data = bytes(chunk)
        n = len(data)
        if n == 0:
            return []

        frames: list[dict[str, Any]] = []
        pos = 0

        while pos < n:
            if self._pending_cr:
                b = data[pos]
                pos += 1
                if b == _SUB_BYTE:
                    raise self._fail("RAW_SUB_BYTE", "Raw 0x1A byte is forbidden", ERR_PARSE)
                if b == _LF_BYTE:
                    self._pending_cr = False
                    frames.append(self._finish_frame())
                    continue
                # Previous CR was not followed by LF, so that CR belongs to payload.
                if len(self._buf) >= self._max_frame_bytes:
                    raise self._fail(
                        "FRAME_TOO_LARGE",
                        f"Frame exceeds max_frame_bytes ({self._max_frame_bytes})",
                        ERR_PARSE,
                    )
                self._buf.append(_CR_BYTE)
                self._pending_cr = False
                if b == _CR_BYTE:
                    self._pending_cr = True
                    continue
                if len(self._buf) >= self._max_frame_bytes:
                    raise self._fail(
                        "FRAME_TOO_LARGE",
                        f"Frame exceeds max_frame_bytes ({self._max_frame_bytes})",
                        ERR_PARSE,
                    )
                self._buf.append(b)
                self._check_early_prefix()
                continue

            nl = data.find(b"\n", pos)
            if nl != -1:
                segment = data[pos:nl]
                pos = nl + 1
                remaining = self._max_frame_bytes - len(self._buf)
                sub_pos = segment.find(b"\x1a")
                if sub_pos != -1 and (
                    sub_pos <= remaining
                    or (sub_pos == remaining + 1 and len(segment) > remaining and segment[remaining] == _CR_BYTE)
                ):
                    raise self._fail("RAW_SUB_BYTE", "Raw 0x1A byte is forbidden", ERR_PARSE)

                payload_part = segment[:-1] if segment.endswith(b"\r") else segment

                if len(payload_part) > remaining:
                    raise self._fail(
                        "FRAME_TOO_LARGE",
                        f"Frame exceeds max_frame_bytes ({self._max_frame_bytes})",
                        ERR_PARSE,
                    )
                if sub_pos != -1:
                    raise self._fail("RAW_SUB_BYTE", "Raw 0x1A byte is forbidden", ERR_PARSE)

                self._buf.extend(payload_part)
                frames.append(self._finish_frame())
            else:
                segment = data[pos:]
                pos = n
                remaining = self._max_frame_bytes - len(self._buf)
                sub_pos = segment.find(b"\x1a")
                if sub_pos != -1 and (
                    sub_pos <= remaining
                    or (sub_pos == remaining + 1 and len(segment) > remaining and segment[remaining] == _CR_BYTE)
                ):
                    raise self._fail("RAW_SUB_BYTE", "Raw 0x1A byte is forbidden", ERR_PARSE)

                if segment.endswith(b"\r"):
                    payload_part = segment[:-1]
                    if len(payload_part) > remaining:
                        raise self._fail(
                            "FRAME_TOO_LARGE",
                            f"Frame exceeds max_frame_bytes ({self._max_frame_bytes})",
                            ERR_PARSE,
                        )
                    if sub_pos != -1:
                        raise self._fail("RAW_SUB_BYTE", "Raw 0x1A byte is forbidden", ERR_PARSE)
                    self._buf.extend(payload_part)
                    self._pending_cr = True
                else:
                    if len(segment) > remaining:
                        raise self._fail(
                            "FRAME_TOO_LARGE",
                            f"Frame exceeds max_frame_bytes ({self._max_frame_bytes})",
                            ERR_PARSE,
                        )
                    if sub_pos != -1:
                        raise self._fail("RAW_SUB_BYTE", "Raw 0x1A byte is forbidden", ERR_PARSE)
                    self._buf.extend(segment)

                self._check_early_prefix()

        return frames

    def eof(self) -> None:
        """Verify no partial unterminated frame remains at end-of-stream."""
        if self._failed:
            raise FramingError("FRAMING_CLOSED", "Frame reader is closed after framing error", ERR_PARSE)
        if self._buf or self._pending_cr:
            raise self._fail("TRUNCATED_FRAME", "Truncated NDJSON frame at EOF", ERR_PARSE)


def encode_ndjson_frame(
    obj: dict[str, Any],
    *,
    max_frame_bytes: int,
    max_depth: int = MAX_JSON_DEPTH,
    max_values: int = MAX_JSON_VALUES,
) -> bytes:
    """Validate and serialize a JSON-RPC object as a compact UTF-8 LF-terminated NDJSON frame."""
    if max_frame_bytes <= 0:
        raise ValueError("max_frame_bytes must be positive")
    if type(obj) is not dict:
        raise FramingError("INVALID_ENVELOPE", "NDJSON frame must be a JSON object", ERR_INVALID_REQUEST)

    _validate_wire_tree(obj, max_depth=max_depth, max_values=max_values)

    try:
        rendered = json.dumps(obj, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
        payload = rendered.encode("utf-8", errors="strict")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise FramingError("JSON_ENCODE_ERROR", "Failed to serialize NDJSON frame", ERR_PARSE) from exc

    if len(payload) > max_frame_bytes:
        raise FramingError(
            "FRAME_TOO_LARGE",
            f"Encoded frame exceeds max_frame_bytes ({max_frame_bytes})",
            ERR_PARSE,
        )
    return payload + b"\n"


def validate_request_id(req_id: Any) -> str | int:
    """Validate a JSON-RPC 2.0 request/response ID (bounded UTF-8 str or safe int)."""
    if type(req_id) is str:
        if contains_surrogate(req_id):
            raise FramingError("INVALID_REQUEST_ID", "Request ID contains unpaired surrogate", ERR_INVALID_REQUEST)
        if len(req_id.encode("utf-8")) > MAX_REQUEST_ID_BYTES:
            raise FramingError(
                "INVALID_REQUEST_ID",
                f"Request ID exceeds {MAX_REQUEST_ID_BYTES} UTF-8 bytes",
                ERR_INVALID_REQUEST,
            )
        return req_id

    if type(req_id) is int:
        if req_id < MIN_SAFE_INT or req_id > MAX_SAFE_INT:
            raise FramingError(
                "INVALID_REQUEST_ID",
                "Integer request ID exceeds safe +-(2^53-1) range",
                ERR_INVALID_REQUEST,
            )
        return req_id

    raise FramingError(
        "INVALID_REQUEST_ID",
        "Request ID must be a string or safe integer",
        ERR_INVALID_REQUEST,
    )


def classify_jsonrpc_message(msg: dict[str, Any]) -> MessageKind:
    """Classify and strictly validate a JSON-RPC 2.0 envelope."""
    if type(msg) is not dict:
        raise FramingError("INVALID_ENVELOPE", "JSON-RPC message must be a JSON object", ERR_INVALID_REQUEST)

    if msg.get("jsonrpc") != "2.0":
        raise FramingError("INVALID_ENVELOPE", "Missing or unsupported jsonrpc version", ERR_INVALID_REQUEST)

    has_method = "method" in msg
    has_id = "id" in msg
    has_result = "result" in msg
    has_error = "error" in msg
    has_params = "params" in msg

    if has_method:
        if has_result or has_error:
            raise FramingError(
                "INVALID_ENVELOPE",
                "JSON-RPC message cannot contain both method and result/error",
                ERR_INVALID_REQUEST,
            )
        method = msg["method"]
        if type(method) is not str or not method or contains_surrogate(method):
            raise FramingError("INVALID_ENVELOPE", "JSON-RPC method must be a non-empty string", ERR_INVALID_REQUEST)

        if has_id:
            try:
                validate_request_id(msg["id"])
            except FramingError as exc:
                raise FramingError("INVALID_ENVELOPE", exc.message, ERR_INVALID_REQUEST) from exc
            return "request"
        return "notification"

    # Response envelope
    if has_params:
        raise FramingError("INVALID_ENVELOPE", "JSON-RPC response cannot contain params", ERR_INVALID_REQUEST)
    if not has_id:
        raise FramingError("INVALID_ENVELOPE", "JSON-RPC response must include a valid id", ERR_INVALID_REQUEST)
    try:
        validate_request_id(msg["id"])
    except FramingError as exc:
        raise FramingError("INVALID_ENVELOPE", exc.message, ERR_INVALID_REQUEST) from exc

    if has_result == has_error:
        raise FramingError(
            "INVALID_ENVELOPE",
            "JSON-RPC response must include exactly one of result or error",
            ERR_INVALID_REQUEST,
        )

    if has_error:
        err = msg["error"]
        if (
            type(err) is not dict
            or type(err.get("code")) is not int
            or type(err.get("message")) is not str
        ):
            raise FramingError("INVALID_ENVELOPE", "Malformed JSON-RPC error object", ERR_INVALID_REQUEST)

    return "response"


def build_jsonrpc_result(req_id: str | int, result: dict[str, Any]) -> dict[str, Any]:
    """Build a JSON-RPC 2.0 success response object."""
    validated_id = validate_request_id(req_id)
    return {
        "jsonrpc": "2.0",
        "id": validated_id,
        "result": result,
    }


def build_jsonrpc_error(
    req_id: str | int | None,
    code: int,
    message: str | None = None,
) -> dict[str, Any]:
    """Build a JSON-RPC 2.0 error response using fixed sanitized messages by default."""
    validated_id: str | int | None = None
    if req_id is not None:
        validated_id = validate_request_id(req_id)
    if type(code) is not int:
        raise FramingError("INVALID_ENVELOPE", "JSON-RPC error code must be an integer", ERR_INVALID_REQUEST)
    resolved_message = message if message is not None else FIXED_ERROR_MESSAGES.get(code, "Request failed")
    return {
        "jsonrpc": "2.0",
        "id": validated_id,
        "error": {
            "code": code,
            "message": resolved_message,
        },
    }


def build_jsonrpc_request(
    req_id: int | str,
    method: str,
    params: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a JSON-RPC 2.0 request object."""
    validated_id = validate_request_id(req_id)
    msg: dict[str, Any] = {
        "jsonrpc": "2.0",
        "id": validated_id,
        "method": method,
    }
    if params is not None:
        msg["params"] = params
    return msg


def build_jsonrpc_notification(
    method: str,
    params: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a JSON-RPC 2.0 notification object."""
    msg: dict[str, Any] = {
        "jsonrpc": "2.0",
        "method": method,
    }
    if params is not None:
        msg["params"] = params
    return msg
