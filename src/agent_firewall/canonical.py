"""Strict JSON parsing and af-json-v1 canonical serialization & SHA-256 hashing."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from agent_firewall.errors import (
    MAX_JSON_DEPTH,
    MAX_JSON_VALUES,
    MAX_SAFE_INT,
    MIN_SAFE_INT,
    CanonicalJsonError,
)

# Unsafe bidirectional / formatting Unicode code points
BIDI_CONTROL_CODEPOINTS: frozenset[int] = frozenset(
    {
        0x061C,  # ARABIC LETTER MARK
        0x200E,  # LEFT-TO-RIGHT MARK
        0x200F,  # RIGHT-TO-LEFT MARK
        0x202A,  # LEFT-TO-RIGHT EMBEDDING
        0x202B,  # RIGHT-TO-LEFT EMBEDDING
        0x202C,  # POP DIRECTIONAL FORMATTING
        0x202D,  # LEFT-TO-RIGHT OVERRIDE
        0x202E,  # RIGHT-TO-LEFT OVERRIDE
        0x2066,  # LEFT-TO-RIGHT ISOLATE
        0x2067,  # RIGHT-TO-LEFT ISOLATE
        0x2068,  # FIRST STRONG ISOLATE
        0x2069,  # POP DIRECTIONAL ISOLATE
    }
)


_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_BIDI_RE = re.compile("[" + "".join(chr(cp) for cp in sorted(BIDI_CONTROL_CODEPOINTS)) + "]")
_JSON_TOKEN_RE = re.compile(
    r'[ \t\r\n]+|"[^"\\\x00-\x1f\ud800-\udfff]*(?:\\.[^"\\\x00-\x1f\ud800-\udfff]*)*"|[\{\}\[\]:,]|[^ \t\r\n,\]\}:"\{\[\x00-\x1f]+',
    re.DOTALL,
)


def contains_surrogate(text: str) -> bool:
    """Return True if text contains any UTF-16 surrogate code point (U+D800..U+DFFF)."""
    if text.isascii():
        return False
    return _SURROGATE_RE.search(text) is not None


def contains_bidi_control(text: str) -> bool:
    """Return True if text contains directional control code points."""
    if text.isascii():
        return False
    return _BIDI_RE.search(text) is not None


def _diagnose_invalid_string(text: str, start: int) -> None:
    """Classify why a JSON string literal starting at ``start`` failed lexical matching."""
    i = start + 1
    n = len(text)
    escaped = False
    while i < n:
        ch = text[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if ch == "\\":
            escaped = True
            i += 1
            continue
        if ch == '"':
            raise CanonicalJsonError("JSON_PARSE_ERROR", "Malformed JSON string")
        code = ord(ch)
        if code < 0x20:
            if code == 0x1A:
                raise CanonicalJsonError("JSON_RAW_SUB", "Raw 0x1A control byte in JSON input")
            raise CanonicalJsonError("JSON_RAW_CONTROL", "Raw control character inside JSON string")
        if 0xD800 <= code <= 0xDFFF:
            raise CanonicalJsonError("JSON_UNPAIRED_SURROGATE", "Surrogate code point in JSON input")
        i += 1
    raise CanonicalJsonError("JSON_TRUNCATED", "Unterminated JSON container or string")


def _lexical_prescan(text: str, *, max_depth: int, max_values: int) -> None:
    """Lexically validate JSON nesting depth, value count, raw controls, and balanced containers.

    Runs BEFORE stdlib json.loads to enforce depth and value ceilings without
    triggering Python recursion limits or unbounded allocations. Uses a
    disjoint, zero-backtracking C-level token regex so large string payloads
    are scanned at C speed.
    """
    n = len(text)
    if n == 0:
        raise CanonicalJsonError("JSON_EMPTY", "Empty JSON payload")

    depth = 0
    values = 0
    max_tokens = max_values * 2 + 2
    pos = 0
    match_token = _JSON_TOKEN_RE.match

    while pos < n:
        m = match_token(text, pos)
        if m is None:
            ch = text[pos]
            if ch == '"':
                _diagnose_invalid_string(text, pos)
            code = ord(ch)
            if code == 0x1A:
                raise CanonicalJsonError("JSON_RAW_SUB", "Raw 0x1A control byte in JSON input")
            raise CanonicalJsonError("JSON_RAW_CONTROL", "Raw control character in JSON input")

        ch = text[pos]
        pos = m.end()

        if ch in " \t\r\n:,":
            continue
        if ch in "{[":
            depth += 1
            if depth > max_depth:
                raise CanonicalJsonError("JSON_DEPTH_EXCEEDED", f"JSON nesting exceeds {max_depth}")
            values += 1
            if values > max_tokens:
                raise CanonicalJsonError("JSON_TOO_MANY_VALUES", "JSON value limit exceeded")
            continue
        if ch in "}]":
            depth -= 1
            if depth < 0:
                raise CanonicalJsonError("JSON_SYNTAX_ERROR", "Unbalanced JSON closing delimiter")
            continue
        # String literal or primitive token
        values += 1
        if values > max_tokens:
            raise CanonicalJsonError("JSON_TOO_MANY_VALUES", "JSON token/value limit exceeded")

    if depth != 0:
        raise CanonicalJsonError("JSON_TRUNCATED", "Unterminated JSON container or string")


def _validate_decoded_tree(
    value: Any,
    *,
    allow_floats: bool,
    max_depth: int,
    max_values: int,
) -> None:
    """Iteratively validate decoded JSON values for types, bounds, surrogates, and value count."""
    stack: list[tuple[Any, int]] = [(value, 0)]
    count = 0

    while stack:
        current, depth = stack.pop()
        count += 1
        if count > max_values:
            raise CanonicalJsonError("JSON_TOO_MANY_VALUES", f"JSON exceeds {max_values} values")
        if depth > max_depth:
            raise CanonicalJsonError("JSON_DEPTH_EXCEEDED", f"JSON nesting exceeds {max_depth}")

        if current is None or type(current) is bool:
            continue
        if type(current) is int:
            if current < MIN_SAFE_INT or current > MAX_SAFE_INT:
                raise CanonicalJsonError("JSON_INT_OUT_OF_RANGE", "Integer exceeds safe +-2^53-1 range")
            continue
        if type(current) is float:
            if not allow_floats:
                raise CanonicalJsonError("JSON_FLOAT_FORBIDDEN", "Floating-point numbers are forbidden")
            if current != current or current in (float("inf"), float("-inf")):
                raise CanonicalJsonError("JSON_NONFINITE", "Nonfinite numbers are forbidden")
            continue
        if type(current) is str:
            if contains_surrogate(current):
                raise CanonicalJsonError("JSON_UNPAIRED_SURROGATE", "Unpaired surrogate in string")
            continue
        if type(current) is list:
            if depth + 1 > max_depth:
                raise CanonicalJsonError("JSON_DEPTH_EXCEEDED", f"JSON nesting exceeds {max_depth}")
            for item in current:
                stack.append((item, depth + 1))
            continue
        if type(current) is dict:
            if depth + 1 > max_depth:
                raise CanonicalJsonError("JSON_DEPTH_EXCEEDED", f"JSON nesting exceeds {max_depth}")
            for k, v in current.items():
                if type(k) is not str:
                    raise CanonicalJsonError("JSON_INVALID_KEY", "Object keys must be strings")
                if contains_surrogate(k):
                    raise CanonicalJsonError("JSON_UNPAIRED_SURROGATE", "Unpaired surrogate in key")
                stack.append((v, depth + 1))
            continue
        raise CanonicalJsonError("JSON_UNSUPPORTED_TYPE", f"Unsupported JSON type: {type(current).__name__}")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise CanonicalJsonError("JSON_DUPLICATE_KEY", "Duplicate decoded object key")
        obj[key] = val
    return obj


def _reject_constant(token: str) -> Any:
    raise CanonicalJsonError("JSON_NONFINITE", f"Nonfinite constant forbidden: {token}")


def _reject_float(token: str) -> Any:
    raise CanonicalJsonError("JSON_FLOAT_FORBIDDEN", f"Floating-point token forbidden: {token}")


def parse_strict_json_bytes(
    data: bytes,
    *,
    allow_floats: bool = False,
    max_bytes: int | None = None,
    max_depth: int = MAX_JSON_DEPTH,
    max_values: int = MAX_JSON_VALUES,
) -> Any:
    """Strictly decode UTF-8 JSON bytes enforcing all security and canonical bounds."""
    if not isinstance(data, (bytes, bytearray)):
        raise CanonicalJsonError("JSON_INVALID_INPUT", "Expected bytes input")
    raw = bytes(data)
    if max_bytes is not None and len(raw) > max_bytes:
        raise CanonicalJsonError("JSON_SIZE_EXCEEDED", f"JSON payload exceeds {max_bytes} bytes")
    if raw.startswith(b"\xef\xbb\xbf"):
        raise CanonicalJsonError("JSON_BOM_FORBIDDEN", "UTF-8 BOM is forbidden")
    if b"\x1a" in raw:
        raise CanonicalJsonError("JSON_RAW_SUB", "Raw 0x1A byte is forbidden")

    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise CanonicalJsonError("JSON_INVALID_UTF8", "Invalid UTF-8 encoding") from exc

    return parse_strict_json_str(
        text,
        allow_floats=allow_floats,
        max_depth=max_depth,
        max_values=max_values,
    )


def parse_strict_json_str(
    text: str,
    *,
    allow_floats: bool = False,
    max_depth: int = MAX_JSON_DEPTH,
    max_values: int = MAX_JSON_VALUES,
) -> Any:
    """Strictly parse a JSON string enforcing lexical depth, duplicate keys, and value bounds."""
    if text.startswith("\ufeff"):
        raise CanonicalJsonError("JSON_BOM_FORBIDDEN", "UTF-8 BOM is forbidden")
    if "\x1a" in text:
        raise CanonicalJsonError("JSON_RAW_SUB", "Raw 0x1A character is forbidden")

    _lexical_prescan(text, max_depth=max_depth, max_values=max_values)

    try:
        parsed = json.loads(
            text,
            strict=True,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
            parse_float=None if allow_floats else _reject_float,
        )
    except CanonicalJsonError:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise CanonicalJsonError("JSON_PARSE_ERROR", "Malformed JSON") from exc

    _validate_decoded_tree(
        parsed,
        allow_floats=allow_floats,
        max_depth=max_depth,
        max_values=max_values,
    )
    return parsed


def canonical_json_bytes(
    value: Any,
    *,
    max_depth: int = MAX_JSON_DEPTH,
    max_values: int = MAX_JSON_VALUES,
) -> bytes:
    """Serialize value according to af-json-v1 and return UTF-8 bytes.

    Rules (contracts/README.md):
    - Compact JSON: separators=(",", ":")
    - Keys sorted recursively by Unicode scalar value (sort_keys=True)
    - ensure_ascii=False, standard Python json.dumps escaping
    - Array order preserved, no Unicode normalization
    - Only null, bool, str (no surrogates), int within +-(2^53-1), list, dict
    - Floats rejected
    """
    _validate_decoded_tree(
        value,
        allow_floats=False,
        max_depth=max_depth,
        max_values=max_values,
    )
    rendered = json.dumps(
        value,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    )
    return rendered.encode("utf-8", errors="strict")


def af_json_sha256(value: Any) -> str:
    """Compute lowercase hex SHA-256 of af-json-v1 canonical bytes."""
    return hashlib.sha256(canonical_json_bytes(value)).hexdigest()
