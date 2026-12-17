"""Strict ASCII identifier, relative path, text, literal URI, and tool argument validators."""

from __future__ import annotations

import re
from typing import Any

from agent_firewall.canonical import contains_bidi_control, contains_surrogate
from agent_firewall.errors import (
    ERR_INVALID_PARAMS,
    ERR_POLICY_DENIED,
    ConfigError,
    FirewallError,
)
from agent_firewall.models import ToolPolicy
from agent_firewall.secrets import scan_arguments_for_secrets

_ASCII_IDENTIFIER_RE = re.compile(r"\A[a-zA-Z0-9_.-]{1,64}\Z", re.ASCII)
_PATH_SEGMENT_RE = re.compile(r"\A[a-zA-Z0-9._-]+\Z", re.ASCII)
_URI_SCHEME_RE = re.compile(r"\A[a-z][a-z0-9+.-]*://(.+)\Z", re.ASCII)

MAX_LITERAL_URI_BYTES = 512

WINDOWS_RESERVED_DEVICES: frozenset[str] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "COM1",
        "COM2",
        "COM3",
        "COM4",
        "COM5",
        "COM6",
        "COM7",
        "COM8",
        "COM9",
        "LPT1",
        "LPT2",
        "LPT3",
        "LPT4",
        "LPT5",
        "LPT6",
        "LPT7",
        "LPT8",
        "LPT9",
    }
)

_FORBIDDEN_URI_ENCODINGS: tuple[str, ...] = ("%2e", "%2f", "%5c", "%00")
_URI_DOT_SEGMENT_RE = re.compile(r"(?:^|[/&=?])\.{1,2}(?=$|[/&=?])", re.ASCII)
_URI_NESTED_PERCENT_RE = re.compile(r"%25", re.ASCII | re.IGNORECASE)

# C0 controls except TAB, LF, CR; DEL; and C1 controls (single character class, linear time)
_UNSAFE_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


def contains_unsafe_control(value: str) -> bool:
    """Return True if text contains C0 controls other than TAB/LF/CR, DEL, or C1 controls.

    This is the single rule shared by text arguments, tool/resource result text,
    and approved descriptor text.
    """
    return _UNSAFE_CONTROL_RE.search(value) is not None


def validate_ascii_identifier(value: str, *, field_name: str) -> None:
    """Validate an ASCII identifier matching \\A[a-zA-Z0-9_.-]{1,64}\\Z with no trailing newline."""
    if type(value) is not str:
        raise ConfigError("INVALID_IDENTIFIER", f"Identifier {field_name} must be a string")
    if _ASCII_IDENTIFIER_RE.fullmatch(value) is None:
        raise ConfigError("INVALID_IDENTIFIER", f"Invalid ASCII identifier for {field_name}")


def validate_relative_path(value: str, *, max_bytes: int) -> None:
    """Validate a safe lexical relative path with slash-separated ASCII segments."""
    if type(value) is not str:
        raise FirewallError("INVALID_RELATIVE_PATH", "Path must be a string", ERR_INVALID_PARAMS)
    if not value:
        raise FirewallError("INVALID_RELATIVE_PATH", "Relative path must not be empty", ERR_POLICY_DENIED)
    if not value.isascii():
        raise FirewallError("INVALID_RELATIVE_PATH", "Relative path must be ASCII", ERR_POLICY_DENIED)

    encoded_len = len(value.encode("utf-8"))
    if encoded_len > max_bytes:
        raise FirewallError(
            "INVALID_RELATIVE_PATH",
            f"Relative path exceeds max_bytes ({max_bytes})",
            ERR_POLICY_DENIED,
        )

    for ch in value:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            raise FirewallError(
                "INVALID_RELATIVE_PATH",
                "Control characters are forbidden in relative paths",
                ERR_POLICY_DENIED,
            )

    if (
        value.startswith("/")
        or value.endswith("/")
        or "//" in value
        or "\\" in value
        or ":" in value
        or "%" in value
    ):
        raise FirewallError(
            "INVALID_RELATIVE_PATH",
            "Forbidden path syntax or separator",
            ERR_POLICY_DENIED,
        )

    for segment in value.split("/"):
        if not segment or segment in (".", ".."):
            raise FirewallError(
                "INVALID_RELATIVE_PATH",
                "Dot or empty path segments are forbidden",
                ERR_POLICY_DENIED,
            )
        if segment.endswith("."):
            raise FirewallError(
                "INVALID_RELATIVE_PATH",
                "Trailing dot in path segment is forbidden",
                ERR_POLICY_DENIED,
            )
        if _PATH_SEGMENT_RE.fullmatch(segment) is None:
            raise FirewallError(
                "INVALID_RELATIVE_PATH",
                "Path segment contains forbidden characters",
                ERR_POLICY_DENIED,
            )
        stem = segment.split(".", 1)[0].upper()
        if stem in WINDOWS_RESERVED_DEVICES:
            raise FirewallError(
                "INVALID_RELATIVE_PATH",
                "Windows reserved device name is forbidden in relative paths",
                ERR_POLICY_DENIED,
            )


def validate_text_argument(value: str, *, max_bytes: int) -> None:
    """Validate inert text argument: UTF-8 byte bound, no surrogates, bidi, NUL, or unsafe controls."""
    if type(value) is not str:
        raise FirewallError("INVALID_TEXT_ARGUMENT", "Text argument must be a string", ERR_INVALID_PARAMS)
    if contains_surrogate(value):
        raise FirewallError(
            "INVALID_TEXT_ARGUMENT",
            "Surrogate code points are forbidden in text arguments",
            ERR_POLICY_DENIED,
        )
    if contains_bidi_control(value):
        raise FirewallError(
            "INVALID_TEXT_ARGUMENT",
            "Bidirectional control characters are forbidden in text arguments",
            ERR_POLICY_DENIED,
        )

    if contains_unsafe_control(value):
        raise FirewallError(
            "INVALID_TEXT_ARGUMENT",
            "Unsafe control characters are forbidden in text arguments",
            ERR_POLICY_DENIED,
        )

    if len(value.encode("utf-8")) > max_bytes:
        raise FirewallError(
            "INVALID_TEXT_ARGUMENT",
            f"Text argument exceeds max_bytes ({max_bytes})",
            ERR_POLICY_DENIED,
        )


def validate_literal_resource_uri(uri: str) -> None:
    """Validate an opt-in v2 literal resource URI (no templates, fragments, traversal, or credentials)."""
    if type(uri) is not str:
        raise ConfigError("INVALID_RESOURCE_URI", "Resource URI must be a string")
    if not uri:
        raise ConfigError("INVALID_RESOURCE_URI", "Resource URI must not be empty")
    if not uri.isascii():
        raise ConfigError("INVALID_RESOURCE_URI", "Resource URI must be ASCII")
    if len(uri.encode("utf-8")) > MAX_LITERAL_URI_BYTES:
        raise ConfigError("INVALID_RESOURCE_URI", f"Resource URI exceeds {MAX_LITERAL_URI_BYTES} bytes")

    for ch in uri:
        code = ord(ch)
        if code <= 0x20 or code == 0x7F:
            raise ConfigError("INVALID_RESOURCE_URI", "Whitespace or control characters forbidden in URI")
        if ch in ("{", "}", "*", "#", "\\"):
            raise ConfigError("INVALID_RESOURCE_URI", "Templates, wildcards, fragments, and backslashes forbidden in URI")

    match = _URI_SCHEME_RE.fullmatch(uri)
    if match is None:
        raise ConfigError("INVALID_RESOURCE_URI", "Resource URI must include an explicit ASCII scheme://")

    remainder = match.group(1)
    path_without_query = remainder.split("?", 1)[0]
    authority = path_without_query.split("/", 1)[0]
    if "@" in authority:
        raise ConfigError("INVALID_RESOURCE_URI", "Credentials in resource URI authority are forbidden")

    # Check the path and query together, then unfold nested percent encoding a
    # bounded number of times. This catches both `?next=../x` and `%252e%252e`
    # without unbounded decoding or treating an ellipsis (`...`) as traversal.
    view = remainder
    for decode_round in range(5):
        if _URI_DOT_SEGMENT_RE.search(view) is not None:
            raise ConfigError("INVALID_RESOURCE_URI", "Dot traversal segments are forbidden in resource URI")
        lowered = view.lower()
        for encoded in _FORBIDDEN_URI_ENCODINGS:
            if encoded in lowered:
                raise ConfigError("INVALID_RESOURCE_URI", "Percent-encoded traversal or NUL forbidden in URI")
        if _URI_NESTED_PERCENT_RE.search(view) is None:
            break
        if decode_round == 4:
            raise ConfigError("INVALID_RESOURCE_URI", "Excessively nested URI encoding is forbidden")
        view = _URI_NESTED_PERCENT_RE.sub("%", view)


def validate_tool_arguments(
    tool_policy: ToolPolicy,
    raw_args: Any,
    secret_rules: tuple[str, ...],
) -> dict[str, str]:
    """Validate exact tool argument map against policy and reject any embedded secrets."""
    if type(raw_args) is not dict:
        raise FirewallError("INVALID_ARGUMENTS", "Tool arguments must be a JSON object", ERR_INVALID_PARAMS)

    expected_keys = set(tool_policy.arguments.keys())
    actual_keys = set(raw_args.keys())
    if actual_keys != expected_keys:
        raise FirewallError(
            "INVALID_ARGUMENTS",
            "Tool arguments must exactly match declared parameters",
            ERR_INVALID_PARAMS,
        )

    clean_args: dict[str, str] = {}
    for name in sorted(expected_keys):
        val = raw_args[name]
        if type(val) is not str:
            raise FirewallError(
                "INVALID_ARGUMENTS",
                f"Argument '{name}' must be a string",
                ERR_INVALID_PARAMS,
            )
        spec = tool_policy.arguments[name]
        if spec.kind == "relative_path":
            validate_relative_path(val, max_bytes=spec.max_bytes)
        elif spec.kind == "text":
            validate_text_argument(val, max_bytes=spec.max_bytes)
        else:
            raise ConfigError("UNSUPPORTED_ARG_KIND", f"Unsupported argument kind: {spec.kind}")
        clean_args[name] = val

    if scan_arguments_for_secrets(clean_args, secret_rules):
        raise FirewallError(
            "SECRET_IN_ARGUMENTS",
            "Secret detected in tool arguments",
            ERR_POLICY_DENIED,
        )

    return clean_args
