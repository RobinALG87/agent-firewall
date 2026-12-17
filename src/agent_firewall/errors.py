"""Shared error types, fixed JSON-RPC error codes, and deterministic reason codes."""

from __future__ import annotations

from dataclasses import dataclass

# Protocol & JSON-RPC 2.0 fixed error codes (docs/PROTOCOL.md)
ERR_PARSE = -32700
ERR_INVALID_REQUEST = -32600
ERR_METHOD_NOT_FOUND = -32601
ERR_INVALID_PARAMS = -32602
ERR_POLICY_DENIED = -32001
ERR_DRIFT = -32002
ERR_BUDGET_EXCEEDED = -32003
ERR_DEADLINE = -32004
ERR_BUSY = -32005
ERR_UNSAFE_RESULT = -32006
ERR_AUDIT_FAULT = -32007

FIXED_ERROR_MESSAGES: dict[int, str] = {
    ERR_PARSE: "Parse error",
    ERR_INVALID_REQUEST: "Invalid request",
    ERR_METHOD_NOT_FOUND: "Method not available",
    ERR_INVALID_PARAMS: "Invalid parameters",
    ERR_POLICY_DENIED: "Policy denied",
    ERR_DRIFT: "Tool verification drift",
    ERR_BUDGET_EXCEEDED: "Budget exceeded",
    ERR_DEADLINE: "Deadline exceeded",
    ERR_BUSY: "Session busy",
    ERR_UNSAFE_RESULT: "Unsafe tool result",
    ERR_AUDIT_FAULT: "Audit failure",
}

# Constants shared across modules
MCP_PROTOCOL_VERSION = "2025-11-25"
MAX_POLICY_FILE_BYTES = 1_048_576
MAX_LOCK_FILE_BYTES = 1_048_576
MAX_JSON_DEPTH = 32
MAX_JSON_VALUES = 8192
MAX_REQUEST_ID_BYTES = 128
MAX_MESSAGES_PER_DIRECTION = 4096
MAX_DISCOVERY_PAGES = 16
MAX_DISCOVERY_TOOLS = 512
MAX_DISCOVERY_BYTES = 2 * 1024 * 1024
MAX_SAFE_INT = (1 << 53) - 1
MIN_SAFE_INT = -MAX_SAFE_INT
ENVELOPE_OVERHEAD_BYTES = 256
RESERVED_UNKNOWN_TOOL = "unknown_tool"


def escape_printable_ascii(text: str) -> str:
    """Escape every code point outside printable ASCII (0x20..0x7E) as \\uXXXX or \\UXXXXXXXX.

    The result contains only printable ASCII, so untrusted server- or client-supplied
    text can never inject terminal escape sequences, bells, carriage returns,
    directional controls, or other spoofing characters into operator-facing output.
    """
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        if 0x20 <= code <= 0x7E:
            out.append(ch)
        elif code <= 0xFFFF:
            out.append(f"\\u{code:04x}")
        else:
            out.append(f"\\U{code:08x}")
    return "".join(out)


class FirewallError(Exception):
    """Base exception for agent-firewall errors.

    The human-readable message is always escaped to printable ASCII (defence in depth):
    messages are printed to operator terminals and must never carry raw control sequences.
    """

    def __init__(self, reason_code: str, message: str, rpc_code: int = ERR_POLICY_DENIED) -> None:
        safe_message = escape_printable_ascii(message) if type(message) is str else str(message)
        super().__init__(safe_message)
        self.reason_code = reason_code
        self.message = safe_message
        self.rpc_code = rpc_code


class ConfigError(FirewallError):
    """Raised when policy, lock, or launch configuration is invalid."""

    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(reason_code=reason_code, message=message, rpc_code=ERR_POLICY_DENIED)


class CanonicalJsonError(FirewallError):
    """Raised when JSON fails strict lexical, type, or canonicalization checks."""

    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(reason_code=reason_code, message=message, rpc_code=ERR_PARSE)


class FramingError(FirewallError):
    """Raised on wire framing or JSON-RPC envelope violations."""

    def __init__(self, reason_code: str, message: str, rpc_code: int = ERR_PARSE) -> None:
        super().__init__(reason_code=reason_code, message=message, rpc_code=rpc_code)


class DriftError(FirewallError):
    """Raised when upstream tool or resource metadata does not match the reviewed lock."""

    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(reason_code=reason_code, message=message, rpc_code=ERR_DRIFT)


class AuditError(FirewallError):
    """Raised when journal, trace, or supervisor persistence/verification fails."""

    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(reason_code=reason_code, message=message, rpc_code=ERR_AUDIT_FAULT)


@dataclass(frozen=True)
class RpcErrorSpec:
    """Fixed sanitized JSON-RPC error payload."""

    code: int
    reason_code: str

    @property
    def message(self) -> str:
        return FIXED_ERROR_MESSAGES.get(self.code, "Request failed")
