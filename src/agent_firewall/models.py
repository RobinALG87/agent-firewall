"""Immutable core data models shared across policy, lock, engine, journal, supervisor, and proxy."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

PresetKind = Literal["read_only", "restricted"]
ToolClass = Literal["read", "untrusted_read", "write", "network_egress"]
ArgKind = Literal["relative_path", "text"]
SecretRule = Literal["credentials_v1", "entropy_v1"]
Disposition = Literal["allow", "deny"]
TraceStatus = Literal["ok", "error"]
OutputStatus = Literal["output_written", "output_failed", "output_suppressed"]
SupervisorPhase = Literal["idle", "intent", "terminal"]


@dataclass(frozen=True)
class ArgumentSpec:
    """Validated policy specification for a single flat string tool argument."""

    name: str
    kind: ArgKind
    max_bytes: int


@dataclass(frozen=True)
class ToolPolicy:
    """Validated policy specification for a single approved tool."""

    name: str
    tool_class: ToolClass
    arguments: dict[str, ArgumentSpec]


@dataclass(frozen=True)
class ResourcePolicy:
    """Validated v2 opt-in literal resource specification (always untrusted_read)."""

    uri: str
    max_bytes: int


@dataclass(frozen=True)
class SecretsPolicy:
    """Validated secret detection and response redaction settings."""

    rules: tuple[SecretRule, ...]
    arguments: Literal["deny"] = "deny"
    response_text: Literal["redact"] = "redact"


@dataclass(frozen=True)
class TaintPolicy:
    """Validated taint trigger and blocked classes."""

    on: Literal["untrusted_read"] = "untrusted_read"
    block: tuple[Literal["network_egress", "write"], ...] = ("network_egress", "write")


@dataclass(frozen=True)
class LimitsPolicy:
    """Validated numeric framing, result, timeout, and budget bounds."""

    frame_bytes: int
    result_bytes: int
    timeout_ms: int
    calls_per_minute: int
    max_consecutive: int
    session_calls: int


@dataclass(frozen=True)
class Policy:
    """Immutable validated policy document (v1 closed, or v2 with opt-in literal resources)."""

    version: Literal[1, 2]
    server: str
    default: Literal["deny"]
    preset: PresetKind
    tools: dict[str, ToolPolicy]
    secrets: SecretsPolicy
    taint: TaintPolicy
    limits: LimitsPolicy
    raw_document: dict[str, Any]
    policy_sha256: str
    resources: dict[str, ResourcePolicy] = field(default_factory=dict)

    @property
    def resources_enabled(self) -> bool:
        return self.version == 2 and len(self.resources) > 0


@dataclass(frozen=True)
class LaunchSpec:
    """Normalized launch identity bound into mcp-tools.lock.json."""

    server: str
    executable: str
    argv: tuple[str, ...]
    cwd: str
    env: dict[str, str]
    client_framing: Literal["ndjson"] = "ndjson"
    child_framing: Literal["ndjson"] = "ndjson"

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "argv": list(self.argv),
            "child_framing": self.child_framing,
            "client_framing": self.client_framing,
            "cwd": self.cwd,
            "env": dict(self.env),
            "executable": self.executable,
            "server": self.server,
        }


@dataclass(frozen=True)
class ToolLock:
    """Immutable validated tool lock (v1 or v2 with literal resources)."""

    version: Literal[1, 2]
    server: str
    launch_sha256: str
    policy_sha256: str
    algorithm: Literal["af-json-v1+sha256"]
    tools: dict[str, str]  # tool_name -> sha256
    lock_sha256: str
    raw_document: dict[str, Any]
    resources: dict[str, str] = field(default_factory=dict)  # literal uri -> sha256


@dataclass(frozen=True)
class FirewallState:
    """Immutable pure decision state for a session/run."""

    run_id: str
    sequence: int = 0
    tainted: bool = False
    supervisor_available: bool = False
    call_timestamps: tuple[float, ...] = ()
    session_attempts: int = 0
    last_call_fingerprint: str | None = None
    consecutive_count: int = 0
    closed: bool = False
    discovered_tools: dict[str, dict[str, Any]] = field(default_factory=dict)
    discovered_resources: dict[str, dict[str, Any]] = field(default_factory=dict)


@dataclass(frozen=True)
class Decision:
    """Immutable result of evaluating a request, result, or discovery snapshot."""

    disposition: Disposition
    reason_code: str
    rpc_code: int | None = None
    tool_name: str | None = None
    tool_class: ToolClass | None = None
    sanitized_arguments: dict[str, str] | None = None
    sanitized_text: str | None = None
    redacted: bool = False
    should_close: bool = False
    sets_taint: bool = False
    is_error_result: bool = False


@dataclass(frozen=True)
class TraceRow:
    """Six-field public trace row compatible with agent-evidence-core 1.0.0."""

    run_id: str
    sequence: int
    event_type: Literal["tool_call"]
    tool_name: str
    status: TraceStatus
    approval_state: Literal["not_required"] = "not_required"

    def to_json_line_bytes(self) -> bytes:
        import json

        # Exact stable field order required by docs/EVIDENCE.md
        ordered = {
            "run_id": self.run_id,
            "sequence": self.sequence,
            "event_type": self.event_type,
            "tool_name": self.tool_name,
            "status": self.status,
            "approval_state": self.approval_state,
        }
        return (json.dumps(ordered, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")


@dataclass(frozen=True)
class SupervisorCheckpoint:
    """Independently retained supervisor state for one run."""

    run_id: str
    policy_sha256: str
    lock_sha256: str
    sequence: int
    tainted: bool
    head: str
    record_count: int
    outstanding_phase: SupervisorPhase
    output_failed_count: int
    closed: bool
    last_trace_sha256: str | None = None
