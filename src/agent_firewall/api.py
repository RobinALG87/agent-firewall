"""Public typed Python API for agent-firewall.

Provides pure, immutable, zero-I/O decision evaluation via
``FirewallDecisionEngine`` alongside clean re-exports of the core policy, lock,
canonical JSON, validator, secret-scanning, journal, supervisor, and offline
inspection APIs.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from agent_firewall.canonical import (
    af_json_sha256,
    canonical_json_bytes,
    contains_bidi_control,
    contains_surrogate,
    parse_strict_json_bytes,
    parse_strict_json_str,
)
from agent_firewall.engine import (
    evaluate_discovery,
    evaluate_frame_decision,
    evaluate_resource_read,
    evaluate_resource_result,
    evaluate_tool_call,
    evaluate_tool_result,
)
from agent_firewall.errors import (
    ERR_AUDIT_FAULT,
    ERR_BUDGET_EXCEEDED,
    ERR_BUSY,
    ERR_DEADLINE,
    ERR_DRIFT,
    ERR_INVALID_PARAMS,
    ERR_INVALID_REQUEST,
    ERR_METHOD_NOT_FOUND,
    ERR_PARSE,
    ERR_POLICY_DENIED,
    ERR_UNSAFE_RESULT,
    FIXED_ERROR_MESSAGES,
    MCP_PROTOCOL_VERSION,
    AuditError,
    CanonicalJsonError,
    ConfigError,
    DriftError,
    FirewallError,
    FramingError,
    RpcErrorSpec,
)
from agent_firewall.inspect_cmd import (
    InspectFinding,
    InspectReport,
    ToolDiff,
    detect_review_warnings,
    escape_for_review,
    inspect_server,
    write_candidate_lock,
)
from agent_firewall.journal import (
    GENESIS_HEAD,
    JournalWriter,
    TraceWriter,
    VerificationResult,
    compute_chain_hash,
    verify_journal_and_trace,
)
from agent_firewall.lock import (
    compute_launch_sha256,
    compute_resource_sha256,
    compute_tool_sha256,
    load_lock,
    load_lock_bytes,
    validate_approved_resource_descriptor,
    validate_approved_tool_descriptor,
    verify_lock_binding,
)
from agent_firewall.models import (
    ArgKind,
    ArgumentSpec,
    Decision,
    Disposition,
    FirewallState,
    LaunchSpec,
    LimitsPolicy,
    OutputStatus,
    Policy,
    PresetKind,
    ResourcePolicy,
    SecretRule,
    SecretsPolicy,
    SupervisorCheckpoint,
    SupervisorPhase,
    TaintPolicy,
    ToolClass,
    ToolLock,
    ToolPolicy,
    TraceRow,
    TraceStatus,
)
from agent_firewall.policy import (
    load_policy,
    load_policy_bytes,
    validate_policy_dict,
)
from agent_firewall.secrets import (
    is_credential_identifier,
    scan_arguments_for_secrets,
    scan_response_blocks,
    scan_text_for_secrets,
    shannon_entropy,
)
from agent_firewall.supervisor import (
    FileSupervisor,
    SocketSupervisorClient,
    SocketSupervisorServer,
    SupervisorProtocol,
    checkpoint_from_dict,
    checkpoint_to_dict,
    create_or_resume_supervisor,
    load_supervisor_checkpoint,
)
from agent_firewall.validators import (
    validate_ascii_identifier,
    validate_literal_resource_uri,
    validate_relative_path,
    validate_text_argument,
    validate_tool_arguments,
)


@dataclass(frozen=True)
class FirewallDecisionEngine:
    """Immutable, zero-I/O decision engine bound to a verified policy and lock.

    Python callers own all transport I/O and pass immutable frames, state, and
    monotonic clock snapshots to obtain deterministic dispositions and next
    state.
    """

    policy: Policy
    lock: ToolLock
    launch: LaunchSpec | None = None

    def __post_init__(self) -> None:
        verify_lock_binding(self.policy, self.lock, self.launch)

    def new_state(
        self,
        run_id: str,
        *,
        supervisor_available: bool = False,
        tainted: bool = False,
        sequence: int = 0,
    ) -> FirewallState:
        """Create a fresh immutable FirewallState for a run or resumed checkpoint."""
        return FirewallState(
            run_id=run_id,
            sequence=sequence,
            tainted=tainted,
            supervisor_available=supervisor_available,
        )

    def verify_discovery(
        self,
        state: FirewallState,
        raw_tools: list[Any],
        raw_resources: list[Any] | None = None,
    ) -> tuple[Decision, FirewallState]:
        """Verify discovered upstream tools (and optional v2 resources) against lock."""
        return evaluate_discovery(self.policy, self.lock, state, raw_tools, raw_resources)

    def decide(
        self,
        state: FirewallState,
        frame: dict[str, Any],
        now_monotonic: float,
    ) -> tuple[Decision, FirewallState]:
        """Evaluate an incoming JSON-RPC request frame purely and return (Decision, next_state)."""
        return evaluate_frame_decision(self.policy, self.lock, state, frame, now_monotonic)

    def sanitize_tool_result(self, raw_result: Any) -> Decision:
        """Validate, scan, redact, and cap an upstream tools/call result."""
        return evaluate_tool_result(self.policy, raw_result)

    def sanitize_resource_result(self, expected_uri: str, raw_result: Any) -> Decision:
        """Validate, verify URI binding, redact, and cap an upstream v2 resources/read result."""
        return evaluate_resource_result(self.policy, expected_uri, raw_result)


__all__ = [
    # High-level pure engine
    "FirewallDecisionEngine",
    # Errors & constants
    "AuditError",
    "CanonicalJsonError",
    "ConfigError",
    "DriftError",
    "FirewallError",
    "FramingError",
    "RpcErrorSpec",
    "MCP_PROTOCOL_VERSION",
    "FIXED_ERROR_MESSAGES",
    "ERR_PARSE",
    "ERR_INVALID_REQUEST",
    "ERR_METHOD_NOT_FOUND",
    "ERR_INVALID_PARAMS",
    "ERR_POLICY_DENIED",
    "ERR_DRIFT",
    "ERR_BUDGET_EXCEEDED",
    "ERR_DEADLINE",
    "ERR_BUSY",
    "ERR_UNSAFE_RESULT",
    "ERR_AUDIT_FAULT",
    # Canonical JSON
    "af_json_sha256",
    "canonical_json_bytes",
    "contains_bidi_control",
    "contains_surrogate",
    "parse_strict_json_bytes",
    "parse_strict_json_str",
    # Immutable models
    "ArgKind",
    "ArgumentSpec",
    "Decision",
    "Disposition",
    "FirewallState",
    "LaunchSpec",
    "LimitsPolicy",
    "OutputStatus",
    "Policy",
    "PresetKind",
    "ResourcePolicy",
    "SecretRule",
    "SecretsPolicy",
    "SupervisorCheckpoint",
    "SupervisorPhase",
    "TaintPolicy",
    "ToolClass",
    "ToolLock",
    "ToolPolicy",
    "TraceRow",
    "TraceStatus",
    # Policy & lock
    "load_policy",
    "load_policy_bytes",
    "validate_policy_dict",
    "compute_launch_sha256",
    "compute_resource_sha256",
    "compute_tool_sha256",
    "load_lock",
    "load_lock_bytes",
    "validate_approved_resource_descriptor",
    "validate_approved_tool_descriptor",
    "verify_lock_binding",
    # Validators & secrets
    "validate_ascii_identifier",
    "validate_literal_resource_uri",
    "validate_relative_path",
    "validate_text_argument",
    "validate_tool_arguments",
    "is_credential_identifier",
    "scan_arguments_for_secrets",
    "scan_response_blocks",
    "scan_text_for_secrets",
    "shannon_entropy",
    # Pure engine functions
    "evaluate_discovery",
    "evaluate_frame_decision",
    "evaluate_resource_read",
    "evaluate_resource_result",
    "evaluate_tool_call",
    "evaluate_tool_result",
    # Journal & supervisor
    "GENESIS_HEAD",
    "JournalWriter",
    "TraceWriter",
    "VerificationResult",
    "compute_chain_hash",
    "verify_journal_and_trace",
    "FileSupervisor",
    "SocketSupervisorClient",
    "SocketSupervisorServer",
    "SupervisorProtocol",
    "checkpoint_from_dict",
    "checkpoint_to_dict",
    "create_or_resume_supervisor",
    "load_supervisor_checkpoint",
    # Inspect ceremony
    "InspectFinding",
    "InspectReport",
    "ToolDiff",
    "detect_review_warnings",
    "escape_for_review",
    "inspect_server",
    "write_candidate_lock",
]
