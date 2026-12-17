"""Pure, immutable, deterministic firewall decision engine (zero I/O)."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from agent_firewall.canonical import af_json_sha256, contains_bidi_control, contains_surrogate
from agent_firewall.errors import (
    ERR_BUDGET_EXCEEDED,
    ERR_DRIFT,
    ERR_INVALID_PARAMS,
    ERR_METHOD_NOT_FOUND,
    ERR_POLICY_DENIED,
    ERR_UNSAFE_RESULT,
    MAX_DISCOVERY_TOOLS,
    RESERVED_UNKNOWN_TOOL,
    DriftError,
    FirewallError,
)
from agent_firewall.lock import (
    compute_resource_sha256,
    compute_tool_sha256,
    validate_approved_resource_descriptor,
    validate_approved_tool_descriptor,
)
from agent_firewall.models import Decision, FirewallState, Policy, ToolLock
from agent_firewall.secrets import scan_response_blocks
from agent_firewall.validators import contains_unsafe_control, validate_tool_arguments

_CALL_PARAM_KEYS: frozenset[str] = frozenset({"name", "arguments"})
_RESULT_ALLOWED_KEYS: frozenset[str] = frozenset({"content", "isError"})
_CONTENT_TEXT_KEYS: frozenset[str] = frozenset({"type", "text"})
_RESOURCE_READ_PARAM_KEYS: frozenset[str] = frozenset({"uri"})
_RESOURCE_ITEM_ALLOWED_KEYS: frozenset[str] = frozenset({"uri", "text", "mimeType"})
_ROLLING_WINDOW_SECONDS = 60.0


def evaluate_discovery(
    policy: Policy,
    lock: ToolLock,
    state: FirewallState,
    raw_tools: list[Any],
    raw_resources: list[Any] | None = None,
) -> tuple[Decision, FirewallState]:
    """Verify upstream tools (and optional v2 resources) against policy and lock.

    Unknown upstream tools/resources are hidden. Any duplicate name, missing approved
    entry, extra descriptor field, invalid schema, unsafe text, or digest mismatch
    fails closed with ERR_DRIFT and should_close=True.
    """
    if state.closed:
        return (
            Decision(disposition="deny", reason_code="SESSION_CLOSED", rpc_code=ERR_POLICY_DENIED, should_close=True),
            state,
        )

    if type(raw_tools) is not list:
        return (
            Decision(
                disposition="deny",
                reason_code="DISCOVERY_INVALID_TOOLS",
                rpc_code=ERR_DRIFT,
                should_close=True,
            ),
            replace(state, closed=True),
        )

    if len(raw_tools) > MAX_DISCOVERY_TOOLS:
        return (
            Decision(
                disposition="deny",
                reason_code="DISCOVERY_TOOL_LIMIT_EXCEEDED",
                rpc_code=ERR_DRIFT,
                should_close=True,
            ),
            replace(state, closed=True),
        )

    seen_names: set[str] = set()
    approved_by_name: dict[str, dict[str, Any]] = {}

    for item in raw_tools:
        if not isinstance(item, dict):
            return (
                Decision(
                    disposition="deny",
                    reason_code="DISCOVERY_INVALID_TOOL_ENTRY",
                    rpc_code=ERR_DRIFT,
                    should_close=True,
                ),
                replace(state, closed=True),
            )
        name = item.get("name")
        if type(name) is not str or not name:
            return (
                Decision(
                    disposition="deny",
                    reason_code="DISCOVERY_INVALID_TOOL_NAME",
                    rpc_code=ERR_DRIFT,
                    should_close=True,
                ),
                replace(state, closed=True),
            )
        if name in seen_names:
            return (
                Decision(
                    disposition="deny",
                    reason_code="DUPLICATE_TOOL_NAME",
                    rpc_code=ERR_DRIFT,
                    should_close=True,
                ),
                replace(state, closed=True),
            )
        seen_names.add(name)

        if name not in policy.tools:
            # Hide unknown tools
            continue

        tool_policy = policy.tools[name]
        try:
            validated = validate_approved_tool_descriptor(item, tool_policy, policy.secrets.rules)
            digest = compute_tool_sha256(validated)
        except (DriftError, FirewallError) as exc:
            return (
                Decision(
                    disposition="deny",
                    reason_code=exc.reason_code,
                    rpc_code=ERR_DRIFT,
                    tool_name=name,
                    should_close=True,
                ),
                replace(state, closed=True),
            )

        expected_digest = lock.tools.get(name)
        if expected_digest is None or digest != expected_digest:
            return (
                Decision(
                    disposition="deny",
                    reason_code="TOOL_DIGEST_MISMATCH",
                    rpc_code=ERR_DRIFT,
                    tool_name=name,
                    should_close=True,
                ),
                replace(state, closed=True),
            )
        approved_by_name[name] = validated

    for required_name in sorted(policy.tools.keys(), key=lambda s: s.encode("ascii")):
        if required_name not in approved_by_name:
            return (
                Decision(
                    disposition="deny",
                    reason_code="MISSING_APPROVED_TOOL",
                    rpc_code=ERR_DRIFT,
                    tool_name=required_name,
                    should_close=True,
                ),
                replace(state, closed=True),
            )

    ordered_tools = {
        name: approved_by_name[name]
        for name in sorted(approved_by_name.keys(), key=lambda s: s.encode("ascii"))
    }

    ordered_resources: dict[str, dict[str, Any]] = {}
    if policy.resources_enabled:
        if raw_resources is None:
            return (
                Decision(
                    disposition="deny",
                    reason_code="MISSING_APPROVED_RESOURCE",
                    rpc_code=ERR_DRIFT,
                    should_close=True,
                ),
                replace(state, closed=True),
            )
        if type(raw_resources) is not list:
            return (
                Decision(
                    disposition="deny",
                    reason_code="DISCOVERY_INVALID_RESOURCES",
                    rpc_code=ERR_DRIFT,
                    should_close=True,
                ),
                replace(state, closed=True),
            )
        if len(raw_resources) > MAX_DISCOVERY_TOOLS:
            return (
                Decision(
                    disposition="deny",
                    reason_code="DISCOVERY_RESOURCE_LIMIT_EXCEEDED",
                    rpc_code=ERR_DRIFT,
                    should_close=True,
                ),
                replace(state, closed=True),
            )

        seen_uris: set[str] = set()
        approved_res: dict[str, dict[str, Any]] = {}
        for item in raw_resources:
            if not isinstance(item, dict):
                return (
                    Decision(
                        disposition="deny",
                        reason_code="DISCOVERY_INVALID_RESOURCE_ENTRY",
                        rpc_code=ERR_DRIFT,
                        should_close=True,
                    ),
                    replace(state, closed=True),
                )
            uri = item.get("uri")
            if type(uri) is not str or not uri:
                return (
                    Decision(
                        disposition="deny",
                        reason_code="DISCOVERY_INVALID_RESOURCE_URI",
                        rpc_code=ERR_DRIFT,
                        should_close=True,
                    ),
                    replace(state, closed=True),
                )
            if uri in seen_uris:
                return (
                    Decision(
                        disposition="deny",
                        reason_code="DUPLICATE_RESOURCE_URI",
                        rpc_code=ERR_DRIFT,
                        should_close=True,
                    ),
                    replace(state, closed=True),
                )
            seen_uris.add(uri)

            if uri not in policy.resources:
                continue

            res_policy = policy.resources[uri]
            try:
                validated_res = validate_approved_resource_descriptor(
                    item, res_policy, policy.secrets.rules
                )
                res_digest = compute_resource_sha256(validated_res)
            except (DriftError, FirewallError) as exc:
                return (
                    Decision(
                        disposition="deny",
                        reason_code=exc.reason_code,
                        rpc_code=ERR_DRIFT,
                        should_close=True,
                    ),
                    replace(state, closed=True),
                )

            expected_res_digest = lock.resources.get(uri)
            if expected_res_digest is None or res_digest != expected_res_digest:
                return (
                    Decision(
                        disposition="deny",
                        reason_code="RESOURCE_DIGEST_MISMATCH",
                        rpc_code=ERR_DRIFT,
                        should_close=True,
                    ),
                    replace(state, closed=True),
                )
            approved_res[uri] = validated_res

        for required_uri in sorted(policy.resources.keys(), key=lambda s: s.encode("ascii")):
            if required_uri not in approved_res:
                return (
                    Decision(
                        disposition="deny",
                        reason_code="MISSING_APPROVED_RESOURCE",
                        rpc_code=ERR_DRIFT,
                        should_close=True,
                    ),
                    replace(state, closed=True),
                )

        ordered_resources = {
            uri: approved_res[uri]
            for uri in sorted(approved_res.keys(), key=lambda s: s.encode("ascii"))
        }

    next_state = replace(
        state,
        discovered_tools=ordered_tools,
        discovered_resources=ordered_resources,
    )
    return Decision(disposition="allow", reason_code="DISCOVERY_VERIFIED"), next_state


def _charge_attempt_budget(
    policy: Policy,
    state: FirewallState,
    now_monotonic: float,
    *,
    advance_sequence: bool = True,
) -> tuple[Decision | None, FirewallState]:
    """Charge rolling 60-second window and hard session attempt ceiling.

    Count denied calls too. Reject attempt N+1 and close on budget exhaustion.

    ``advance_sequence=False`` charges only the attempt counters (session ceiling and
    rolling window) without consuming a journal/trace sequence number. It is used for
    malformed attempts that are rejected before admission and therefore never produce
    journal or trace records.
    """
    cutoff = now_monotonic - _ROLLING_WINDOW_SECONDS
    active_timestamps = tuple(ts for ts in state.call_timestamps if ts > cutoff)

    next_attempts = state.session_attempts + 1
    next_seq = state.sequence + 1 if advance_sequence else state.sequence
    next_timestamps = active_timestamps + (now_monotonic,)

    if next_attempts > policy.limits.session_calls:
        closed_state = replace(
            state,
            sequence=next_seq,
            session_attempts=next_attempts,
            call_timestamps=next_timestamps,
            closed=True,
        )
        return (
            Decision(
                disposition="deny",
                reason_code="SESSION_BUDGET_EXCEEDED",
                rpc_code=ERR_BUDGET_EXCEEDED,
                should_close=True,
            ),
            closed_state,
        )

    if len(next_timestamps) > policy.limits.calls_per_minute:
        closed_state = replace(
            state,
            sequence=next_seq,
            session_attempts=next_attempts,
            call_timestamps=next_timestamps,
            closed=True,
        )
        return (
            Decision(
                disposition="deny",
                reason_code="RATE_LIMIT_EXCEEDED",
                rpc_code=ERR_BUDGET_EXCEEDED,
                should_close=True,
            ),
            closed_state,
        )

    updated = replace(
        state,
        sequence=next_seq,
        session_attempts=next_attempts,
        call_timestamps=next_timestamps,
    )
    return None, updated


def _deny_malformed_attempt(
    policy: Policy,
    state: FirewallState,
    now_monotonic: float,
    reason_code: str,
    *,
    tool_name: str | None,
) -> tuple[Decision, FirewallState]:
    """Deny a malformed attempt while still charging the attempt budgets.

    Malformed attempts never advance ``sequence`` (they are not admitted and produce no
    journal or trace record), but they count against the session ceiling and rolling
    window so they cannot be used to probe the firewall without limit. If the charge
    exhausts a budget, the budget denial (which closes the session) takes precedence.
    """
    budget_denial, charged_state = _charge_attempt_budget(
        policy, state, now_monotonic, advance_sequence=False
    )
    if budget_denial is not None:
        return replace(budget_denial, tool_name=tool_name), charged_state
    return (
        Decision(
            disposition="deny",
            reason_code=reason_code,
            rpc_code=ERR_INVALID_PARAMS,
            tool_name=tool_name,
        ),
        charged_state,
    )


def evaluate_tool_call(
    policy: Policy,
    lock: ToolLock,
    state: FirewallState,
    params: Any,
    now_monotonic: float,
) -> tuple[Decision, FirewallState]:
    """Evaluate a tools/call request purely against policy, lock, budgets, and taint."""
    del lock  # Lock binding verified at startup and discovery

    if state.closed:
        return (
            Decision(
                disposition="deny",
                reason_code="SESSION_CLOSED",
                rpc_code=ERR_POLICY_DENIED,
                tool_name=RESERVED_UNKNOWN_TOOL,
                should_close=True,
            ),
            state,
        )

    if not isinstance(params, dict):
        return _deny_malformed_attempt(
            policy, state, now_monotonic, "INVALID_CALL_PARAMS", tool_name=RESERVED_UNKNOWN_TOOL
        )

    extra_keys = set(params.keys()) - _CALL_PARAM_KEYS
    if extra_keys:
        return _deny_malformed_attempt(
            policy, state, now_monotonic, "FORBIDDEN_CALL_EXTENSION", tool_name=RESERVED_UNKNOWN_TOOL
        )

    raw_name = params.get("name")
    if type(raw_name) is not str or not raw_name:
        return _deny_malformed_attempt(
            policy, state, now_monotonic, "INVALID_TOOL_NAME", tool_name=RESERVED_UNKNOWN_TOOL
        )

    trace_tool_name = raw_name if raw_name in policy.tools else RESERVED_UNKNOWN_TOOL

    budget_denial, budgeted_state = _charge_attempt_budget(policy, state, now_monotonic)
    if budget_denial is not None:
        return replace(budget_denial, tool_name=trace_tool_name), budgeted_state

    tool_policy = policy.tools.get(raw_name)
    if tool_policy is None or raw_name not in budgeted_state.discovered_tools:
        return (
            Decision(
                disposition="deny",
                reason_code="TOOL_NOT_ALLOWED",
                rpc_code=ERR_POLICY_DENIED,
                tool_name=trace_tool_name,
            ),
            budgeted_state,
        )

    raw_args = params.get("arguments", {})
    try:
        clean_args = validate_tool_arguments(tool_policy, raw_args, policy.secrets.rules)
    except FirewallError as exc:
        return (
            Decision(
                disposition="deny",
                reason_code=exc.reason_code,
                rpc_code=exc.rpc_code,
                tool_name=tool_policy.name,
                tool_class=tool_policy.tool_class,
            ),
            budgeted_state,
        )

    # Consecutive identical (tool + canonical arguments) check
    fingerprint = af_json_sha256({"arguments": clean_args, "name": tool_policy.name})
    if fingerprint == budgeted_state.last_call_fingerprint:
        new_consecutive = budgeted_state.consecutive_count + 1
    else:
        new_consecutive = 1

    tracked_state = replace(
        budgeted_state,
        last_call_fingerprint=fingerprint,
        consecutive_count=new_consecutive,
    )

    if new_consecutive > policy.limits.max_consecutive:
        return (
            Decision(
                disposition="deny",
                reason_code="CONSECUTIVE_LIMIT_EXCEEDED",
                rpc_code=ERR_BUDGET_EXCEEDED,
                tool_name=tool_policy.name,
                tool_class=tool_policy.tool_class,
                should_close=True,
            ),
            replace(tracked_state, closed=True),
        )

    # Preset, supervisor availability, and taint checks for sinks
    if tool_policy.tool_class in ("write", "network_egress"):
        if policy.preset != "restricted":
            return (
                Decision(
                    disposition="deny",
                    reason_code="PRESET_DENIED",
                    rpc_code=ERR_POLICY_DENIED,
                    tool_name=tool_policy.name,
                    tool_class=tool_policy.tool_class,
                ),
                tracked_state,
            )
        if not tracked_state.supervisor_available:
            return (
                Decision(
                    disposition="deny",
                    reason_code="SUPERVISOR_UNAVAILABLE",
                    rpc_code=ERR_POLICY_DENIED,
                    tool_name=tool_policy.name,
                    tool_class=tool_policy.tool_class,
                ),
                tracked_state,
            )
        if tracked_state.tainted and tool_policy.tool_class in policy.taint.block:
            return (
                Decision(
                    disposition="deny",
                    reason_code="TAINTED",
                    rpc_code=ERR_POLICY_DENIED,
                    tool_name=tool_policy.name,
                    tool_class=tool_policy.tool_class,
                ),
                tracked_state,
            )

    sets_taint = tool_policy.tool_class == policy.taint.on
    next_state = replace(tracked_state, tainted=tracked_state.tainted or sets_taint)

    return (
        Decision(
            disposition="allow",
            reason_code="ALLOWED",
            tool_name=tool_policy.name,
            tool_class=tool_policy.tool_class,
            sanitized_arguments=clean_args,
            sets_taint=sets_taint,
        ),
        next_state,
    )


def evaluate_tool_result(policy: Policy, raw_result: Any) -> Decision:
    """Validate and sanitize an upstream tools/call result before releasing it downstream."""
    if not isinstance(raw_result, dict):
        return Decision(
            disposition="deny",
            reason_code="UNSAFE_RESULT_TYPE",
            rpc_code=ERR_UNSAFE_RESULT,
        )

    extra_keys = set(raw_result.keys()) - _RESULT_ALLOWED_KEYS
    if extra_keys:
        return Decision(
            disposition="deny",
            reason_code="UNSAFE_RESULT_EXTRA_FIELDS",
            rpc_code=ERR_UNSAFE_RESULT,
        )

    if "content" not in raw_result or not isinstance(raw_result["content"], list):
        return Decision(
            disposition="deny",
            reason_code="UNSAFE_RESULT_MISSING_CONTENT",
            rpc_code=ERR_UNSAFE_RESULT,
        )

    is_error = raw_result.get("isError", False)
    if type(is_error) is not bool:
        return Decision(
            disposition="deny",
            reason_code="UNSAFE_RESULT_INVALID_IS_ERROR",
            rpc_code=ERR_UNSAFE_RESULT,
        )

    text_blocks: list[str] = []
    for block in raw_result["content"]:
        if not isinstance(block, dict):
            return Decision(
                disposition="deny",
                reason_code="UNSAFE_RESULT_CONTENT_BLOCK",
                rpc_code=ERR_UNSAFE_RESULT,
            )
        if frozenset(block.keys()) != _CONTENT_TEXT_KEYS or block.get("type") != "text":
            return Decision(
                disposition="deny",
                reason_code="UNSAFE_RESULT_CONTENT_TYPE",
                rpc_code=ERR_UNSAFE_RESULT,
            )
        text = block.get("text")
        if type(text) is not str:
            return Decision(
                disposition="deny",
                reason_code="UNSAFE_RESULT_TEXT_TYPE",
                rpc_code=ERR_UNSAFE_RESULT,
            )
        if contains_surrogate(text) or contains_bidi_control(text) or contains_unsafe_control(text):
            return Decision(
                disposition="deny",
                reason_code="UNSAFE_RESULT_UNICODE",
                rpc_code=ERR_UNSAFE_RESULT,
            )
        text_blocks.append(text)

    sanitized_text, redacted = scan_response_blocks(text_blocks, policy.secrets.rules)
    if len(sanitized_text.encode("utf-8")) > policy.limits.result_bytes:
        return Decision(
            disposition="deny",
            reason_code="RESULT_TOO_LARGE",
            rpc_code=ERR_UNSAFE_RESULT,
            redacted=redacted,
        )

    return Decision(
        disposition="allow",
        reason_code="RESULT_REDACTED" if redacted else "RESULT_OK",
        sanitized_text=sanitized_text,
        redacted=redacted,
        is_error_result=is_error,
    )


def evaluate_resource_read(
    policy: Policy,
    lock: ToolLock,
    state: FirewallState,
    params: Any,
    now_monotonic: float,
) -> tuple[Decision, FirewallState]:
    """Evaluate a v2 opt-in literal resources/read request (always sets taint before read)."""
    del lock
    if not policy.resources_enabled:
        return (
            Decision(
                disposition="deny",
                reason_code="METHOD_DISABLED",
                rpc_code=ERR_METHOD_NOT_FOUND,
            ),
            state,
        )
    if state.closed:
        return (
            Decision(
                disposition="deny",
                reason_code="SESSION_CLOSED",
                rpc_code=ERR_POLICY_DENIED,
                should_close=True,
            ),
            state,
        )
    if not isinstance(params, dict) or frozenset(params.keys()) != _RESOURCE_READ_PARAM_KEYS:
        return _deny_malformed_attempt(
            policy, state, now_monotonic, "INVALID_RESOURCE_PARAMS", tool_name=None
        )
    uri = params.get("uri")
    if type(uri) is not str or not uri:
        return _deny_malformed_attempt(
            policy, state, now_monotonic, "INVALID_RESOURCE_URI", tool_name=None
        )

    budget_denial, budgeted_state = _charge_attempt_budget(policy, state, now_monotonic)
    if budget_denial is not None:
        return budget_denial, budgeted_state

    if uri not in policy.resources or uri not in budgeted_state.discovered_resources:
        return (
            Decision(
                disposition="deny",
                reason_code="RESOURCE_NOT_ALLOWED",
                rpc_code=ERR_POLICY_DENIED,
            ),
            budgeted_state,
        )

    fingerprint = af_json_sha256({"method": "resources/read", "uri": uri})
    new_consecutive = (
        budgeted_state.consecutive_count + 1
        if fingerprint == budgeted_state.last_call_fingerprint
        else 1
    )
    tracked_state = replace(
        budgeted_state,
        last_call_fingerprint=fingerprint,
        consecutive_count=new_consecutive,
    )
    if new_consecutive > policy.limits.max_consecutive:
        return (
            Decision(
                disposition="deny",
                reason_code="CONSECUTIVE_LIMIT_EXCEEDED",
                rpc_code=ERR_BUDGET_EXCEEDED,
                should_close=True,
            ),
            replace(tracked_state, closed=True),
        )

    # resources/read always sets untrusted_read taint before dispatch
    next_state = replace(tracked_state, tainted=True)
    return (
        Decision(
            disposition="allow",
            reason_code="RESOURCE_ALLOWED",
            tool_class="untrusted_read",
            sanitized_arguments={"uri": uri},
            sets_taint=True,
        ),
        next_state,
    )


def evaluate_resource_result(
    policy: Policy,
    expected_uri: str,
    raw_result: Any,
) -> Decision:
    """Validate and sanitize an upstream v2 resources/read result."""
    res_policy = policy.resources.get(expected_uri)
    if res_policy is None:
        return Decision(
            disposition="deny",
            reason_code="RESOURCE_NOT_ALLOWED",
            rpc_code=ERR_POLICY_DENIED,
        )

    if not isinstance(raw_result, dict) or frozenset(raw_result.keys()) != {"contents"}:
        return Decision(
            disposition="deny",
            reason_code="UNSAFE_RESOURCE_RESULT",
            rpc_code=ERR_UNSAFE_RESULT,
        )

    contents = raw_result.get("contents")
    if not isinstance(contents, list) or len(contents) != 1:
        return Decision(
            disposition="deny",
            reason_code="UNSAFE_RESOURCE_CONTENTS",
            rpc_code=ERR_UNSAFE_RESULT,
        )

    item = contents[0]
    if not isinstance(item, dict):
        return Decision(
            disposition="deny",
            reason_code="UNSAFE_RESOURCE_ITEM",
            rpc_code=ERR_UNSAFE_RESULT,
        )
    keys = frozenset(item.keys())
    if not keys.issubset(_RESOURCE_ITEM_ALLOWED_KEYS) or "uri" not in keys or "text" not in keys:
        return Decision(
            disposition="deny",
            reason_code="UNSAFE_RESOURCE_FIELDS",
            rpc_code=ERR_UNSAFE_RESULT,
        )
    if item["uri"] != expected_uri:
        return Decision(
            disposition="deny",
            reason_code="RESOURCE_URI_MISMATCH",
            rpc_code=ERR_UNSAFE_RESULT,
        )
    text = item["text"]
    if (
        type(text) is not str
        or contains_surrogate(text)
        or contains_bidi_control(text)
        or contains_unsafe_control(text)
    ):
        return Decision(
            disposition="deny",
            reason_code="UNSAFE_RESOURCE_TEXT",
            rpc_code=ERR_UNSAFE_RESULT,
        )

    sanitized_text, redacted = scan_response_blocks([text], policy.secrets.rules)
    cap = min(res_policy.max_bytes, policy.limits.result_bytes)
    if len(sanitized_text.encode("utf-8")) > cap:
        return Decision(
            disposition="deny",
            reason_code="RESULT_TOO_LARGE",
            rpc_code=ERR_UNSAFE_RESULT,
            redacted=redacted,
        )

    return Decision(
        disposition="allow",
        reason_code="RESULT_REDACTED" if redacted else "RESULT_OK",
        sanitized_text=sanitized_text,
        redacted=redacted,
    )


def evaluate_frame_decision(
    policy: Policy,
    lock: ToolLock,
    state: FirewallState,
    frame: dict[str, Any],
    now_monotonic: float,
) -> tuple[Decision, FirewallState]:
    """Pure top-level decision function for Python API callers (docs/PLAN.md)."""
    if type(frame) is not dict:
        return (
            Decision(
                disposition="deny",
                reason_code="INVALID_FRAME_METHOD",
                rpc_code=ERR_INVALID_PARAMS,
            ),
            state,
        )

    if state.closed:
        return (
            Decision(
                disposition="deny",
                reason_code="SESSION_CLOSED",
                rpc_code=ERR_POLICY_DENIED,
                should_close=True,
            ),
            state,
        )

    method = frame.get("method")
    if type(method) is not str:
        return (
            Decision(
                disposition="deny",
                reason_code="INVALID_FRAME_METHOD",
                rpc_code=ERR_INVALID_PARAMS,
            ),
            state,
        )

    if method == "ping":
        return Decision(disposition="allow", reason_code="PING_LOCAL"), state

    if method == "tools/list":
        params = frame.get("params")
        if params is not None and params != {}:
            return (
                Decision(
                    disposition="deny",
                    reason_code="UNSUPPORTED_CLIENT_CURSOR",
                    rpc_code=ERR_INVALID_PARAMS,
                ),
                state,
            )
        return Decision(disposition="allow", reason_code="TOOLS_LIST_SNAPSHOT"), state

    if method == "tools/call":
        return evaluate_tool_call(policy, lock, state, frame.get("params"), now_monotonic)

    if method == "resources/list":
        if not policy.resources_enabled:
            return (
                Decision(
                    disposition="deny",
                    reason_code="METHOD_DISABLED",
                    rpc_code=ERR_METHOD_NOT_FOUND,
                ),
                state,
            )
        params = frame.get("params")
        if params is not None and params != {}:
            return (
                Decision(
                    disposition="deny",
                    reason_code="UNSUPPORTED_CLIENT_CURSOR",
                    rpc_code=ERR_INVALID_PARAMS,
                ),
                state,
            )
        return Decision(disposition="allow", reason_code="RESOURCES_LIST_SNAPSHOT"), state

    if method == "resources/read":
        return evaluate_resource_read(policy, lock, state, frame.get("params"), now_monotonic)

    return (
        Decision(
            disposition="deny",
            reason_code="METHOD_DISABLED",
            rpc_code=ERR_METHOD_NOT_FOUND,
        ),
        state,
    )
