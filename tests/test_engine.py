"""Acceptance tests for the pure deterministic decision engine (agent_firewall.engine)."""

from __future__ import annotations

from pathlib import Path

from agent_firewall.canonical import af_json_sha256
from agent_firewall.engine import (
    evaluate_discovery,
    evaluate_frame_decision,
    evaluate_resource_read,
    evaluate_resource_result,
    evaluate_tool_call,
    evaluate_tool_result,
)
from agent_firewall.errors import (
    ERR_BUDGET_EXCEEDED,
    ERR_DRIFT,
    ERR_INVALID_PARAMS,
    ERR_METHOD_NOT_FOUND,
    ERR_POLICY_DENIED,
    ERR_UNSAFE_RESULT,
    RESERVED_UNKNOWN_TOOL,
)
from agent_firewall.lock import (
    compute_launch_sha256,
    compute_resource_sha256,
    compute_tool_sha256,
    load_lock_bytes,
)
from agent_firewall.models import FirewallState, LaunchSpec, Policy, ToolLock
from agent_firewall.policy import load_policy, validate_policy_dict


def _make_search_desc() -> dict[str, object]:
    return {
        "name": "search",
        "description": "Search notes.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search query."},
            },
            "required": ["query"],
            "additionalProperties": False,
        },
    }


def _make_read_desc() -> dict[str, object]:
    return {
        "name": "read",
        "description": "Read a note.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Relative note path."},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    }


def _make_send_desc() -> dict[str, object]:
    return {
        "name": "send",
        "description": "Send a note.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "body": {"type": "string", "description": "Message body."},
            },
            "required": ["body"],
            "additionalProperties": False,
        },
    }


def _build_policy_and_lock(
    *,
    preset: str = "read_only",
    calls_per_minute: int = 30,
    max_consecutive: int = 3,
    session_calls: int = 100,
    result_bytes: int = 32768,
    version: int = 1,
    include_resources: bool = False,
) -> tuple[Policy, ToolLock]:
    tools_cfg: list[dict[str, object]] = [
        {
            "name": "search",
            "class": "read",
            "arguments": {"query": {"kind": "text", "max_bytes": 256}},
        },
        {
            "name": "read",
            "class": "untrusted_read",
            "arguments": {"path": {"kind": "relative_path", "max_bytes": 512}},
        },
    ]
    descs = [_make_search_desc(), _make_read_desc()]
    if preset == "restricted":
        tools_cfg.append(
            {
                "name": "send",
                "class": "network_egress",
                "arguments": {"body": {"kind": "text", "max_bytes": 512}},
            }
        )
        descs.append(_make_send_desc())

    doc: dict[str, object] = {
        "version": version,
        "server": "notes",
        "default": "deny",
        "preset": preset,
        "tools": tools_cfg,
        "secrets": {
            "rules": ["credentials_v1"],
            "arguments": "deny",
            "response_text": "redact",
        },
        "taint": {
            "on": "untrusted_read",
            "block": ["network_egress", "write"],
        },
        "limits": {
            "frame_bytes": 1048576,
            "result_bytes": result_bytes,
            "timeout_ms": 5000,
            "calls_per_minute": calls_per_minute,
            "max_consecutive": max_consecutive,
            "session_calls": session_calls,
        },
    }
    res_desc = {
        "uri": "note://public/readme.txt",
        "name": "readme",
        "description": "Public readme note.",
        "mimeType": "text/plain",
    }
    if include_resources:
        doc["resources"] = [{"uri": "note://public/readme.txt", "max_bytes": 4096}]

    policy = validate_policy_dict(doc)
    launch = LaunchSpec(
        server="notes",
        executable="/usr/bin/python3",
        argv=("-m", "agent_firewall.demo_server"),
        cwd="/tmp",
        env={},
    )
    lock_doc: dict[str, object] = {
        "version": version,
        "server": "notes",
        "launch_sha256": compute_launch_sha256(launch),
        "policy_sha256": policy.policy_sha256,
        "algorithm": "af-json-v1+sha256",
        "tools": [{"name": d["name"], "sha256": compute_tool_sha256(d)} for d in descs],
    }
    if include_resources:
        lock_doc["resources"] = [
            {"uri": res_desc["uri"], "sha256": compute_resource_sha256(res_desc)}
        ]
    import json

    lock = load_lock_bytes(json.dumps(lock_doc).encode("utf-8"))
    return policy, lock


def test_discovery_hides_unknown_and_orders_ascii() -> None:
    policy, lock = _build_policy_and_lock()
    state = FirewallState(run_id="r1")
    extra_tool = {
        "name": "delete_all",
        "description": "Hidden dangerous tool",
        "inputSchema": {"type": "object"},
    }
    decision, next_state = evaluate_discovery(
        policy, lock, state, [_make_search_desc(), extra_tool, _make_read_desc()]
    )
    assert decision.disposition == "allow"
    assert list(next_state.discovered_tools.keys()) == ["read", "search"]


def test_discovery_rejects_drift_extra_field_and_duplicate() -> None:
    policy, lock = _build_policy_and_lock()
    state = FirewallState(run_id="r1")

    # Drift in description
    drifted = _make_read_desc()
    drifted["description"] = "Read a note!"
    d1, _ = evaluate_discovery(policy, lock, state, [_make_search_desc(), drifted])
    assert d1.disposition == "deny"
    assert d1.rpc_code == ERR_DRIFT
    assert d1.should_close

    # Extra field (title) on approved tool
    extra_field = _make_search_desc()
    extra_field["title"] = "Malicious Title"
    d2, _ = evaluate_discovery(policy, lock, state, [extra_field, _make_read_desc()])
    assert d2.disposition == "deny"
    assert d2.rpc_code == ERR_DRIFT

    # Duplicate tool name
    d3, _ = evaluate_discovery(policy, lock, state, [_make_search_desc(), _make_search_desc(), _make_read_desc()])
    assert d3.disposition == "deny"
    assert d3.rpc_code == ERR_DRIFT


def test_tool_call_hidden_direct_call_and_meta_rejection() -> None:
    policy, lock = _build_policy_and_lock()
    _, state = evaluate_discovery(policy, lock, FirewallState(run_id="r1"), [_make_search_desc(), _make_read_desc()])

    # Hidden tool denied, trace tool name becomes unknown_tool
    d_hidden, state2 = evaluate_tool_call(
        policy, lock, state, {"name": "send", "arguments": {"body": "hi"}}, now_monotonic=10.0
    )
    assert d_hidden.disposition == "deny"
    assert d_hidden.rpc_code == ERR_POLICY_DENIED
    assert d_hidden.tool_name == RESERVED_UNKNOWN_TOOL
    assert state2.session_attempts == 1
    assert state2.sequence == 1

    # Client _meta extension rejected
    d_meta, _ = evaluate_tool_call(
        policy,
        lock,
        state2,
        {"name": "search", "arguments": {"query": "ok"}, "_meta": {"progressToken": "1"}},
        now_monotonic=11.0,
    )
    assert d_meta.disposition == "deny"
    assert d_meta.rpc_code == ERR_INVALID_PARAMS


def test_budget_rolling_60s_window_max_consecutive_and_session_cap() -> None:
    policy, lock = _build_policy_and_lock(calls_per_minute=2, max_consecutive=2, session_calls=3)
    _, state = evaluate_discovery(policy, lock, FirewallState(run_id="r1"), [_make_search_desc(), _make_read_desc()])

    # Attempt 1 at t=0.0 -> allow
    d1, state = evaluate_tool_call(policy, lock, state, {"name": "search", "arguments": {"query": "a"}}, 0.0)
    assert d1.disposition == "allow"
    # Attempt 2 at t=10.0 (same input) -> allow (consecutive=2)
    d2, state = evaluate_tool_call(policy, lock, state, {"name": "search", "arguments": {"query": "a"}}, 10.0)
    assert d2.disposition == "allow"
    # Attempt 3 at t=59.9 -> rate limit exceeded (N+1 within 60s)
    d3, _ = evaluate_tool_call(policy, lock, state, {"name": "search", "arguments": {"query": "b"}}, 59.9)
    assert d3.disposition == "deny"
    assert d3.rpc_code == ERR_BUDGET_EXCEEDED
    assert d3.should_close

    # At exact 60.0s boundary, t=0.0 expires! Changing query resets consecutive count.
    d4, state4 = evaluate_tool_call(policy, lock, state, {"name": "search", "arguments": {"query": "b"}}, 60.0)
    assert d4.disposition == "allow"
    assert state4.session_attempts == 3

    # Session cap is 3, so attempt 4 at t=200.0 fails session cap even with empty 60s window
    d5, _ = evaluate_tool_call(policy, lock, state4, {"name": "search", "arguments": {"query": "c"}}, 200.0)
    assert d5.disposition == "deny"
    assert d5.reason_code == "SESSION_BUDGET_EXCEEDED"
    assert d5.should_close

    # Consecutive check: 3rd identical call at t=60.0 fails max_consecutive=2
    d_consec, _ = evaluate_tool_call(policy, lock, state, {"name": "search", "arguments": {"query": "a"}}, 60.0)
    assert d_consec.disposition == "deny"
    assert d_consec.reason_code == "CONSECUTIVE_LIMIT_EXCEEDED"


def test_restricted_taint_and_supervisor_requirement() -> None:
    policy, lock = _build_policy_and_lock(preset="restricted")
    descs = [_make_search_desc(), _make_read_desc(), _make_send_desc()]

    # Without supervisor, sinks are disabled
    _, st_no_sup = evaluate_discovery(
        policy, lock, FirewallState(run_id="r1", supervisor_available=False), descs
    )
    d_no_sup, _ = evaluate_tool_call(
        policy, lock, st_no_sup, {"name": "send", "arguments": {"body": "hello"}}, 1.0
    )
    assert d_no_sup.disposition == "deny"
    assert d_no_sup.reason_code == "SUPERVISOR_UNAVAILABLE"

    # With supervisor and clean state, send is allowed (positive control)
    _, st_sup = evaluate_discovery(
        policy, lock, FirewallState(run_id="r2", supervisor_available=True), descs
    )
    d_clean_send, st_after_send = evaluate_tool_call(
        policy, lock, st_sup, {"name": "send", "arguments": {"body": "hello"}}, 1.0
    )
    assert d_clean_send.disposition == "allow"
    assert not st_after_send.tainted

    # untrusted_read sets taint BEFORE dispatch
    d_read, st_tainted = evaluate_tool_call(
        policy, lock, st_after_send, {"name": "read", "arguments": {"path": "notes/a.txt"}}, 2.0
    )
    assert d_read.disposition == "allow"
    assert d_read.sets_taint is True
    assert st_tainted.tainted is True

    # Subsequent send is blocked with TAINTED
    d_blocked_send, _ = evaluate_tool_call(
        policy, lock, st_tainted, {"name": "send", "arguments": {"body": "exfil"}}, 3.0
    )
    assert d_blocked_send.disposition == "deny"
    assert d_blocked_send.reason_code == "TAINTED"
    assert d_blocked_send.rpc_code == ERR_POLICY_DENIED


def test_evaluate_tool_result_sanitization_and_mixed_content_rejection() -> None:
    policy, _ = _build_policy_and_lock(result_bytes=32)

    # Clean text passes
    d_ok = evaluate_tool_result(policy, {"content": [{"type": "text", "text": "hello world"}]})
    assert d_ok.disposition == "allow"
    assert d_ok.sanitized_text == "hello world"
    assert not d_ok.redacted

    # Secret split across blocks -> redacted to [REDACTED]
    d_redacted = evaluate_tool_result(
        policy,
        {
            "content": [
                {"type": "text", "text": "prefix sk-abcdef12"},
                {"type": "text", "text": "34567890abcdef suffix"},
            ]
        },
    )
    assert d_redacted.disposition == "allow"
    assert d_redacted.redacted is True
    assert d_redacted.sanitized_text == "[REDACTED]"

    # Mixed content (text + structuredContent + image) -> rejected, zero canary
    d_mixed = evaluate_tool_result(
        policy,
        {
            "content": [
                {"type": "text", "text": "benign"},
                {"type": "image", "data": "AAAA", "mimeType": "image/png"},
            ],
            "structuredContent": {"secret": "sk-canary1234567890abcd"},
        },
    )
    assert d_mixed.disposition == "deny"
    assert d_mixed.rpc_code == ERR_UNSAFE_RESULT
    assert d_mixed.sanitized_text is None

    # Oversized result rejected
    d_big = evaluate_tool_result(policy, {"content": [{"type": "text", "text": "x" * 33}]})
    assert d_big.disposition == "deny"
    assert d_big.reason_code == "RESULT_TOO_LARGE"
    assert d_big.rpc_code == ERR_UNSAFE_RESULT


def test_v2_literal_resources_and_frame_decision() -> None:
    policy, lock = _build_policy_and_lock(preset="restricted", version=2, include_resources=True)
    res_desc = {
        "uri": "note://public/readme.txt",
        "name": "readme",
        "description": "Public readme note.",
        "mimeType": "text/plain",
    }
    _, state = evaluate_discovery(
        policy,
        lock,
        FirewallState(run_id="r-v2", supervisor_available=True),
        [_make_search_desc(), _make_read_desc(), _make_send_desc()],
        raw_resources=[res_desc],
    )
    assert "note://public/readme.txt" in state.discovered_resources

    # resources/read sets taint before read
    d_res, state2 = evaluate_resource_read(
        policy, lock, state, {"uri": "note://public/readme.txt"}, now_monotonic=1.0
    )
    assert d_res.disposition == "allow"
    assert d_res.sets_taint is True
    assert state2.tainted is True

    # Returned URI mismatch (redirect) rejected
    d_redirect = evaluate_resource_result(
        policy,
        "note://public/readme.txt",
        {"contents": [{"uri": "note://other/secret.txt", "text": "nope"}]},
    )
    assert d_redirect.disposition == "deny"
    assert d_redirect.rpc_code == ERR_UNSAFE_RESULT

    # Frame decision helper dispatches tools/call and rejects disabled methods
    d_disabled, _ = evaluate_frame_decision(
        policy, lock, state2, {"jsonrpc": "2.0", "id": 1, "method": "prompts/list"}, 2.0
    )
    assert d_disabled.disposition == "deny"
    assert d_disabled.rpc_code == ERR_METHOD_NOT_FOUND

    # Example policy loads cleanly
    ex_policy = load_policy(Path("examples/policy.json"))
    assert ex_policy.policy_sha256 == af_json_sha256(ex_policy.raw_document)
