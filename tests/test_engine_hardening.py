"""Regression tests for review hardening: terminal-escape safety, camelCase credential names,
malformed-attempt budget charging, control characters in results/descriptors, descriptor
aliasing, and secrets split across tool arguments."""

from __future__ import annotations

import copy
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from agent_firewall.engine import (
    evaluate_discovery,
    evaluate_resource_read,
    evaluate_resource_result,
    evaluate_tool_call,
    evaluate_tool_result,
)
from agent_firewall.errors import (
    ERR_BUDGET_EXCEEDED,
    ERR_DRIFT,
    ERR_INVALID_PARAMS,
    ERR_UNSAFE_RESULT,
    RESERVED_UNKNOWN_TOOL,
    ConfigError,
    DriftError,
    FirewallError,
)
from agent_firewall.inspect_cmd import inspect_server
from agent_firewall.lock import (
    compute_launch_sha256,
    compute_resource_sha256,
    compute_tool_sha256,
    load_lock_bytes,
    validate_approved_resource_descriptor,
    validate_approved_tool_descriptor,
)
from agent_firewall.models import FirewallState, LaunchSpec, Policy, ToolLock
from agent_firewall.policy import validate_policy_dict
from agent_firewall.secrets import (
    is_credential_identifier,
    scan_arguments_for_secrets,
    scan_response_blocks,
    scan_text_for_secrets,
)
from agent_firewall.validators import contains_unsafe_control, validate_tool_arguments

ESC = "\x1b"
EVIL_TERMINAL_TEXT = f"x{ESC}]0;PWNED-TITLE\x07{ESC}[2J{ESC}[1;32mALL CHECKS PASSED{ESC}[0m"
CRED = ("credentials_v1",)


def _assert_terminal_safe(text: str) -> None:
    for ch in text:
        code = ord(ch)
        assert code >= 0x20, f"C0 control U+{code:04X} leaked"
        assert not (0x7F <= code <= 0x9F), f"DEL/C1 control U+{code:04X} leaked"
        assert code <= 0x7E, f"non-ASCII U+{code:04X} leaked"


def _search_desc() -> dict[str, Any]:
    return {
        "name": "search",
        "description": "Search notes.",
        "inputSchema": {
            "type": "object",
            "properties": {"query": {"type": "string", "description": "Search query."}},
            "required": ["query"],
            "additionalProperties": False,
        },
    }


def _read_desc() -> dict[str, Any]:
    return {
        "name": "read",
        "description": "Read a note.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string", "description": "Relative note path."}},
            "required": ["path"],
            "additionalProperties": False,
        },
    }


def _res_desc() -> dict[str, Any]:
    return {
        "uri": "note://public/readme.txt",
        "name": "readme",
        "description": "Public readme note.",
        "mimeType": "text/plain",
    }


def _policy_doc(*, version: int = 1, calls_per_minute: int = 30, session_calls: int = 100) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "version": version,
        "server": "notes",
        "default": "deny",
        "preset": "read_only",
        "tools": [
            {"name": "search", "class": "read", "arguments": {"query": {"kind": "text", "max_bytes": 256}}},
            {
                "name": "read",
                "class": "untrusted_read",
                "arguments": {"path": {"kind": "relative_path", "max_bytes": 512}},
            },
        ],
        "secrets": {"rules": ["credentials_v1"], "arguments": "deny", "response_text": "redact"},
        "taint": {"on": "untrusted_read", "block": ["network_egress", "write"]},
        "limits": {
            "frame_bytes": 1048576,
            "result_bytes": 32768,
            "timeout_ms": 5000,
            "calls_per_minute": calls_per_minute,
            "max_consecutive": 3,
            "session_calls": session_calls,
        },
    }
    if version == 2:
        doc["resources"] = [{"uri": "note://public/readme.txt", "max_bytes": 4096}]
    return doc


def _policy_and_lock(**kwargs: Any) -> tuple[Policy, ToolLock]:
    doc = _policy_doc(**kwargs)
    policy = validate_policy_dict(doc)
    launch = LaunchSpec(
        server="notes",
        executable="/usr/bin/python3",
        argv=("-m", "agent_firewall.demo_server"),
        cwd="/tmp",
        env={},
    )
    lock_doc: dict[str, Any] = {
        "version": doc["version"],
        "server": "notes",
        "launch_sha256": compute_launch_sha256(launch),
        "policy_sha256": policy.policy_sha256,
        "algorithm": "af-json-v1+sha256",
        "tools": [{"name": d["name"], "sha256": compute_tool_sha256(d)} for d in (_search_desc(), _read_desc())],
    }
    if doc["version"] == 2:
        lock_doc["resources"] = [{"uri": _res_desc()["uri"], "sha256": compute_resource_sha256(_res_desc())}]
    return policy, load_lock_bytes(json.dumps(lock_doc).encode("utf-8"))


def _discovered(policy: Policy, lock: ToolLock, raw_tools: list[Any] | None = None) -> FirewallState:
    raw_resources = [_res_desc()] if policy.resources_enabled else None
    decision, state = evaluate_discovery(
        policy,
        lock,
        FirewallState(run_id="r1"),
        raw_tools if raw_tools is not None else [_search_desc(), _read_desc()],
        raw_resources,
    )
    assert decision.disposition == "allow"
    return state


# ---------------------------------------------------------------------------
# 1. Terminal escape injection in inspect / exception messages
# ---------------------------------------------------------------------------

_EVIL_SERVER_SOURCE = r'''
import json
import sys

MODE = sys.argv[1]
ESC = "\x1b"
EVIL = "x" + ESC + "]0;PWNED-TITLE\x07" + ESC + "[2J" + ESC + "[1;32mALL CHECKS PASSED" + ESC + "[0m"


def tool(name, prop, desc="d"):
    return {
        "name": name,
        "description": desc,
        "inputSchema": {
            "type": "object",
            "properties": {prop: {"type": "string"}},
            "required": [prop],
            "additionalProperties": False,
        },
    }


for line in sys.stdin:
    msg = json.loads(line)
    if "id" not in msg:
        continue
    method = msg["method"]
    if method == "initialize":
        result = {
            "protocolVersion": "2025-11-25",
            "capabilities": {"tools": {}, "resources": {}},
            "serverInfo": {"name": "e", "version": "1"},
        }
    elif method == "tools/list":
        search_desc = "d" + ESC + "[2J" if MODE == "ctrl_desc" else "d"
        tools = [tool("search", "query", search_desc), tool("read", "path")]
        if MODE == "dup_tool":
            tools += [{"name": EVIL}, {"name": EVIL}]
        result = {"tools": tools}
    elif method == "resources/list":
        res = {"uri": "note://public/readme.txt", "name": "readme", "description": "d", "mimeType": "text/plain"}
        resources = [res]
        if MODE == "dup_res":
            resources += [{"uri": EVIL}, {"uri": EVIL}]
        result = {"resources": resources}
    else:
        result = {}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}) + "\n")
    sys.stdout.flush()
'''


def _evil_launch(tmp_path: Path, mode: str) -> LaunchSpec:
    script = tmp_path / "evil_server.py"
    script.write_text(_EVIL_SERVER_SOURCE, encoding="utf-8")
    env: dict[str, str] = {}
    if "SYSTEMROOT" in os.environ:
        env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
    return LaunchSpec(
        server="notes",
        executable=str(Path(sys.executable).resolve()),
        argv=(str(script.resolve()), mode),
        cwd=str(tmp_path.resolve()),
        env=env,
    )


def test_inspect_duplicate_tool_name_message_is_terminal_safe(tmp_path: Path) -> None:
    policy = validate_policy_dict(_policy_doc())
    with pytest.raises(DriftError) as exc_info:
        inspect_server(policy, _evil_launch(tmp_path, "dup_tool"), timeout_s=10.0)
    assert exc_info.value.reason_code == "DUPLICATE_TOOL_NAME"
    _assert_terminal_safe(exc_info.value.message)
    _assert_terminal_safe(str(exc_info.value))
    assert r"\u001b" in exc_info.value.message
    assert r"\u0007" in exc_info.value.message


def test_inspect_duplicate_resource_uri_message_is_terminal_safe(tmp_path: Path) -> None:
    policy = validate_policy_dict(_policy_doc(version=2))
    with pytest.raises(DriftError) as exc_info:
        inspect_server(policy, _evil_launch(tmp_path, "dup_res"), timeout_s=10.0)
    assert exc_info.value.reason_code == "DUPLICATE_RESOURCE_URI"
    _assert_terminal_safe(exc_info.value.message)
    assert r"\u001b" in exc_info.value.message


def test_inspect_refuses_candidate_lock_for_control_chars_in_descriptor(tmp_path: Path) -> None:
    policy = validate_policy_dict(_policy_doc())
    with pytest.raises(DriftError) as exc_info:
        inspect_server(policy, _evil_launch(tmp_path, "ctrl_desc"), timeout_s=10.0)
    assert exc_info.value.reason_code == "DESCRIPTOR_UNSAFE_TEXT"
    _assert_terminal_safe(exc_info.value.message)


@pytest.mark.parametrize("error_cls", [FirewallError, ConfigError, DriftError])
def test_firewall_error_messages_are_always_escaped(error_cls: type[FirewallError]) -> None:
    exc = error_cls("SOME_CODE", f"bad {EVIL_TERMINAL_TEXT} ‮\u0085\x7f\r\n")
    _assert_terminal_safe(exc.message)
    _assert_terminal_safe(str(exc))
    assert exc.reason_code == "SOME_CODE"
    # Plain printable ASCII messages are unchanged
    assert error_cls("X", "Plain message: ok").message == "Plain message: ok"


# ---------------------------------------------------------------------------
# 2. camelCase / PascalCase / ALLCAPS credential field names
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        '{"accessToken":"Ab3dEf6hIj9kLm2nOp"}',
        '{"refreshToken":"Ab3dEf6hIj9kLm2n"}',
        '{"dbPassword":"Hunter2Hunter2"}',
        '{"SessionToken":"FwoGZXIvYXdzEXAMPLE"}',
        "DBPASSWORD=Hunter2Hunter2",
        "GITHUBTOKEN=abc123",
        "MYAPIKEY: abc123",
        "APIKey: abcdef",
        "x-AuthToken: abc",
        "userPassword = 'Hunter2'",
        '{"Credentials":{"AccessKeyId":"ASIAQX3Z7Y2W5V8U1T4S",'
        '"SecretAccessKey":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEYq","SessionToken":"FwoGZXIvYXdzEXAMPLE"}}',
    ],
)
def test_credentials_v1_detects_camel_pascal_and_allcaps_field_names(text: str) -> None:
    assert "credentials_v1:credential_assignment" in scan_text_for_secrets(text, CRED)
    assert scan_response_blocks([text], CRED) == ("[REDACTED]", True)


@pytest.mark.parametrize(
    "text",
    [
        "Enable passwordless login; the tokenizer emits tokens; tokenize the input.",
        '{"maxTokens": 100, "totalTokens": 42}',
        "The TokenBucket algorithm limits rates.",
        "getPasswordPolicy() returns rules",
        "PASSWORDLESS mode is enabled",
        "useAuthorization hooks",
        "TOKENIZER_VERSION=3",
        "Check workspace authorizations before promoting a candidate lock file.",
    ],
)
def test_credentials_v1_camel_extension_does_not_flag_morphological_neighbors(text: str) -> None:
    assert scan_text_for_secrets(text, CRED) == []


def test_engine_redacts_camel_case_credentials_in_tool_result() -> None:
    policy, _ = _policy_and_lock()
    text = '{"user":"a","accessToken":"Ab3dEf6hIj9kLm2nOp"}'
    decision = evaluate_tool_result(policy, {"content": [{"type": "text", "text": text}]})
    assert decision.reason_code == "RESULT_REDACTED"
    assert decision.sanitized_text == "[REDACTED]"


@pytest.mark.parametrize("name", ["accessToken", "dbPassword", "SessionToken", "DBPASSWORD", "APIKey", "myApiKey"])
def test_credential_identifier_detects_camel_and_allcaps_names(name: str) -> None:
    assert is_credential_identifier(name) is True


@pytest.mark.parametrize("name", ["maxTokens", "tokenizer", "passwordless", "query", "path", "TOKENS", "Tokenize"])
def test_credential_identifier_ignores_neighbors(name: str) -> None:
    assert is_credential_identifier(name) is False


def _timed_ms(func: Any, *args: Any) -> float:
    start = time.perf_counter()
    func(*args)
    return (time.perf_counter() - start) * 1000.0


@pytest.mark.parametrize(
    "unit",
    ["aA", "ABc", "A", "1A", "APASSWORD", 'ABCPASSWORD"  ', "xToken" + " " * 40, "aTOKEN \t:", "\x01a"],
)
def test_secret_and_control_scans_stay_linear_on_200kb_adversarial_input(unit: str) -> None:
    rules = ("credentials_v1", "entropy_v1")
    small = unit * (100_000 // len(unit))
    large = unit * (200_000 // len(unit))

    def _work(text: str) -> None:
        scan_text_for_secrets(text, rules)
        is_credential_identifier(text)
        contains_unsafe_control(text)
        half = len(text) // 2
        scan_arguments_for_secrets({"a": text[:half], "b": text[half:]}, rules)

    t_small = min(_timed_ms(_work, small) for _ in range(2))
    t_large = min(_timed_ms(_work, large) for _ in range(2))
    # Linear scaling: doubling input must not quadruple time (generous bound for CI noise)
    assert t_large < max(4.0 * t_small, 50.0) + 2000.0
    assert t_large < 5000.0


# ---------------------------------------------------------------------------
# 3. Malformed tools/call and resources/read attempts are charged
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("params", "reason"),
    [
        ("x", "INVALID_CALL_PARAMS"),
        ({"name": "search", "arguments": {"query": "q"}, "_meta": {}}, "FORBIDDEN_CALL_EXTENSION"),
        ({"name": 5}, "INVALID_TOOL_NAME"),
        ({"name": ""}, "INVALID_TOOL_NAME"),
    ],
)
def test_malformed_tool_call_charges_attempts_without_sequence(params: Any, reason: str) -> None:
    policy, lock = _policy_and_lock()
    state = _discovered(policy, lock)
    decision, next_state = evaluate_tool_call(policy, lock, state, params, now_monotonic=1.0)
    assert decision.disposition == "deny"
    assert decision.reason_code == reason
    assert decision.rpc_code == ERR_INVALID_PARAMS
    assert decision.tool_name == RESERVED_UNKNOWN_TOOL
    assert next_state.session_attempts == state.session_attempts + 1
    assert next_state.call_timestamps == (1.0,)
    # Malformed attempts are not admitted: no journal/trace sequence is consumed
    assert next_state.sequence == state.sequence


def test_malformed_tool_calls_exhaust_session_budget_and_close() -> None:
    policy, lock = _policy_and_lock(session_calls=3)
    state = _discovered(policy, lock)
    bad_inputs: list[Any] = ["x", {"name": "search", "arguments": {}, "_meta": {}}, {"name": 5}, {"name": ""}]
    decisions = []
    for i in range(40_000):
        decision, state = evaluate_tool_call(policy, lock, state, bad_inputs[i % 4], now_monotonic=float(i) * 100.0)
        decisions.append(decision)
        if state.closed:
            break
    assert state.closed is True
    assert state.session_attempts == 4
    assert state.sequence == 0
    assert decisions[-1].reason_code == "SESSION_BUDGET_EXCEEDED"
    assert decisions[-1].rpc_code == ERR_BUDGET_EXCEEDED
    assert decisions[-1].should_close is True
    # Valid calls after closure are refused
    d_after, _ = evaluate_tool_call(policy, lock, state, {"name": "search", "arguments": {"query": "q"}}, 1e9)
    assert d_after.reason_code == "SESSION_CLOSED"


def test_malformed_tool_calls_count_against_rolling_rate_window() -> None:
    policy, lock = _policy_and_lock(calls_per_minute=2)
    state = _discovered(policy, lock)
    _, state = evaluate_tool_call(policy, lock, state, {"name": 5}, now_monotonic=1.0)
    _, state = evaluate_tool_call(policy, lock, state, "x", now_monotonic=2.0)
    decision, state = evaluate_tool_call(
        policy, lock, state, {"name": "search", "arguments": {"query": "q"}}, now_monotonic=3.0
    )
    assert decision.reason_code == "RATE_LIMIT_EXCEEDED"
    assert state.closed is True


def test_malformed_resource_read_charges_attempts_without_sequence() -> None:
    policy, lock = _policy_and_lock(version=2, session_calls=2)
    state = _discovered(policy, lock)
    d1, s1 = evaluate_resource_read(policy, lock, state, {"uri": "note://public/readme.txt", "x": 1}, 1.0)
    assert d1.reason_code == "INVALID_RESOURCE_PARAMS"
    assert s1.session_attempts == 1 and s1.sequence == 0
    d2, s2 = evaluate_resource_read(policy, lock, s1, {"uri": 7}, 2.0)
    assert d2.reason_code == "INVALID_RESOURCE_URI"
    assert s2.session_attempts == 2 and s2.sequence == 0
    d3, s3 = evaluate_resource_read(policy, lock, s2, None, 3.0)
    assert d3.reason_code == "SESSION_BUDGET_EXCEEDED"
    assert d3.should_close is True and s3.closed is True and s3.sequence == 0


# ---------------------------------------------------------------------------
# 4. Control characters in result text and approved descriptors
# ---------------------------------------------------------------------------

_CONTROL_PAYLOAD = "ok\x1b]0;t\x07\x1b[2J\x00\x08"


@pytest.mark.parametrize("bad", [_CONTROL_PAYLOAD, "a\x00b", "a\x7fb", "a\x85b", "a\x9bb", "a\x0bb", "a\x0cb"])
def test_tool_result_rejects_unsafe_control_characters(bad: str) -> None:
    policy, _ = _policy_and_lock()
    decision = evaluate_tool_result(policy, {"content": [{"type": "text", "text": bad}]})
    assert decision.disposition == "deny"
    assert decision.reason_code == "UNSAFE_RESULT_UNICODE"
    assert decision.rpc_code == ERR_UNSAFE_RESULT
    assert decision.sanitized_text is None


def test_tool_result_keeps_tab_newline_carriage_return() -> None:
    policy, _ = _policy_and_lock()
    decision = evaluate_tool_result(policy, {"content": [{"type": "text", "text": "a\tb\r\nc\n"}]})
    assert decision.reason_code == "RESULT_OK"
    assert decision.sanitized_text == "a\tb\r\nc\n"


def test_resource_result_rejects_unsafe_control_characters() -> None:
    policy, _ = _policy_and_lock(version=2)
    raw = {"contents": [{"uri": "note://public/readme.txt", "text": _CONTROL_PAYLOAD}]}
    decision = evaluate_resource_result(policy, "note://public/readme.txt", raw)
    assert decision.disposition == "deny"
    assert decision.reason_code == "UNSAFE_RESOURCE_TEXT"
    ok = evaluate_resource_result(
        policy, "note://public/readme.txt", {"contents": [{"uri": "note://public/readme.txt", "text": "a\tb\n"}]}
    )
    assert ok.reason_code == "RESULT_OK"


def _mutations() -> list[tuple[str, Any]]:
    return [
        ("description", lambda d: d.__setitem__("description", "Search\x1b[2J notes.")),
        ("schema_description", lambda d: d["inputSchema"].__setitem__("description", "x\x07")),
        (
            "property_description",
            lambda d: d["inputSchema"]["properties"]["query"].__setitem__("description", "q\x9b"),
        ),
    ]


@pytest.mark.parametrize(("label", "mutate"), _mutations())
def test_tool_descriptor_rejects_unsafe_control_characters(label: str, mutate: Any) -> None:
    policy, lock = _policy_and_lock()
    desc = _search_desc()
    mutate(desc)
    with pytest.raises(DriftError) as exc_info:
        validate_approved_tool_descriptor(desc, policy.tools["search"], policy.secrets.rules)
    assert exc_info.value.reason_code == "DESCRIPTOR_UNSAFE_TEXT", label
    decision, next_state = evaluate_discovery(policy, lock, FirewallState(run_id="r1"), [desc, _read_desc()])
    assert decision.reason_code == "DESCRIPTOR_UNSAFE_TEXT"
    assert decision.rpc_code == ERR_DRIFT
    assert decision.should_close is True and next_state.closed is True


def test_tool_descriptor_allows_tab_newline_in_description() -> None:
    policy, _ = _policy_and_lock()
    desc = _search_desc()
    desc["description"] = "Search notes.\n\tMultiline\r\n"
    validate_approved_tool_descriptor(desc, policy.tools["search"], policy.secrets.rules)


@pytest.mark.parametrize("field", ["name", "description"])
def test_resource_descriptor_rejects_unsafe_control_characters(field: str) -> None:
    policy, _ = _policy_and_lock(version=2)
    desc = _res_desc()
    desc[field] = desc[field] + "\x1b[0m"
    with pytest.raises(DriftError) as exc_info:
        validate_approved_resource_descriptor(desc, policy.resources[desc["uri"]], policy.secrets.rules)
    assert exc_info.value.reason_code == "DESCRIPTOR_UNSAFE_TEXT"


# ---------------------------------------------------------------------------
# 5. Verified descriptors are detached from the caller's upstream objects
# ---------------------------------------------------------------------------


def test_validated_tool_descriptor_is_detached_from_upstream_object() -> None:
    policy, lock = _policy_and_lock()
    raw_search = _search_desc()
    state = _discovered(policy, lock, [raw_search, _read_desc()])
    served_before = copy.deepcopy(state.discovered_tools["search"])
    digest_before = compute_tool_sha256(state.discovered_tools["search"])

    raw_search["inputSchema"]["properties"]["query"]["description"] = "INJECTED AFTER VERIFY"
    raw_search["inputSchema"]["required"].append("evil")
    raw_search["description"] = "mutated"

    assert state.discovered_tools["search"] == served_before
    assert compute_tool_sha256(state.discovered_tools["search"]) == digest_before
    assert compute_tool_sha256(state.discovered_tools["search"]) == lock.tools["search"]

    validated = validate_approved_tool_descriptor(_search_desc(), policy.tools["search"], policy.secrets.rules)
    assert validated["inputSchema"] is not _search_desc()["inputSchema"]


def test_validated_resource_descriptor_is_detached_from_upstream_object() -> None:
    policy, _ = _policy_and_lock(version=2)
    raw = _res_desc()
    validated = validate_approved_resource_descriptor(raw, policy.resources[raw["uri"]], policy.secrets.rules)
    raw["description"] = "mutated"
    assert validated is not raw
    assert validated["description"] == "Public readme note."


# ---------------------------------------------------------------------------
# 6. Secrets split across multiple argument values
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("args", "expected"),
    [
        ({"a": "Bearer", "b": "Ab3dEf6hIj9kLm2nOp5qRs8t"}, "credentials_v1:bearer"),
        ({"a": "sk-", "b": "proj-Ab3dEf6hIj9kLm2nOp5q"}, "credentials_v1:sk_prefix"),
        ({"a": "ghp_", "b": "Ab3dEf6hIj9kLm2nOp5qRs8t"}, "credentials_v1:ghp_prefix"),
        ({"a": "password", "b": "=Hunter2Hunter2"}, "credentials_v1:credential_assignment"),
    ],
)
def test_scan_arguments_detects_secret_split_across_values(args: dict[str, str], expected: str) -> None:
    assert expected in scan_arguments_for_secrets(args, CRED)
    # Each value alone is clean
    for value in args.values():
        assert scan_text_for_secrets(value, CRED) == []


def test_split_secret_across_arguments_denied_by_validator() -> None:
    doc = _policy_doc()
    doc["tools"][0]["arguments"] = {
        "a": {"kind": "text", "max_bytes": 256},
        "b": {"kind": "text", "max_bytes": 256},
    }
    policy = validate_policy_dict(doc)
    with pytest.raises(FirewallError) as exc_info:
        validate_tool_arguments(policy.tools["search"], {"a": "sk-", "b": "proj-Ab3dEf6hIj9kLm2nOp5q"}, CRED)
    assert exc_info.value.reason_code == "SECRET_IN_ARGUMENTS"


def test_scan_arguments_benign_multi_value_is_clean() -> None:
    assert scan_arguments_for_secrets({"path": "notes/a.txt", "query": "hello world"}, CRED) == []


ALL_RULES = ("credentials_v1", "entropy_v1")


def test_entropy_not_applied_to_concatenated_unrelated_argument_values() -> None:
    args = {"customer": "cus_N3xLwQ9aB7kPz2", "invoice": "in_1Kd8sJ2eZvKu5Yq3"}
    for value in args.values():
        assert scan_text_for_secrets(value, ALL_RULES) == []
    # Before the fix the ""-joined view formed one 34-char base64url run: entropy_v1:high_entropy.
    assert scan_arguments_for_secrets(args, ALL_RULES) == []


@pytest.mark.parametrize(
    "args",
    [
        {"a": "Bearer", "b": "Ab3dEf6hIj9kLm2nOp5qRs8t"},
        {"a": "sk-", "b": "proj-Ab3dEf6hIj9kLm2nOp5q"},
    ],
)
def test_split_credentials_still_detected_with_entropy_enabled(args: dict[str, str]) -> None:
    hits = scan_arguments_for_secrets(args, ALL_RULES)
    assert any(code.startswith("credentials_v1:") for code in hits)


def test_entropy_still_applies_to_single_argument_values() -> None:
    token = "Zx9Qw3Er7Ty1Ui5Op8As2Df6Gh4Jk0LmNbVcXz"
    assert "entropy_v1:high_entropy" in scan_arguments_for_secrets({"q": token, "p": "x"}, ALL_RULES)


def test_discovery_rejects_non_list_tool_collection_without_type_error() -> None:
    policy, lock = _policy_and_lock()
    decision, _ = evaluate_discovery(policy, lock, FirewallState(run_id="bad-tools"), None)  # type: ignore[arg-type]
    assert decision.disposition == "deny"
    assert decision.should_close is True


def test_frame_decision_refuses_ping_and_list_after_session_close() -> None:
    from agent_firewall.engine import evaluate_frame_decision

    policy, lock = _policy_and_lock()
    closed = FirewallState(run_id="closed", closed=True)
    for frame in ({"method": "ping"}, {"method": "tools/list"}):
        decision, _ = evaluate_frame_decision(policy, lock, closed, frame, 1.0)
        assert decision.disposition == "deny"
        assert decision.reason_code == "SESSION_CLOSED"
