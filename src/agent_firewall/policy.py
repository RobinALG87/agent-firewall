"""Strict stdlib policy loader and validator reproducing policy.schema.json (v1) and policy.v2.schema.json."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal, cast

from agent_firewall.canonical import af_json_sha256, canonical_json_bytes, parse_strict_json_bytes
from agent_firewall.errors import (
    ENVELOPE_OVERHEAD_BYTES,
    MAX_POLICY_FILE_BYTES,
    RESERVED_UNKNOWN_TOOL,
    CanonicalJsonError,
    ConfigError,
)
from agent_firewall.models import (
    ArgKind,
    ArgumentSpec,
    LimitsPolicy,
    Policy,
    PresetKind,
    ResourcePolicy,
    SecretRule,
    SecretsPolicy,
    TaintPolicy,
    ToolClass,
    ToolPolicy,
)
from agent_firewall.secrets import is_credential_identifier, scan_text_for_secrets
from agent_firewall.validators import validate_ascii_identifier, validate_literal_resource_uri

_V1_ROOT_KEYS: frozenset[str] = frozenset(
    {"version", "server", "default", "preset", "tools", "secrets", "taint", "limits"}
)
_V2_OPTIONAL_KEYS: frozenset[str] = frozenset({"resources"})
_TOOL_KEYS: frozenset[str] = frozenset({"name", "class", "arguments"})
_ARG_SPEC_KEYS: frozenset[str] = frozenset({"kind", "max_bytes"})
_SECRETS_KEYS: frozenset[str] = frozenset({"rules", "arguments", "response_text"})
_TAINT_KEYS: frozenset[str] = frozenset({"on", "block"})
_LIMITS_KEYS: frozenset[str] = frozenset(
    {
        "frame_bytes",
        "result_bytes",
        "timeout_ms",
        "calls_per_minute",
        "max_consecutive",
        "session_calls",
    }
)
_RESOURCE_KEYS: frozenset[str] = frozenset({"uri", "max_bytes"})

_ALLOWED_PRESETS: frozenset[str] = frozenset({"read_only", "restricted"})
_ALLOWED_TOOL_CLASSES: frozenset[str] = frozenset({"read", "untrusted_read", "write", "network_egress"})
_READ_ONLY_CLASSES: frozenset[str] = frozenset({"read", "untrusted_read"})
_ALLOWED_ARG_KINDS: frozenset[str] = frozenset({"relative_path", "text"})
_ALLOWED_SECRET_RULES: frozenset[str] = frozenset({"credentials_v1", "entropy_v1"})


def _require_exact_int(value: Any, *, field_name: str, minimum: int, maximum: int) -> int:
    if type(value) is not int:
        raise ConfigError("POLICY_INVALID_TYPE", f"Field {field_name} must be an integer")
    if value < minimum or value > maximum:
        raise ConfigError(
            "POLICY_OUT_OF_RANGE",
            f"Field {field_name} must be between {minimum} and {maximum}",
        )
    return value


def _require_dict_exact_keys(value: Any, *, expected: frozenset[str], context: str) -> dict[str, Any]:
    if type(value) is not dict:
        raise ConfigError("POLICY_INVALID_TYPE", f"{context} must be an object")
    actual = set(value.keys())
    if actual != expected:
        raise ConfigError("POLICY_INVALID_KEYS", f"{context} has missing or unknown keys")
    return value


def validate_policy_dict(doc: dict[str, Any]) -> Policy:
    """Validate a parsed policy document (v1 or v2) and return an immutable Policy."""
    if type(doc) is not dict:
        raise ConfigError("POLICY_INVALID_TYPE", "Policy root must be a JSON object")

    # Enforce af-json-v1 canonicalizability (no floats, no surrogates, safe ints, depth/value caps)
    try:
        canonical_json_bytes(doc)
        policy_sha256 = af_json_sha256(doc)
    except CanonicalJsonError as exc:
        raise ConfigError(exc.reason_code, exc.message) from exc

    raw_version = doc.get("version")
    if type(raw_version) is not int or raw_version not in (1, 2):
        raise ConfigError("POLICY_UNSUPPORTED_VERSION", "Policy version must be 1 or 2")
    version: Literal[1, 2] = cast(Literal[1, 2], raw_version)

    root_keys = set(doc.keys())
    if version == 1:
        if root_keys != _V1_ROOT_KEYS:
            raise ConfigError("POLICY_INVALID_KEYS", "Policy v1 has missing or unknown root keys")
    else:
        if not _V1_ROOT_KEYS.issubset(root_keys) or not root_keys.issubset(
            _V1_ROOT_KEYS | _V2_OPTIONAL_KEYS
        ):
            raise ConfigError("POLICY_INVALID_KEYS", "Policy v2 has missing or unknown root keys")

    server = doc["server"]
    validate_ascii_identifier(server, field_name="server")

    if doc["default"] != "deny":
        raise ConfigError("POLICY_INVALID_DEFAULT", "Policy default must be 'deny'")

    raw_preset = doc["preset"]
    if type(raw_preset) is not str or raw_preset not in _ALLOWED_PRESETS:
        raise ConfigError("POLICY_INVALID_PRESET", "Policy preset must be 'read_only' or 'restricted'")
    preset: PresetKind = cast(PresetKind, raw_preset)

    # Secrets section (validated before tools/resources so secret rules are ready)
    raw_secrets = _require_dict_exact_keys(doc["secrets"], expected=_SECRETS_KEYS, context="secrets")
    raw_rules = raw_secrets["rules"]
    if type(raw_rules) is not list or not (1 <= len(raw_rules) <= 64):
        raise ConfigError("POLICY_INVALID_SECRETS", "secrets.rules must be a list of 1..64 rules")
    rules_list: list[SecretRule] = []
    seen_rules: set[str] = set()
    for item in raw_rules:
        if type(item) is not str or item not in _ALLOWED_SECRET_RULES:
            raise ConfigError("POLICY_INVALID_SECRETS", "Unsupported secret rule in secrets.rules")
        if item in seen_rules:
            raise ConfigError("POLICY_INVALID_SECRETS", "Duplicate secret rule in secrets.rules")
        seen_rules.add(item)
        rules_list.append(cast(SecretRule, item))
    if "credentials_v1" not in seen_rules:
        raise ConfigError("POLICY_INVALID_SECRETS", "secrets.rules must include 'credentials_v1'")
    if raw_secrets["arguments"] != "deny":
        raise ConfigError("POLICY_INVALID_SECRETS", "secrets.arguments must be 'deny'")
    if raw_secrets["response_text"] != "redact":
        raise ConfigError("POLICY_INVALID_SECRETS", "secrets.response_text must be 'redact'")
    secrets_policy = SecretsPolicy(
        rules=tuple(rules_list),
        arguments="deny",
        response_text="redact",
    )

    # Taint section
    raw_taint = _require_dict_exact_keys(doc["taint"], expected=_TAINT_KEYS, context="taint")
    if raw_taint["on"] != "untrusted_read":
        raise ConfigError("POLICY_INVALID_TAINT", "taint.on must be 'untrusted_read'")
    if raw_taint["block"] != ["network_egress", "write"]:
        raise ConfigError("POLICY_INVALID_TAINT", "taint.block must equal ['network_egress', 'write']")
    taint_policy = TaintPolicy(on="untrusted_read", block=("network_egress", "write"))

    # Limits section
    raw_limits = _require_dict_exact_keys(doc["limits"], expected=_LIMITS_KEYS, context="limits")
    frame_bytes = _require_exact_int(
        raw_limits["frame_bytes"], field_name="limits.frame_bytes", minimum=1, maximum=1_048_576
    )
    result_bytes = _require_exact_int(
        raw_limits["result_bytes"], field_name="limits.result_bytes", minimum=1, maximum=65_536
    )
    timeout_ms = _require_exact_int(
        raw_limits["timeout_ms"], field_name="limits.timeout_ms", minimum=1, maximum=30_000
    )
    calls_per_minute = _require_exact_int(
        raw_limits["calls_per_minute"], field_name="limits.calls_per_minute", minimum=1, maximum=120
    )
    max_consecutive = _require_exact_int(
        raw_limits["max_consecutive"], field_name="limits.max_consecutive", minimum=1, maximum=10
    )
    session_calls = _require_exact_int(
        raw_limits["session_calls"], field_name="limits.session_calls", minimum=1, maximum=1_000
    )
    if result_bytes + ENVELOPE_OVERHEAD_BYTES > frame_bytes:
        raise ConfigError(
            "LIMIT_RESULT_EXCEEDS_FRAME",
            "limits.result_bytes + envelope overhead must fit within limits.frame_bytes",
        )
    limits_policy = LimitsPolicy(
        frame_bytes=frame_bytes,
        result_bytes=result_bytes,
        timeout_ms=timeout_ms,
        calls_per_minute=calls_per_minute,
        max_consecutive=max_consecutive,
        session_calls=session_calls,
    )

    # Tools section
    raw_tools = doc["tools"]
    if type(raw_tools) is not list or not (1 <= len(raw_tools) <= 64):
        raise ConfigError("POLICY_INVALID_TOOLS", "tools must be a list of 1..64 items")

    tools_map: dict[str, ToolPolicy] = {}
    for entry in raw_tools:
        tool_obj = _require_dict_exact_keys(entry, expected=_TOOL_KEYS, context="tool")
        tool_name = tool_obj["name"]
        validate_ascii_identifier(tool_name, field_name="tool.name")
        if tool_name == RESERVED_UNKNOWN_TOOL:
            raise ConfigError("POLICY_RESERVED_TOOL_NAME", "Tool name 'unknown_tool' is reserved")
        if is_credential_identifier(tool_name):
            raise ConfigError("POLICY_CREDENTIAL_IDENTIFIER", "Credential identifier forbidden as tool name")
        if tool_name in tools_map:
            raise ConfigError("POLICY_DUPLICATE_TOOL", f"Duplicate tool name: {tool_name}")

        raw_class = tool_obj["class"]
        if type(raw_class) is not str or raw_class not in _ALLOWED_TOOL_CLASSES:
            raise ConfigError("POLICY_INVALID_TOOL_CLASS", "Unsupported tool class")
        tool_class: ToolClass = cast(ToolClass, raw_class)
        if preset == "read_only" and tool_class not in _READ_ONLY_CLASSES:
            raise ConfigError(
                "PRESET_FORBIDS_TOOL_CLASS",
                f"Preset 'read_only' forbids tool class '{tool_class}'",
            )

        raw_args = tool_obj["arguments"]
        if type(raw_args) is not dict or len(raw_args) > 16:
            raise ConfigError("POLICY_INVALID_ARGUMENTS", "tool.arguments must be an object with <= 16 keys")

        arg_specs: dict[str, ArgumentSpec] = {}
        for arg_name, raw_spec in raw_args.items():
            validate_ascii_identifier(arg_name, field_name="argument.name")
            if is_credential_identifier(arg_name):
                raise ConfigError(
                    "POLICY_CREDENTIAL_IDENTIFIER",
                    "Credential identifier forbidden as argument name",
                )
            spec_obj = _require_dict_exact_keys(raw_spec, expected=_ARG_SPEC_KEYS, context="argument")
            raw_kind = spec_obj["kind"]
            if type(raw_kind) is not str or raw_kind not in _ALLOWED_ARG_KINDS:
                raise ConfigError("POLICY_INVALID_ARG_KIND", "Argument kind must be 'relative_path' or 'text'")
            arg_max_bytes = _require_exact_int(
                spec_obj["max_bytes"], field_name="argument.max_bytes", minimum=1, maximum=4096
            )
            arg_specs[arg_name] = ArgumentSpec(
                name=arg_name,
                kind=cast(ArgKind, raw_kind),
                max_bytes=arg_max_bytes,
            )

        tools_map[tool_name] = ToolPolicy(
            name=tool_name,
            tool_class=tool_class,
            arguments=arg_specs,
        )

    # Optional v2 literal resources section
    resources_map: dict[str, ResourcePolicy] = {}
    if version == 2 and "resources" in doc:
        raw_resources = doc["resources"]
        if type(raw_resources) is not list or len(raw_resources) > 64:
            raise ConfigError("POLICY_INVALID_RESOURCES", "resources must be a list of 0..64 items")
        for res_entry in raw_resources:
            res_obj = _require_dict_exact_keys(res_entry, expected=_RESOURCE_KEYS, context="resource")
            uri = res_obj["uri"]
            validate_literal_resource_uri(uri)
            if scan_text_for_secrets(uri, secrets_policy.rules):
                raise ConfigError("POLICY_SECRET_IN_URI", "Secret detected in resource URI")
            if uri in resources_map:
                raise ConfigError("POLICY_DUPLICATE_RESOURCE", f"Duplicate resource URI: {uri}")
            res_max_bytes = _require_exact_int(
                res_obj["max_bytes"], field_name="resource.max_bytes", minimum=1, maximum=65_536
            )
            resources_map[uri] = ResourcePolicy(uri=uri, max_bytes=res_max_bytes)

    return Policy(
        version=version,
        server=server,
        default="deny",
        preset=preset,
        tools=tools_map,
        secrets=secrets_policy,
        taint=taint_policy,
        limits=limits_policy,
        raw_document=doc,
        policy_sha256=policy_sha256,
        resources=resources_map,
    )


def load_policy_bytes(data: bytes) -> Policy:
    """Strictly parse and validate policy JSON bytes."""
    try:
        parsed = parse_strict_json_bytes(
            data,
            allow_floats=False,
            max_bytes=MAX_POLICY_FILE_BYTES,
        )
    except CanonicalJsonError as exc:
        raise ConfigError(exc.reason_code, exc.message) from exc
    if type(parsed) is not dict:
        raise ConfigError("POLICY_INVALID_TYPE", "Policy root must be a JSON object")
    return validate_policy_dict(parsed)


def load_policy(path: str | Path) -> Policy:
    """Read, strictly parse, and validate a policy JSON file."""
    file_path = Path(path)
    try:
        with file_path.open("rb") as handle:
            data = handle.read(MAX_POLICY_FILE_BYTES + 1)
    except OSError as exc:
        raise ConfigError("POLICY_READ_ERROR", "Unable to read policy file") from exc
    if len(data) > MAX_POLICY_FILE_BYTES:
        raise ConfigError("JSON_SIZE_EXCEEDED", f"Policy file exceeds {MAX_POLICY_FILE_BYTES} bytes")
    return load_policy_bytes(data)
