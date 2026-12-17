"""Tool/resource lock loading, launch identity hashing, and strict descriptor verification."""

from __future__ import annotations

import copy
import re
from pathlib import Path, PureWindowsPath
from typing import Any, Literal, cast

from agent_firewall.canonical import (
    af_json_sha256,
    canonical_json_bytes,
    contains_bidi_control,
    contains_surrogate,
    parse_strict_json_bytes,
)
from agent_firewall.errors import (
    MAX_LOCK_FILE_BYTES,
    CanonicalJsonError,
    ConfigError,
    DriftError,
)
from agent_firewall.models import LaunchSpec, Policy, ResourcePolicy, ToolLock, ToolPolicy
from agent_firewall.secrets import (
    is_credential_identifier,
    scan_arguments_for_secrets,
    scan_text_for_secrets,
)
from agent_firewall.validators import (
    contains_unsafe_control,
    validate_ascii_identifier,
    validate_literal_resource_uri,
)

_SHA256_HEX_RE = re.compile(r"\A[a-f0-9]{64}\Z", re.ASCII)
_TEXT_MIME_RE = re.compile(r"\Atext/[a-z0-9.+-]+\Z", re.ASCII)

_LOCK_V1_ROOT_KEYS: frozenset[str] = frozenset(
    {"version", "server", "launch_sha256", "policy_sha256", "algorithm", "tools"}
)
_LOCK_V2_OPTIONAL_KEYS: frozenset[str] = frozenset({"resources"})
_LOCK_TOOL_ENTRY_KEYS: frozenset[str] = frozenset({"name", "sha256"})
_LOCK_RESOURCE_ENTRY_KEYS: frozenset[str] = frozenset({"uri", "sha256"})

_TOOL_DESCRIPTOR_KEYS: frozenset[str] = frozenset({"name", "description", "inputSchema"})
_INPUT_SCHEMA_REQUIRED_KEYS: frozenset[str] = frozenset(
    {"type", "properties", "required", "additionalProperties"}
)
_INPUT_SCHEMA_ALLOWED_KEYS: frozenset[str] = _INPUT_SCHEMA_REQUIRED_KEYS | {"description"}
_PROPERTY_SCHEMA_ALLOWED_KEYS: frozenset[str] = frozenset({"type", "description"})
_RESOURCE_DESCRIPTOR_KEYS: frozenset[str] = frozenset({"uri", "name", "description", "mimeType"})

_FORBIDDEN_LAUNCHER_SUFFIXES: frozenset[str] = frozenset({".bat", ".cmd", ".ps1", ".vbs", ".com"})
_LAUNCH_SECRET_RULES: tuple[str, ...] = ("credentials_v1", "entropy_v1")


def _validate_sha256_hex(value: Any, *, field_name: str) -> str:
    if type(value) is not str or _SHA256_HEX_RE.fullmatch(value) is None:
        raise ConfigError("LOCK_INVALID_HASH", f"Field {field_name} must be a 64-char lowercase hex SHA-256")
    return value


def _is_absolute_path(path_str: str) -> bool:
    if not path_str or path_str.strip() != path_str:
        return False
    if path_str.startswith("/"):
        return True
    return PureWindowsPath(path_str).is_absolute()


def _check_safe_launch_str(value: str, *, field_name: str) -> None:
    if type(value) is not str:
        raise ConfigError("LAUNCH_INVALID_TYPE", f"{field_name} must be a string")
    if "\x00" in value or contains_surrogate(value) or contains_bidi_control(value):
        raise ConfigError("LAUNCH_UNSAFE_TEXT", f"{field_name} contains unsafe characters")


def _check_safe_descriptor_text(value: Any, *, field_name: str, secret_rules: tuple[str, ...]) -> str:
    if type(value) is not str:
        raise DriftError("DESCRIPTOR_INVALID_TYPE", f"{field_name} must be a string")
    if contains_surrogate(value):
        raise DriftError("DESCRIPTOR_UNSAFE_TEXT", f"{field_name} contains surrogate code points")
    if contains_bidi_control(value):
        raise DriftError("DESCRIPTOR_UNSAFE_TEXT", f"{field_name} contains directional controls")
    if contains_unsafe_control(value):
        # Same rule as text arguments: C0 except TAB/LF/CR, DEL, and C1 are forbidden
        raise DriftError("DESCRIPTOR_UNSAFE_TEXT", f"{field_name} contains unsafe control characters")
    if scan_text_for_secrets(value, secret_rules):
        raise DriftError("DESCRIPTOR_SECRET_DETECTED", f"Secret detected in {field_name}")
    return value


def _validate_text_mime_type(mime_type: str) -> None:
    if not mime_type or not mime_type.isascii():
        raise DriftError("RESOURCE_UNSUPPORTED_MIME", "Resource mimeType must be ASCII text")
    for ch in mime_type:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            raise DriftError("RESOURCE_UNSUPPORTED_MIME", "Control characters forbidden in mimeType")
    base = mime_type.split(";", 1)[0].strip().lower()
    if base == "application/json":
        return
    if _TEXT_MIME_RE.fullmatch(base) is not None:
        return
    raise DriftError("RESOURCE_UNSUPPORTED_MIME", "Resource mimeType must be text/* or application/json")


def compute_launch_sha256(launch: LaunchSpec) -> str:
    """Validate launch identity (absolute paths, no batch launchers, no secrets) and hash via af-json-v1."""
    validate_ascii_identifier(launch.server, field_name="launch.server")

    if launch.client_framing != "ndjson" or launch.child_framing != "ndjson":
        raise ConfigError("LAUNCH_UNSUPPORTED_FRAMING", "Only 'ndjson' framing is supported")

    _check_safe_launch_str(launch.executable, field_name="launch.executable")
    _check_safe_launch_str(launch.cwd, field_name="launch.cwd")

    if not _is_absolute_path(launch.executable):
        raise ConfigError("LAUNCH_NON_ABSOLUTE_PATH", "launch.executable must be an absolute path")
    if not _is_absolute_path(launch.cwd):
        raise ConfigError("LAUNCH_NON_ABSOLUTE_PATH", "launch.cwd must be an absolute path")

    normalized_exe = launch.executable.rstrip(" .")
    suffix = PureWindowsPath(normalized_exe).suffix.lower()
    if suffix in _FORBIDDEN_LAUNCHER_SUFFIXES:
        raise ConfigError("FORBIDDEN_LAUNCHER", "Windows batch and script launchers are forbidden")

    if scan_text_for_secrets(launch.executable, ("credentials_v1",)):
        raise ConfigError("SECRET_IN_LAUNCH", "Secret detected in launch.executable")
    if scan_text_for_secrets(launch.cwd, ("credentials_v1",)):
        raise ConfigError("SECRET_IN_LAUNCH", "Secret detected in launch.cwd")

    for arg in launch.argv:
        _check_safe_launch_str(arg, field_name="launch.argv")
        if scan_text_for_secrets(arg, _LAUNCH_SECRET_RULES):
            raise ConfigError("SECRET_IN_LAUNCH", "Secret detected in launch.argv")
        flag_name = arg.lstrip("-")
        if flag_name and is_credential_identifier(flag_name):
            raise ConfigError("SECRET_IN_LAUNCH", "Credential flag detected in launch.argv")

    if type(launch.env) is not dict:
        raise ConfigError("LAUNCH_INVALID_TYPE", "launch.env must be a dictionary")
    for env_key, env_val in launch.env.items():
        _check_safe_launch_str(env_key, field_name="launch.env.key")
        _check_safe_launch_str(env_val, field_name="launch.env.value")
    if scan_arguments_for_secrets(launch.env, _LAUNCH_SECRET_RULES):
        raise ConfigError("SECRET_IN_LAUNCH", "Secret detected in launch.env")

    try:
        return af_json_sha256(launch.to_canonical_dict())
    except CanonicalJsonError as exc:
        raise ConfigError(exc.reason_code, exc.message) from exc


def validate_approved_tool_descriptor(
    raw_tool: Any,
    tool_policy: ToolPolicy,
    secret_rules: tuple[str, ...],
) -> dict[str, Any]:
    """Validate an upstream tool descriptor against the closed 3-field projection and tool policy."""
    if type(raw_tool) is not dict:
        raise DriftError("TOOL_DESCRIPTOR_INVALID", "Tool descriptor must be a JSON object")

    try:
        canonical_json_bytes(raw_tool)
    except CanonicalJsonError as exc:
        raise DriftError("TOOL_DESCRIPTOR_CANONICAL_ERROR", exc.message) from exc

    if set(raw_tool.keys()) != _TOOL_DESCRIPTOR_KEYS:
        raise DriftError(
            "TOOL_DESCRIPTOR_INVALID_KEYS",
            "Approved tool descriptor must contain exactly name, description, and inputSchema",
        )

    name = raw_tool["name"]
    if type(name) is not str or name != tool_policy.name:
        raise DriftError("TOOL_DESCRIPTOR_NAME_MISMATCH", "Tool descriptor name does not match policy")
    _check_safe_descriptor_text(name, field_name="tool.name", secret_rules=secret_rules)
    if is_credential_identifier(name):
        raise DriftError("DESCRIPTOR_SECRET_DETECTED", "Credential identifier forbidden in tool.name")

    # Never trim description whitespace
    _check_safe_descriptor_text(
        raw_tool["description"],
        field_name="tool.description",
        secret_rules=secret_rules,
    )

    input_schema = raw_tool["inputSchema"]
    if type(input_schema) is not dict:
        raise DriftError("TOOL_SCHEMA_INVALID", "inputSchema must be a JSON object")

    schema_keys = set(input_schema.keys())
    if not _INPUT_SCHEMA_REQUIRED_KEYS.issubset(schema_keys) or not schema_keys.issubset(
        _INPUT_SCHEMA_ALLOWED_KEYS
    ):
        raise DriftError("TOOL_SCHEMA_INVALID_KEYS", "inputSchema contains missing or unsupported keys")

    if input_schema["type"] != "object":
        raise DriftError("TOOL_SCHEMA_INVALID", "inputSchema.type must be 'object'")
    if type(input_schema["additionalProperties"]) is not bool or input_schema["additionalProperties"] is not False:
        raise DriftError("TOOL_SCHEMA_OPEN_OBJECT", "inputSchema.additionalProperties must be false")

    if "description" in input_schema:
        _check_safe_descriptor_text(
            input_schema["description"],
            field_name="inputSchema.description",
            secret_rules=secret_rules,
        )

    properties = input_schema["properties"]
    if type(properties) is not dict:
        raise DriftError("TOOL_SCHEMA_INVALID", "inputSchema.properties must be an object")

    expected_arg_names = set(tool_policy.arguments.keys())
    if set(properties.keys()) != expected_arg_names:
        raise DriftError(
            "TOOL_SCHEMA_ARGS_MISMATCH",
            "inputSchema.properties keys must exactly match declared policy arguments",
        )

    for prop_name, prop_schema in properties.items():
        if type(prop_name) is not str or is_credential_identifier(prop_name):
            raise DriftError("DESCRIPTOR_SECRET_DETECTED", "Invalid or credential property name")
        if type(prop_schema) is not dict:
            raise DriftError("TOOL_SCHEMA_INVALID", f"Property '{prop_name}' schema must be an object")
        prop_keys = set(prop_schema.keys())
        if "type" not in prop_keys or not prop_keys.issubset(_PROPERTY_SCHEMA_ALLOWED_KEYS):
            raise DriftError(
                "TOOL_SCHEMA_INVALID_KEYS",
                f"Property '{prop_name}' contains unsupported schema keywords",
            )
        if prop_schema["type"] != "string":
            raise DriftError("TOOL_SCHEMA_INVALID", f"Property '{prop_name}' must have type 'string'")
        if "description" in prop_schema:
            _check_safe_descriptor_text(
                prop_schema["description"],
                field_name=f"inputSchema.properties.{prop_name}.description",
                secret_rules=secret_rules,
            )

    required = input_schema["required"]
    if type(required) is not list:
        raise DriftError("TOOL_SCHEMA_INVALID", "inputSchema.required must be a list")
    if any(type(item) is not str for item in required):
        raise DriftError("TOOL_SCHEMA_INVALID", "inputSchema.required entries must be strings")
    if len(required) != len(set(required)):
        raise DriftError("TOOL_SCHEMA_INVALID", "inputSchema.required must not contain duplicates")
    if set(required) != expected_arg_names:
        raise DriftError(
            "TOOL_SCHEMA_REQUIRED_MISMATCH",
            "inputSchema.required must exactly match declared policy arguments",
        )

    # Return a detached deep copy of the validated 3-field projection (preserving whitespace
    # and array order) so later mutation of the caller's upstream object can never change
    # what is served without also changing the verified digest.
    return copy.deepcopy(
        {
            "name": raw_tool["name"],
            "description": raw_tool["description"],
            "inputSchema": input_schema,
        }
    )


def compute_tool_sha256(descriptor: dict[str, Any]) -> str:
    """Compute af-json-v1 SHA-256 digest of a validated tool descriptor."""
    return af_json_sha256(descriptor)


def validate_approved_resource_descriptor(
    raw_res: Any,
    res_policy: ResourcePolicy,
    secret_rules: tuple[str, ...],
) -> dict[str, Any]:
    """Validate an upstream v2 resource descriptor against exact 4-field projection and resource policy."""
    if type(raw_res) is not dict:
        raise DriftError("RESOURCE_DESCRIPTOR_INVALID", "Resource descriptor must be a JSON object")

    try:
        canonical_json_bytes(raw_res)
    except CanonicalJsonError as exc:
        raise DriftError("RESOURCE_DESCRIPTOR_CANONICAL_ERROR", exc.message) from exc

    if set(raw_res.keys()) != _RESOURCE_DESCRIPTOR_KEYS:
        raise DriftError(
            "RESOURCE_DESCRIPTOR_INVALID_KEYS",
            "Approved resource descriptor must contain exactly uri, name, description, and mimeType",
        )

    uri = _check_safe_descriptor_text(raw_res["uri"], field_name="resource.uri", secret_rules=secret_rules)
    if uri != res_policy.uri:
        raise DriftError("RESOURCE_URI_MISMATCH", "Resource descriptor URI does not match policy")

    name = _check_safe_descriptor_text(raw_res["name"], field_name="resource.name", secret_rules=secret_rules)
    if is_credential_identifier(name):
        raise DriftError("DESCRIPTOR_SECRET_DETECTED", "Credential identifier forbidden in resource.name")

    _check_safe_descriptor_text(
        raw_res["description"],
        field_name="resource.description",
        secret_rules=secret_rules,
    )

    mime_type = _check_safe_descriptor_text(
        raw_res["mimeType"],
        field_name="resource.mimeType",
        secret_rules=secret_rules,
    )
    _validate_text_mime_type(mime_type)

    # Detached copy of the validated projection (all values are verified immutable strings)
    return copy.deepcopy(
        {
            "uri": raw_res["uri"],
            "name": raw_res["name"],
            "description": raw_res["description"],
            "mimeType": raw_res["mimeType"],
        }
    )


def compute_resource_sha256(descriptor: dict[str, Any]) -> str:
    """Compute af-json-v1 SHA-256 digest of a validated resource descriptor."""
    return af_json_sha256(descriptor)


def load_lock_bytes(data: bytes) -> ToolLock:
    """Strictly parse and validate lock JSON bytes (v1 or v2)."""
    try:
        doc = parse_strict_json_bytes(
            data,
            allow_floats=False,
            max_bytes=MAX_LOCK_FILE_BYTES,
        )
    except CanonicalJsonError as exc:
        raise ConfigError(exc.reason_code, exc.message) from exc

    if type(doc) is not dict:
        raise ConfigError("LOCK_INVALID_TYPE", "Lock root must be a JSON object")

    raw_version = doc.get("version")
    if type(raw_version) is not int or raw_version not in (1, 2):
        raise ConfigError("LOCK_UNSUPPORTED_VERSION", "Lock version must be 1 or 2")
    version: Literal[1, 2] = cast(Literal[1, 2], raw_version)

    root_keys = set(doc.keys())
    if version == 1:
        if root_keys != _LOCK_V1_ROOT_KEYS:
            raise ConfigError("LOCK_INVALID_KEYS", "Lock v1 has missing or unknown root keys")
    else:
        if not _LOCK_V1_ROOT_KEYS.issubset(root_keys) or not root_keys.issubset(
            _LOCK_V1_ROOT_KEYS | _LOCK_V2_OPTIONAL_KEYS
        ):
            raise ConfigError("LOCK_INVALID_KEYS", "Lock v2 has missing or unknown root keys")

    server = doc["server"]
    validate_ascii_identifier(server, field_name="lock.server")

    launch_sha256 = _validate_sha256_hex(doc["launch_sha256"], field_name="launch_sha256")
    policy_sha256 = _validate_sha256_hex(doc["policy_sha256"], field_name="policy_sha256")

    if doc["algorithm"] != "af-json-v1+sha256":
        raise ConfigError("LOCK_INVALID_ALGORITHM", "Lock algorithm must be 'af-json-v1+sha256'")

    raw_tools = doc["tools"]
    if type(raw_tools) is not list or not (1 <= len(raw_tools) <= 64):
        raise ConfigError("LOCK_INVALID_TOOLS", "Lock tools must be a list of 1..64 entries")

    tools_map: dict[str, str] = {}
    for entry in raw_tools:
        if type(entry) is not dict or set(entry.keys()) != _LOCK_TOOL_ENTRY_KEYS:
            raise ConfigError("LOCK_INVALID_TOOL_ENTRY", "Lock tool entry must contain only name and sha256")
        tool_name = entry["name"]
        validate_ascii_identifier(tool_name, field_name="lock.tool.name")
        if tool_name in tools_map:
            raise ConfigError("LOCK_DUPLICATE_TOOL", f"Duplicate tool in lock: {tool_name}")
        tools_map[tool_name] = _validate_sha256_hex(entry["sha256"], field_name="lock.tool.sha256")

    resources_map: dict[str, str] = {}
    if version == 2 and "resources" in doc:
        raw_resources = doc["resources"]
        if type(raw_resources) is not list or len(raw_resources) > 64:
            raise ConfigError("LOCK_INVALID_RESOURCES", "Lock resources must be a list of 0..64 entries")
        for res_entry in raw_resources:
            if type(res_entry) is not dict or set(res_entry.keys()) != _LOCK_RESOURCE_ENTRY_KEYS:
                raise ConfigError(
                    "LOCK_INVALID_RESOURCE_ENTRY",
                    "Lock resource entry must contain only uri and sha256",
                )
            uri = res_entry["uri"]
            validate_literal_resource_uri(uri)
            if uri in resources_map:
                raise ConfigError("LOCK_DUPLICATE_RESOURCE", f"Duplicate resource in lock: {uri}")
            resources_map[uri] = _validate_sha256_hex(
                res_entry["sha256"], field_name="lock.resource.sha256"
            )

    lock_sha256 = af_json_sha256(doc)

    return ToolLock(
        version=version,
        server=server,
        launch_sha256=launch_sha256,
        policy_sha256=policy_sha256,
        algorithm="af-json-v1+sha256",
        tools=tools_map,
        lock_sha256=lock_sha256,
        raw_document=doc,
        resources=resources_map,
    )


def load_lock(path: str | Path) -> ToolLock:
    """Read, strictly parse, and validate a lock JSON file."""
    file_path = Path(path)
    try:
        with file_path.open("rb") as handle:
            data = handle.read(MAX_LOCK_FILE_BYTES + 1)
    except OSError as exc:
        raise ConfigError("LOCK_READ_ERROR", "Unable to read lock file") from exc
    if len(data) > MAX_LOCK_FILE_BYTES:
        raise ConfigError("JSON_SIZE_EXCEEDED", f"Lock file exceeds {MAX_LOCK_FILE_BYTES} bytes")
    return load_lock_bytes(data)


def verify_lock_binding(policy: Policy, lock: ToolLock, launch: LaunchSpec | None = None) -> None:
    """Verify exact cryptographic and structural binding between policy, lock, and optional launch spec."""
    if policy.version != lock.version:
        raise ConfigError("LOCK_VERSION_MISMATCH", "Lock version does not match policy version")
    if policy.server != lock.server:
        raise ConfigError("LOCK_SERVER_MISMATCH", "Lock server alias does not match policy server")
    if policy.policy_sha256 != lock.policy_sha256:
        raise ConfigError("LOCK_POLICY_HASH_MISMATCH", "Lock policy_sha256 does not match policy document")

    if launch is not None:
        if launch.server != policy.server:
            raise ConfigError("LAUNCH_SERVER_MISMATCH", "Launch server alias does not match policy server")
        expected_launch_sha256 = compute_launch_sha256(launch)
        if expected_launch_sha256 != lock.launch_sha256:
            raise ConfigError("LOCK_LAUNCH_HASH_MISMATCH", "Lock launch_sha256 does not match launch spec")

    if set(policy.tools.keys()) != set(lock.tools.keys()):
        raise ConfigError("LOCK_TOOL_SET_MISMATCH", "Lock tool set does not match policy tool set")

    if policy.version == 2 and set(policy.resources.keys()) != set(lock.resources.keys()):
        raise ConfigError("LOCK_RESOURCE_SET_MISMATCH", "Lock resource set does not match policy resource set")
