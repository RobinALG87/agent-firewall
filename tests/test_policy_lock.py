"""Acceptance tests for policy v1/v2, lock v1/v2, launch hashing, and descriptor verification."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from agent_firewall.canonical import af_json_sha256
from agent_firewall.errors import ENVELOPE_OVERHEAD_BYTES, MAX_POLICY_FILE_BYTES, ConfigError, DriftError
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
from agent_firewall.models import LaunchSpec
from agent_firewall.policy import load_policy, load_policy_bytes, validate_policy_dict

REPO_ROOT = Path(__file__).resolve().parent.parent
POLICY_V1_SCHEMA = json.loads((REPO_ROOT / "contracts" / "policy.schema.json").read_text(encoding="utf-8"))
POLICY_V2_SCHEMA = json.loads((REPO_ROOT / "contracts" / "policy.v2.schema.json").read_text(encoding="utf-8"))
LOCK_V1_SCHEMA = json.loads(
    (REPO_ROOT / "contracts" / "mcp-tools.lock.schema.json").read_text(encoding="utf-8")
)
LOCK_V2_SCHEMA = json.loads(
    (REPO_ROOT / "contracts" / "mcp-tools.lock.v2.schema.json").read_text(encoding="utf-8")
)
EXAMPLE_POLICY_PATH = REPO_ROOT / "examples" / "policy.json"


def _v1_policy_dict() -> dict[str, Any]:
    return json.loads(EXAMPLE_POLICY_PATH.read_text(encoding="utf-8"))


def _v2_policy_dict() -> dict[str, Any]:
    doc = _v1_policy_dict()
    doc["version"] = 2
    doc["resources"] = [
        {"uri": "note://inbox/welcome.md", "max_bytes": 4096},
    ]
    return doc


def _sample_launch() -> LaunchSpec:
    return LaunchSpec(
        server="notes",
        executable="/usr/bin/python3",
        argv=("-m", "notes_server"),
        cwd="/srv/notes",
        env={"PYTHONUTF8": "1"},
    )


def _sample_search_descriptor() -> dict[str, Any]:
    return {
        "name": "search",
        "description": "  Search local notes by query.  ",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Search query string",
                }
            },
            "required": ["query"],
            "additionalProperties": False,
        },
    }


def _sample_read_descriptor() -> dict[str, Any]:
    return {
        "name": "read",
        "description": "Read a note by relative path.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Relative path to note",
                }
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    }


def _sample_resource_descriptor() -> dict[str, Any]:
    return {
        "uri": "note://inbox/welcome.md",
        "name": "welcome_note",
        "description": "Welcome note",
        "mimeType": "text/markdown",
    }


class TestPolicyValidationAndSchemaParity:
    def test_all_schemas_are_valid_draft_2020_12(self) -> None:
        for schema in (POLICY_V1_SCHEMA, POLICY_V2_SCHEMA, LOCK_V1_SCHEMA, LOCK_V2_SCHEMA):
            jsonschema.Draft202012Validator.check_schema(schema)

    def test_example_policy_valid_under_schema_and_runtime(self) -> None:
        raw = _v1_policy_dict()
        jsonschema.Draft202012Validator(POLICY_V1_SCHEMA).validate(raw)

        policy = load_policy(EXAMPLE_POLICY_PATH)
        assert policy.version == 1
        assert policy.server == "notes"
        assert policy.preset == "read_only"
        assert set(policy.tools.keys()) == {"search", "read"}
        assert policy.policy_sha256 == af_json_sha256(raw)
        assert policy.resources_enabled is False

    def test_v2_policy_with_resources_valid_under_schema_and_runtime(self) -> None:
        raw = _v2_policy_dict()
        jsonschema.Draft202012Validator(POLICY_V2_SCHEMA).validate(raw)

        policy = validate_policy_dict(raw)
        assert policy.version == 2
        assert policy.resources_enabled is True
        assert set(policy.resources.keys()) == {"note://inbox/welcome.md"}
        assert policy.policy_sha256 == af_json_sha256(raw)

        # v2 with optional resources omitted is also valid
        raw_no_res = _v1_policy_dict()
        raw_no_res["version"] = 2
        jsonschema.Draft202012Validator(POLICY_V2_SCHEMA).validate(raw_no_res)
        policy_no_res = validate_policy_dict(raw_no_res)
        assert policy_no_res.version == 2
        assert policy_no_res.resources_enabled is False

    def test_secrets_rules_requires_credentials_v1(self) -> None:
        doc = _v1_policy_dict()
        doc["secrets"]["rules"] = ["entropy_v1"]
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.Draft202012Validator(POLICY_V1_SCHEMA).validate(doc)
        with pytest.raises(ConfigError):
            validate_policy_dict(doc)

    def test_v1_forbids_resources_key_in_both_schema_and_runtime(self) -> None:
        doc = _v1_policy_dict()
        doc["resources"] = []
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.Draft202012Validator(POLICY_V1_SCHEMA).validate(doc)
        with pytest.raises(ConfigError):
            validate_policy_dict(doc)

    def test_unknown_root_and_nested_keys_rejected(self) -> None:
        doc = _v1_policy_dict()
        doc["extra"] = True
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.Draft202012Validator(POLICY_V1_SCHEMA).validate(doc)
        with pytest.raises(ConfigError):
            validate_policy_dict(doc)

        doc2 = _v1_policy_dict()
        doc2["limits"]["extra_limit"] = 1
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.Draft202012Validator(POLICY_V1_SCHEMA).validate(doc2)
        with pytest.raises(ConfigError):
            validate_policy_dict(doc2)

    @pytest.mark.parametrize("bad_class", ["write", "network_egress"])
    def test_read_only_preset_rejects_write_and_network_egress(self, bad_class: str) -> None:
        doc = _v1_policy_dict()
        doc["preset"] = "read_only"
        doc["tools"][0]["class"] = bad_class
        with pytest.raises(ConfigError) as exc_info:
            validate_policy_dict(doc)
        assert exc_info.value.reason_code == "PRESET_FORBIDS_TOOL_CLASS"

    def test_restricted_preset_allows_write_and_network_egress(self) -> None:
        doc = _v1_policy_dict()
        doc["preset"] = "restricted"
        doc["tools"].append({"name": "send", "class": "network_egress", "arguments": {}})
        doc["tools"].append({"name": "save", "class": "write", "arguments": {}})
        policy = validate_policy_dict(doc)
        assert policy.tools["send"].tool_class == "network_egress"
        assert policy.tools["save"].tool_class == "write"

    def test_reserved_unknown_tool_name_rejected(self) -> None:
        doc = _v1_policy_dict()
        doc["tools"][0]["name"] = "unknown_tool"
        with pytest.raises(ConfigError):
            validate_policy_dict(doc)

    @pytest.mark.parametrize("bad_name", ["api_key", "password", "auth_token", "Authorization"])
    def test_credential_identifier_rejected_as_tool_or_argument_name(self, bad_name: str) -> None:
        doc1 = _v1_policy_dict()
        doc1["tools"][0]["name"] = bad_name
        with pytest.raises(ConfigError):
            validate_policy_dict(doc1)

        doc2 = _v1_policy_dict()
        doc2["tools"][0]["arguments"] = {bad_name: {"kind": "text", "max_bytes": 64}}
        with pytest.raises(ConfigError):
            validate_policy_dict(doc2)

    def test_trailing_newline_in_names_rejected(self) -> None:
        doc1 = _v1_policy_dict()
        doc1["server"] = "notes\n"
        with pytest.raises(ConfigError):
            validate_policy_dict(doc1)

        doc2 = _v1_policy_dict()
        doc2["tools"][0]["name"] = "search\n"
        with pytest.raises(ConfigError):
            validate_policy_dict(doc2)

    def test_result_bytes_plus_overhead_must_fit_within_frame_bytes(self) -> None:
        doc = _v1_policy_dict()
        doc["limits"]["frame_bytes"] = 4096
        doc["limits"]["result_bytes"] = 4096 - ENVELOPE_OVERHEAD_BYTES
        validate_policy_dict(doc)

        doc["limits"]["result_bytes"] = 4096 - ENVELOPE_OVERHEAD_BYTES + 1
        with pytest.raises(ConfigError) as exc_info:
            validate_policy_dict(doc)
        assert exc_info.value.reason_code == "LIMIT_RESULT_EXCEEDS_FRAME"

    def test_duplicate_tool_names_and_oversized_file_and_strict_json_rejected(self) -> None:
        doc = _v1_policy_dict()
        doc["tools"].append(copy.deepcopy(doc["tools"][0]))
        with pytest.raises(ConfigError):
            validate_policy_dict(doc)

        with pytest.raises(ConfigError):
            load_policy_bytes(b" " * (MAX_POLICY_FILE_BYTES + 1))

        # Duplicate JSON key rejected
        dup_bytes = EXAMPLE_POLICY_PATH.read_bytes().replace(
            b'"version": 1,', b'"version": 1, "version": 1,', 1
        )
        with pytest.raises(ConfigError):
            load_policy_bytes(dup_bytes)

        # Boolean masquerading as integer rejected
        doc_bool = _v1_policy_dict()
        doc_bool["limits"]["timeout_ms"] = True
        with pytest.raises(ConfigError):
            validate_policy_dict(doc_bool)


class TestDescriptorsLaunchAndLock:
    def test_tool_descriptor_exact_three_fields_and_whitespace_preservation(self) -> None:
        policy = load_policy(EXAMPLE_POLICY_PATH)
        desc = _sample_search_descriptor()
        validated = validate_approved_tool_descriptor(desc, policy.tools["search"], policy.secrets.rules)
        assert validated == desc
        assert validated["description"] == "  Search local notes by query.  "

        # Mutating whitespace changes digest
        desc_trimmed = copy.deepcopy(desc)
        desc_trimmed["description"] = desc_trimmed["description"].strip()
        assert compute_tool_sha256(validated) != compute_tool_sha256(desc_trimmed)

        # Mutating nested property description changes digest
        desc_nested = copy.deepcopy(desc)
        desc_nested["inputSchema"]["properties"]["query"]["description"] = "Changed nested prompt"
        assert compute_tool_sha256(validated) != compute_tool_sha256(desc_nested)

    @pytest.mark.parametrize(
        "extra_key,extra_val",
        [
            ("title", "Helpful Title"),
            ("annotations", {"readOnlyHint": True}),
            ("outputSchema", {"type": "object"}),
            ("_meta", {"hidden": "instructions"}),
        ],
    )
    def test_tool_descriptor_extra_top_level_fields_rejected(
        self, extra_key: str, extra_val: Any
    ) -> None:
        policy = load_policy(EXAMPLE_POLICY_PATH)
        desc = _sample_search_descriptor()
        desc[extra_key] = extra_val
        with pytest.raises(DriftError):
            validate_approved_tool_descriptor(desc, policy.tools["search"], policy.secrets.rules)

    def test_tool_descriptor_schema_rejects_refs_defaults_combinators_and_open_objects(self) -> None:
        policy = load_policy(EXAMPLE_POLICY_PATH)

        # additionalProperties must be False
        d1 = _sample_search_descriptor()
        d1["inputSchema"]["additionalProperties"] = True
        with pytest.raises(DriftError):
            validate_approved_tool_descriptor(d1, policy.tools["search"], policy.secrets.rules)

        # No $ref / default / anyOf / enum
        for forbidden_key, forbidden_val in [
            ("$ref", "#/defs/x"),
            ("anyOf", []),
            ("oneOf", []),
            ("allOf", []),
            ("not", {}),
            ("default", {}),
        ]:
            d = _sample_search_descriptor()
            d["inputSchema"][forbidden_key] = forbidden_val
            with pytest.raises(DriftError):
                validate_approved_tool_descriptor(d, policy.tools["search"], policy.secrets.rules)

        for prop_bad_key, prop_bad_val in [
            ("default", "abc"),
            ("enum", ["a", "b"]),
            ("$ref", "#/defs/s"),
        ]:
            d = _sample_search_descriptor()
            d["inputSchema"]["properties"]["query"][prop_bad_key] = prop_bad_val
            with pytest.raises(DriftError):
                validate_approved_tool_descriptor(d, policy.tools["search"], policy.secrets.rules)

        # Secret or bidi in description rejected
        d_secret = _sample_search_descriptor()
        d_secret["description"] = "Use sk-1234567890abcdef123456"
        with pytest.raises(DriftError):
            validate_approved_tool_descriptor(d_secret, policy.tools["search"], policy.secrets.rules)

        d_bidi = _sample_search_descriptor()
        d_bidi["inputSchema"]["properties"]["query"]["description"] = "bad\u202ebidi"
        with pytest.raises(DriftError):
            validate_approved_tool_descriptor(d_bidi, policy.tools["search"], policy.secrets.rules)

    def test_launch_validation_rejects_secrets_relative_paths_and_batch_launchers(self) -> None:
        launch = _sample_launch()
        digest = compute_launch_sha256(launch)
        assert len(digest) == 64

        # Secret in env key
        with pytest.raises(ConfigError):
            compute_launch_sha256(
                LaunchSpec(
                    server="notes",
                    executable="/usr/bin/python3",
                    argv=(),
                    cwd="/srv/notes",
                    env={"OPENAI_API_KEY": "harmless"},
                )
            )

        # Secret in env value
        with pytest.raises(ConfigError):
            compute_launch_sha256(
                LaunchSpec(
                    server="notes",
                    executable="/usr/bin/python3",
                    argv=(),
                    cwd="/srv/notes",
                    env={"MY_VAR": "ghp_1234567890abcdef123456"},
                )
            )

        # Secret in argv
        with pytest.raises(ConfigError):
            compute_launch_sha256(
                LaunchSpec(
                    server="notes",
                    executable="/usr/bin/python3",
                    argv=("--auth", "Bearer AbCdEfGhIjKlMnOpQrStUvWxYz"),
                    cwd="/srv/notes",
                    env={},
                )
            )

        # Relative executable or cwd
        with pytest.raises(ConfigError):
            compute_launch_sha256(
                LaunchSpec(server="notes", executable="python3", argv=(), cwd="/srv/notes", env={})
            )
        with pytest.raises(ConfigError):
            compute_launch_sha256(
                LaunchSpec(server="notes", executable="/usr/bin/python3", argv=(), cwd="relative/dir", env={})
            )

        # Windows batch/script launchers rejected
        for bad_exe in [
            "C:\\tools\\run.bat",
            "C:\\tools\\run.CMD",
            "C:\\tools\\run.ps1",
            "C:\\tools\\run.vbs",
            "C:\\tools\\run.com",
        ]:
            with pytest.raises(ConfigError) as exc_info:
                compute_launch_sha256(
                    LaunchSpec(server="notes", executable=bad_exe, argv=(), cwd="C:\\srv", env={})
                )
            assert exc_info.value.reason_code == "FORBIDDEN_LAUNCHER"

    def test_lock_v1_and_v2_schema_parity_and_binding(self, tmp_path: Path) -> None:
        policy_v1 = load_policy(EXAMPLE_POLICY_PATH)
        launch = _sample_launch()
        lock_v1_doc = {
            "version": 1,
            "server": "notes",
            "launch_sha256": compute_launch_sha256(launch),
            "policy_sha256": policy_v1.policy_sha256,
            "algorithm": "af-json-v1+sha256",
            "tools": [
                {"name": "read", "sha256": compute_tool_sha256(_sample_read_descriptor())},
                {"name": "search", "sha256": compute_tool_sha256(_sample_search_descriptor())},
            ],
        }
        jsonschema.Draft202012Validator(LOCK_V1_SCHEMA).validate(lock_v1_doc)
        lock_path = tmp_path / "mcp-tools.lock.json"
        lock_path.write_text(json.dumps(lock_v1_doc), encoding="utf-8")
        lock_v1 = load_lock(lock_path)
        verify_lock_binding(policy_v1, lock_v1, launch)

        # v1 lock rejects resources field
        lock_v1_bad = copy.deepcopy(lock_v1_doc)
        lock_v1_bad["resources"] = []
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.Draft202012Validator(LOCK_V1_SCHEMA).validate(lock_v1_bad)
        with pytest.raises(ConfigError):
            load_lock_bytes(json.dumps(lock_v1_bad).encode("utf-8"))

        # v2 policy + lock with literal resources
        policy_v2 = validate_policy_dict(_v2_policy_dict())
        res_desc = validate_approved_resource_descriptor(
            _sample_resource_descriptor(),
            policy_v2.resources["note://inbox/welcome.md"],
            policy_v2.secrets.rules,
        )
        lock_v2_doc = {
            "version": 2,
            "server": "notes",
            "launch_sha256": compute_launch_sha256(launch),
            "policy_sha256": policy_v2.policy_sha256,
            "algorithm": "af-json-v1+sha256",
            "tools": [
                {"name": "read", "sha256": compute_tool_sha256(_sample_read_descriptor())},
                {"name": "search", "sha256": compute_tool_sha256(_sample_search_descriptor())},
            ],
            "resources": [
                {
                    "uri": "note://inbox/welcome.md",
                    "sha256": compute_resource_sha256(res_desc),
                }
            ],
        }
        jsonschema.Draft202012Validator(LOCK_V2_SCHEMA).validate(lock_v2_doc)
        lock_v2 = load_lock_bytes(json.dumps(lock_v2_doc).encode("utf-8"))
        verify_lock_binding(policy_v2, lock_v2, launch)

        # Binding rejects version mismatch, launch mismatch, resource set mismatch
        with pytest.raises(ConfigError):
            verify_lock_binding(policy_v1, lock_v2, launch)

        other_launch = LaunchSpec(
            server="notes",
            executable="/usr/bin/python3",
            argv=("-m", "other_server"),
            cwd="/srv/notes",
            env={},
        )
        with pytest.raises(ConfigError):
            verify_lock_binding(policy_v2, lock_v2, other_launch)

        # Binary MIME type rejected for resource descriptor
        bad_res = _sample_resource_descriptor()
        bad_res["mimeType"] = "image/png"
        with pytest.raises(DriftError):
            validate_approved_resource_descriptor(
                bad_res,
                policy_v2.resources["note://inbox/welcome.md"],
                policy_v2.secrets.rules,
            )

        # Extra field rejected for resource descriptor
        bad_res2 = _sample_resource_descriptor()
        bad_res2["annotations"] = {"audience": ["assistant"]}
        with pytest.raises(DriftError):
            validate_approved_resource_descriptor(
                bad_res2,
                policy_v2.resources["note://inbox/welcome.md"],
                policy_v2.secrets.rules,
            )
