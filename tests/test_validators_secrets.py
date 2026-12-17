"""Acceptance tests for argument validators and secret detectors."""

from __future__ import annotations

import pytest

from agent_firewall.errors import ERR_POLICY_DENIED, ConfigError, FirewallError
from agent_firewall.models import ArgumentSpec, ToolPolicy
from agent_firewall.secrets import (
    is_credential_identifier,
    scan_arguments_for_secrets,
    scan_response_blocks,
    scan_text_for_secrets,
    shannon_entropy,
)
from agent_firewall.validators import (
    validate_ascii_identifier,
    validate_literal_resource_uri,
    validate_relative_path,
    validate_text_argument,
    validate_tool_arguments,
)


class TestAsciiIdentifierValidation:
    @pytest.mark.parametrize("good", ["a", "notes", "read_file", "tool-1.2", "A" * 64])
    def test_valid_identifiers(self, good: str) -> None:
        validate_ascii_identifier(good, field_name="test")

    @pytest.mark.parametrize(
        "bad",
        [
            "",
            "A" * 65,
            "notes\n",
            "notes\r",
            "bad space",
            "bad/slash",
            "caf\u00e9",
            "bad\u202ename",
            "name:colon",
        ],
    )
    def test_invalid_identifiers(self, bad: str) -> None:
        with pytest.raises(ConfigError):
            validate_ascii_identifier(bad, field_name="test")


class TestRelativePathValidation:
    @pytest.mark.parametrize(
        "good",
        [
            "readme.md",
            "notes/2026/summary.txt",
            "dir_1/sub-dir/file.v2.json",
            ".gitignore",
            "a/b/c",
            "COM10/file.txt",
            "console.txt",
        ],
    )
    def test_valid_relative_paths(self, good: str) -> None:
        validate_relative_path(good, max_bytes=256)

    @pytest.mark.parametrize(
        "bad",
        [
            "",
            "/",
            "/etc/passwd",
            "notes/",
            "notes//a.txt",
            "//host/share/file.txt",
            "../secret.txt",
            "notes/../../secret.txt",
            ".",
            "..",
            "notes/./a.txt",
            "notes/..",
            "a\\b.txt",
            "\\\\host\\share\\file.txt",
            "C:/Windows/win.ini",
            "C:\\Windows\\win.ini",
            "file.txt:stream",
            "notes/%2f/a.txt",
            "notes/%2e%2e/a.txt",
            "notes/a%00b.txt",
            "foo.",
            "dir/foo.",
            "dir./file.txt",
            "CON",
            "con",
            "CON.txt",
            "PRN",
            "prn.md",
            "AUX",
            "NUL",
            "nul.txt",
            "COM1",
            "com9.log",
            "LPT1",
            "lpt9.dat",
            "notes/NUL.txt",
            "notes/CON/file.txt",
            "notes/file with space.txt",
            "notes/caf\u00e9.txt",
            "notes/bad\x00.txt",
            "notes/bad\n.txt",
            "notes/\u202etxt",
        ],
    )
    def test_path_traversal_and_unsafe_matrix_rejected(self, bad: str) -> None:
        with pytest.raises(FirewallError):
            validate_relative_path(bad, max_bytes=256)

    def test_relative_path_max_bytes_enforced(self) -> None:
        validate_relative_path("a" * 16, max_bytes=16)
        with pytest.raises(FirewallError):
            validate_relative_path("a" * 17, max_bytes=16)


class TestTextArgumentValidation:
    def test_valid_text_allows_tabs_and_newlines_and_utf8(self) -> None:
        validate_text_argument("hello\tworld\nline2\r\ncaf\u00e9", max_bytes=64)
        validate_text_argument("", max_bytes=16)

    def test_text_max_bytes_uses_utf8_byte_length(self) -> None:
        # "é" is 2 UTF-8 bytes
        validate_text_argument("\u00e9" * 4, max_bytes=8)
        with pytest.raises(FirewallError):
            validate_text_argument("\u00e9" * 5, max_bytes=8)

    @pytest.mark.parametrize(
        "bad",
        [
            "has\x00nul",
            "has\x07bell",
            "has\x1besc",
            "has\x7fdel",
            "has\u202ebidi",
            "has\u2066isolate",
            "has\ud800surrogate",
        ],
    )
    def test_unsafe_text_controls_rejected(self, bad: str) -> None:
        with pytest.raises(FirewallError):
            validate_text_argument(bad, max_bytes=256)


class TestLiteralResourceUriValidation:
    @pytest.mark.parametrize(
        "good",
        [
            "note://inbox/welcome.md",
            "file:///notes/readme.txt",
            "resource://docs/v1/guide.json",
            "https://example.invalid/static/report.txt",
            "note://inbox/welcome.md?query=...",
            "note://inbox/welcome.md?next=file.txt",
        ],
    )
    def test_valid_literal_uris(self, good: str) -> None:
        validate_literal_resource_uri(good)

    @pytest.mark.parametrize(
        "bad",
        [
            "",
            "relative/path.txt",
            "note://inbox/{id}.md",
            "note://inbox/*.md",
            "note://inbox/welcome.md#section",
            "note://inbox/a b.md",
            "note://inbox/../secret.md",
            "note://inbox/..?x=1",
            "note://inbox\\secret.md",
            "note://inbox/%2e%2e/secret.md",
            "note://inbox/%2Fsecret.md",
            "note://inbox/%5csecret.md",
            "note://inbox/%252e%252e/secret.md",
            "note://inbox/welcome.md?next=../secret.md",
            "note://inbox/welcome.md?next=%252e%252e/secret.md",
            "https://user:pass@example.invalid/file.txt",
            "note://inbox/caf\u00e9.md",
            "note://inbox/bad\n.md",
            "note://" + "a" * 520,
        ],
    )
    def test_invalid_literal_uris_rejected(self, bad: str) -> None:
        with pytest.raises(ConfigError):
            validate_literal_resource_uri(bad)


class TestToolArgumentsValidation:
    def _sample_tool(self) -> ToolPolicy:
        return ToolPolicy(
            name="read",
            tool_class="untrusted_read",
            arguments={
                "path": ArgumentSpec(name="path", kind="relative_path", max_bytes=128),
                "note": ArgumentSpec(name="note", kind="text", max_bytes=128),
            },
        )

    def test_valid_arguments_pass(self) -> None:
        clean = validate_tool_arguments(
            self._sample_tool(),
            {"path": "notes/hello.md", "note": "summary"},
            ("credentials_v1",),
        )
        assert clean == {"note": "summary", "path": "notes/hello.md"}

    def test_zero_argument_tool_accepts_empty_dict_and_rejects_extra(self) -> None:
        empty_tool = ToolPolicy(name="ping_tool", tool_class="read", arguments={})
        assert validate_tool_arguments(empty_tool, {}, ("credentials_v1",)) == {}
        with pytest.raises(FirewallError):
            validate_tool_arguments(empty_tool, {"extra": "1"}, ("credentials_v1",))

    def test_missing_or_extra_or_non_string_argument_rejected(self) -> None:
        tool = self._sample_tool()
        with pytest.raises(FirewallError):
            validate_tool_arguments(tool, {"path": "a.txt"}, ("credentials_v1",))
        with pytest.raises(FirewallError):
            validate_tool_arguments(
                tool,
                {"path": "a.txt", "note": "ok", "extra": "nope"},
                ("credentials_v1",),
            )
        with pytest.raises(FirewallError):
            validate_tool_arguments(tool, {"path": "a.txt", "note": 123}, ("credentials_v1",))
        with pytest.raises(FirewallError):
            validate_tool_arguments(tool, ["not", "a", "dict"], ("credentials_v1",))

    def test_secret_in_argument_raises_policy_denied_without_leaking_secret(self) -> None:
        secret_value = "sk-proj-1234567890abcdefGHIJKLMN"
        with pytest.raises(FirewallError) as exc_info:
            validate_tool_arguments(
                self._sample_tool(),
                {"path": "notes/a.txt", "note": f"use {secret_value}"},
                ("credentials_v1",),
            )
        assert exc_info.value.reason_code == "SECRET_IN_ARGUMENTS"
        assert exc_info.value.rpc_code == ERR_POLICY_DENIED
        assert secret_value not in exc_info.value.message


class TestSecretsDetection:
    @pytest.mark.parametrize(
        "name",
        [
            "password",
            "PASSWORD",
            "db_password",
            "token",
            "access_token",
            "api_key",
            "API_KEY",
            "api-key",
            "apiKey",
            "authorization",
            "X-Authorization",
        ],
    )
    def test_credential_identifiers_detected(self, name: str) -> None:
        assert is_credential_identifier(name)

    @pytest.mark.parametrize(
        "name",
        [
            "path",
            "query",
            "search",
            "read",
            "write",
            "author",
            "tokenizer",
            "max_tokens",
            "key",
        ],
    )
    def test_non_credential_identifiers_allowed(self, name: str) -> None:
        assert not is_credential_identifier(name)

    def test_credentials_v1_patterns(self) -> None:
        rules = ("credentials_v1",)
        samples = [
            "Bearer AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
            "bearer 1234567890abcdef",
            "use sk-1234567890abcdef1234",
            "foo_sk-1234567890abcdef1234",
            "github ghp_AbCdEfGhIjKlMnOpQrStUvWx",
            "foo_ghp_AbCdEfGhIjKlMnOpQrStUvWx",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAK...",
            "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADAN...",
            "password = hunter2value",
            "api_key: my-secret-value",
            '"token": "xyz123"',
            "Authorization: Basic dXNlcjpwYXNz",
        ]
        for sample in samples:
            hits = scan_text_for_secrets(sample, rules)
            assert hits, f"Expected secret hit for: {sample!r}"
            # Never leak raw secret text in returned hit codes
            for hit in hits:
                assert "hunter2" not in hit
                assert "1234567890abcdef" not in hit

    def test_credentials_v1_boundaries_avoid_false_positives(self) -> None:
        rules = ("credentials_v1",)
        benign = [
            "Bearer short123",  # < 16 chars
            "task-1234567890abcdef123456",  # no word boundary before sk-
            "myghp_1234567890abcdef123456",  # no word boundary before ghp_
            "Use a strong password when creating accounts.",
            "This tokenizer splits text cleanly.",
            "Ordinary prose with no secrets at all.",
        ]
        for sample in benign:
            assert scan_text_for_secrets(sample, rules) == [], f"Unexpected hit for: {sample!r}"

    def test_arguments_scan_checks_keys_values_and_kv(self) -> None:
        hits_key = scan_arguments_for_secrets({"api_key": "harmless"}, ("credentials_v1",))
        assert hits_key
        hits_val = scan_arguments_for_secrets({"note": "ghp_1234567890abcdef123456"}, ("credentials_v1",))
        assert hits_val
        assert scan_arguments_for_secrets({"query": "hello world"}, ("credentials_v1",)) == []

    def test_response_blocks_catches_split_secrets_and_redacts_entire_response(self) -> None:
        rules = ("credentials_v1",)
        # Split sk- token across two text blocks
        text, redacted = scan_response_blocks(["prefix sk-12345678", "90abcdefGHIJ suffix"], rules)
        assert redacted is True
        assert text == "[REDACTED]"

        # Split assignment across blocks
        text2, redacted2 = scan_response_blocks(["api_key", ": supersecret"], rules)
        assert redacted2 is True
        assert text2 == "[REDACTED]"

        # Clean single block preserved unchanged
        clean1, red1 = scan_response_blocks(["hello world"], rules)
        assert red1 is False
        assert clean1 == "hello world"

        # Clean multi-block joined with newline
        clean2, red2 = scan_response_blocks(["line 1", "line 2"], rules)
        assert red2 is False
        assert clean2 == "line 1\nline 2"

    def test_entropy_v1_calibration_golden_vectors(self) -> None:
        rules = ("credentials_v1", "entropy_v1")

        # Benign 64-char SHA-256 hex digest (max entropy <= log2(16) == 4.0 < 4.5)
        sha256_hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        assert shannon_entropy(sha256_hex) <= 4.0
        assert scan_text_for_secrets(f"digest {sha256_hex}", rules) == []

        # Benign UUID v4 (max entropy <= log2(17) < 4.1 < 4.5)
        uuid_val = "550e8400-e29b-41d4-a716-446655440000"
        assert shannon_entropy(uuid_val) < 4.5
        assert scan_text_for_secrets(f"run {uuid_val}", rules) == []

        # Benign ordinary prose and long hyphenated words with low entropy
        low_entropy_32 = "abababababababababababababababab"
        assert shannon_entropy(low_entropy_32) == 1.0
        assert scan_text_for_secrets(low_entropy_32, rules) == []

        # Exact threshold golden vector: 32 chars with 16 singletons + 8 pairs => H == 4.5 exactly
        exact_4_5 = "ABCDEFGHIJKLMNOPaabbccddeeffgghh"
        assert len(exact_4_5) == 32
        assert shannon_entropy(exact_4_5) == 4.5
        assert scan_text_for_secrets(exact_4_5, rules) == ["entropy_v1:high_entropy"]

        # Synthetic 43-char high-entropy base64url secret -> detected
        high_entropy_secret = "k7X9mP2qR8vW4zA1bC6dE0fG3hJ5nL_sT-uY9wQ2xK8"
        assert shannon_entropy(high_entropy_secret) >= 4.5
        assert "entropy_v1:high_entropy" in scan_text_for_secrets(f"val {high_entropy_secret}", rules)

        # >128 contiguous base64url chars flagged directly even if low entropy
        overlong_run = "a" * 129
        assert scan_text_for_secrets(overlong_run, rules) == ["entropy_v1:long_run"]


def test_credentials_v1_covers_underscore_boundaries_and_multiline_assignments() -> None:
    rules = ("credentials_v1",)
    token = "Ab3dEf6hIj9kLm2nOp5qRs8t"

    # Underscore is a separator, not part of a credential prefix.
    assert "credentials_v1:bearer" in scan_text_for_secrets(f"foo_bearer {token}", rules)

    # Pretty-printed JSON may put newlines around the assignment separator.
    pretty_json = '"token":\n"abc123"'
    assert "credentials_v1:credential_assignment" in scan_text_for_secrets(pretty_json, rules)
