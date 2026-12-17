"""Acceptance tests for strict JSON parsing and af-json-v1 canonicalization."""

from __future__ import annotations

import hashlib

import pytest

from agent_firewall.canonical import (
    af_json_sha256,
    canonical_json_bytes,
    contains_bidi_control,
    contains_surrogate,
    parse_strict_json_bytes,
    parse_strict_json_str,
)
from agent_firewall.errors import (
    MAX_JSON_DEPTH,
    MAX_JSON_VALUES,
    MAX_SAFE_INT,
    MIN_SAFE_INT,
    CanonicalJsonError,
)


class TestAfJsonV1CanonicalVectors:
    """Frozen canonical byte and SHA-256 test vectors."""

    def test_key_ordering_by_unicode_scalar_value(self) -> None:
        # Unicode scalar order: "Z" (U+005A) < "a" (U+0061) < "\u00e9" (U+00E9)
        # < "\ue000" (U+E000) < "\U0001f600" (U+1F600)
        # Note: UTF-16 code unit order would put U+1F600 (0xD83D) before U+E000;
        # af-json-v1 mandates Unicode scalar value order.
        obj = {
            "\U0001f600": 5,
            "a": 2,
            "\ue000": 4,
            "Z": 1,
            "\u00e9": 3,
        }
        expected = '{"Z":1,"a":2,"\u00e9":3,"\ue000":4,"\U0001f600":5}'.encode()
        actual = canonical_json_bytes(obj)
        assert actual == expected
        assert af_json_sha256(obj) == hashlib.sha256(expected).hexdigest()

    def test_reordered_object_keys_same_digest(self) -> None:
        doc_a = {"b": {"y": 1, "x": 2}, "a": [3, 1, 2]}
        doc_b = {"a": [3, 1, 2], "b": {"x": 2, "y": 1}}
        assert canonical_json_bytes(doc_a) == canonical_json_bytes(doc_b)
        assert canonical_json_bytes(doc_a) == b'{"a":[3,1,2],"b":{"x":2,"y":1}}'
        assert af_json_sha256(doc_a) == af_json_sha256(doc_b)

    def test_array_order_preserved_and_changes_digest(self) -> None:
        doc_a = {"items": ["a", "b"]}
        doc_b = {"items": ["b", "a"]}
        assert canonical_json_bytes(doc_a) == b'{"items":["a","b"]}'
        assert canonical_json_bytes(doc_b) == b'{"items":["b","a"]}'
        assert af_json_sha256(doc_a) != af_json_sha256(doc_b)

    def test_no_unicode_normalization(self) -> None:
        nfc = {"k": "\u00e9"}
        nfd = {"k": "e\u0301"}
        assert canonical_json_bytes(nfc) != canonical_json_bytes(nfd)
        assert af_json_sha256(nfc) != af_json_sha256(nfd)

    def test_primitives_and_escaping(self) -> None:
        doc = {
            "bool_f": False,
            "bool_t": True,
            "int": -42,
            "null": None,
            "str": 'line1\n"quoted"\\slash',
        }
        expected = b'{"bool_f":false,"bool_t":true,"int":-42,"null":null,"str":"line1\\n\\"quoted\\"\\\\slash"}'
        assert canonical_json_bytes(doc) == expected


class TestStrictJsonRejections:
    """Strict rejection of malformed, ambiguous, or oversized JSON inputs."""

    @pytest.mark.parametrize("raw", [b"1.0", b"0.5", b"1e5", b"1e-2", b'{"a": 3.14}'])
    def test_floats_rejected_on_parse(self, raw: bytes) -> None:
        with pytest.raises(CanonicalJsonError) as exc_info:
            parse_strict_json_bytes(raw)
        assert exc_info.value.reason_code == "JSON_FLOAT_FORBIDDEN"

    def test_float_rejected_on_canonicalize(self) -> None:
        with pytest.raises(CanonicalJsonError) as exc_info:
            canonical_json_bytes({"x": 1.0})
        assert exc_info.value.reason_code == "JSON_FLOAT_FORBIDDEN"

    @pytest.mark.parametrize("raw", [b"NaN", b"Infinity", b"-Infinity"])
    def test_nonfinite_rejected(self, raw: bytes) -> None:
        with pytest.raises(CanonicalJsonError) as exc_info:
            parse_strict_json_bytes(raw)
        assert exc_info.value.reason_code == "JSON_NONFINITE"

    @pytest.mark.parametrize(
        "raw",
        [
            b'{"a": 1, "a": 2}',
            b'{"a": 1, "\\u0061": 2}',
            b'{"nested": {"x": 1, "\\u0078": 2}}',
        ],
    )
    def test_duplicate_keys_including_escaped_rejected(self, raw: bytes) -> None:
        with pytest.raises(CanonicalJsonError) as exc_info:
            parse_strict_json_bytes(raw)
        assert exc_info.value.reason_code == "JSON_DUPLICATE_KEY"

    def test_utf8_bom_rejected_bytes_and_str(self) -> None:
        with pytest.raises(CanonicalJsonError) as exc_info:
            parse_strict_json_bytes(b"\xef\xbb\xbf{}")
        assert exc_info.value.reason_code == "JSON_BOM_FORBIDDEN"

        with pytest.raises(CanonicalJsonError) as exc_info2:
            parse_strict_json_str("\ufeff{}")
        assert exc_info2.value.reason_code == "JSON_BOM_FORBIDDEN"

    @pytest.mark.parametrize("raw", [b"{}\x1a", b'{"a": "\x1a"}', b"\x1a{}"])
    def test_raw_0x1a_rejected(self, raw: bytes) -> None:
        with pytest.raises(CanonicalJsonError) as exc_info:
            parse_strict_json_bytes(raw)
        assert exc_info.value.reason_code == "JSON_RAW_SUB"

    @pytest.mark.parametrize("raw", [b'"\\uD800"', b'"\\uDC00"', b'{"\\uD800": 1}'])
    def test_unpaired_surrogates_rejected(self, raw: bytes) -> None:
        with pytest.raises(CanonicalJsonError) as exc_info:
            parse_strict_json_bytes(raw)
        assert exc_info.value.reason_code == "JSON_UNPAIRED_SURROGATE"

    def test_valid_surrogate_pair_decodes_to_scalar(self) -> None:
        parsed = parse_strict_json_bytes(b'"\\uD83D\\uDE00"')
        assert parsed == "\U0001f600"
        assert not contains_surrogate(parsed)

    def test_depth_32_passes_depth_33_fails(self) -> None:
        # 32 nested arrays: [[[...]]]
        ok_json = ("[" * MAX_JSON_DEPTH + "]" * MAX_JSON_DEPTH).encode("utf-8")
        parsed = parse_strict_json_bytes(ok_json)
        assert canonical_json_bytes(parsed) == ok_json

        # 33 nested arrays must fail
        too_deep_json = ("[" * (MAX_JSON_DEPTH + 1) + "]" * (MAX_JSON_DEPTH + 1)).encode("utf-8")
        with pytest.raises(CanonicalJsonError) as exc_info:
            parse_strict_json_bytes(too_deep_json)
        assert exc_info.value.reason_code == "JSON_DEPTH_EXCEEDED"

    def test_max_values_8192_passes_8193_fails(self) -> None:
        # Root list (1) + 8191 ints = 8192 values
        ok_payload = ("[" + ",".join(["0"] * (MAX_JSON_VALUES - 1)) + "]").encode("utf-8")
        parsed = parse_strict_json_bytes(ok_payload)
        assert len(parsed) == MAX_JSON_VALUES - 1

        # Root list (1) + 8192 ints = 8193 values -> fail
        too_many_payload = ("[" + ",".join(["0"] * MAX_JSON_VALUES) + "]").encode("utf-8")
        with pytest.raises(CanonicalJsonError) as exc_info:
            parse_strict_json_bytes(too_many_payload)
        assert exc_info.value.reason_code == "JSON_TOO_MANY_VALUES"

    def test_safe_int_boundaries(self) -> None:
        assert parse_strict_json_str(str(MAX_SAFE_INT)) == MAX_SAFE_INT
        assert parse_strict_json_str(str(MIN_SAFE_INT)) == MIN_SAFE_INT
        assert canonical_json_bytes(MAX_SAFE_INT) == str(MAX_SAFE_INT).encode("ascii")
        assert canonical_json_bytes(MIN_SAFE_INT) == str(MIN_SAFE_INT).encode("ascii")

        for out_of_range in (MAX_SAFE_INT + 1, MIN_SAFE_INT - 1):
            with pytest.raises(CanonicalJsonError) as exc_info:
                parse_strict_json_str(str(out_of_range))
            assert exc_info.value.reason_code == "JSON_INT_OUT_OF_RANGE"

            with pytest.raises(CanonicalJsonError) as exc_info2:
                canonical_json_bytes(out_of_range)
            assert exc_info2.value.reason_code == "JSON_INT_OUT_OF_RANGE"

    def test_bidi_detection_helper(self) -> None:
        assert contains_bidi_control("hello\u202eworld")
        assert contains_bidi_control("\u2066abc\u2069")
        assert not contains_bidi_control("plain ascii and UTF-8 café")

    def test_no_redos_on_malformed_long_strings(self) -> None:
        import time

        # Regression test: malformed / unterminated long strings must fail in linear O(N) time.
        payload_ctrl = b'{"a":"' + b"a" * 5000 + b'\x01"}'
        t0 = time.perf_counter()
        with pytest.raises(CanonicalJsonError) as exc_ctrl:
            parse_strict_json_bytes(payload_ctrl)
        elapsed_ctrl = time.perf_counter() - t0
        assert exc_ctrl.value.reason_code == "JSON_RAW_CONTROL"
        assert elapsed_ctrl < 0.2

        payload_unterm = b'{"a":"' + b"a" * 5000
        t1 = time.perf_counter()
        with pytest.raises(CanonicalJsonError) as exc_unterm:
            parse_strict_json_bytes(payload_unterm)
        elapsed_unterm = time.perf_counter() - t1
        assert exc_unterm.value.reason_code == "JSON_TRUNCATED"
        assert elapsed_unterm < 0.2
