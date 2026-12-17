"""Acceptance tests for binary NDJSON framing and JSON-RPC 2.0 envelope validation."""

from __future__ import annotations

import json
import random
import time
from typing import Any

import pytest

from agent_firewall.errors import (
    ERR_INVALID_REQUEST,
    ERR_PARSE,
    ERR_POLICY_DENIED,
    FIXED_ERROR_MESSAGES,
    MAX_JSON_DEPTH,
    MAX_JSON_VALUES,
    MAX_REQUEST_ID_BYTES,
    MAX_SAFE_INT,
    MIN_SAFE_INT,
    FramingError,
)
from agent_firewall.framing import (
    NdjsonFrameReader,
    build_jsonrpc_error,
    build_jsonrpc_notification,
    build_jsonrpc_request,
    build_jsonrpc_result,
    classify_jsonrpc_message,
    encode_ndjson_frame,
    validate_request_id,
)


def _feed_in_chunks(reader: NdjsonFrameReader, data: bytes, chunk_sizes: list[int]) -> list[dict[str, Any]]:
    frames: list[dict[str, Any]] = []
    pos = 0
    idx = 0
    while pos < len(data):
        size = chunk_sizes[idx % len(chunk_sizes)]
        idx += 1
        frames.extend(reader.feed(data[pos : pos + size]))
        pos += size
    reader.eof()
    return frames


class TestNdjsonFrameReaderStreaming:
    def test_empty_stream_eof_ok(self) -> None:
        reader = NdjsonFrameReader(max_frame_bytes=1024)
        assert reader.feed(b"") == []
        reader.eof()

    def test_single_and_multiple_frames_lf_and_crlf(self) -> None:
        reader = NdjsonFrameReader(max_frame_bytes=1024)
        m1 = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
        m2 = {"jsonrpc": "2.0", "id": "two", "result": {"ok": True}}
        raw = json.dumps(m1).encode("utf-8") + b"\n" + json.dumps(m2).encode("utf-8") + b"\r\n"
        frames = reader.feed(raw)
        reader.eof()
        assert frames == [m1, m2]

    def test_split_multibyte_utf8_one_byte_at_a_time(self) -> None:
        msg = {
            "jsonrpc": "2.0",
            "id": "utf8-1",
            "method": "tools/call",
            "params": {"query": "café € 中文 😀 rock"},
        }
        payload = json.dumps(msg, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        # Confirm we actually have 2-, 3-, and 4-byte UTF-8 sequences
        assert len(payload) > len(payload.decode("utf-8"))

        reader = NdjsonFrameReader(max_frame_bytes=1024)
        frames = _feed_in_chunks(reader, payload + b"\n", [1])
        assert frames == [msg]

    def test_split_multibyte_utf8_seeded_random_chunks(self) -> None:
        msgs = [
            {"jsonrpc": "2.0", "id": i, "method": "search", "params": {"q": f"αβγ-€-中-😀-{i}"}}
            for i in range(10)
        ]
        stream = b"".join(
            json.dumps(m, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            + (b"\r\n" if i % 2 else b"\n")
            for i, m in enumerate(msgs)
        )
        rng = random.Random(20261217)
        for _ in range(15):
            sizes = [rng.randint(1, 13) for _ in range(64)]
            reader = NdjsonFrameReader(max_frame_bytes=4096)
            assert _feed_in_chunks(reader, stream, sizes) == msgs


class TestFrameSizeAndLookaheadLimits:
    def test_exact_limit_with_lf_succeeds(self) -> None:
        msg = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
        payload = json.dumps(msg, separators=(",", ":")).encode("utf-8")
        limit = len(payload)

        # Single chunk
        reader1 = NdjsonFrameReader(max_frame_bytes=limit)
        assert reader1.feed(payload + b"\n") == [msg]
        reader1.eof()

        # 1-byte chunks
        reader2 = NdjsonFrameReader(max_frame_bytes=limit)
        assert _feed_in_chunks(reader2, payload + b"\n", [1]) == [msg]

    def test_exact_limit_with_crlf_and_split_crlf_succeeds(self) -> None:
        msg = {"jsonrpc": "2.0", "id": 2, "method": "ping"}
        payload = json.dumps(msg, separators=(",", ":")).encode("utf-8")
        limit = len(payload)

        # Single chunk with CRLF
        reader1 = NdjsonFrameReader(max_frame_bytes=limit)
        assert reader1.feed(payload + b"\r\n") == [msg]
        reader1.eof()

        # Split right at max_frame_bytes, then \r, then \n
        reader2 = NdjsonFrameReader(max_frame_bytes=limit)
        assert reader2.feed(payload) == []
        assert reader2.feed(b"\r") == []
        assert reader2.feed(b"\n") == [msg]
        reader2.eof()

        # 1-byte chunks with CRLF
        reader3 = NdjsonFrameReader(max_frame_bytes=limit)
        assert _feed_in_chunks(reader3, payload + b"\r\n", [1]) == [msg]

    def test_limit_plus_one_fails_with_lf_and_crlf(self) -> None:
        msg = {"jsonrpc": "2.0", "id": 3, "method": "ping"}
        payload = json.dumps(msg, separators=(",", ":")).encode("utf-8")
        limit = len(payload) - 1

        for delim in (b"\n", b"\r\n"):
            reader = NdjsonFrameReader(max_frame_bytes=limit)
            with pytest.raises(FramingError) as exc_info:
                reader.feed(payload + delim)
            assert exc_info.value.reason_code == "FRAME_TOO_LARGE"
            assert exc_info.value.rpc_code == ERR_PARSE

    def test_exact_limit_followed_by_cr_then_non_lf_fails_immediately(self) -> None:
        msg = {"jsonrpc": "2.0", "id": 4, "method": "ping"}
        payload = json.dumps(msg, separators=(",", ":")).encode("utf-8")
        limit = len(payload)

        for bad_next in (b" ", b"x", b"\r"):
            reader = NdjsonFrameReader(max_frame_bytes=limit)
            assert reader.feed(payload) == []
            assert reader.feed(b"\r") == []
            with pytest.raises(FramingError) as exc_info:
                reader.feed(bad_next)
            assert exc_info.value.reason_code == "FRAME_TOO_LARGE"
            assert exc_info.value.rpc_code == ERR_PARSE

    def test_unterminated_oversized_stream_fails_immediately_without_buffering(self) -> None:
        reader = NdjsonFrameReader(max_frame_bytes=32)
        assert reader.feed(b"{" + b" " * 31) == []
        with pytest.raises(FramingError) as exc_info:
            reader.feed(b" ")
        assert exc_info.value.reason_code == "FRAME_TOO_LARGE"
        assert exc_info.value.rpc_code == ERR_PARSE


class TestFramingRejections:
    @pytest.mark.parametrize(
        "raw",
        [
            b'Content-Length: 42\r\n\r\n{"jsonrpc":"2.0","id":1,"method":"ping"}',
            b'content-length: 42\r\n\r\n{"jsonrpc":"2.0","id":1,"method":"ping"}',
            b'Content-Length: 42\r\nContent-Length: 42\r\n\r\n{"jsonrpc":"2.0"}',
            b'Content-Type: application/vscode-jsonrpc; charset=utf-8\r\nContent-Length: 42\r\n\r\n{}',
        ],
    )
    def test_content_length_and_headers_rejected(self, raw: bytes) -> None:
        reader = NdjsonFrameReader(max_frame_bytes=4096)
        with pytest.raises(FramingError) as exc_info:
            reader.feed(raw)
        assert exc_info.value.reason_code == "UNSUPPORTED_FRAMING"
        assert exc_info.value.rpc_code == ERR_PARSE

    def test_raw_sub_byte_0x1a_rejected_immediately_not_eof(self) -> None:
        reader1 = NdjsonFrameReader(max_frame_bytes=1024)
        with pytest.raises(FramingError) as exc_info:
            reader1.feed(b"\x1a")
        assert exc_info.value.reason_code == "RAW_SUB_BYTE"
        assert exc_info.value.rpc_code == ERR_PARSE

        reader2 = NdjsonFrameReader(max_frame_bytes=1024)
        with pytest.raises(FramingError) as exc_info2:
            reader2.feed(b'{"jsonrpc":"2.0"\x1a}\n')
        assert exc_info2.value.reason_code == "RAW_SUB_BYTE"
        assert exc_info2.value.rpc_code == ERR_PARSE

        # 0x1A arriving right after a trailing \r at limit
        payload = b'{"jsonrpc":"2.0"}'
        reader3 = NdjsonFrameReader(max_frame_bytes=len(payload))
        reader3.feed(payload + b"\r")
        with pytest.raises(FramingError) as exc_info3:
            reader3.feed(b"\x1a")
        assert exc_info3.value.reason_code == "RAW_SUB_BYTE"
        assert exc_info3.value.rpc_code == ERR_PARSE

    def test_utf8_bom_rejected(self) -> None:
        reader = NdjsonFrameReader(max_frame_bytes=1024)
        with pytest.raises(FramingError) as exc_info:
            reader.feed(b'\xef\xbb\xbf{"jsonrpc":"2.0","id":1,"method":"ping"}\n')
        assert exc_info.value.rpc_code == ERR_PARSE

    def test_invalid_utf8_rejected(self) -> None:
        reader = NdjsonFrameReader(max_frame_bytes=1024)
        with pytest.raises(FramingError) as exc_info:
            reader.feed(b'{"jsonrpc":"2.0","id":"\xff","method":"ping"}\n')
        assert exc_info.value.rpc_code == ERR_PARSE

    @pytest.mark.parametrize("blank", [b"\n", b"\r\n", b"   \n", b"\t  \r\n"])
    def test_empty_lines_rejected(self, blank: bytes) -> None:
        reader = NdjsonFrameReader(max_frame_bytes=1024)
        with pytest.raises(FramingError) as exc_info:
            reader.feed(blank)
        assert exc_info.value.rpc_code == ERR_PARSE

    def test_truncated_body_at_eof_fails(self) -> None:
        reader1 = NdjsonFrameReader(max_frame_bytes=1024)
        assert reader1.feed(b'{"jsonrpc":"2.0","id":1,"method":"ping"}') == []
        with pytest.raises(FramingError) as exc_info:
            reader1.eof()
        assert exc_info.value.reason_code == "TRUNCATED_FRAME"
        assert exc_info.value.rpc_code == ERR_PARSE

        # Trailing CR without LF at EOF
        reader2 = NdjsonFrameReader(max_frame_bytes=1024)
        assert reader2.feed(b'{"jsonrpc":"2.0","id":1,"method":"ping"}\r') == []
        with pytest.raises(FramingError) as exc_info2:
            reader2.eof()
        assert exc_info2.value.reason_code == "TRUNCATED_FRAME"
        assert exc_info2.value.rpc_code == ERR_PARSE

    def test_duplicate_escaped_key_rejected(self) -> None:
        reader = NdjsonFrameReader(max_frame_bytes=1024)
        with pytest.raises(FramingError) as exc_info:
            reader.feed(b'{"a":1,"\\u0061":2}\n')
        assert exc_info.value.rpc_code == ERR_PARSE

    def test_trailing_data_on_line_rejected(self) -> None:
        reader = NdjsonFrameReader(max_frame_bytes=1024)
        with pytest.raises(FramingError) as exc_info:
            reader.feed(b'{"a":1}{"b":2}\n')
        assert exc_info.value.rpc_code == ERR_PARSE

    @pytest.mark.parametrize("bad_num", [b'{"a":NaN}\n', b'{"a":Infinity}\n', b'{"a":-Infinity}\n'])
    def test_nonfinite_numbers_rejected(self, bad_num: bytes) -> None:
        reader = NdjsonFrameReader(max_frame_bytes=1024)
        with pytest.raises(FramingError) as exc_info:
            reader.feed(bad_num)
        assert exc_info.value.rpc_code == ERR_PARSE

    def test_unpaired_surrogate_rejected(self) -> None:
        reader = NdjsonFrameReader(max_frame_bytes=1024)
        with pytest.raises(FramingError) as exc_info:
            reader.feed(b'{"a":"\\ud800"}\n')
        assert exc_info.value.rpc_code == ERR_PARSE

    def test_depth_over_32_rejected(self) -> None:
        deep = b'{"a":' * (MAX_JSON_DEPTH + 1) + b"1" + b"}" * (MAX_JSON_DEPTH + 1) + b"\n"
        reader = NdjsonFrameReader(max_frame_bytes=1024 * 1024)
        with pytest.raises(FramingError) as exc_info:
            reader.feed(deep)
        assert exc_info.value.rpc_code == ERR_PARSE

    def test_values_over_8192_rejected(self) -> None:
        too_many = b'{"x":[' + b",".join(b"1" for _ in range(MAX_JSON_VALUES)) + b"]}\n"
        reader = NdjsonFrameReader(max_frame_bytes=1024 * 1024)
        with pytest.raises(FramingError) as exc_info:
            reader.feed(too_many)
        assert exc_info.value.rpc_code == ERR_PARSE

    def test_raw_control_inside_string_rejected(self) -> None:
        reader = NdjsonFrameReader(max_frame_bytes=1024)
        with pytest.raises(FramingError) as exc_info:
            reader.feed(b'{"a":"hello\x00world"}\n')
        assert exc_info.value.rpc_code == ERR_PARSE

    @pytest.mark.parametrize(
        "non_obj",
        [
            b'[{"jsonrpc":"2.0","id":1,"method":"ping"}]\n',
            b'"just a string"\n',
            b"12345\n",
            b"true\n",
            b"null\n",
        ],
    )
    def test_batches_and_non_objects_rejected(self, non_obj: bytes) -> None:
        reader = NdjsonFrameReader(max_frame_bytes=1024)
        with pytest.raises(FramingError) as exc_info:
            reader.feed(non_obj)
        assert exc_info.value.reason_code == "INVALID_ENVELOPE"
        assert exc_info.value.rpc_code == ERR_INVALID_REQUEST


class _ReferencePrefixReader(NdjsonFrameReader):
    """Reader using the original whole-buffer early-prefix check, as a behavioural oracle."""

    def _check_early_prefix(self) -> None:
        if self._buf.startswith(b"\xef\xbb\xbf"):
            raise self._fail("BOM_FORBIDDEN", "UTF-8 BOM is forbidden", ERR_PARSE)
        stripped = bytes(self._buf).lstrip(b" \t").lower()
        if stripped.startswith(b"content-length:") or stripped.startswith(b"content-type:"):
            raise self._fail(
                "UNSUPPORTED_FRAMING",
                "Content-Length framing is not supported; use NDJSON",
                ERR_PARSE,
            )


def _outcome(reader: NdjsonFrameReader, data: bytes, chunk_sizes: list[int]) -> tuple[Any, ...]:
    """Feed data in chunks; return (frames, failing chunk index, reason_code, rpc_code)."""
    frames: list[dict[str, Any]] = []
    pos = 0
    idx = 0
    try:
        while pos < len(data):
            size = chunk_sizes[idx % len(chunk_sizes)]
            frames.extend(reader.feed(data[pos : pos + size]))
            pos += size
            idx += 1
        reader.eof()
    except FramingError as exc:
        return (frames, idx, exc.reason_code, exc.rpc_code)
    return (frames, None, None, None)


class TestEarlyPrefixDetectionAcrossChunks:
    @pytest.mark.parametrize("chunk", [1, 2, 3, 5, 7, 16])
    @pytest.mark.parametrize(
        "raw",
        [
            b"Content-Length: 42\r\n\r\n{}",
            b"  \t CoNtEnT-lEnGtH: 42\r\n\r\n{}",
            b"\tcontent-type: application/vscode-jsonrpc\r\n\r\n{}",
        ],
    )
    def test_header_rejected_when_split_across_chunks(self, raw: bytes, chunk: int) -> None:
        reader = NdjsonFrameReader(max_frame_bytes=4096)
        with pytest.raises(FramingError) as exc_info:
            for i in range(0, len(raw), chunk):
                reader.feed(raw[i : i + chunk])
        assert exc_info.value.reason_code == "UNSUPPORTED_FRAMING"
        assert exc_info.value.rpc_code == ERR_PARSE

    def test_header_rejected_before_line_end_after_many_blank_chunks(self) -> None:
        reader = NdjsonFrameReader(max_frame_bytes=1 << 20)
        for _ in range(2000):
            assert reader.feed(b" \t ") == []
        assert reader.feed(b"Content-Le") == []
        with pytest.raises(FramingError) as exc_info:
            reader.feed(b"ngth: 1")
        assert exc_info.value.reason_code == "UNSUPPORTED_FRAMING"

    @pytest.mark.parametrize("chunk", [1, 2])
    def test_bom_rejected_when_split_across_chunks(self, chunk: int) -> None:
        raw = b'\xef\xbb\xbf{"jsonrpc":"2.0","id":1,"method":"ping"}\n'
        reader = NdjsonFrameReader(max_frame_bytes=1024)
        with pytest.raises(FramingError) as exc_info:
            for i in range(0, len(raw), chunk):
                reader.feed(raw[i : i + chunk])
        assert exc_info.value.reason_code == "BOM_FORBIDDEN"
        assert exc_info.value.rpc_code == ERR_PARSE

    def test_header_text_after_json_start_is_not_a_header(self) -> None:
        raw = b'{"jsonrpc":"2.0","id":1,"method":"Content-Length: 5"}\n'
        frames = _feed_in_chunks(NdjsonFrameReader(max_frame_bytes=1024), raw, [1])
        assert frames == [{"jsonrpc": "2.0", "id": 1, "method": "Content-Length: 5"}]

    def test_matches_original_prefix_semantics_on_seeded_random_inputs(self) -> None:
        rng = random.Random(20251125)
        tokens = [
            b" ",
            b"\t",
            b"\r",
            b"\n",
            b"\xef",
            b"\xbb",
            b"\xbf",
            b"\xef\xbb\xbf",
            b"content-",
            b"Content-Length:",
            b"CONTENT-TYPE:",
            b"content-typ",
            b"length:",
            b"{}",
            b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
            b"x",
        ]
        for _ in range(3000):
            data = b"".join(rng.choice(tokens) for _ in range(rng.randint(1, 8)))
            chunks = [rng.randint(1, 6) for _ in range(4)]
            new = _outcome(NdjsonFrameReader(max_frame_bytes=64), data, chunks)
            ref = _outcome(_ReferencePrefixReader(max_frame_bytes=64), data, chunks)
            assert new == ref, (data, chunks)

    def test_one_mib_frame_in_small_chunks_is_linear(self) -> None:
        max_bytes = 1 << 20
        head = b'{"jsonrpc":"2.0","id":1,"result":{"x":"'
        body = head + b"a" * (max_bytes - len(head) - 3) + b'"}}'
        assert len(body) == max_bytes
        reader = NdjsonFrameReader(max_frame_bytes=max_bytes)
        budget_s = 10.0
        t0 = time.perf_counter()
        for i in range(0, len(body), 16):
            assert reader.feed(body[i : i + 16]) == []
            if (i & 0xFFFF) == 0:
                assert time.perf_counter() - t0 < budget_s, f"framing too slow at offset {i}"
        frames = reader.feed(b"\n")
        assert time.perf_counter() - t0 < budget_s
        assert len(frames) == 1 and len(frames[0]["result"]["x"]) == max_bytes - len(head) - 3


class TestJsonRpcEnvelopeValidationAndBuilders:
    @pytest.mark.parametrize(
        "valid_id",
        [
            0,
            1,
            -42,
            MIN_SAFE_INT,
            MAX_SAFE_INT,
            "req-1",
            "a" * MAX_REQUEST_ID_BYTES,
            "€" * (MAX_REQUEST_ID_BYTES // 3),
        ],
    )
    def test_validate_request_id_accepts_valid(self, valid_id: str | int) -> None:
        assert validate_request_id(valid_id) == valid_id

    @pytest.mark.parametrize(
        "bad_id",
        [
            None,
            True,
            False,
            1.5,
            [],
            {},
            MAX_SAFE_INT + 1,
            MIN_SAFE_INT - 1,
            "a" * (MAX_REQUEST_ID_BYTES + 1),
            "€" * 43,  # 43 * 3 = 129 UTF-8 bytes
            "\ud800",
        ],
    )
    def test_validate_request_id_rejects_invalid(self, bad_id: Any) -> None:
        with pytest.raises(FramingError) as exc_info:
            validate_request_id(bad_id)
        assert exc_info.value.rpc_code == ERR_INVALID_REQUEST

    def test_classify_valid_messages(self) -> None:
        assert classify_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "ping"}) == "request"
        assert classify_jsonrpc_message({"jsonrpc": "2.0", "id": "abc", "method": "tools/list", "params": {}}) == "request"
        assert classify_jsonrpc_message({"jsonrpc": "2.0", "method": "notifications/initialized"}) == "notification"
        assert classify_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "result": {}}) == "response"
        assert classify_jsonrpc_message(
            {"jsonrpc": "2.0", "id": "abc", "error": {"code": -32601, "message": "Method not available"}}
        ) == "response"

    @pytest.mark.parametrize(
        "bad_msg",
        [
            {"id": 1, "method": "ping"},  # missing jsonrpc
            {"jsonrpc": "1.0", "id": 1, "method": "ping"},  # wrong version
            {"jsonrpc": "2.0", "id": None, "method": "ping"},  # null id on request
            {"jsonrpc": "2.0", "id": True, "method": "ping"},  # bool id on request
            {"jsonrpc": "2.0", "id": "x" * 129, "method": "ping"},  # id > 128 bytes
            {"jsonrpc": "2.0", "id": 1, "method": 123},  # non-string method
            {"jsonrpc": "2.0", "id": 1, "method": ""},  # empty method
            {"jsonrpc": "2.0", "id": 1, "method": "ping", "result": {}},  # method + result
            {"jsonrpc": "2.0", "id": 1, "method": "ping", "error": {"code": -1, "message": "x"}},  # method + error
            {"jsonrpc": "2.0", "id": 1, "result": {}, "error": {"code": -1, "message": "x"}},  # both result and error
            {"jsonrpc": "2.0", "id": 1},  # neither result nor error
            {"jsonrpc": "2.0", "id": None, "result": {}},  # null id on response
            {"jsonrpc": "2.0", "id": 1, "result": {}, "params": {}},  # response with params
            {"jsonrpc": "2.0", "id": 1, "error": "not-a-dict"},  # malformed error
            {"jsonrpc": "2.0", "id": 1, "error": {"code": True, "message": "x"}},  # bool error code
            {"jsonrpc": "2.0", "id": 1, "error": {"code": -32000}},  # missing error message
        ],
    )
    def test_classify_rejects_ambiguous_or_malformed_envelopes(self, bad_msg: dict[str, Any]) -> None:
        with pytest.raises(FramingError) as exc_info:
            classify_jsonrpc_message(bad_msg)
        assert exc_info.value.reason_code == "INVALID_ENVELOPE"
        assert exc_info.value.rpc_code == ERR_INVALID_REQUEST

    def test_builders_and_fixed_error_messages(self) -> None:
        assert build_jsonrpc_result(1, {"ok": True}) == {"jsonrpc": "2.0", "id": 1, "result": {"ok": True}}
        assert build_jsonrpc_error(1, ERR_POLICY_DENIED) == {
            "jsonrpc": "2.0",
            "id": 1,
            "error": {"code": ERR_POLICY_DENIED, "message": FIXED_ERROR_MESSAGES[ERR_POLICY_DENIED]},
        }
        assert build_jsonrpc_error(None, ERR_PARSE) == {
            "jsonrpc": "2.0",
            "id": None,
            "error": {"code": ERR_PARSE, "message": FIXED_ERROR_MESSAGES[ERR_PARSE]},
        }
        assert build_jsonrpc_error("id-1", ERR_PARSE, "Custom fixed") == {
            "jsonrpc": "2.0",
            "id": "id-1",
            "error": {"code": ERR_PARSE, "message": "Custom fixed"},
        }
        assert build_jsonrpc_request(7, "tools/list") == {"jsonrpc": "2.0", "id": 7, "method": "tools/list"}
        assert build_jsonrpc_request(8, "tools/call", {"name": "search"}) == {
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {"name": "search"},
        }
        assert build_jsonrpc_notification("notifications/initialized") == {
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
        }
        assert build_jsonrpc_notification("notifications/cancelled", {"requestId": 1}) == {
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": {"requestId": 1},
        }


class TestEncodeNdjsonFrame:
    def test_encode_emits_compact_utf8_lf_only(self) -> None:
        msg = build_jsonrpc_request(1, "tools/call", {"query": "café"})
        encoded = encode_ndjson_frame(msg, max_frame_bytes=1024)
        assert encoded.endswith(b"\n")
        assert not encoded.endswith(b"\r\n")
        assert b"\r" not in encoded
        assert b"\n" not in encoded[:-1]
        assert "café".encode() in encoded

        # Round-trip through reader
        reader = NdjsonFrameReader(max_frame_bytes=1024)
        assert reader.feed(encoded) == [msg]
        reader.eof()

    def test_encode_respects_exact_max_frame_bytes(self) -> None:
        msg = build_jsonrpc_request(1, "ping")
        payload_len = len(json.dumps(msg, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))

        encoded = encode_ndjson_frame(msg, max_frame_bytes=payload_len)
        assert len(encoded) == payload_len + 1

        with pytest.raises(FramingError) as exc_info:
            encode_ndjson_frame(msg, max_frame_bytes=payload_len - 1)
        assert exc_info.value.reason_code == "FRAME_TOO_LARGE"
        assert exc_info.value.rpc_code == ERR_PARSE

    def test_encode_rejects_surrogates_nonfinite_depth_values(self) -> None:
        with pytest.raises(FramingError):
            encode_ndjson_frame({"bad": "\ud800"}, max_frame_bytes=1024)
        with pytest.raises(FramingError):
            encode_ndjson_frame({"bad": float("nan")}, max_frame_bytes=1024)
        with pytest.raises(FramingError):
            encode_ndjson_frame({"bad": float("inf")}, max_frame_bytes=1024)

        nested: dict[str, Any] = {"leaf": 1}
        for _ in range(MAX_JSON_DEPTH):
            nested = {"n": nested}
        with pytest.raises(FramingError):
            encode_ndjson_frame(nested, max_frame_bytes=1024 * 1024)

        too_many = {"items": list(range(MAX_JSON_VALUES))}
        with pytest.raises(FramingError):
            encode_ndjson_frame(too_many, max_frame_bytes=1024 * 1024)
