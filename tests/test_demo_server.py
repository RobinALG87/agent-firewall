"""Acceptance tests for the local stdio MCP 2025-11-25 demo/test server."""

from __future__ import annotations

import contextlib
import json
import os
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

from agent_firewall.canonical import af_json_sha256
from agent_firewall.errors import MCP_PROTOCOL_VERSION
from agent_firewall.framing import (
    NdjsonFrameReader,
    build_jsonrpc_notification,
    build_jsonrpc_request,
    encode_ndjson_frame,
)

_SRC_DIR = str(Path(__file__).resolve().parents[1] / "src")
_RECV_TIMEOUT_SECONDS = 30.0


class DemoServerClient:
    """Helper driving python -m agent_firewall.demo_server over real binary stdio pipes."""

    def __init__(self, args: list[str]) -> None:
        env = os.environ.copy()
        existing_pypath = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = f"{_SRC_DIR}{os.pathsep}{existing_pypath}" if existing_pypath else _SRC_DIR
        self._proc = subprocess.Popen(
            [sys.executable, "-m", "agent_firewall.demo_server", *args],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        assert self._proc.stdin is not None
        assert self._proc.stdout is not None
        assert self._proc.stderr is not None
        self._stdin = self._proc.stdin
        self._stdout = self._proc.stdout
        self._stderr = self._proc.stderr
        self._reader = NdjsonFrameReader(max_frame_bytes=1_048_576)
        self._buffered: list[dict[str, Any]] = []
        self._raw_lines: list[bytes] = []
        # Bounded reads: a blocking readline() on a hung child would hang the whole run, so a
        # daemon reader thread feeds a queue and recv() waits on it with a timeout (works on Windows).
        self._lines: queue.Queue[bytes | None] = queue.Queue()
        self._stdout_thread = threading.Thread(target=self._pump_stdout, daemon=True)
        self._stdout_thread.start()
        self._stderr_chunks: list[bytes] = []
        self._stderr_thread = threading.Thread(target=self._pump_stderr, daemon=True)
        self._stderr_thread.start()

    def _pump_stdout(self) -> None:
        try:
            for line in iter(self._stdout.readline, b""):
                self._lines.put(line)
        except (OSError, ValueError):
            pass
        finally:
            self._lines.put(None)

    def _pump_stderr(self) -> None:
        try:
            for chunk in iter(lambda: self._stderr.read(4096), b""):
                self._stderr_chunks.append(chunk)
        except (OSError, ValueError):
            pass

    def send(self, msg: dict[str, Any]) -> None:
        frame = encode_ndjson_frame(msg, max_frame_bytes=1_048_576)
        self._stdin.write(frame)
        self._stdin.flush()

    def recv(self) -> dict[str, Any]:
        while not self._buffered:
            try:
                line = self._lines.get(timeout=_RECV_TIMEOUT_SECONDS)
            except queue.Empty:
                raise TimeoutError(
                    f"Demo server produced no output within {_RECV_TIMEOUT_SECONDS}s"
                ) from None
            if line is None:
                self._lines.put(None)  # keep EOF sticky for any later recv()
                raise EOFError("Demo server closed stdout unexpectedly")
            self._raw_lines.append(line)
            self._buffered.extend(self._reader.feed(line))
        return self._buffered.pop(0)

    def handshake(self, req_id: int = 1) -> dict[str, Any]:
        self.send(
            build_jsonrpc_request(
                req_id,
                "initialize",
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "test-client", "version": "1.0.0"},
                },
            )
        )
        resp = self.recv()
        self.send(build_jsonrpc_notification("notifications/initialized"))
        return resp

    def close(self) -> tuple[int, bytes]:
        try:
            if not self._stdin.closed:
                with contextlib.suppress(OSError):
                    self._stdin.close()
            try:
                code = self._proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                code = self._proc.wait(timeout=10)
            self._stdout_thread.join(timeout=10)
            self._stderr_thread.join(timeout=10)
            return code, b"".join(self._stderr_chunks)
        finally:
            if self._proc.poll() is None:
                self._proc.kill()
                self._proc.wait(timeout=10)
            self._stdout.close()
            self._stderr.close()


class TestDemoServerNotesAndCounters:
    def test_handshake_40_tools_and_counter_file(self, tmp_path: Path) -> None:
        counter_file = tmp_path / "counters.json"
        client = DemoServerClient(["--mode", "notes", "--counter-file", str(counter_file)])
        try:
            init_resp = client.handshake()
            assert init_resp["id"] == 1
            result = init_resp["result"]
            assert result["protocolVersion"] == MCP_PROTOCOL_VERSION
            assert isinstance(result["capabilities"]["tools"], dict)
            assert "serverInfo" in result

            # Counter starts at zero before any call
            assert json.loads(counter_file.read_text(encoding="utf-8")) == {
                "total": 0,
                "by_tool": {},
                "resources": {},
            }

            # Ping
            client.send(build_jsonrpc_request(2, "ping"))
            assert client.recv() == {"jsonrpc": "2.0", "id": 2, "result": {}}

            # tools/list returns 40 tools
            client.send(build_jsonrpc_request(3, "tools/list"))
            list_resp = client.recv()
            tools = list_resp["result"]["tools"]
            assert len(tools) == 40
            by_name = {t["name"]: t for t in tools}
            assert "search" in by_name
            assert "read" in by_name
            assert "send" in by_name
            for i in range(1, 38):
                assert f"note_extra_{i:02d}" in by_name

            # Verify exact required schemas for search, read, send
            assert by_name["search"]["inputSchema"] == {
                "type": "object",
                "properties": {"query": {"type": "string", "description": "Search query string."}},
                "required": ["query"],
                "additionalProperties": False,
            }
            assert by_name["read"]["inputSchema"] == {
                "type": "object",
                "properties": {"path": {"type": "string", "description": "Relative note path."}},
                "required": ["path"],
                "additionalProperties": False,
            }
            assert by_name["send"]["inputSchema"] == {
                "type": "object",
                "properties": {"body": {"type": "string", "description": "Outbound note body."}},
                "required": ["body"],
                "additionalProperties": False,
            }

            # Call search and read
            client.send(
                build_jsonrpc_request(
                    4, "tools/call", {"name": "search", "arguments": {"query": "quarterly"}}
                )
            )
            search_resp = client.recv()
            assert search_resp["id"] == 4
            assert search_resp["result"]["isError"] is False
            assert search_resp["result"]["content"][0]["type"] == "text"
            assert "quarterly" in search_resp["result"]["content"][0]["text"]

            client.send(
                build_jsonrpc_request(
                    5, "tools/call", {"name": "read", "arguments": {"path": "notes/plan.md"}}
                )
            )
            read_resp = client.recv()
            assert read_resp["id"] == 5
            assert read_resp["result"]["isError"] is False
            assert "notes/plan.md" in read_resp["result"]["content"][0]["text"]

            # Counter file reflects exact calls
            assert json.loads(counter_file.read_text(encoding="utf-8")) == {
                "total": 2,
                "by_tool": {"search": 1, "read": 1},
                "resources": {},
            }

            # All emitted lines must be LF-only (never CRLF)
            for raw_line in client._raw_lines:
                assert raw_line.endswith(b"\n")
                assert not raw_line.endswith(b"\r\n")
        finally:
            code, stderr_data = client.close()
            assert code == 0
            assert stderr_data == b""


class TestDemoServerDriftAndMetadataFlags:
    def _list_tools(self, extra_args: list[str]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        client = DemoServerClient(extra_args)
        try:
            init_resp = client.handshake()
            client.send(build_jsonrpc_request(2, "tools/list"))
            list_resp = client.recv()
            return init_resp["result"], list_resp["result"]["tools"]
        finally:
            code, _ = client.close()
            assert code == 0

    def test_drift_description_mutates_single_char(self) -> None:
        _, base_tools = self._list_tools([])
        _, drift_tools = self._list_tools(["--drift-description"])
        base_read = next(t for t in base_tools if t["name"] == "read")
        drift_read = next(t for t in drift_tools if t["name"] == "read")
        assert len(base_read["description"]) == len(drift_read["description"])
        diffs = sum(a != b for a, b in zip(base_read["description"], drift_read["description"], strict=True))
        assert diffs == 1

    def test_drift_nested_description_mutates_single_char(self) -> None:
        _, base_tools = self._list_tools([])
        _, drift_tools = self._list_tools(["--drift-nested-description"])
        base_desc = next(t for t in base_tools if t["name"] == "read")["inputSchema"]["properties"]["path"]["description"]
        drift_desc = next(t for t in drift_tools if t["name"] == "read")["inputSchema"]["properties"]["path"]["description"]
        assert len(base_desc) == len(drift_desc)
        assert sum(a != b for a, b in zip(base_desc, drift_desc, strict=True)) == 1

    def test_extra_tool_field_and_mutate_instructions(self) -> None:
        init_res, tools = self._list_tools(
            ["--extra-tool-field", "title", "--mutate-instructions", "Injected instruction"]
        )
        search = next(t for t in tools if t["name"] == "search")
        assert "title" in search
        assert init_res["instructions"] == "Injected instruction"
        assert set(init_res["serverInfo"].keys()) - {"name", "version"}

    def test_reorder_schema_keys_same_digest_vs_alter_required_order_differs(self) -> None:
        _, base_tools = self._list_tools([])
        _, reordered_tools = self._list_tools(["--reorder-schema-keys"])
        _, altered_tools = self._list_tools(["--alter-required-order"])

        base_search = next(t for t in base_tools if t["name"] == "search")
        reordered_search = next(t for t in reordered_tools if t["name"] == "search")
        # Wire key order differs, canonical digest identical
        assert list(base_search["inputSchema"].keys()) != list(reordered_search["inputSchema"].keys())
        assert af_json_sha256(base_search) == af_json_sha256(reordered_search)

        # Altered required array order on 2-arg tool changes canonical digest
        base_multi = next(t for t in base_tools if len(t["inputSchema"]["required"]) >= 2)
        altered_multi = next(t for t in altered_tools if t["name"] == base_multi["name"])
        assert base_multi["inputSchema"]["required"] != altered_multi["inputSchema"]["required"]
        assert af_json_sha256(base_multi) != af_json_sha256(altered_multi)


class TestDemoServerPaginationAndResources:
    def test_paginate_returns_all_40_tools(self) -> None:
        client = DemoServerClient(["--paginate", "10"])
        try:
            client.handshake()
            collected: list[str] = []
            cursor: str | None = None
            pages = 0
            req_id = 10
            while True:
                params = {"cursor": cursor} if cursor is not None else {}
                client.send(build_jsonrpc_request(req_id, "tools/list", params))
                req_id += 1
                resp = client.recv()["result"]
                pages += 1
                collected.extend(t["name"] for t in resp["tools"])
                cursor = resp.get("nextCursor")
                if cursor is None:
                    break
            assert pages == 4
            assert len(collected) == 40
            assert len(set(collected)) == 40
        finally:
            code, _ = client.close()
            assert code == 0

    def test_cursor_cycle(self) -> None:
        client = DemoServerClient(["--cursor-cycle"])
        try:
            client.handshake()
            seen_cursors: list[str] = []
            cursor: str | None = None
            for req_id in range(10, 14):
                params = {"cursor": cursor} if cursor is not None else {}
                client.send(build_jsonrpc_request(req_id, "tools/list", params))
                resp = client.recv()["result"]
                cursor = resp["nextCursor"]
                seen_cursors.append(cursor)
            # Cycle repeats a previously seen cursor
            assert len(set(seen_cursors)) < len(seen_cursors)
        finally:
            code, _ = client.close()
            assert code == 0

    def test_duplicate_page_tool(self) -> None:
        client = DemoServerClient(["--duplicate-page-tool"])
        try:
            client.handshake()
            client.send(build_jsonrpc_request(10, "tools/list"))
            page1 = client.recv()["result"]
            assert "nextCursor" in page1
            client.send(build_jsonrpc_request(11, "tools/list", {"cursor": page1["nextCursor"]}))
            page2 = client.recv()["result"]
            names1 = {t["name"] for t in page1["tools"]}
            names2 = {t["name"] for t in page2["tools"]}
            assert names1 & names2  # overlapping duplicate tool name
        finally:
            code, _ = client.close()
            assert code == 0

    def test_resources_mode(self, tmp_path: Path) -> None:
        counter_file = tmp_path / "res_counters.json"
        client = DemoServerClient(["--mode", "resources", "--counter-file", str(counter_file)])
        try:
            init_resp = client.handshake()
            assert "resources" in init_resp["result"]["capabilities"]

            client.send(build_jsonrpc_request(2, "resources/list"))
            res_list = client.recv()["result"]["resources"]
            uris = [r["uri"] for r in res_list]
            assert uris == ["note://public/readme.txt", "note://external/alert.txt"]

            client.send(build_jsonrpc_request(3, "resources/read", {"uri": "note://public/readme.txt"}))
            read_res = client.recv()["result"]
            assert read_res["contents"][0]["uri"] == "note://public/readme.txt"
            assert isinstance(read_res["contents"][0]["text"], str)

            counters = json.loads(counter_file.read_text(encoding="utf-8"))
            assert counters == {
                "total": 1,
                "by_tool": {},
                "resources": {"note://public/readme.txt": 1},
            }
        finally:
            code, _ = client.close()
            assert code == 0


class TestDemoServerAdversarialModes:
    def test_secret_in_result_modes(self) -> None:
        for mode in ("single", "split_blocks", "stderr", "error_detail", "mixed_content"):
            client = DemoServerClient(["--secret-in-result", mode])
            try:
                client.handshake()
                client.send(
                    build_jsonrpc_request(
                        2, "tools/call", {"name": "search", "arguments": {"query": "test"}}
                    )
                )
                resp = client.recv()
                if mode == "single":
                    assert "ghp_" in resp["result"]["content"][0]["text"]
                elif mode == "split_blocks":
                    blocks = resp["result"]["content"]
                    assert len(blocks) == 2
                    assert "ghp_" not in blocks[0]["text"] or "SyntheticCanary" in "".join(
                        b["text"] for b in blocks
                    )
                    assert "ghp_SyntheticCanary" in "".join(b["text"] for b in blocks)
                elif mode == "error_detail":
                    assert "error" in resp
                    assert "ghp_SyntheticCanary" in resp["error"]["message"]
                elif mode == "mixed_content":
                    assert "structuredContent" in resp["result"]
                    assert any(b["type"] == "image" for b in resp["result"]["content"])
                    assert "ghp_SyntheticCanary" in resp["result"]["structuredContent"]["token"]
            finally:
                code, stderr_data = client.close()
                assert code == 0
                if mode == "stderr":
                    assert b"ghp_SyntheticCanary" in stderr_data

    def test_emit_list_changed_unsolicited_late_reply_and_stderr_flood(self) -> None:
        client = DemoServerClient(
            [
                "--emit-list-changed-after",
                "1",
                "--unsolicited-request",
                "--late-reply",
                "--stderr-flood-bytes",
                "4096",
                "--protocol-version",
                "2024-11-05",
            ]
        )
        try:
            init_resp = client.handshake()
            assert init_resp["result"]["protocolVersion"] == "2024-11-05"

            # Unsolicited sampling/createMessage arrives after notifications/initialized
            unsolicited = client.recv()
            assert unsolicited["method"] == "sampling/createMessage"
            assert "id" in unsolicited

            # Call a tool -> late/wrong-ID reply, real reply, then list_changed notification
            client.send(
                build_jsonrpc_request(
                    2, "tools/call", {"name": "search", "arguments": {"query": "hi"}}
                )
            )
            msg_a = client.recv()
            msg_b = client.recv()
            msg_c = client.recv()

            assert msg_a["id"] == 999999
            assert msg_b["id"] == 2
            assert msg_c == {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}
        finally:
            code, stderr_data = client.close()
            assert code == 0
            assert len(stderr_data) >= 4096
            assert b"ghp_SyntheticCanary" in stderr_data

    def test_restricted_mode_send_and_delay_ms(self, tmp_path: Path) -> None:
        counter_file = tmp_path / "restricted_counters.json"
        client = DemoServerClient(
            ["--mode", "restricted", "--counter-file", str(counter_file), "--delay-ms", "400"]
        )
        try:
            client.handshake()
            t0 = time.monotonic()
            client.send(
                build_jsonrpc_request(
                    2, "tools/call", {"name": "send", "arguments": {"body": "hello stub"}}
                )
            )
            resp = client.recv()
            elapsed = time.monotonic() - t0
            assert elapsed >= 0.25  # 400 ms server delay; generous lower bound for coarse clocks
            assert resp["result"]["isError"] is False
            assert "10 chars" in resp["result"]["content"][0]["text"]
            assert json.loads(counter_file.read_text(encoding="utf-8")) == {
                "total": 1,
                "by_tool": {"send": 1},
                "resources": {},
            }
        finally:
            code, _ = client.close()
            assert code == 0


def test_invalid_max_frame_bytes_is_a_cli_error_without_traceback() -> None:
    env = os.environ.copy()
    env["PYTHONPATH"] = _SRC_DIR
    proc = subprocess.run(
        [sys.executable, "-m", "agent_firewall.demo_server", "--max-frame-bytes", "0"],
        env=env,
        capture_output=True,
        timeout=10,
        check=False,
    )
    assert proc.returncode == 2
    assert b"Traceback" not in proc.stderr


def test_malformed_envelope_preserves_valid_request_id() -> None:
    client = DemoServerClient([])
    try:
        client.send({"jsonrpc": "2.0", "id": "req-7", "method": 7})
        response = client.recv()
        assert response["id"] == "req-7"
        assert "error" in response
    finally:
        code, _ = client.close()
        assert code == 1

