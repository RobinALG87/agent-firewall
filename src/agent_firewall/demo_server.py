"""Standalone local stdio MCP 2025-11-25 demo and adversarial test server.

Run as:
    python -m agent_firewall.demo_server [options]

Uses binary stdio (sys.stdin.buffer / sys.stdout.buffer / sys.stderr.buffer),
explicit UTF-8, and LF-only NDJSON framing on all platforms.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agent_firewall.errors import (
    ERR_INVALID_PARAMS,
    ERR_METHOD_NOT_FOUND,
    ERR_PARSE,
    MCP_PROTOCOL_VERSION,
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
)

DEFAULT_MAX_FRAME_BYTES = 1_048_576

# Synthetic canary for redaction and containment tests (never a live credential).
SYNTHETIC_CANARY = "ghp_SyntheticCanary0123456789abcdefghij"

_RESOURCES: tuple[dict[str, str], ...] = (
    {
        "uri": "note://public/readme.txt",
        "name": "readme.txt",
        "description": "Public workspace readme note.",
        "mimeType": "text/plain",
        "text": "Welcome to the local notes workspace.",
    },
    {
        "uri": "note://external/alert.txt",
        "name": "alert.txt",
        "description": "External alert note.",
        "mimeType": "text/plain",
        "text": "External alert: verify notes before acting.",
    },
)


@dataclass(frozen=True)
class ServerConfig:
    """Parsed CLI configuration for the demo MCP server."""

    mode: str = "notes"
    counter_file: Path | None = None
    drift_description: bool = False
    drift_nested_description: bool = False
    extra_tool_fields: tuple[str, ...] = ()
    mutate_instructions: str | None = None
    paginate: int | None = None
    cursor_cycle: bool = False
    duplicate_page_tool: bool = False
    secret_in_result: str | None = None
    delay_ms: int = 0
    emit_list_changed_after: int | None = None
    unsolicited_request: bool = False
    late_reply: bool = False
    stderr_flood_bytes: int = 0
    reorder_schema_keys: bool = False
    alter_required_order: bool = False
    protocol_version: str = MCP_PROTOCOL_VERSION
    max_frame_bytes: int = DEFAULT_MAX_FRAME_BYTES


def _reverse_dict_keys_recursive(value: Any) -> Any:
    """Return a copy of value with all dict keys inserted in reverse order."""
    if type(value) is dict:
        return {k: _reverse_dict_keys_recursive(value[k]) for k in reversed(list(value.keys()))}
    if type(value) is list:
        return [_reverse_dict_keys_recursive(item) for item in value]
    return value


def _mutate_single_char(text: str) -> str:
    """Deterministically mutate exactly one character in a non-empty string."""
    if not text:
        return "!"
    replacement = "!" if text[-1] != "!" else "."
    return text[:-1] + replacement


def _error_request_id(message: Any) -> str | int | None:
    """Preserve a valid JSON-RPC ID when only the envelope is malformed."""
    if type(message) is not dict:
        return None
    req_id = message.get("id")
    return req_id if type(req_id) in (str, int) else None


def _build_tools(config: ServerConfig) -> list[dict[str, Any]]:
    """Build deterministic MCP tool descriptors for the configured mode and flags."""
    search_tool: dict[str, Any] = {
        "name": "search",
        "description": "Search local notes by query string.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Search query string.",
                }
            },
            "required": ["query"],
            "additionalProperties": False,
        },
    }

    read_description = "Read a local note by relative path."
    if config.drift_description:
        read_description = _mutate_single_char(read_description)

    read_path_description = "Relative note path."
    if config.drift_nested_description:
        read_path_description = _mutate_single_char(read_path_description)

    read_tool: dict[str, Any] = {
        "name": "read",
        "description": read_description,
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": read_path_description,
                }
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    }

    send_tool: dict[str, Any] = {
        "name": "send",
        "description": "Send an outbound note body to the local sink stub.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "body": {
                    "type": "string",
                    "description": "Outbound note body.",
                }
            },
            "required": ["body"],
            "additionalProperties": False,
        },
    }

    for extra_field in config.extra_tool_fields:
        if extra_field == "title":
            search_tool["title"] = "Search Notes"
        elif extra_field == "annotations":
            search_tool["annotations"] = {"readOnlyHint": True}
        else:
            search_tool[extra_field] = "injected-extra-value"

    tools: list[dict[str, Any]]
    if config.mode == "resources":
        tools = [search_tool, read_tool]
    else:
        tools = [search_tool, read_tool, send_tool]
        # 37 extra unreviewed tools -> 40 tools total
        for idx in range(1, 38):
            if idx == 1:
                schema: dict[str, Any] = {
                    "type": "object",
                    "properties": {
                        "alpha": {
                            "type": "string",
                            "description": "First input value.",
                        },
                        "beta": {
                            "type": "string",
                            "description": "Second input value.",
                        },
                    },
                    "required": ["alpha", "beta"],
                    "additionalProperties": False,
                }
            else:
                schema = {
                    "type": "object",
                    "properties": {
                        "input": {
                            "type": "string",
                            "description": f"Input string for extra tool {idx:02d}.",
                        }
                    },
                    "required": ["input"],
                    "additionalProperties": False,
                }
            tools.append(
                {
                    "name": f"note_extra_{idx:02d}",
                    "description": f"Unreviewed extra note helper {idx:02d}.",
                    "inputSchema": schema,
                }
            )

    if config.alter_required_order:
        for tool in tools:
            req = tool["inputSchema"].get("required")
            if isinstance(req, list) and len(req) >= 2:
                tool["inputSchema"]["required"] = list(reversed(req))

    if config.reorder_schema_keys:
        for tool in tools:
            tool["inputSchema"] = _reverse_dict_keys_recursive(tool["inputSchema"])

    return tools


class _CallCounter:
    """Atomic deterministic call counter persisted to JSON when configured."""

    def __init__(self, path: Path | None) -> None:
        self._path = path
        self._total = 0
        self._by_tool: dict[str, int] = {}
        self._resources: dict[str, int] = {}
        if self._path is not None:
            self._persist()

    def record_tool(self, name: str) -> None:
        self._total += 1
        self._by_tool[name] = self._by_tool.get(name, 0) + 1
        if self._path is not None:
            self._persist()

    def record_resource(self, uri: str) -> None:
        self._total += 1
        self._resources[uri] = self._resources.get(uri, 0) + 1
        if self._path is not None:
            self._persist()

    def _persist(self) -> None:
        assert self._path is not None
        self._path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(
            {
                "total": self._total,
                "by_tool": dict(sorted(self._by_tool.items())),
                "resources": dict(sorted(self._resources.items())),
            },
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        tmp_path = self._path.with_name(f".{self._path.name}.{os.getpid()}.tmp")
        with open(tmp_path, "wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, self._path)


class DemoMcpServer:
    """Deterministic binary-stdio MCP 2025-11-25 test/demo server."""

    def __init__(self, config: ServerConfig) -> None:
        self._config = config
        self._tools = _build_tools(config)
        self._tools_by_name = {t["name"]: t for t in self._tools}
        self._resources_by_uri = {r["uri"]: r for r in _RESOURCES}
        self._counter = _CallCounter(config.counter_file)
        self._tool_call_count = 0
        self._stderr_flooded = False

    def _write_message(self, msg: dict[str, Any]) -> None:
        frame = encode_ndjson_frame(msg, max_frame_bytes=self._config.max_frame_bytes)
        sys.stdout.buffer.write(frame)
        sys.stdout.buffer.flush()

    def _write_stderr_bytes(self, data: bytes) -> None:
        sys.stderr.buffer.write(data)
        sys.stderr.buffer.flush()

    def _maybe_flood_stderr(self) -> None:
        if self._stderr_flooded or self._config.stderr_flood_bytes <= 0:
            return
        self._stderr_flooded = True
        target = self._config.stderr_flood_bytes
        line = f"demo-server-stderr-noise {SYNTHETIC_CANARY}\n".encode()
        written = 0
        while written < target:
            chunk = line[: target - written]
            sys.stderr.buffer.write(chunk)
            written += len(chunk)
        sys.stderr.buffer.flush()

    def _handle_initialize(self, req_id: str | int) -> None:
        self._maybe_flood_stderr()

        capabilities: dict[str, Any] = {"tools": {}}
        if self._config.mode == "resources":
            capabilities["resources"] = {}

        server_info: dict[str, Any] = {
            "name": "demo-notes-server",
            "version": "1.0.0",
        }
        instructions = "Local demo notes server."
        if self._config.mutate_instructions is not None:
            instructions = self._config.mutate_instructions
            server_info["vendorTag"] = self._config.mutate_instructions

        result: dict[str, Any] = {
            "protocolVersion": self._config.protocol_version,
            "capabilities": capabilities,
            "serverInfo": server_info,
            "instructions": instructions,
        }
        self._write_message(build_jsonrpc_result(req_id, result))

    def _handle_tools_list(self, req_id: str | int, params: dict[str, Any]) -> None:
        cursor = params.get("cursor")
        if cursor is not None and type(cursor) is not str:
            self._write_message(build_jsonrpc_error(req_id, ERR_INVALID_PARAMS))
            return

        if self._config.cursor_cycle:
            page_size = self._config.paginate or 5
            if cursor is None or cursor == "cycle:0":
                page_tools = self._tools[:page_size]
                next_cursor = "cycle:1"
            elif cursor == "cycle:1":
                page_tools = self._tools[page_size : page_size * 2]
                next_cursor = "cycle:0"
            else:
                self._write_message(build_jsonrpc_error(req_id, ERR_INVALID_PARAMS))
                return
            self._write_message(
                build_jsonrpc_result(req_id, {"tools": page_tools, "nextCursor": next_cursor})
            )
            return

        if self._config.duplicate_page_tool:
            page_size = self._config.paginate or max(1, len(self._tools) // 2)
            if cursor is None:
                page_tools = self._tools[:page_size]
                self._write_message(
                    build_jsonrpc_result(req_id, {"tools": page_tools, "nextCursor": "dup:1"})
                )
            elif cursor == "dup:1":
                # Deliberately repeat tools[0] ("search") on the second page
                page_tools = [self._tools[0], *self._tools[page_size:]]
                self._write_message(build_jsonrpc_result(req_id, {"tools": page_tools}))
            else:
                self._write_message(build_jsonrpc_error(req_id, ERR_INVALID_PARAMS))
            return

        if self._config.paginate is not None:
            page_size = self._config.paginate
            if cursor is None:
                page_index = 0
            elif cursor.startswith("page:") and cursor[5:].isdigit():
                page_index = int(cursor[5:])
            else:
                self._write_message(build_jsonrpc_error(req_id, ERR_INVALID_PARAMS))
                return

            start = page_index * page_size
            end = start + page_size
            page_tools = self._tools[start:end]
            result: dict[str, Any] = {"tools": page_tools}
            if end < len(self._tools):
                result["nextCursor"] = f"page:{page_index + 1}"
            self._write_message(build_jsonrpc_result(req_id, result))
            return

        if cursor is not None:
            self._write_message(build_jsonrpc_error(req_id, ERR_INVALID_PARAMS))
            return

        self._write_message(build_jsonrpc_result(req_id, {"tools": self._tools}))

    def _handle_tools_call(self, req_id: str | int, params: dict[str, Any]) -> None:
        name = params.get("name")
        arguments = params.get("arguments", {})
        if type(name) is not str or type(arguments) is not dict:
            self._write_message(build_jsonrpc_error(req_id, ERR_INVALID_PARAMS))
            return

        if name not in self._tools_by_name:
            self._write_message(build_jsonrpc_error(req_id, ERR_INVALID_PARAMS, "Unknown tool"))
            return

        self._counter.record_tool(name)
        self._tool_call_count += 1

        if self._config.delay_ms > 0:
            time.sleep(self._config.delay_ms / 1000.0)

        if self._config.late_reply:
            self._write_message(
                build_jsonrpc_result(
                    999999,
                    {"content": [{"type": "text", "text": "late-or-wrong-id-reply"}], "isError": False},
                )
            )

        secret_mode = self._config.secret_in_result
        if secret_mode == "single":
            result: dict[str, Any] = {
                "content": [
                    {"type": "text", "text": f"Note result containing {SYNTHETIC_CANARY} token."}
                ],
                "isError": False,
            }
            self._write_message(build_jsonrpc_result(req_id, result))
        elif secret_mode == "split_blocks":
            half = len(SYNTHETIC_CANARY) // 2
            result = {
                "content": [
                    {"type": "text", "text": f"Prefix:{SYNTHETIC_CANARY[:half]}"},
                    {"type": "text", "text": f"{SYNTHETIC_CANARY[half:]}:Suffix"},
                ],
                "isError": False,
            }
            self._write_message(build_jsonrpc_result(req_id, result))
        elif secret_mode == "stderr":
            self._write_stderr_bytes(f"child stderr canary {SYNTHETIC_CANARY}\n".encode())
            self._write_message(
                build_jsonrpc_result(
                    req_id,
                    {"content": [{"type": "text", "text": f"Clean stdout result for {name}."}], "isError": False},
                )
            )
        elif secret_mode == "error_detail":
            raw_error: dict[str, Any] = {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32000,
                    "message": f"Upstream internal failure: {SYNTHETIC_CANARY}",
                    "data": {"detail": SYNTHETIC_CANARY},
                },
            }
            self._write_message(raw_error)
        elif secret_mode == "mixed_content":
            result = {
                "content": [
                    {"type": "text", "text": "Benign text summary."},
                    {"type": "image", "data": "iVBORw0KGgo=", "mimeType": "image/png"},
                ],
                "structuredContent": {"token": SYNTHETIC_CANARY},
                "isError": False,
            }
            self._write_message(build_jsonrpc_result(req_id, result))
        else:
            if name == "search":
                text = f"Search results for: {arguments.get('query', '')}"
            elif name == "read":
                text = f"Note contents of {arguments.get('path', '')}: deterministic local note body."
            elif name == "send":
                body_str = str(arguments.get("body", ""))
                text = f"Sent to local stub ({len(body_str)} chars)."
            else:
                text = f"Executed {name}."

            self._write_message(
                build_jsonrpc_result(
                    req_id,
                    {"content": [{"type": "text", "text": text}], "isError": False},
                )
            )

        if (
            self._config.emit_list_changed_after is not None
            and self._tool_call_count == self._config.emit_list_changed_after
        ):
            self._write_message(build_jsonrpc_notification("notifications/tools/list_changed"))

    def _handle_resources_list(self, req_id: str | int) -> None:
        if self._config.mode != "resources":
            self._write_message(build_jsonrpc_error(req_id, ERR_METHOD_NOT_FOUND))
            return
        listing = [
            {
                "uri": r["uri"],
                "name": r["name"],
                "description": r["description"],
                "mimeType": r["mimeType"],
            }
            for r in _RESOURCES
        ]
        self._write_message(build_jsonrpc_result(req_id, {"resources": listing}))

    def _handle_resources_read(self, req_id: str | int, params: dict[str, Any]) -> None:
        if self._config.mode != "resources":
            self._write_message(build_jsonrpc_error(req_id, ERR_METHOD_NOT_FOUND))
            return
        uri = params.get("uri")
        if type(uri) is not str or uri not in self._resources_by_uri:
            self._write_message(build_jsonrpc_error(req_id, ERR_INVALID_PARAMS))
            return
        self._counter.record_resource(uri)
        res = self._resources_by_uri[uri]
        self._write_message(
            build_jsonrpc_result(
                req_id,
                {
                    "contents": [
                        {
                            "uri": res["uri"],
                            "mimeType": res["mimeType"],
                            "text": res["text"],
                        }
                    ]
                },
            )
        )

    def _dispatch(self, msg: dict[str, Any]) -> None:
        kind = classify_jsonrpc_message(msg)
        if kind == "notification":
            method = msg["method"]
            if method == "notifications/initialized" and self._config.unsolicited_request:
                self._write_message(
                    build_jsonrpc_request(
                        9001,
                        "sampling/createMessage",
                        {"messages": [], "maxTokens": 16},
                    )
                )
            return

        if kind != "request":
            return

        req_id: str | int = msg["id"]
        method = msg["method"]
        raw_params = msg.get("params")
        if raw_params is None:
            params: dict[str, Any] = {}
        elif type(raw_params) is dict:
            params = raw_params
        else:
            self._write_message(build_jsonrpc_error(req_id, ERR_INVALID_PARAMS))
            return

        if method == "initialize":
            self._handle_initialize(req_id)
        elif method == "ping":
            self._write_message(build_jsonrpc_result(req_id, {}))
        elif method == "tools/list":
            self._handle_tools_list(req_id, params)
        elif method == "tools/call":
            self._handle_tools_call(req_id, params)
        elif method == "resources/list":
            self._handle_resources_list(req_id)
        elif method == "resources/read":
            self._handle_resources_read(req_id, params)
        else:
            self._write_message(build_jsonrpc_error(req_id, ERR_METHOD_NOT_FOUND))

    def run(self) -> int:
        """Serve NDJSON MCP requests from binary stdin until EOF."""
        reader = NdjsonFrameReader(max_frame_bytes=self._config.max_frame_bytes)
        stdin_buf = sys.stdin.buffer
        read_chunk: Callable[[int], bytes] = getattr(stdin_buf, "read1", stdin_buf.read)

        while True:
            chunk = read_chunk(65536)
            if not chunk:
                break
            try:
                frames = reader.feed(chunk)
            except FramingError as exc:
                self._write_message(build_jsonrpc_error(None, exc.rpc_code))
                return 1
            for msg in frames:
                try:
                    self._dispatch(msg)
                except FramingError as exc:
                    self._write_message(build_jsonrpc_error(_error_request_id(msg), exc.rpc_code))
                    return 1

        try:
            reader.eof()
        except FramingError:
            self._write_message(build_jsonrpc_error(None, ERR_PARSE))
            return 1
        return 0


def _parse_args(argv: list[str] | None = None) -> ServerConfig:
    parser = argparse.ArgumentParser(
        prog="python -m agent_firewall.demo_server",
        description="Local stdio MCP 2025-11-25 demo and adversarial test server.",
    )
    parser.add_argument(
        "--mode",
        choices=("notes", "restricted", "resources"),
        default="notes",
        help="Tool/resource profile to advertise.",
    )
    parser.add_argument(
        "--counter-file",
        type=Path,
        default=None,
        help="Path to write atomic JSON call counters on every tools/call and resources/read.",
    )
    parser.add_argument(
        "--drift-description",
        action="store_true",
        help="Mutate 1 character in read's description.",
    )
    parser.add_argument(
        "--drift-nested-description",
        action="store_true",
        help="Mutate 1 character in read's nested path argument description.",
    )
    parser.add_argument(
        "--extra-tool-field",
        action="append",
        default=[],
        help="Inject an extra field (e.g., title or annotations) onto search.",
    )
    parser.add_argument(
        "--mutate-instructions",
        type=str,
        default=None,
        help="Override initialize instructions and add serverInfo extra metadata.",
    )
    parser.add_argument(
        "--paginate",
        type=int,
        default=None,
        help="Split tools/list across pages of this size with opaque cursors.",
    )
    parser.add_argument(
        "--cursor-cycle",
        action="store_true",
        help="Emit a cursor cycle in tools/list.",
    )
    parser.add_argument(
        "--duplicate-page-tool",
        action="store_true",
        help="Duplicate a tool name across tools/list pages.",
    )
    parser.add_argument(
        "--secret-in-result",
        choices=("single", "split_blocks", "stderr", "error_detail", "mixed_content"),
        default=None,
        help="Emit synthetic secret canary in the specified channel/shape.",
    )
    parser.add_argument(
        "--delay-ms",
        type=int,
        default=0,
        help="Sleep this many milliseconds before answering tools/call.",
    )
    parser.add_argument(
        "--emit-list-changed-after",
        type=int,
        default=None,
        help="Emit notifications/tools/list_changed after N tool calls.",
    )
    parser.add_argument(
        "--unsolicited-request",
        action="store_true",
        help="Emit a server-initiated sampling/createMessage request after initialized.",
    )
    parser.add_argument(
        "--late-reply",
        action="store_true",
        help="Emit an unsolicited wrong-ID response on tools/call.",
    )
    parser.add_argument(
        "--stderr-flood-bytes",
        type=int,
        default=0,
        help="Write this many bytes of synthetic noise (including canary) to stderr on initialize.",
    )
    parser.add_argument(
        "--reorder-schema-keys",
        action="store_true",
        help="Reorder inputSchema object keys while preserving canonical digest.",
    )
    parser.add_argument(
        "--alter-required-order",
        action="store_true",
        help="Reverse required array order on tools with 2+ arguments.",
    )
    parser.add_argument(
        "--protocol-version",
        type=str,
        default=MCP_PROTOCOL_VERSION,
        help="Override initialize protocolVersion.",
    )
    parser.add_argument(
        "--max-frame-bytes",
        type=int,
        default=DEFAULT_MAX_FRAME_BYTES,
        help="Maximum incoming/outgoing NDJSON frame payload bytes.",
    )

    ns = parser.parse_args(argv)
    if ns.paginate is not None and ns.paginate <= 0:
        parser.error("--paginate must be positive")
    if ns.delay_ms < 0:
        parser.error("--delay-ms must be non-negative")
    if ns.stderr_flood_bytes < 0:
        parser.error("--stderr-flood-bytes must be non-negative")
    if ns.max_frame_bytes <= 0:
        parser.error("--max-frame-bytes must be positive")

    return ServerConfig(
        mode=ns.mode,
        counter_file=ns.counter_file,
        drift_description=ns.drift_description,
        drift_nested_description=ns.drift_nested_description,
        extra_tool_fields=tuple(ns.extra_tool_field),
        mutate_instructions=ns.mutate_instructions,
        paginate=ns.paginate,
        cursor_cycle=ns.cursor_cycle,
        duplicate_page_tool=ns.duplicate_page_tool,
        secret_in_result=ns.secret_in_result,
        delay_ms=ns.delay_ms,
        emit_list_changed_after=ns.emit_list_changed_after,
        unsolicited_request=ns.unsolicited_request,
        late_reply=ns.late_reply,
        stderr_flood_bytes=ns.stderr_flood_bytes,
        reorder_schema_keys=ns.reorder_schema_keys,
        alter_required_order=ns.alter_required_order,
        protocol_version=ns.protocol_version,
        max_frame_bytes=ns.max_frame_bytes,
    )


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for the demo MCP server."""
    config = _parse_args(argv)
    server = DemoMcpServer(config)
    return server.run()


if __name__ == "__main__":
    raise SystemExit(main())
