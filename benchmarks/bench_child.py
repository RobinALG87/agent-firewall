"""Standalone local scripted stdio MCP 2025-11-25 child server for benchmarks.

Uses binary stdio (sys.stdin.buffer / sys.stdout.buffer), explicit UTF-8, and
LF-only NDJSON framing with zero external or package-internal dependencies so
direct, pass-through, and full-policy benchmarks execute the identical child.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from typing import Any

MCP_PROTOCOL_VERSION = "2025-11-25"
OVERSIZED_DEFAULT_BYTES = 70_000
SYNTHETIC_BENCH_CANARY = "ghp_SyntheticBenchCanary0123456789abcd"

_WORDS: tuple[str, ...] = (
    "alpha",
    "bravo",
    "charlie",
    "delta",
    "echo",
    "foxtrot",
    "golf",
    "hotel",
    "india",
    "juliet",
    "kilo",
    "lima",
    "mike",
    "november",
    "oscar",
    "papa",
)


def build_tools(tool_count: int, schema_shape: str) -> list[dict[str, Any]]:
    """Build deterministic MCP tool descriptors for the requested count and schema shape."""
    if tool_count < 2:
        raise ValueError("tool_count must be at least 2")
    if schema_shape not in ("small", "nested"):
        raise ValueError("schema_shape must be 'small' or 'nested'")

    if schema_shape == "small":
        search_tool: dict[str, Any] = {
            "name": "search",
            "description": "Search local workspace notes by query string.",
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
        read_tool: dict[str, Any] = {
            "name": "read",
            "description": "Read a local workspace note by relative path.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Relative note path.",
                    }
                },
                "required": ["path"],
                "additionalProperties": False,
            },
        }
    else:
        # Approved tools stay within the closed flat-string descriptor schema while
        # including richer descriptions and inputSchema.description.
        search_tool = {
            "name": "search",
            "description": (
                "Search indexed local workspace notes by query string and return "
                "deterministic matching text snippets."
            ),
            "inputSchema": {
                "type": "object",
                "description": "Validated query parameters for local workspace search.",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Plain-text query string used to retrieve matching workspace notes.",
                    }
                },
                "required": ["query"],
                "additionalProperties": False,
            },
        }
        read_tool = {
            "name": "read",
            "description": (
                "Read a reviewed local workspace note addressed by a strict lexical "
                "relative path."
            ),
            "inputSchema": {
                "type": "object",
                "description": "Validated path parameters for reading a single local note.",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Slash-separated ASCII relative path to the target workspace note.",
                    }
                },
                "required": ["path"],
                "additionalProperties": False,
            },
        }

    tools: list[dict[str, Any]] = [search_tool, read_tool]

    for idx in range(1, tool_count - 1):
        tool_name = f"extra_{idx:03d}"
        if schema_shape == "small":
            extra_tool: dict[str, Any] = {
                "name": tool_name,
                "description": f"Unapproved helper tool {idx:03d}.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "input": {
                            "type": "string",
                            "description": f"Input string for {tool_name}.",
                        }
                    },
                    "required": ["input"],
                    "additionalProperties": False,
                },
            }
        else:
            extra_tool = {
                "name": tool_name,
                "description": (
                    f"Unapproved nested workspace helper {idx:03d} with structured "
                    "filters, date ranges, and execution mode options."
                ),
                "inputSchema": {
                    "type": "object",
                    "description": f"Structured nested request payload for {tool_name}.",
                    "properties": {
                        "target": {
                            "type": "string",
                            "description": f"Primary target identifier for {tool_name}.",
                        },
                        "filters": {
                            "type": "object",
                            "description": "Nested filter criteria applied before execution.",
                            "properties": {
                                "tags": {
                                    "type": "array",
                                    "items": {"type": "string"},
                                },
                                "range": {
                                    "type": "object",
                                    "properties": {
                                        "start": {"type": "string"},
                                        "end": {"type": "string"},
                                    },
                                },
                            },
                        },
                        "options": {
                            "type": "object",
                            "properties": {
                                "mode": {
                                    "type": "string",
                                    "enum": ["fast", "full"],
                                }
                            },
                        },
                    },
                    "required": ["target"],
                    "additionalProperties": False,
                },
            }
        tools.append(extra_tool)

    return tools


def build_deterministic_payload(
    input_key: str,
    target_bytes: int,
    *,
    secret_mode: bool = False,
    oversized_mode: bool = False,
) -> str:
    """Generate deterministic ASCII text of exact target UTF-8 byte length varied by input_key."""
    effective_bytes = max(target_bytes, OVERSIZED_DEFAULT_BYTES) if oversized_mode else target_bytes
    if effective_bytes <= 0:
        return ""

    digest = hashlib.sha256(input_key.encode("utf-8")).hexdigest()
    short_tag = digest[:8]
    safe_key = input_key.encode("ascii", errors="replace").decode("ascii").replace("\n", " ").replace("\r", " ")

    if secret_mode:
        prefix = f"q={safe_key} tag={short_tag} {SYNTHETIC_BENCH_CANARY} "
    else:
        prefix = f"q={safe_key} tag={short_tag} "

    if len(prefix) >= effective_bytes:
        return prefix[:effective_bytes]

    # Build space-separated short words derived deterministically from digest so
    # normal payloads never contain accidental credential patterns or 32+ base64url runs.
    word_seq = " ".join(_WORDS[int(digest[i : i + 2], 16) % len(_WORDS)] for i in range(0, 32, 2))
    unit = f"rec {short_tag} {word_seq} "
    remaining = effective_bytes - len(prefix)
    repeats = (remaining // len(unit)) + 1
    body = (unit * repeats)[:remaining]
    result = prefix + body
    assert len(result.encode("utf-8")) == effective_bytes
    return result


def _write_frame(msg: dict[str, Any]) -> None:
    raw = (json.dumps(msg, ensure_ascii=False, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
    sys.stdout.buffer.write(raw)
    sys.stdout.buffer.flush()


def _result_msg(req_id: str | int, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _error_msg(req_id: str | int | None, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


class BenchChildServer:
    """Minimal, deterministic binary-NDJSON MCP 2025-11-25 benchmark server."""

    def __init__(
        self,
        *,
        tool_count: int,
        schema_shape: str,
        payload_bytes: int,
        secret_mode: bool,
        oversized_mode: bool,
    ) -> None:
        self._tools = build_tools(tool_count, schema_shape)
        self._tool_names = {t["name"] for t in self._tools}
        self._payload_bytes = payload_bytes
        self._secret_mode = secret_mode
        self._oversized_mode = oversized_mode

    def _handle_message(self, msg: dict[str, Any]) -> None:
        if "method" not in msg:
            return
        if "id" not in msg:
            # JSON-RPC notification (e.g., notifications/initialized) -> no response
            return

        req_id = msg["id"]
        method = msg["method"]
        params = msg.get("params")
        if params is None:
            params = {}
        elif not isinstance(params, dict):
            _write_frame(_error_msg(req_id, -32602, "Invalid params"))
            return

        if method == "initialize":
            _write_frame(
                _result_msg(
                    req_id,
                    {
                        "protocolVersion": MCP_PROTOCOL_VERSION,
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "bench-child", "version": "1.0.0"},
                        "instructions": "Local scripted MCP benchmark child server.",
                    },
                )
            )
            return

        if method == "ping":
            _write_frame(_result_msg(req_id, {}))
            return

        if method == "tools/list":
            _write_frame(_result_msg(req_id, {"tools": self._tools}))
            return

        if method == "tools/call":
            name = params.get("name")
            arguments = params.get("arguments", {})
            if not isinstance(name, str) or not isinstance(arguments, dict) or name not in self._tool_names:
                _write_frame(_error_msg(req_id, -32602, "Unknown tool or invalid arguments"))
                return

            if name == "search":
                key = str(arguments.get("query", ""))
            elif name == "read":
                key = str(arguments.get("path", ""))
            else:
                key = f"{name}:{json.dumps(arguments, sort_keys=True, separators=(',', ':'))}"

            text = build_deterministic_payload(
                key,
                self._payload_bytes,
                secret_mode=self._secret_mode,
                oversized_mode=self._oversized_mode,
            )
            _write_frame(
                _result_msg(
                    req_id,
                    {
                        "content": [{"type": "text", "text": text}],
                        "isError": False,
                    },
                )
            )
            return

        _write_frame(_error_msg(req_id, -32601, "Method not found"))

    def run(self) -> int:
        stdin_buf = sys.stdin.buffer
        read_chunk = getattr(stdin_buf, "read1", stdin_buf.read)
        buf = bytearray()

        while True:
            chunk = read_chunk(65536)
            if not chunk:
                break
            buf.extend(chunk)
            while True:
                nl = buf.find(b"\n")
                if nl == -1:
                    break
                line = bytes(buf[:nl])
                del buf[: nl + 1]
                if line.endswith(b"\r"):
                    line = line[:-1]
                if not line:
                    continue
                try:
                    msg = json.loads(line.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    _write_frame(_error_msg(None, -32700, "Parse error"))
                    return 1
                if not isinstance(msg, dict):
                    _write_frame(_error_msg(None, -32600, "Invalid request"))
                    return 1
                self._handle_message(msg)
        return 0


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="bench_child.py",
        description="Standalone local scripted stdio MCP 2025-11-25 child server for benchmarks.",
    )
    parser.add_argument(
        "--tool-count",
        type=int,
        choices=(2, 40, 200),
        default=40,
        help="Total tools advertised in tools/list (2 approved + N-2 unapproved).",
    )
    parser.add_argument(
        "--schema-shape",
        choices=("small", "nested"),
        default="small",
        help="Tool descriptor schema complexity (small or nested).",
    )
    parser.add_argument(
        "--payload-bytes",
        type=int,
        default=4096,
        help="Exact UTF-8 byte length of synthetic response text for search/read.",
    )
    parser.add_argument(
        "--secret-mode",
        action="store_true",
        help="Embed a synthetic secret canary into tool responses to benchmark redaction.",
    )
    parser.add_argument(
        "--oversized-mode",
        action="store_true",
        help="Emit a response exceeding result_bytes (70,000 bytes) to benchmark oversized rejection.",
    )
    ns = parser.parse_args(argv)
    if ns.payload_bytes <= 0:
        parser.error("--payload-bytes must be positive")
    return ns


def main(argv: list[str] | None = None) -> int:
    ns = _parse_args(argv)
    server = BenchChildServer(
        tool_count=ns.tool_count,
        schema_shape=ns.schema_shape,
        payload_bytes=ns.payload_bytes,
        secret_mode=ns.secret_mode,
        oversized_mode=ns.oversized_mode,
    )
    return server.run()


if __name__ == "__main__":
    raise SystemExit(main())
