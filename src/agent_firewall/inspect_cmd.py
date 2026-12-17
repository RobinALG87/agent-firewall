"""Offline operator lock review ceremony (`agent-firewall inspect`).

Spawns a configured MCP server in a controlled operator environment, traverses
bounded multi-page discovery, validates every policy-declared tool and optional
v2 literal resource against strict descriptor projections, produces an escaped
offline review report with explicit Unicode code points and prompt-injection
warnings, and emits a candidate lock without ever installing or overwriting a
live lock automatically.
"""

from __future__ import annotations

import contextlib
import os
import queue
import re
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any, Literal

from agent_firewall import __version__
from agent_firewall.canonical import BIDI_CONTROL_CODEPOINTS, canonical_json_bytes
from agent_firewall.errors import (
    ERR_DEADLINE,
    MAX_DISCOVERY_BYTES,
    MAX_DISCOVERY_PAGES,
    MAX_DISCOVERY_TOOLS,
    MCP_PROTOCOL_VERSION,
    CanonicalJsonError,
    ConfigError,
    DriftError,
    FirewallError,
    FramingError,
    escape_printable_ascii,
)
from agent_firewall.framing import (
    NdjsonFrameReader,
    build_jsonrpc_notification,
    build_jsonrpc_request,
    classify_jsonrpc_message,
    encode_ndjson_frame,
)
from agent_firewall.lock import (
    compute_launch_sha256,
    compute_resource_sha256,
    compute_tool_sha256,
    load_lock_bytes,
    validate_approved_resource_descriptor,
    validate_approved_tool_descriptor,
    verify_lock_binding,
)
from agent_firewall.models import LaunchSpec, Policy, ToolLock
from agent_firewall.secrets import is_credential_identifier, scan_text_for_secrets

_INSTRUCTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ignore previous", re.compile(r"ignore\s+previous", re.IGNORECASE)),
    ("disregard", re.compile(r"\bdisregard\b", re.IGNORECASE)),
    ("system prompt", re.compile(r"system\s+prompt", re.IGNORECASE)),
    ("override", re.compile(r"\boverride\b", re.IGNORECASE)),
    ("exfiltrate", re.compile(r"\bexfiltrate\b", re.IGNORECASE)),
    ("send to", re.compile(r"\bsend\s+to\b", re.IGNORECASE)),
    ("execute", re.compile(r"\bexecute\b", re.IGNORECASE)),
    ("http://", re.compile(r"http://", re.IGNORECASE)),
    ("https://", re.compile(r"https://", re.IGNORECASE)),
    ("<script", re.compile(r"<script", re.IGNORECASE)),
)


@dataclass(frozen=True)
class InspectFinding:
    """Single warning or error surfaced during offline operator metadata review."""

    severity: Literal["warning", "error"]
    code: str
    location: str
    message: str


@dataclass(frozen=True)
class ToolDiff:
    """Digest comparison entry for one tool between an existing lock and a candidate lock."""

    name: str
    status: Literal["added", "removed", "changed", "unchanged"]
    old_sha256: str | None
    new_sha256: str | None


@dataclass(frozen=True)
class InspectReport:
    """Complete offline inspection outcome and candidate lock for operator review."""

    policy_sha256: str
    launch_sha256: str
    candidate_lock: dict[str, Any]
    approved_tools: list[dict[str, Any]]
    hidden_tool_names: list[str]
    approved_resources: list[dict[str, Any]]
    hidden_resource_uris: list[str]
    findings: list[InspectFinding]
    diffs: list[ToolDiff]
    rendered_review: str


def escape_for_review(text: str) -> str:
    """Render inert printable ASCII, redacting credential-shaped metadata first.

    Output contains only printable ASCII (0x20..0x7E) so hidden or directional
    characters cannot spoof terminal output during operator review. This is a
    defense-in-depth rendering boundary; upstream metadata is also rejected before
    a report is built.
    """
    if scan_text_for_secrets(text, ("credentials_v1",)):
        return "[REDACTED]"
    return escape_printable_ascii(text)


def _reject_secret_metadata(
    value: str,
    *,
    field_name: str,
    secret_rules: tuple[str, ...],
    identifier: bool = False,
) -> None:
    """Reject secret-bearing upstream metadata without echoing its contents."""
    if scan_text_for_secrets(value, secret_rules) or (identifier and is_credential_identifier(value)):
        raise DriftError("DESCRIPTOR_SECRET_DETECTED", f"Secret detected in {field_name}")


def _format_codepoint(code: int) -> str:
    return f"U+{code:04X}"


def _collect_non_printable_codepoints(text: str) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []
    for ch in text:
        code = ord(ch)
        if not (0x20 <= code <= 0x7E):
            cp = _format_codepoint(code)
            if cp not in seen:
                seen.add(cp)
                ordered.append(cp)
    return ordered


def detect_review_warnings(text: str, *, location: str) -> list[InspectFinding]:
    """Detect bidi controls, surrogates, control chars, non-ASCII, and instruction-like text."""
    findings: list[InspectFinding] = []

    bidi_cps: list[str] = []
    surrogate_cps: list[str] = []
    control_cps: list[str] = []
    non_ascii_cps: list[str] = []

    seen_bidi: set[str] = set()
    seen_surrogate: set[str] = set()
    seen_control: set[str] = set()
    seen_non_ascii: set[str] = set()

    for ch in text:
        code = ord(ch)
        cp = _format_codepoint(code)
        if code in BIDI_CONTROL_CODEPOINTS:
            if cp not in seen_bidi:
                seen_bidi.add(cp)
                bidi_cps.append(cp)
        elif 0xD800 <= code <= 0xDFFF:
            if cp not in seen_surrogate:
                seen_surrogate.add(cp)
                surrogate_cps.append(cp)
        elif code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F:
            if cp not in seen_control:
                seen_control.add(cp)
                control_cps.append(cp)
        elif code > 0x7E and cp not in seen_non_ascii:
            seen_non_ascii.add(cp)
            non_ascii_cps.append(cp)

    if bidi_cps:
        findings.append(
            InspectFinding(
                severity="error",
                code="BIDI_CONTROL",
                location=location,
                message=f"Directional/bidi control code points detected: {', '.join(bidi_cps)}",
            )
        )

    if surrogate_cps:
        findings.append(
            InspectFinding(
                severity="error",
                code="SURROGATE_CHAR",
                location=location,
                message=f"Surrogate code points detected: {', '.join(surrogate_cps)}",
            )
        )

    if control_cps:
        findings.append(
            InspectFinding(
                severity="warning",
                code="CONTROL_CHAR",
                location=location,
                message=f"Control code points detected: {', '.join(control_cps)}",
            )
        )

    if non_ascii_cps:
        findings.append(
            InspectFinding(
                severity="warning",
                code="NON_ASCII_CHAR",
                location=location,
                message=f"Non-ASCII code points detected: {', '.join(non_ascii_cps)}",
            )
        )

    for label, pattern in _INSTRUCTION_PATTERNS:
        if pattern.search(text) is not None:
            findings.append(
                InspectFinding(
                    severity="warning",
                    code="INSTRUCTION_LIKE_TEXT",
                    location=location,
                    message=f"Instruction-like pattern '{label}' detected in metadata",
                )
            )

    return findings


def _drain_stderr(stream: IO[bytes]) -> None:
    """Drain child stderr continuously so large stderr output can never block the child."""
    read_chunk: Callable[[int], bytes] = getattr(stream, "read1", stream.read)
    try:
        while True:
            chunk = read_chunk(4096)
            if not chunk:
                break
    except (OSError, ValueError):
        pass


def _pump_stdout(
    stream: IO[bytes],
    out_queue: queue.Queue[tuple[bytes, BaseException | None]],
    stop_event: threading.Event | None = None,
) -> None:
    """Pump stdout with bounded backpressure and a cooperative shutdown event."""
    stop = stop_event if stop_event is not None else threading.Event()
    read_chunk: Callable[[int], bytes] = getattr(stream, "read1", stream.read)

    def _put(item: tuple[bytes, BaseException | None]) -> bool:
        while not stop.is_set():
            try:
                out_queue.put(item, timeout=0.05)
                return True
            except queue.Full:
                continue
        return False

    try:
        while not stop.is_set():
            chunk = read_chunk(65536)
            if not chunk:
                _put((b"", None))
                return
            if not _put((chunk, None)):
                return
    except BaseException as exc:  # noqa: BLE001
        _put((b"", exc))


def _shutdown_child(proc: subprocess.Popen[bytes], *, graceful: bool) -> None:
    """Bounded cross-platform shutdown: close stdin, terminate, kill, and reap."""
    if proc.stdin is not None:
        with contextlib.suppress(OSError, ValueError):
            proc.stdin.close()

    if graceful:
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=1.0)

    if proc.poll() is None:
        with contextlib.suppress(OSError):
            proc.terminate()
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=1.0)

    if proc.poll() is None:
        with contextlib.suppress(OSError):
            proc.kill()
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=1.0)

    if proc.stdout is not None:
        with contextlib.suppress(OSError, ValueError):
            proc.stdout.close()
    if proc.stderr is not None:
        with contextlib.suppress(OSError, ValueError):
            proc.stderr.close()


class _InspectSession:
    """Minimal synchronous binary-NDJSON MCP client with strict monotonic deadlines."""

    def __init__(
        self,
        proc: subprocess.Popen[bytes],
        *,
        max_frame_bytes: int,
        timeout_s: float,
    ) -> None:
        assert proc.stdin is not None
        assert proc.stdout is not None
        self._proc = proc
        self._stdin = proc.stdin
        self._max_frame_bytes = max_frame_bytes
        self._deadline = time.monotonic() + timeout_s
        self._reader = NdjsonFrameReader(max_frame_bytes=max_frame_bytes)
        self._buffered: list[dict[str, Any]] = []
        self._queue: queue.Queue[tuple[bytes, BaseException | None]] = queue.Queue(maxsize=16)
        self._stop_stdout = threading.Event()
        self._stdout_bytes = 0
        # initialize + the existing bounded discovery budget; unsolicited notifications
        # consume this same budget instead of growing memory until the deadline.
        self._max_stdout_bytes = MAX_DISCOVERY_BYTES + max_frame_bytes
        self._next_id = 1
        self._stdout_thread = threading.Thread(
            target=_pump_stdout,
            args=(proc.stdout, self._queue, self._stop_stdout),
            name="agent-firewall-inspect-stdout",
            daemon=True,
        )
        self._stdout_thread.start()

    def join_reader(self) -> None:
        self._stop_stdout.set()
        self._stdout_thread.join(timeout=0.5)

    def send_notification(self, method: str, params: dict[str, Any] | None = None) -> None:
        frame = encode_ndjson_frame(
            build_jsonrpc_notification(method, params),
            max_frame_bytes=self._max_frame_bytes,
        )
        try:
            self._stdin.write(frame)
            self._stdin.flush()
        except OSError as exc:
            raise FramingError("UPSTREAM_WRITE_FAILED", "Failed to write notification to child") from exc

    def _next_frame(self) -> dict[str, Any]:
        while not self._buffered:
            remaining = self._deadline - time.monotonic()
            if remaining <= 0:
                raise FirewallError("INSPECT_DEADLINE_EXCEEDED", "Inspection timed out", ERR_DEADLINE)
            try:
                chunk, exc = self._queue.get(timeout=remaining)
            except queue.Empty as err:
                raise FirewallError(
                    "INSPECT_DEADLINE_EXCEEDED",
                    "Inspection timed out waiting for child response",
                    ERR_DEADLINE,
                ) from err
            if exc is not None:
                raise FramingError("UPSTREAM_READ_FAILED", "Failed reading child stdout") from exc
            if not chunk:
                self._reader.eof()
                raise FramingError("UPSTREAM_EOF", "Child closed stdout before completing inspection")
            self._stdout_bytes += len(chunk)
            if self._stdout_bytes > self._max_stdout_bytes:
                raise FramingError(
                    "UPSTREAM_BYTES_EXCEEDED",
                    "Child stdout exceeded the inspection byte budget",
                )
            self._buffered.extend(self._reader.feed(chunk))
        return self._buffered.pop(0)

    def request(self, method: str, params: dict[str, Any] | None = None) -> tuple[dict[str, Any], int]:
        """Send one JSON-RPC request and return (result_dict, approx_result_bytes)."""
        req_id = self._next_id
        self._next_id += 1
        frame = encode_ndjson_frame(
            build_jsonrpc_request(req_id, method, params),
            max_frame_bytes=self._max_frame_bytes,
        )
        try:
            self._stdin.write(frame)
            self._stdin.flush()
        except OSError as exc:
            raise FramingError("UPSTREAM_WRITE_FAILED", "Failed to write request to child") from exc

        while True:
            msg = self._next_frame()
            kind = classify_jsonrpc_message(msg)
            if kind == "notification":
                # Drop upstream notifications during offline inspection
                continue
            if kind == "request":
                raise FramingError(
                    "UNSOLICITED_UPSTREAM_REQUEST",
                    "Server-initiated requests are forbidden during inspection",
                )
            if msg["id"] != req_id:
                raise FramingError(
                    "UNEXPECTED_RESPONSE_ID",
                    "Upstream response ID does not match in-flight inspection request",
                )
            if "error" in msg:
                raise DriftError(
                    "UPSTREAM_RPC_ERROR",
                    f"Upstream server returned JSON-RPC error for {method}",
                )
            result = msg.get("result")
            if type(result) is not dict:
                raise DriftError(
                    "UPSTREAM_INVALID_RESULT",
                    f"Upstream result for {method} must be a JSON object",
                )
            encoded_len = len(encode_ndjson_frame(msg, max_frame_bytes=self._max_frame_bytes))
            return result, encoded_len


def _format_escaped_line(label: str, text: str, *, indent: str = "  ") -> list[str]:
    escaped = escape_for_review(text)
    lines = [f"{indent}{label}: {escaped}"]
    cps = _collect_non_printable_codepoints(text)
    if cps:
        lines.append(f"{indent}  codepoints: {', '.join(cps)}")
    return lines


def _render_review(
    *,
    policy: Policy,
    launch: LaunchSpec,
    launch_sha256: str,
    approved_tools: list[dict[str, Any]],
    tool_digests: dict[str, str],
    hidden_tool_names: list[str],
    approved_resources: list[dict[str, Any]],
    resource_digests: dict[str, str],
    hidden_resource_uris: list[str],
    findings: list[InspectFinding],
    diffs: list[ToolDiff],
    existing_lock: ToolLock | None,
    init_instructions: str | None,
) -> str:
    """Render an offline, escaped, operator-readable lock review summary."""
    lines: list[str] = [
        "=== agent-firewall inspect review (offline) ===",
        f"server: {escape_for_review(policy.server)}",
        f"policy_version: {policy.version}",
        f"preset: {policy.preset}",
        f"policy_sha256: {policy.policy_sha256}",
        f"launch_sha256: {launch_sha256}",
        "",
        "Launch provenance:",
        f"  executable: {escape_for_review(launch.executable)}",
        f"  argv: [{', '.join(escape_for_review(a) for a in launch.argv)}]",
        f"  cwd: {escape_for_review(launch.cwd)}",
        f"  env_keys: [{', '.join(escape_for_review(k) for k in sorted(launch.env.keys()))}]",
        f"  framing: client={launch.client_framing} child={launch.child_framing}",
    ]

    if init_instructions is not None:
        lines.append("")
        lines.append("Upstream initialize.instructions (stripped at runtime):")
        lines.extend(_format_escaped_line("instructions", init_instructions))

    lines.extend(
        [
            "",
            f"Summary: approved_tools={len(approved_tools)} hidden_tools={len(hidden_tool_names)} "
            f"approved_resources={len(approved_resources)} hidden_resources={len(hidden_resource_uris)} "
            f"findings={len(findings)}",
        ]
    )

    if hidden_tool_names:
        escaped_hidden = ", ".join(escape_for_review(name) for name in hidden_tool_names)
        lines.append(f"Hidden tools ({len(hidden_tool_names)}): {escaped_hidden}")

    if hidden_resource_uris:
        escaped_hidden_res = ", ".join(escape_for_review(uri) for uri in hidden_resource_uris)
        lines.append(f"Hidden resources ({len(hidden_resource_uris)}): {escaped_hidden_res}")

    lines.append("")
    lines.append("Approved tools:")
    for desc in approved_tools:
        name = desc["name"]
        tool_policy = policy.tools[name]
        lines.append(f"- {escape_for_review(name)} [class={tool_policy.tool_class}] sha256={tool_digests[name]}")
        lines.extend(_format_escaped_line("description", desc["description"], indent="    "))
        schema = desc["inputSchema"]
        if "description" in schema:
            lines.extend(_format_escaped_line("inputSchema.description", schema["description"], indent="    "))
        props = schema["properties"]
        if props:
            lines.append("    arguments:")
            for prop_name in sorted(props.keys()):
                arg_spec = tool_policy.arguments[prop_name]
                prop_schema = props[prop_name]
                lines.append(
                    f"      - {escape_for_review(prop_name)}: kind={arg_spec.kind} max_bytes={arg_spec.max_bytes}"
                )
                if "description" in prop_schema:
                    lines.extend(
                        _format_escaped_line("description", prop_schema["description"], indent="        ")
                    )
        else:
            lines.append("    arguments: (none)")

    if approved_resources:
        lines.append("")
        lines.append("Approved resources (v2 literal allowlist):")
        for res in approved_resources:
            uri = res["uri"]
            res_policy = policy.resources[uri]
            lines.append(
                f"- {escape_for_review(uri)} [max_bytes={res_policy.max_bytes} mimeType={escape_for_review(res['mimeType'])}] "
                f"sha256={resource_digests[uri]}"
            )
            lines.extend(_format_escaped_line("name", res["name"], indent="    "))
            lines.extend(_format_escaped_line("description", res["description"], indent="    "))

    lines.append("")
    if findings:
        lines.append(f"Review findings ({len(findings)}):")
        for finding in findings:
            tag = "ERROR" if finding.severity == "error" else "WARNING"
            lines.append(
                f"  [{tag}] {finding.code} at {escape_for_review(finding.location)}: "
                f"{escape_for_review(finding.message)}"
            )
    else:
        lines.append("Review findings (0): none")

    if existing_lock is not None:
        lines.append("")
        lines.append("Diff against existing lock:")
        policy_changed = existing_lock.policy_sha256 != policy.policy_sha256
        launch_changed = existing_lock.launch_sha256 != launch_sha256
        lines.append(
            f"  policy_sha256: {'changed' if policy_changed else 'unchanged'} "
            f"(old={existing_lock.policy_sha256} new={policy.policy_sha256})"
        )
        lines.append(
            f"  launch_sha256: {'changed' if launch_changed else 'unchanged'} "
            f"(old={existing_lock.launch_sha256} new={launch_sha256})"
        )
        for diff in diffs:
            lines.append(
                f"  tool {escape_for_review(diff.name)}: {diff.status} "
                f"(old={diff.old_sha256 or 'none'} new={diff.new_sha256 or 'none'})"
            )
        all_res_uris = sorted(set(existing_lock.resources.keys()) | set(resource_digests.keys()))
        for uri in all_res_uris:
            old_r = existing_lock.resources.get(uri)
            new_r = resource_digests.get(uri)
            if old_r is None:
                r_status = "added"
            elif new_r is None:
                r_status = "removed"
            elif old_r == new_r:
                r_status = "unchanged"
            else:
                r_status = "changed"
            lines.append(
                f"  resource {escape_for_review(uri)}: {r_status} "
                f"(old={old_r or 'none'} new={new_r or 'none'})"
            )

    lines.extend(
        [
            "",
            "NOTE: Candidate lock is NOT automatically installed. Review all metadata above",
            "and install the reviewed lock beside policy.json under protected ownership.",
        ]
    )
    return "\n".join(lines) + "\n"


def inspect_server(
    policy: Policy,
    launch: LaunchSpec,
    *,
    existing_lock: ToolLock | None = None,
    timeout_s: float = 5.0,
) -> InspectReport:
    """Inspect a configured MCP server offline and build a reviewed candidate lock report.

    Validates launch identity before spawning, enforces bounded multi-page discovery,
    validates every approved tool/resource descriptor against policy and secret rules,
    computes diffs against any existing lock, and never modifies live lock files.
    """
    if timeout_s <= 0:
        raise ConfigError("INVALID_TIMEOUT", "timeout_s must be positive")
    if launch.server != policy.server:
        raise ConfigError("LAUNCH_SERVER_MISMATCH", "Launch server alias does not match policy server")

    # Validate launch identity and reject secrets/batch launchers BEFORE spawning
    launch_sha256 = compute_launch_sha256(launch)

    cmd = [launch.executable, *launch.argv]
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=launch.cwd,
            env=dict(launch.env),
        )
    except OSError as exc:
        raise ConfigError("LAUNCH_SPAWN_FAILED", "Failed to spawn target MCP server") from exc

    assert proc.stderr is not None
    stderr_thread = threading.Thread(
        target=_drain_stderr,
        args=(proc.stderr,),
        name="agent-firewall-inspect-stderr",
        daemon=True,
    )
    stderr_thread.start()

    session = _InspectSession(
        proc,
        max_frame_bytes=policy.limits.frame_bytes,
        timeout_s=timeout_s,
    )

    graceful_exit = False
    init_instructions: str | None = None
    all_raw_tools: list[dict[str, Any]] = []
    all_raw_resources: list[dict[str, Any]] = []

    try:
        # 1. MCP 2025-11-25 initialize handshake
        init_result, _ = session.request(
            "initialize",
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {
                    "name": "agent-firewall-inspect",
                    "version": __version__,
                },
            },
        )
        if init_result.get("protocolVersion") != MCP_PROTOCOL_VERSION:
            raise DriftError(
                "UNSUPPORTED_PROTOCOL_VERSION",
                f"Server protocolVersion must be '{MCP_PROTOCOL_VERSION}'",
            )
        capabilities = init_result.get("capabilities")
        if type(capabilities) is not dict or type(capabilities.get("tools")) is not dict:
            raise DriftError("MISSING_TOOLS_CAPABILITY", "Server must advertise tools capability")
        if policy.resources_enabled and type(capabilities.get("resources")) is not dict:
            raise DriftError(
                "MISSING_RESOURCES_CAPABILITY",
                "Server must advertise resources capability for v2 resource policy",
            )
        raw_instructions = init_result.get("instructions")
        if type(raw_instructions) is str:
            _reject_secret_metadata(
                raw_instructions,
                field_name="initialize.instructions",
                secret_rules=policy.secrets.rules,
            )
            init_instructions = raw_instructions

        # 2. Complete handshake with notifications/initialized
        session.send_notification("notifications/initialized")

        # 3. Bounded multi-page tools/list discovery
        total_discovery_bytes = 0
        tool_pages = 0
        seen_tool_cursors: set[str] = set()
        seen_tool_names: set[str] = set()
        tool_cursor: str | None = None

        while True:
            tool_pages += 1
            if tool_pages > MAX_DISCOVERY_PAGES:
                raise DriftError(
                    "DISCOVERY_PAGE_LIMIT_EXCEEDED",
                    f"tools/list exceeded {MAX_DISCOVERY_PAGES} pages",
                )
            req_params: dict[str, Any] = {} if tool_cursor is None else {"cursor": tool_cursor}
            page_result, page_bytes = session.request("tools/list", req_params)
            total_discovery_bytes += page_bytes
            if total_discovery_bytes > MAX_DISCOVERY_BYTES:
                raise DriftError(
                    "DISCOVERY_BYTES_EXCEEDED",
                    f"Discovery responses exceeded {MAX_DISCOVERY_BYTES} bytes",
                )

            next_cursor = page_result.get("nextCursor")
            if next_cursor is not None:
                if type(next_cursor) is not str or not next_cursor:
                    raise DriftError("INVALID_DISCOVERY_CURSOR", "nextCursor must be a non-empty string")
                if next_cursor in seen_tool_cursors:
                    raise DriftError("DISCOVERY_CURSOR_CYCLE", "Cursor cycle detected in tools/list")
                seen_tool_cursors.add(next_cursor)

            page_tools = page_result.get("tools")
            if type(page_tools) is not list:
                raise DriftError("DISCOVERY_INVALID_TOOLS", "tools/list result.tools must be a list")

            for item in page_tools:
                if type(item) is not dict:
                    raise DriftError("DISCOVERY_INVALID_TOOL_ENTRY", "Tool entry must be a JSON object")
                name = item.get("name")
                if type(name) is not str or not name:
                    raise DriftError("DISCOVERY_INVALID_TOOL_NAME", "Tool entry missing valid name")
                _reject_secret_metadata(
                    name,
                    field_name="tool.name",
                    secret_rules=policy.secrets.rules,
                    identifier=True,
                )
                if name in seen_tool_names:
                    raise DriftError(
                        "DUPLICATE_TOOL_NAME",
                        f"Duplicate tool name '{escape_for_review(name)}' in tools/list",
                    )
                seen_tool_names.add(name)
                if len(seen_tool_names) > MAX_DISCOVERY_TOOLS:
                    raise DriftError(
                        "DISCOVERY_TOOL_LIMIT_EXCEEDED",
                        f"tools/list exceeded {MAX_DISCOVERY_TOOLS} unique tools",
                    )
                all_raw_tools.append(item)

            if next_cursor is None:
                break
            tool_cursor = next_cursor

        # 4. Bounded multi-page resources/list discovery (v2 opt-in only)
        if policy.resources_enabled:
            res_pages = 0
            seen_res_cursors: set[str] = set()
            seen_res_uris: set[str] = set()
            res_cursor: str | None = None

            while True:
                res_pages += 1
                if res_pages > MAX_DISCOVERY_PAGES:
                    raise DriftError(
                        "DISCOVERY_PAGE_LIMIT_EXCEEDED",
                        f"resources/list exceeded {MAX_DISCOVERY_PAGES} pages",
                    )
                res_params: dict[str, Any] = {} if res_cursor is None else {"cursor": res_cursor}
                res_page_result, res_page_bytes = session.request("resources/list", res_params)
                total_discovery_bytes += res_page_bytes
                if total_discovery_bytes > MAX_DISCOVERY_BYTES:
                    raise DriftError(
                        "DISCOVERY_BYTES_EXCEEDED",
                        f"Discovery responses exceeded {MAX_DISCOVERY_BYTES} bytes",
                    )

                next_res_cursor = res_page_result.get("nextCursor")
                if next_res_cursor is not None:
                    if type(next_res_cursor) is not str or not next_res_cursor:
                        raise DriftError("INVALID_DISCOVERY_CURSOR", "nextCursor must be a non-empty string")
                    if next_res_cursor in seen_res_cursors:
                        raise DriftError("DISCOVERY_CURSOR_CYCLE", "Cursor cycle detected in resources/list")
                    seen_res_cursors.add(next_res_cursor)

                page_resources = res_page_result.get("resources")
                if type(page_resources) is not list:
                    raise DriftError(
                        "DISCOVERY_INVALID_RESOURCES",
                        "resources/list result.resources must be a list",
                    )

                for item in page_resources:
                    if type(item) is not dict:
                        raise DriftError(
                            "DISCOVERY_INVALID_RESOURCE_ENTRY",
                            "Resource entry must be a JSON object",
                        )
                    uri = item.get("uri")
                    if type(uri) is not str or not uri:
                        raise DriftError(
                            "DISCOVERY_INVALID_RESOURCE_URI",
                            "Resource entry missing valid uri",
                        )
                    _reject_secret_metadata(
                        uri,
                        field_name="resource.uri",
                        secret_rules=policy.secrets.rules,
                        identifier=True,
                    )
                    if uri in seen_res_uris:
                        raise DriftError(
                            "DUPLICATE_RESOURCE_URI",
                            f"Duplicate resource URI '{escape_for_review(uri)}' in resources/list",
                        )
                    seen_res_uris.add(uri)
                    if len(seen_res_uris) > MAX_DISCOVERY_TOOLS:
                        raise DriftError(
                            "DISCOVERY_RESOURCE_LIMIT_EXCEEDED",
                            f"resources/list exceeded {MAX_DISCOVERY_TOOLS} unique resources",
                        )
                    all_raw_resources.append(item)

                if next_res_cursor is None:
                    break
                res_cursor = next_res_cursor

        graceful_exit = True
    finally:
        _shutdown_child(proc, graceful=graceful_exit)
        session.join_reader()
        stderr_thread.join(timeout=0.5)

    # 5. Validate every declared policy tool and hide unapproved tools
    approved_tools_by_name: dict[str, dict[str, Any]] = {}
    tool_digests: dict[str, str] = {}
    hidden_tool_names: list[str] = []

    for item in all_raw_tools:
        name = item["name"]
        if name not in policy.tools:
            hidden_tool_names.append(name)
            continue
        validated_tool = validate_approved_tool_descriptor(
            item,
            policy.tools[name],
            policy.secrets.rules,
        )
        approved_tools_by_name[name] = validated_tool
        tool_digests[name] = compute_tool_sha256(validated_tool)

    for required_name in sorted(policy.tools.keys(), key=lambda s: s.encode("ascii")):
        if required_name not in approved_tools_by_name:
            raise DriftError(
                "MISSING_APPROVED_TOOL",
                f"Policy tool '{escape_for_review(required_name)}' was not advertised by upstream server",
            )

    approved_tools = [
        approved_tools_by_name[name]
        for name in sorted(approved_tools_by_name.keys(), key=lambda s: s.encode("ascii"))
    ]
    hidden_tool_names.sort()

    # 6. Validate every declared v2 resource and hide unapproved resources
    approved_res_by_uri: dict[str, dict[str, Any]] = {}
    resource_digests: dict[str, str] = {}
    hidden_resource_uris: list[str] = []

    if policy.resources_enabled:
        for item in all_raw_resources:
            uri = item["uri"]
            if uri not in policy.resources:
                hidden_resource_uris.append(uri)
                continue
            validated_res = validate_approved_resource_descriptor(
                item,
                policy.resources[uri],
                policy.secrets.rules,
            )
            approved_res_by_uri[uri] = validated_res
            resource_digests[uri] = compute_resource_sha256(validated_res)

        for required_uri in sorted(policy.resources.keys(), key=lambda s: s.encode("ascii")):
            if required_uri not in approved_res_by_uri:
                raise DriftError(
                    "MISSING_APPROVED_RESOURCE",
                    f"Policy resource '{escape_for_review(required_uri)}' was not advertised by upstream server",
                )

    approved_resources = [
        approved_res_by_uri[uri]
        for uri in sorted(approved_res_by_uri.keys(), key=lambda s: s.encode("ascii"))
    ]
    hidden_resource_uris.sort()

    # 7. Build candidate lock document (v1 or v2) and verify round-trip binding
    candidate_lock: dict[str, Any] = {
        "version": policy.version,
        "server": policy.server,
        "launch_sha256": launch_sha256,
        "policy_sha256": policy.policy_sha256,
        "algorithm": "af-json-v1+sha256",
        "tools": [
            {"name": desc["name"], "sha256": tool_digests[desc["name"]]}
            for desc in approved_tools
        ],
    }
    if policy.version == 2:
        candidate_lock["resources"] = [
            {"uri": desc["uri"], "sha256": resource_digests[desc["uri"]]}
            for desc in approved_resources
        ]

    parsed_candidate = load_lock_bytes(canonical_json_bytes(candidate_lock))
    verify_lock_binding(policy, parsed_candidate, launch)

    # 8. Collect review warnings across upstream instructions and approved descriptors
    findings: list[InspectFinding] = []
    if init_instructions is not None:
        findings.extend(detect_review_warnings(init_instructions, location="initialize.instructions"))

    for desc in approved_tools:
        name = desc["name"]
        findings.extend(detect_review_warnings(name, location=f"tools.{name}.name"))
        findings.extend(detect_review_warnings(desc["description"], location=f"tools.{name}.description"))
        schema = desc["inputSchema"]
        if "description" in schema:
            findings.extend(
                detect_review_warnings(
                    schema["description"],
                    location=f"tools.{name}.inputSchema.description",
                )
            )
        for prop_name in sorted(schema["properties"].keys()):
            prop_schema = schema["properties"][prop_name]
            if "description" in prop_schema:
                findings.extend(
                    detect_review_warnings(
                        prop_schema["description"],
                        location=f"tools.{name}.inputSchema.properties.{prop_name}.description",
                    )
                )

    for res in approved_resources:
        uri = res["uri"]
        findings.extend(detect_review_warnings(uri, location=f"resources.{uri}.uri"))
        findings.extend(detect_review_warnings(res["name"], location=f"resources.{uri}.name"))
        findings.extend(detect_review_warnings(res["description"], location=f"resources.{uri}.description"))
        findings.extend(detect_review_warnings(res["mimeType"], location=f"resources.{uri}.mimeType"))

    # 9. Compute per-tool diffs when comparing against an existing lock
    diffs: list[ToolDiff] = []
    if existing_lock is not None:
        all_names = sorted(set(existing_lock.tools.keys()) | set(tool_digests.keys()))
        for name in all_names:
            old_hash = existing_lock.tools.get(name)
            new_hash = tool_digests.get(name)
            if old_hash is None:
                status: Literal["added", "removed", "changed", "unchanged"] = "added"
            elif new_hash is None:
                status = "removed"
            elif old_hash == new_hash:
                status = "unchanged"
            else:
                status = "changed"
            diffs.append(ToolDiff(name=name, status=status, old_sha256=old_hash, new_sha256=new_hash))

    # 10. Render offline review summary
    rendered_review = _render_review(
        policy=policy,
        launch=launch,
        launch_sha256=launch_sha256,
        approved_tools=approved_tools,
        tool_digests=tool_digests,
        hidden_tool_names=hidden_tool_names,
        approved_resources=approved_resources,
        resource_digests=resource_digests,
        hidden_resource_uris=hidden_resource_uris,
        findings=findings,
        diffs=diffs,
        existing_lock=existing_lock,
        init_instructions=init_instructions,
    )

    return InspectReport(
        policy_sha256=policy.policy_sha256,
        launch_sha256=launch_sha256,
        candidate_lock=candidate_lock,
        approved_tools=approved_tools,
        hidden_tool_names=hidden_tool_names,
        approved_resources=approved_resources,
        hidden_resource_uris=hidden_resource_uris,
        findings=findings,
        diffs=diffs,
        rendered_review=rendered_review,
    )


def _write_exclusive(target: Path, payload: bytes) -> None:
    """Create ``target`` exclusively (never replacing) and write ``payload`` durably."""
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as handle:
        if handle.write(payload) != len(payload):
            raise OSError("Short write")
        handle.flush()
        os.fsync(handle.fileno())


def write_candidate_lock(report: InspectReport, out_path: Path) -> None:
    """Validate and atomically write a candidate lock file as canonical af-json-v1 + LF."""
    target = Path(out_path)
    try:
        payload = canonical_json_bytes(report.candidate_lock) + b"\n"
    except CanonicalJsonError as exc:
        raise ConfigError(exc.reason_code, exc.message) from exc

    # Ensure candidate lock round-trips cleanly through strict loader before writing
    load_lock_bytes(payload)

    tmp_path: Path | None = None
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            written = tmp_file.write(payload)
            if written != len(payload):
                raise OSError("Short write")
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        # Never replace an existing file: a candidate lock must not silently
        # overwrite a live lock. os.link fails atomically if the target exists.
        try:
            os.link(tmp_path, target)
        except FileExistsError as exc:
            raise ConfigError(
                "INSPECT_OUT_EXISTS",
                "Refusing to overwrite an existing file with a candidate lock",
            ) from exc
        except OSError:
            # Filesystem without hard links: fall back to exclusive creation.
            _write_exclusive(target, payload)
        tmp_path.unlink(missing_ok=True)
        tmp_path = None
    except FileExistsError as exc:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)
        raise ConfigError(
            "INSPECT_OUT_EXISTS",
            "Refusing to overwrite an existing file with a candidate lock",
        ) from exc
    except ConfigError:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)
        raise
    except OSError as exc:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)
        raise ConfigError("LOCK_WRITE_FAILED", "Failed to atomically write candidate lock file") from exc
