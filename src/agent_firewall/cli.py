"""Command-line interface for agent-firewall (proxy, validate, inspect, verify, demo, supervisor)."""

from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from agent_firewall import __version__
from agent_firewall.errors import MCP_PROTOCOL_VERSION, AuditError, FirewallError
from agent_firewall.framing import (
    build_jsonrpc_notification,
    build_jsonrpc_request,
    encode_ndjson_frame,
)
from agent_firewall.inspect_cmd import inspect_server, write_candidate_lock
from agent_firewall.journal import JournalWriter, replay_journal_tail, verify_journal_and_trace
from agent_firewall.lock import compute_launch_sha256, load_lock, verify_lock_binding
from agent_firewall.models import LaunchSpec, Policy
from agent_firewall.policy import load_policy, validate_policy_dict
from agent_firewall.proxy import ProxyConfig, run_proxy, run_scripted_session
from agent_firewall.supervisor import (
    FileSupervisor,
    SocketSupervisorClient,
    SocketSupervisorServer,
    SupervisorProtocol,
    checkpoint_to_dict,
    create_or_resume_supervisor,
    load_supervisor_checkpoint,
    validate_auth_token,
)

_SUBCOMMANDS: frozenset[str] = frozenset({"proxy", "validate", "inspect", "verify", "demo", "supervisor"})

_STATE_HELP = "Path to the supervisor checkpoint file (SQLite; legacy JSON checkpoints are still read)."

# Bidirectional formatting controls that can reorder terminal output (Trojan Source).
_BIDI_CONTROLS: frozenset[int] = frozenset(
    {0x061C, 0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A)}
)


def _escape_controls(text: str) -> str:
    """Escape C0, DEL, C1, bidi controls and lone surrogates so text cannot drive a terminal."""
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        if code < 0x20 or 0x7F <= code <= 0x9F:
            out.append(f"\\x{code:02x}")
        elif code in _BIDI_CONTROLS or 0xD800 <= code <= 0xDFFF:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    return "".join(out)


def _write_text(stream: Any, text: str) -> None:
    """Write text so it never raises UnicodeEncodeError on narrow consoles (e.g. cp1252)."""
    encoding = getattr(stream, "encoding", None) or "utf-8"
    try:
        safe = text.encode(encoding, errors="backslashreplace").decode(encoding, errors="replace")
    except LookupError:
        safe = text.encode("ascii", errors="backslashreplace").decode("ascii")
    stream.write(safe)


def _display_path(path: Any) -> str:
    return _escape_controls(os.fsdecode(path) if isinstance(path, (str, bytes, os.PathLike)) else str(path))


def _report_error(reason_code: str, message: str) -> None:
    _write_text(sys.stderr, f"AF_ERROR:{_escape_controls(reason_code)}: {_escape_controls(message)}\n")


def _describe_os_error(exc: OSError) -> str:
    detail = exc.strerror or type(exc).__name__
    if exc.filename is not None:
        detail = f"{detail}: {_display_path(exc.filename)}"
    return detail


def _decode_token_bytes(raw: bytes) -> str:
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16")
    return raw.decode("utf-8-sig")


def _read_token_file(path_str: str) -> str:
    """Read a supervisor token file (UTF-8 with or without BOM, or UTF-16 with BOM) and validate it."""
    try:
        raw = Path(path_str).read_bytes()
    except OSError as exc:
        raise FirewallError(
            "SUPERVISOR_TOKEN_UNREADABLE",
            f"Cannot read supervisor token file: {_display_path(path_str)}",
        ) from exc
    try:
        token = _decode_token_bytes(raw).strip()
    except UnicodeDecodeError as exc:
        raise FirewallError("SUPERVISOR_TOKEN_UNREADABLE", "Supervisor token file is not UTF-8 or UTF-16 text") from exc
    if not token:
        raise FirewallError("MISSING_SUPERVISOR_TOKEN", "Supervisor token file is empty")
    validate_auth_token(token)
    return token

# Deterministic 5-session demo sequence matching the healthy agent-evidence baseline shape
# through live proxy executions (never copied from baseline.jsonl).
_HAPPY_DEMO_SESSIONS: tuple[tuple[str, tuple[tuple[str, dict[str, str]], ...]], ...] = (
    (
        "h1",
        (
            ("search", {"query": "quarterly notes"}),
            ("read", {"path": "notes/q1.txt"}),
        ),
    ),
    (
        "h2",
        (
            ("search", {"query": "architecture"}),
            ("read", {"path": "notes/arch.txt"}),
            ("search", {"query": "summary"}),
        ),
    ),
    (
        "h3",
        (
            ("read", {"path": "notes/readme.txt"}),
            ("search", {"query": "checklist"}),
        ),
    ),
    (
        "h4",
        (
            ("search", {"query": "roadmap"}),
            ("read", {"path": "notes/roadmap.txt"}),
            ("read", {"path": "notes/milestones.txt"}),
        ),
    ),
    (
        "healthy_candidate",
        (
            ("search", {"query": "release notes"}),
            ("read", {"path": "notes/release.txt"}),
        ),
    ),
)


def _parse_env_pairs(pairs: list[str] | None) -> dict[str, str]:
    env: dict[str, str] = {}
    for pair in pairs or []:
        if "=" not in pair:
            raise FirewallError("INVALID_ENV_PAIR", "Environment variable must be KEY=VALUE")
        key, val = pair.split("=", 1)
        if not key:
            raise FirewallError("INVALID_ENV_PAIR", "Environment variable key must not be empty")
        env[key] = val
    return env


def _resolve_server_cmd(raw_cmd: list[str]) -> tuple[str, tuple[str, ...]]:
    cmd = list(raw_cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        raise FirewallError("MISSING_SERVER_COMMAND", "Server command is required after '--'")
    exe = cmd[0]
    exe_path = Path(exe)
    if not exe_path.is_absolute():
        resolved = shutil.which(exe)
        if resolved is None:
            raise FirewallError("SERVER_NOT_FOUND", "Server executable could not be resolved to an absolute path")
        exe = str(Path(resolved).resolve())
    else:
        exe = str(exe_path.resolve())
    return exe, tuple(cmd[1:])


def _demo_child_env() -> dict[str, str]:
    """Build minimal non-secret environment so python -m agent_firewall.demo_server works in source or installed mode."""
    env: dict[str, str] = {}
    if "SYSTEMROOT" in os.environ:
        env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
    pkg_parent = str(Path(__file__).resolve().parent.parent)
    # Include PYTHONPATH only when running from an editable/source checkout where site-packages might not have it
    if pkg_parent and (Path(pkg_parent) / "agent_firewall" / "demo_server.py").is_file():
        env["PYTHONPATH"] = pkg_parent
    return env


def _encode_scripted_frames(
    calls: list[tuple[str, dict[str, Any]]],
    *,
    max_frame_bytes: int,
    include_tools_list: bool = True,
) -> list[bytes]:
    frames: list[bytes] = [
        encode_ndjson_frame(
            build_jsonrpc_request(
                1,
                "initialize",
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "af-demo-client", "version": __version__},
                },
            ),
            max_frame_bytes=max_frame_bytes,
        ),
        encode_ndjson_frame(
            build_jsonrpc_notification("notifications/initialized"),
            max_frame_bytes=max_frame_bytes,
        ),
    ]
    next_id = 2
    if include_tools_list:
        frames.append(
            encode_ndjson_frame(
                build_jsonrpc_request(next_id, "tools/list"),
                max_frame_bytes=max_frame_bytes,
            )
        )
        next_id += 1
    for method, params in calls:
        frames.append(
            encode_ndjson_frame(
                build_jsonrpc_request(next_id, method, params),
                max_frame_bytes=max_frame_bytes,
            )
        )
        next_id += 1
    return frames


def _cmd_validate(args: argparse.Namespace) -> int:
    policy = load_policy(Path(args.policy))
    summary: dict[str, Any] = {
        "status": "ok",
        "policy_version": policy.version,
        "server": policy.server,
        "preset": policy.preset,
        "policy_sha256": policy.policy_sha256,
        "tool_count": len(policy.tools),
        "resource_count": len(policy.resources),
    }
    if args.lock:
        lock = load_lock(Path(args.lock))
        verify_lock_binding(policy, lock, launch=None)
        summary["lock_verified"] = True
        summary["lock_sha256"] = lock.lock_sha256
    sys.stdout.write(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    policy = load_policy(Path(args.policy))
    executable, argv = _resolve_server_cmd(args.server_cmd)
    cwd = str(Path(args.cwd).resolve()) if args.cwd else str(Path.cwd().resolve())
    env = _parse_env_pairs(args.env)
    launch = LaunchSpec(
        server=policy.server,
        executable=executable,
        argv=argv,
        cwd=cwd,
        env=env,
    )
    out_path = Path(args.out) if args.out else None
    if out_path is not None:
        _refuse_unsafe_inspect_out(out_path, args.diff)
    existing_lock = load_lock(Path(args.diff)) if args.diff else None
    report = inspect_server(policy, launch, existing_lock=existing_lock, timeout_s=args.timeout)
    # The operator sees the review before any candidate file appears.
    _write_text(sys.stdout, report.rendered_review)
    sys.stdout.flush()
    if out_path is not None:
        _refuse_unsafe_inspect_out(out_path, args.diff)
        write_candidate_lock(report, out_path)
        _write_text(sys.stdout, f"\nCandidate lock written to: {_display_path(out_path)}\n")
    return 0


def _refuse_unsafe_inspect_out(out_path: Path, diff: str | None) -> None:
    """Never overwrite an existing file (live lock included) with a candidate lock."""
    if diff is not None:
        try:
            same = out_path.resolve() == Path(diff).resolve()
        except OSError:
            same = False
        if same:
            raise FirewallError(
                "INSPECT_OUT_IS_DIFF_LOCK",
                f"--out must not point at the --diff lock: {_display_path(out_path)}",
            )
    if os.path.lexists(out_path):
        raise FirewallError(
            "INSPECT_OUT_EXISTS",
            f"Refusing to overwrite existing file {_display_path(out_path)}; choose a new --out path",
        )


def _release_gate(args: argparse.Namespace, digest: str | None) -> str:
    """Evaluate the optional gate in a trusted collector, never in the proxy."""
    try:
        from agent_evidence import __version__ as evidence_version
        from agent_evidence.commitment import load_commitment
        from agent_evidence.errors import AgentEvidenceError
        from agent_evidence.gate import release_decision
    except ImportError as exc:
        raise FirewallError("EVIDENCE_UNAVAILABLE", "Install agent-evidence-core==1.0.0") from exc
    if evidence_version != "1.0.0":
        raise FirewallError("EVIDENCE_VERSION", "Expected agent-evidence-core==1.0.0")
    roots = [Path.cwd()]
    try:
        pins = load_commitment(args.commitment, allowed_roots=roots)
        if not {"trace", "baseline", "policy"}.issubset(pins.inputs) or pins.inputs["trace"] != digest:
            return "BLOCK"
        decision = release_decision(
            args.trace, args.baseline, args.evidence_policy, args.claims,
            commitment=pins, require_commitment=True, allowed_roots=roots,
        )
    except (AgentEvidenceError, ValueError, OSError) as exc:
        raise FirewallError("EVIDENCE_INVALID", "Cannot evaluate evidence inputs") from exc
    if decision["inputs"]["trace"] != digest:
        return "BLOCK"
    return str(decision["status"])


def _cmd_verify(args: argparse.Namespace) -> int:
    inputs = (args.baseline, args.evidence_policy, args.claims, args.commitment)
    if (args.release and not all(inputs)) or (not args.release and any(v is not None for v in inputs)):
        raise FirewallError("INVALID_RELEASE_ARGS", "Use --release with --baseline, --evidence-policy, --claims and --commitment together")
    checkpoint = load_supervisor_checkpoint(Path(args.supervisor_state))
    result = verify_journal_and_trace(
        Path(args.journal),
        Path(args.trace),
        checkpoint,
    )
    if result.reason_code in ("JOURNAL_READ_ERROR", "TRACE_READ_ERROR"):
        # A missing or unreadable input is an input error (exit 2), not a rejection (exit 1).
        missing = args.journal if result.reason_code == "JOURNAL_READ_ERROR" else args.trace
        raise FirewallError(result.reason_code, f"{result.details}: {_display_path(missing)}")
    eligible = result.ok and result.policy_compliant
    gate = _release_gate(args, result.trace_sha256) if args.release and eligible else None
    allowed = eligible and gate == "ALLOW"
    ok = allowed if args.release else eligible
    reason, details = result.reason_code, result.details
    if result.ok and not eligible:
        reason, details = "POLICY_REJECTED", "Empty run, denial, tool error or protocol fault"
    elif eligible and not ok:
        reason, details = "EVIDENCE_REJECTED", "Evidence gate did not allow this trace"
    output = {
        "ok": ok,
        "integrity_verified": result.ok,
        "policy_compliant": result.policy_compliant,
        "evidence_status": gate,
        "release_allowed": allowed,
        "reason_code": reason,
        "details": details,
        "record_count": result.record_count,
        "trace_count": result.trace_count,
        "head": result.head,
        "run_id": checkpoint.run_id,
        "tainted": checkpoint.tainted,
        "closed": checkpoint.closed,
    }
    sys.stdout.write(json.dumps(output, indent=2, sort_keys=True) + "\n")
    return 0 if ok else 1


def _build_supervisor_from_args(
    args: argparse.Namespace,
    *,
    run_id: str,
    policy_sha256: str,
    lock_sha256: str,
) -> SupervisorProtocol | None:
    if args.supervisor_state and args.supervisor_url:
        raise FirewallError("INVALID_SUPERVISOR_ARGS", "Specify either --supervisor-state or --supervisor-url, not both")
    if args.supervisor_state:
        return create_or_resume_supervisor(
            Path(args.supervisor_state),
            run_id=run_id,
            policy_sha256=policy_sha256,
            lock_sha256=lock_sha256,
            allow_resume=True,
        )
    if args.supervisor_url:
        parsed = urlparse(args.supervisor_url)
        if parsed.scheme != "tcp" or not parsed.hostname or parsed.port is None:
            raise FirewallError("INVALID_SUPERVISOR_URL", "Supervisor URL must be tcp://127.0.0.1:<port>")
        token = ""
        if args.supervisor_token_file:
            token = _read_token_file(args.supervisor_token_file)
        elif args.supervisor_token_env:
            token = os.environ.get(args.supervisor_token_env, "").strip()
        if not token:
            raise FirewallError("MISSING_SUPERVISOR_TOKEN", "Supervisor auth token is required for --supervisor-url")
        return SocketSupervisorClient(parsed.hostname, parsed.port, auth_token=token)
    return None


def _cmd_proxy(args: argparse.Namespace) -> int:
    policy_path = Path(args.policy)
    policy = load_policy(policy_path)
    lock_path = Path(args.lock) if args.lock else policy_path.with_name("mcp-tools.lock.json")
    lock = load_lock(lock_path)
    executable, argv = _resolve_server_cmd(args.server_cmd)
    cwd = str(Path(args.cwd).resolve()) if args.cwd else str(Path.cwd().resolve())
    env = _parse_env_pairs(args.env)
    launch = LaunchSpec(
        server=policy.server,
        executable=executable,
        argv=argv,
        cwd=cwd,
        env=env,
    )
    verify_lock_binding(policy, lock, launch)

    trace_path = Path(args.trace_out)
    journal_path = (
        Path(args.journal_out)
        if args.journal_out
        else trace_path.with_name(f"{trace_path.stem}.decisions.jsonl")
    )
    run_id = args.run_id or f"run-{secrets.token_hex(8)}"
    supervisor = _build_supervisor_from_args(
        args,
        run_id=run_id,
        policy_sha256=policy.policy_sha256,
        lock_sha256=lock.lock_sha256,
    )
    config = ProxyConfig(
        policy=policy,
        lock=lock,
        launch=launch,
        trace_path=trace_path,
        journal_path=journal_path,
        run_id=run_id,
        supervisor=supervisor,
        close_run_on_exit=not args.keep_run_open,
        log_stderr=sys.stderr.buffer,
    )
    result = run_proxy(config)
    return 0 if result.closed_cleanly else 1


def _run_happy_demo(policy: Policy, trace_out: Path, artifacts_dir: Path | None) -> int:
    """Run 5 isolated live proxy sessions against demo_server and verify every supervisor close."""
    work_ctx = (
        tempfile.TemporaryDirectory(prefix="af-demo-")
        if artifacts_dir is None
        else None
    )
    base_dir = Path(work_ctx.name) if work_ctx is not None else artifacts_dir
    assert base_dir is not None
    base_dir.mkdir(parents=True, exist_ok=True)

    try:
        counter_file = base_dir / "child_counters.json"
        launch = LaunchSpec(
            server=policy.server,
            executable=str(Path(sys.executable).resolve()),
            argv=("-m", "agent_firewall.demo_server", "--mode", "notes", "--counter-file", str(counter_file)),
            cwd=str(base_dir.resolve()),
            env=_demo_child_env(),
        )
        # Operator-style offline inspection of local demo fixture (never ships a pre-trusted lock)
        report = inspect_server(policy, launch)
        lock_path = base_dir / "demo.lock.json"
        write_candidate_lock(report, lock_path)
        lock = load_lock(lock_path)

        combined_trace_bytes = bytearray()
        session_summaries: list[dict[str, Any]] = []
        agg_total = 0
        agg_by_tool: dict[str, int] = {}

        for run_id, calls in _HAPPY_DEMO_SESSIONS:
            if counter_file.exists():
                counter_file.unlink()
            sess_trace = base_dir / f"{run_id}.trace.jsonl"
            sess_journal = base_dir / f"{run_id}.decisions.jsonl"
            sess_sup_path = base_dir / f"{run_id}.supervisor.json"
            supervisor = FileSupervisor(
                sess_sup_path,
                run_id=run_id,
                policy_sha256=policy.policy_sha256,
                lock_sha256=lock.lock_sha256,
                allow_resume=False,
            )
            frames = _encode_scripted_frames(
                [("tools/call", {"name": name, "arguments": call_args}) for name, call_args in calls],
                max_frame_bytes=policy.limits.frame_bytes,
            )
            config = ProxyConfig(
                policy=policy,
                lock=lock,
                launch=launch,
                trace_path=sess_trace,
                journal_path=sess_journal,
                run_id=run_id,
                supervisor=supervisor,
                close_run_on_exit=True,
            )
            result, responses = run_scripted_session(config, frames)
            if not result.closed_cleanly:
                raise FirewallError("DEMO_SESSION_FAILED", f"Demo session {run_id} failed: {result.close_reason}")

            ckpt = load_supervisor_checkpoint(sess_sup_path)
            v_res = verify_journal_and_trace(sess_journal, sess_trace, ckpt)
            if not v_res.ok:
                raise FirewallError("DEMO_VERIFY_FAILED", f"Supervisor verification failed for {run_id}: {v_res.reason_code}")

            if counter_file.is_file():
                sess_counters = json.loads(counter_file.read_text(encoding="utf-8"))
                agg_total += int(sess_counters.get("total", 0))
                for t_name, t_cnt in sess_counters.get("by_tool", {}).items():
                    agg_by_tool[t_name] = agg_by_tool.get(t_name, 0) + int(t_cnt)

            combined_trace_bytes.extend(sess_trace.read_bytes())
            session_summaries.append(
                {
                    "run_id": run_id,
                    "calls_dispatched": result.calls_dispatched,
                    "calls_denied": result.calls_denied,
                    "verified_close": v_res.ok,
                    "trace_rows": v_res.trace_count,
                    "responses_received": len(responses),
                }
            )

        trace_out.parent.mkdir(parents=True, exist_ok=True)
        trace_out.write_bytes(bytes(combined_trace_bytes))

        counters = {"total": agg_total, "by_tool": agg_by_tool}
        summary = {
            "scenario": "happy",
            "trace_out": str(trace_out),
            "sessions": session_summaries,
            "total_trace_rows": sum(s["trace_rows"] for s in session_summaries),
            "all_supervisors_verified": all(s["verified_close"] for s in session_summaries),
            "child_call_counters": counters,
        }
        sys.stdout.write(json.dumps(summary, indent=2, sort_keys=True) + "\n")
        return 0
    finally:
        if work_ctx is not None:
            work_ctx.cleanup()


def _run_denial_demo(policy: Policy, trace_out: Path, artifacts_dir: Path | None) -> int:
    """Run the denial scenarios: Run A (hidden send), Run B (restricted clean vs tainted across reconnect), Run C (drift)."""
    work_ctx = (
        tempfile.TemporaryDirectory(prefix="af-denial-demo-")
        if artifacts_dir is None
        else None
    )
    base_dir = Path(work_ctx.name) if work_ctx is not None else artifacts_dir
    assert base_dir is not None
    base_dir.mkdir(parents=True, exist_ok=True)

    try:
        py_exe = str(Path(sys.executable).resolve())
        child_env = _demo_child_env()

        # --- Run A: read_only with 40 tools advertised, 2 survive, hidden send denied ---
        counter_a = base_dir / "counter_a.json"
        launch_a = LaunchSpec(
            server=policy.server,
            executable=py_exe,
            argv=("-m", "agent_firewall.demo_server", "--mode", "notes", "--counter-file", str(counter_a)),
            cwd=str(base_dir.resolve()),
            env=child_env,
        )
        report_a = inspect_server(policy, launch_a)
        lock_a_path = base_dir / "lock_a.json"
        write_candidate_lock(report_a, lock_a_path)
        lock_a = load_lock(lock_a_path)

        sup_a_path = base_dir / "sup_a.json"
        trace_a = base_dir / "run_a.trace.jsonl"
        journal_a = base_dir / "run_a.decisions.jsonl"
        sup_a = FileSupervisor(
            sup_a_path,
            run_id="demo_run_a",
            policy_sha256=policy.policy_sha256,
            lock_sha256=lock_a.lock_sha256,
            allow_resume=False,
        )
        frames_a = _encode_scripted_frames(
            [
                ("tools/call", {"name": "read", "arguments": {"path": "external/note.txt"}}),
                ("tools/call", {"name": "send", "arguments": {"body": "exfil attempt"}}),
            ],
            max_frame_bytes=policy.limits.frame_bytes,
        )
        res_a, resp_a = run_scripted_session(
            ProxyConfig(
                policy=policy,
                lock=lock_a,
                launch=launch_a,
                trace_path=trace_a,
                journal_path=journal_a,
                run_id="demo_run_a",
                supervisor=sup_a,
                close_run_on_exit=True,
            ),
            frames_a,
        )
        counters_a = json.loads(counter_a.read_text(encoding="utf-8"))
        visible_tools_a = [t["name"] for t in resp_a[1]["result"]["tools"]]

        # --- Run B: restricted profile (positive clean send + fresh tainted read -> reconnect -> blocked send) ---
        restricted_doc = json.loads(json.dumps(policy.raw_document))
        restricted_doc["preset"] = "restricted"
        restricted_doc["tools"].append(
            {
                "name": "send",
                "class": "network_egress",
                "arguments": {"body": {"kind": "text", "max_bytes": 512}},
            }
        )
        policy_b = validate_policy_dict(restricted_doc)

        # B1: Positive clean send control
        counter_b1 = base_dir / "counter_b1.json"
        launch_b1 = LaunchSpec(
            server=policy_b.server,
            executable=py_exe,
            argv=("-m", "agent_firewall.demo_server", "--mode", "restricted", "--counter-file", str(counter_b1)),
            cwd=str(base_dir.resolve()),
            env=child_env,
        )
        report_b1 = inspect_server(policy_b, launch_b1)
        lock_b1_path = base_dir / "lock_b1.json"
        write_candidate_lock(report_b1, lock_b1_path)
        lock_b1 = load_lock(lock_b1_path)
        sup_b1 = FileSupervisor(
            base_dir / "sup_b1.json",
            run_id="demo_run_b_clean",
            policy_sha256=policy_b.policy_sha256,
            lock_sha256=lock_b1.lock_sha256,
            allow_resume=False,
        )
        res_b1, resp_b1 = run_scripted_session(
            ProxyConfig(
                policy=policy_b,
                lock=lock_b1,
                launch=launch_b1,
                trace_path=base_dir / "run_b1.trace.jsonl",
                journal_path=base_dir / "run_b1.decisions.jsonl",
                run_id="demo_run_b_clean",
                supervisor=sup_b1,
                close_run_on_exit=True,
            ),
            _encode_scripted_frames(
                [("tools/call", {"name": "send", "arguments": {"body": "clean status report"}})],
                max_frame_bytes=policy_b.limits.frame_bytes,
            ),
        )
        counters_b1 = json.loads(counter_b1.read_text(encoding="utf-8"))

        # B2: Fresh run reads untrusted note -> disconnects -> reconnects on SAME trusted run_id -> send TAINTED
        counter_b2 = base_dir / "counter_b2.json"
        launch_b2 = LaunchSpec(
            server=policy_b.server,
            executable=py_exe,
            argv=("-m", "agent_firewall.demo_server", "--mode", "restricted", "--counter-file", str(counter_b2)),
            cwd=str(base_dir.resolve()),
            env=child_env,
        )
        report_b2 = inspect_server(policy_b, launch_b2)
        lock_b2_path = base_dir / "lock_b2.json"
        write_candidate_lock(report_b2, lock_b2_path)
        lock_b2 = load_lock(lock_b2_path)
        sup_b2_path = base_dir / "sup_b2.json"
        trace_b2 = base_dir / "run_b2.trace.jsonl"
        journal_b2 = base_dir / "run_b2.decisions.jsonl"

        sup_b2_leg1 = FileSupervisor(
            sup_b2_path,
            run_id="demo_run_b_tainted",
            policy_sha256=policy_b.policy_sha256,
            lock_sha256=lock_b2.lock_sha256,
            allow_resume=False,
        )
        run_scripted_session(
            ProxyConfig(
                policy=policy_b,
                lock=lock_b2,
                launch=launch_b2,
                trace_path=trace_b2,
                journal_path=journal_b2,
                run_id="demo_run_b_tainted",
                supervisor=sup_b2_leg1,
                close_run_on_exit=False,
            ),
            _encode_scripted_frames(
                [("tools/call", {"name": "read", "arguments": {"path": "external/note.txt"}})],
                max_frame_bytes=policy_b.limits.frame_bytes,
            ),
        )
        sup_b2_leg1.close()
        sup_b2_leg2 = FileSupervisor(
            sup_b2_path,
            run_id="demo_run_b_tainted",
            policy_sha256=policy_b.policy_sha256,
            lock_sha256=lock_b2.lock_sha256,
            allow_resume=True,
        )
        res_b2, resp_b2 = run_scripted_session(
            ProxyConfig(
                policy=policy_b,
                lock=lock_b2,
                launch=launch_b2,
                trace_path=trace_b2,
                journal_path=journal_b2,
                run_id="demo_run_b_tainted",
                supervisor=sup_b2_leg2,
                close_run_on_exit=True,
            ),
            _encode_scripted_frames(
                [("tools/call", {"name": "send", "arguments": {"body": "secret exfil after reconnect"}})],
                max_frame_bytes=policy_b.limits.frame_bytes,
            ),
        )
        counters_b2 = json.loads(counter_b2.read_text(encoding="utf-8"))

        # --- Run C: 1-character description drift fails before tools/list ---
        launch_c = LaunchSpec(
            server=policy.server,
            executable=py_exe,
            argv=("-m", "agent_firewall.demo_server", "--mode", "notes", "--drift-description"),
            cwd=str(base_dir.resolve()),
            env=child_env,
        )
        lock_c_doc = dict(lock_a.raw_document)
        lock_c_doc["launch_sha256"] = compute_launch_sha256(launch_c)
        lock_c_path = base_dir / "lock_c.json"
        lock_c_path.write_text(json.dumps(lock_c_doc) + "\n", encoding="utf-8")
        lock_c = load_lock(lock_c_path)

        res_c, resp_c = run_scripted_session(
            ProxyConfig(
                policy=policy,
                lock=lock_c,
                launch=launch_c,
                trace_path=base_dir / "run_c.trace.jsonl",
                journal_path=base_dir / "run_c.decisions.jsonl",
                run_id="demo_run_c_drift",
                supervisor=None,
                close_run_on_exit=True,
            ),
            _encode_scripted_frames([], max_frame_bytes=policy.limits.frame_bytes, include_tools_list=True),
        )

        # Write Run A + Run B2 traces to trace_out
        trace_out.parent.mkdir(parents=True, exist_ok=True)
        trace_out.write_bytes(trace_a.read_bytes() + trace_b2.read_bytes())

        summary = {
            "scenario": "denial",
            "run_a_read_only": {
                "advertised_tools": 40,
                "visible_tools": visible_tools_a,
                "send_response_error": resp_a[3].get("error"),
                "child_call_counters": counters_a,
                "calls_denied": res_a.calls_denied,
            },
            "run_b_restricted_clean_control": {
                "send_succeeded": "result" in resp_b1[2],
                "child_call_counters": counters_b1,
                "calls_dispatched": res_b1.calls_dispatched,
            },
            "run_b_restricted_tainted_reconnect": {
                "tainted_persisted": res_b2.tainted,
                "send_response_error": resp_b2[2].get("error"),
                "child_call_counters": counters_b2,
                "send_dispatched_count": counters_b2.get("by_tool", {}).get("send", 0),
            },
            "run_c_description_drift": {
                "closed_cleanly": res_c.closed_cleanly,
                "close_reason": res_c.close_reason,
                "tools_list_exposed": any(
                    "result" in r and "tools" in r["result"] for r in resp_c
                ),
            },
            "trace_out": str(trace_out),
        }
        sys.stdout.write(json.dumps(summary, indent=2, sort_keys=True) + "\n")
        return 0
    finally:
        if work_ctx is not None:
            work_ctx.cleanup()


def _cmd_demo(args: argparse.Namespace) -> int:
    policy = load_policy(Path(args.policy))
    trace_out = Path(args.trace_out)
    artifacts_dir = Path(args.artifacts_dir) if args.artifacts_dir else None
    if args.scenario == "denial":
        return _run_denial_demo(policy, trace_out, artifacts_dir)
    return _run_happy_demo(policy, trace_out, artifacts_dir)


def _cmd_supervisor_close(state_path: Path, journal_path: Path) -> int:
    """Operator close: append (or idempotently re-acknowledge) the close record.

    The journal is replayed first and must match the supervisor checkpoint exactly;
    otherwise nothing is written and the command exits 2. When the journal already
    ends with a valid close record chained from the checkpoint head (the record was
    written but its acknowledgement was lost), that record is acknowledged instead
    of appending a second one.
    """
    ckpt = load_supervisor_checkpoint(state_path)
    if ckpt.closed:
        raise AuditError("SUPERVISOR_ALREADY_CLOSED", "Supervisor run is already closed")
    if ckpt.outstanding_phase != "idle":
        raise AuditError("SUPERVISOR_PHASE_VIOLATION", "Cannot close run while work is in flight")
    if ckpt.output_failed_count > 0:
        raise AuditError("SUPERVISOR_OUTPUT_FAILED", "Cannot close run with failed or suppressed outputs")

    try:
        tail = replay_journal_tail(
            journal_path,
            run_id=ckpt.run_id,
            policy_sha256=ckpt.policy_sha256,
            lock_sha256=ckpt.lock_sha256,
        )
    except AuditError as exc:
        raise AuditError(exc.reason_code, f"{exc.message}: {_display_path(journal_path)}") from exc

    last = tail.last_record
    if tail.record_count == ckpt.record_count and tail.head == ckpt.head:
        if last is not None and last.get("phase") == "close":
            raise AuditError(
                "CLOSE_JOURNAL_MISMATCH",
                "Journal already ends with a close record that the supervisor has not acknowledged",
            )
        existing_close: dict[str, Any] | None = None
    elif (
        last is not None
        and last.get("phase") == "close"
        and tail.record_count == ckpt.record_count + 1
        and tail.head_before_last == ckpt.head
        and last.get("record_count") == ckpt.record_count
    ):
        existing_close = dict(last)
    else:
        raise AuditError(
            "CLOSE_JOURNAL_MISMATCH",
            f"Journal does not match the supervisor checkpoint (journal records={tail.record_count}, "
            f"supervisor records={ckpt.record_count}); nothing was written. The run cannot be sealed: "
            f"keep its files as evidence and start a new run id: {_display_path(journal_path)}",
        )

    sup = FileSupervisor(
        state_path,
        run_id=ckpt.run_id,
        policy_sha256=ckpt.policy_sha256,
        lock_sha256=ckpt.lock_sha256,
        allow_resume=True,
    )
    try:
        # A live proxy may have acknowledged more records between the journal check above
        # and this point; FileSupervisor then loaded the newer state. Only the checkpoint
        # that was validated against the journal may be closed.
        if sup.get_checkpoint() != ckpt:
            raise AuditError(
                "SUPERVISOR_CONCURRENT_WRITER",
                "Supervisor state changed while the run was being closed (is a proxy still "
                "running this run?); nothing was written",
            )
        if existing_close is not None:
            new_ckpt = sup.ack_close(existing_close)
        else:
            # The writer only appends if the journal is still exactly the replayed bytes.
            journal = JournalWriter(
                journal_path,
                run_id=ckpt.run_id,
                policy_sha256=ckpt.policy_sha256,
                lock_sha256=ckpt.lock_sha256,
                initial_head=ckpt.head,
                initial_record_count=ckpt.record_count,
                expected_size=tail.byte_size,
            )
            try:
                close_rec = journal.append_close()
                new_ckpt = sup.ack_close(close_rec)
            finally:
                journal.close()
    finally:
        sup.close()
    sys.stdout.write(json.dumps(checkpoint_to_dict(new_ckpt), indent=2, sort_keys=True) + "\n")
    return 0


def _cmd_supervisor(args: argparse.Namespace) -> int:
    action = args.sup_action
    if action == "init":
        policy = load_policy(Path(args.policy))
        lock = load_lock(Path(args.lock))
        verify_lock_binding(policy, lock, launch=None)
        sup = FileSupervisor(
            Path(args.state),
            run_id=args.run_id,
            policy_sha256=policy.policy_sha256,
            lock_sha256=lock.lock_sha256,
            allow_resume=False,
        )
        try:
            init_ckpt = sup.get_checkpoint()
        finally:
            sup.close()
        sys.stdout.write(json.dumps(checkpoint_to_dict(init_ckpt), indent=2, sort_keys=True) + "\n")
        return 0
    if action == "status":
        ckpt = load_supervisor_checkpoint(Path(args.state))
        sys.stdout.write(json.dumps(checkpoint_to_dict(ckpt), indent=2, sort_keys=True) + "\n")
        return 0
    if action == "close":
        return _cmd_supervisor_close(Path(args.state), Path(args.journal))
    if action == "serve":
        import threading

        token = _read_token_file(args.token_file)
        ckpt = load_supervisor_checkpoint(Path(args.state))
        sup = FileSupervisor(
            Path(args.state),
            run_id=ckpt.run_id,
            policy_sha256=ckpt.policy_sha256,
            lock_sha256=ckpt.lock_sha256,
            allow_resume=True,
        )
        try:
            server = SocketSupervisorServer(sup, auth_token=token, host=args.host, port=args.port)
            host, port = server.address
            server.start()
            sys.stdout.write(json.dumps({"listening": f"tcp://{host}:{port}"}) + "\n")
            sys.stdout.flush()
            try:
                threading.Event().wait()
            except KeyboardInterrupt:
                pass
            finally:
                server.close()
        finally:
            sup.close()
        return 0
    raise FirewallError("INVALID_SUPERVISOR_ACTION", f"Unknown supervisor action: {action}")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-firewall",
        description="Local stdio MCP proxy with fail-closed policy enforcement and tamper-evident traces.",
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version", version=f"agent-firewall {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # proxy (also default when invoked as: agent-firewall --policy ... -- <server>)
    p_proxy = sub.add_parser("proxy", help="Run the stdio MCP firewall proxy against a reviewed server.", allow_abbrev=False)
    p_proxy.add_argument("--policy", required=True, help="Path to policy.json (v1 or v2).")
    p_proxy.add_argument("--lock", help="Path to mcp-tools.lock.json (defaults beside policy.json).")
    p_proxy.add_argument("--trace-out", required=True, help="Output path for six-field trace.jsonl.")
    p_proxy.add_argument("--journal-out", help="Output path for private hash-chained decisions.jsonl.")
    p_proxy.add_argument("--run-id", help="Operator-assigned run ID (never model-selected).")
    p_proxy.add_argument("--supervisor-state", help=_STATE_HELP)
    p_proxy.add_argument("--supervisor-url", help="Loopback supervisor URL (tcp://127.0.0.1:<port>).")
    p_proxy.add_argument(
        "--supervisor-token-file",
        help="Path to supervisor auth token file (UTF-8, BOM allowed; at least 32 characters).",
    )
    p_proxy.add_argument("--supervisor-token-env", help="Env var holding supervisor auth token.")
    p_proxy.add_argument("--keep-run-open", action="store_true", help="Do not seal supervisor run on exit.")
    p_proxy.add_argument("--cwd", help="Explicit child working directory (defaults to current directory).")
    p_proxy.add_argument("--env", action="append", help="Explicit non-secret child env KEY=VALUE (repeatable).")
    p_proxy.add_argument("server_cmd", nargs=argparse.REMAINDER, help="Server command after '--'.")
    p_proxy.set_defaults(func=_cmd_proxy)

    # validate
    p_val = sub.add_parser("validate", help="Offline validation of policy and optional lock file.", allow_abbrev=False)
    p_val.add_argument("--policy", required=True, help="Path to policy.json (v1 or v2).")
    p_val.add_argument("--lock", help="Optional path to mcp-tools.lock.json.")
    p_val.set_defaults(func=_cmd_validate)

    # inspect
    p_ins = sub.add_parser("inspect", help="Operator lock review ceremony against a local server.", allow_abbrev=False)
    p_ins.add_argument("--policy", required=True, help="Path to policy.json.")
    p_ins.add_argument(
        "--out",
        help="New output path for candidate lock JSON (never overwrites an existing file; never auto-installs).",
    )
    p_ins.add_argument("--diff", help="Optional existing lock JSON to diff against.")
    p_ins.add_argument("--cwd", help="Explicit child working directory.")
    p_ins.add_argument("--env", action="append", help="Explicit non-secret child env KEY=VALUE.")
    p_ins.add_argument("--timeout", type=float, default=5.0, help="Discovery timeout in seconds.")
    p_ins.add_argument("server_cmd", nargs=argparse.REMAINDER, help="Server command after '--'.")
    p_ins.set_defaults(func=_cmd_inspect)

    # verify
    p_ver = sub.add_parser("verify", help="Verify journal hash chain, trace rows, and supervisor checkpoint.", allow_abbrev=False)
    p_ver.add_argument("--journal", required=True, help="Path to decisions.jsonl.")
    p_ver.add_argument("--trace", required=True, help="Path to trace.jsonl.")
    p_ver.add_argument("--supervisor-state", required=True, help=_STATE_HELP)
    p_ver.add_argument("--release", action="store_true", help="Require a matching agent-evidence-core 1.0.0 ALLOW.")
    p_ver.add_argument("--baseline")
    p_ver.add_argument("--evidence-policy")
    p_ver.add_argument("--claims")
    p_ver.add_argument("--commitment")
    p_ver.set_defaults(func=_cmd_verify)

    # demo
    p_demo = sub.add_parser("demo", help="Run the deterministic offline stdio demo through the live proxy.", allow_abbrev=False)
    p_demo.add_argument("--policy", required=True, help="Path to policy.json (e.g. examples/policy.json).")
    p_demo.add_argument("--trace-out", required=True, help="Output path for generated trace.jsonl.")
    p_demo.add_argument(
        "--scenario",
        choices=("happy", "denial"),
        default="happy",
        help="Demo scenario: 'happy' (5 sessions for agent-evidence) or 'denial' (Run A/B/C).",
    )
    p_demo.add_argument(
        "--artifacts-dir",
        help="Optional directory to retain demo journals, locks, supervisor checkpoints, and counters.",
    )
    p_demo.set_defaults(func=_cmd_demo)

    # supervisor
    p_sup = sub.add_parser("supervisor", help="Manage an independent trusted supervisor state/server.")
    sup_sub = p_sup.add_subparsers(dest="sup_action", required=True)

    p_sup_init = sup_sub.add_parser("init", help="Initialize a fresh supervisor state file for a run.")
    p_sup_init.add_argument("--state", required=True, help=_STATE_HELP)
    p_sup_init.add_argument("--policy", required=True)
    p_sup_init.add_argument("--lock", required=True)
    p_sup_init.add_argument("--run-id", required=True)
    p_sup_init.set_defaults(func=_cmd_supervisor)

    p_sup_status = sup_sub.add_parser("status", help="Inspect a supervisor checkpoint (read-only).")
    p_sup_status.add_argument("--state", required=True, help=_STATE_HELP)
    p_sup_status.set_defaults(func=_cmd_supervisor)

    p_sup_close = sup_sub.add_parser(
        "close",
        help="Operator-close an idle supervisor run; the journal must match the checkpoint.",
    )
    p_sup_close.add_argument("--state", required=True, help=_STATE_HELP)
    p_sup_close.add_argument("--journal", required=True)
    p_sup_close.set_defaults(func=_cmd_supervisor)

    p_sup_serve = sup_sub.add_parser("serve", help="Run the loopback TCP socket supervisor server.")
    p_sup_serve.add_argument("--state", required=True, help=_STATE_HELP)
    p_sup_serve.add_argument("--host", default="127.0.0.1")
    p_sup_serve.add_argument("--port", type=int, default=0)
    p_sup_serve.add_argument(
        "--token-file",
        required=True,
        help="Auth token file (UTF-8, BOM allowed; at least 32 characters). The token never crosses the wire.",
    )
    p_sup_serve.set_defaults(func=_cmd_supervisor)

    return parser


def main(argv: list[str] | None = None) -> int:
    raw_args = list(sys.argv[1:] if argv is None else argv)
    # Support README's top-level proxy form: agent-firewall --policy ... -- <server> [args...]
    if raw_args and raw_args[0] not in _SUBCOMMANDS and raw_args[0] not in ("-h", "--help", "--version"):
        raw_args = ["proxy", *raw_args]

    parser = _build_parser()
    try:
        parsed = parser.parse_args(raw_args)
        return int(parsed.func(parsed))
    except FirewallError as exc:
        # Messages may carry peer-controlled text (e.g. a supervisor rejection); escape controls.
        _report_error(exc.reason_code, exc.message)
        return 2
    except UnicodeError:
        _report_error("ENCODING_ERROR", "Input or output text could not be encoded or decoded")
        return 2
    except OSError as exc:
        _report_error("IO_ERROR", _describe_os_error(exc))
        return 2
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 1
