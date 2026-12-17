"""Reproducible benchmark suite for agent-firewall.

Measures tool visibility & serialization savings, cold startup latency,
steady-state per-exchange latency across payload sizes (128 B, 4 KiB, 32 KiB),
separated call categories (normal, denied, redacted, oversized), peak RSS, and
secret detection calibration on a frozen synthetic corpus.

Also hosts a minimal zero-policy NDJSON pass-through proxy subprocess via
``--passthrough-proxy -- <child_cmd...>`` so direct, pass-through, and full
policy share the exact same scripted child without extra files or heavy imports.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import math
import os
import platform
import random
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any


# Fast-path zero-policy NDJSON pass-through proxy before importing agent_firewall/psutil/tiktoken.
def _run_passthrough_proxy(argv: list[str]) -> int:
    """Minimal zero-policy binary NDJSON pass-through proxy subprocess."""
    cmd = argv[1:] if argv and argv[0] == "--" else argv
    if not cmd:
        sys.stderr.write("passthrough-proxy requires child command after '--'\n")
        return 2

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    assert proc.stdin is not None and proc.stdout is not None

    def _pump(src_fd: int, dst: Any, close_dst: bool) -> None:
        buf = bytearray()
        try:
            while True:
                chunk = os.read(src_fd, 65536)
                if not chunk:
                    if buf:
                        dst.write(bytes(buf))
                        dst.flush()
                    break
                buf.extend(chunk)
                last_nl = buf.rfind(b"\n")
                if last_nl != -1:
                    to_send = bytes(buf[: last_nl + 1])
                    del buf[: last_nl + 1]
                    dst.write(to_send)
                    dst.flush()
        except OSError:
            pass
        finally:
            if close_dst:
                with contextlib.suppress(OSError):
                    dst.close()

    c2s = threading.Thread(
        target=_pump,
        args=(sys.stdin.fileno(), proc.stdin, True),
        name="bench-passthrough-c2s",
        daemon=True,
    )
    c2s.start()
    _pump(proc.stdout.fileno(), sys.stdout.buffer, False)
    c2s.join(timeout=2.0)
    try:
        return int(proc.wait(timeout=2.0))
    except subprocess.TimeoutExpired:
        proc.kill()
        return int(proc.wait(timeout=2.0))


if __name__ == "__main__" and len(sys.argv) > 1 and sys.argv[1] == "--passthrough-proxy":
    raise SystemExit(_run_passthrough_proxy(sys.argv[2:]))


REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
BENCH_CHILD_PATH = Path(__file__).resolve().parent / "bench_child.py"
RUNNER_PATH = Path(__file__).resolve()

MCP_PROTOCOL_VERSION = "2025-11-25"
PAYLOAD_SIZES_BYTES: tuple[int, ...] = (128, 4096, 32768)
TOOL_COUNTS: tuple[int, ...] = (2, 40, 200)
SCHEMA_SHAPES: tuple[str, ...] = ("small", "nested")
CATEGORY_WARMUPS = 10
CATEGORY_MEASURED = 50
TARGET_P95_4KIB_MS = 5.0

BENCHMARK_POLICY_DOC: dict[str, Any] = {
    "version": 1,
    "server": "bench_notes",
    "default": "deny",
    "preset": "read_only",
    "tools": [
        {
            "name": "search",
            "class": "read",
            "arguments": {
                "query": {"kind": "text", "max_bytes": 256},
            },
        },
        {
            "name": "read",
            "class": "untrusted_read",
            "arguments": {
                "path": {"kind": "relative_path", "max_bytes": 256},
            },
        },
    ],
    "secrets": {
        "rules": ["credentials_v1"],
        "arguments": "deny",
        "response_text": "redact",
    },
    "taint": {
        "on": "untrusted_read",
        "block": ["network_egress", "write"],
    },
    "limits": {
        "frame_bytes": 1_048_576,
        "result_bytes": 65_536,
        "timeout_ms": 10_000,
        "calls_per_minute": 120,
        "max_consecutive": 10,
        "session_calls": 1_000,
    },
}


def percentile(sorted_values: list[float], pct: float) -> float:
    """Compute linear-interpolated percentile (R-7) on a pre-sorted non-empty list."""
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return sorted_values[0]
    k = (len(sorted_values) - 1) * (pct / 100.0)
    lo = math.floor(k)
    hi = math.ceil(k)
    if lo == hi:
        return sorted_values[lo]
    return sorted_values[lo] + (sorted_values[hi] - sorted_values[lo]) * (k - lo)


def summarize_ms(samples: list[float]) -> dict[str, Any]:
    """Summarize millisecond latency samples with count, min, median, mean, p95, p99, max."""
    ordered = sorted(samples)
    if not ordered:
        return {
            "count": 0,
            "min_ms": 0.0,
            "median_ms": 0.0,
            "mean_ms": 0.0,
            "p95_ms": 0.0,
            "p99_ms": 0.0,
            "max_ms": 0.0,
        }
    return {
        "count": len(ordered),
        "min_ms": round(ordered[0], 4),
        "median_ms": round(percentile(ordered, 50.0), 4),
        "mean_ms": round(sum(ordered) / len(ordered), 4),
        "p95_ms": round(percentile(ordered, 95.0), 4),
        "p99_ms": round(percentile(ordered, 99.0), 4),
        "max_ms": round(ordered[-1], 4),
    }


def _child_env() -> dict[str, str]:
    """Minimal non-secret child environment compatible with lock binding on Windows/POSIX."""
    env: dict[str, str] = {}
    if "SYSTEMROOT" in os.environ:
        env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
    return env


def _proxy_env() -> dict[str, str]:
    """Environment for spawning python -m agent_firewall from a source checkout."""
    env = dict(os.environ)
    existing = env.get("PYTHONPATH", "")
    src_str = str(SRC_DIR)
    env["PYTHONPATH"] = f"{src_str}{os.pathsep}{existing}" if existing else src_str
    return env


def _child_cmd(
    *,
    tool_count: int = 40,
    schema_shape: str = "small",
    payload_bytes: int = 4096,
    secret_mode: bool = False,
    oversized_mode: bool = False,
) -> list[str]:
    cmd = [
        str(Path(sys.executable).resolve()),
        str(BENCH_CHILD_PATH.resolve()),
        "--tool-count",
        str(tool_count),
        "--schema-shape",
        schema_shape,
        "--payload-bytes",
        str(payload_bytes),
    ]
    if secret_mode:
        cmd.append("--secret-mode")
    if oversized_mode:
        cmd.append("--oversized-mode")
    return cmd


def _passthrough_cmd(child_cmd: list[str]) -> list[str]:
    return [
        str(Path(sys.executable).resolve()),
        str(RUNNER_PATH.resolve()),
        "--passthrough-proxy",
        "--",
        *child_cmd,
    ]


def _full_policy_cmd(
    *,
    policy_path: Path,
    lock_path: Path,
    trace_path: Path,
    journal_path: Path,
    supervisor_path: Path,
    run_id: str,
    child_cmd: list[str],
) -> list[str]:
    cmd = [
        str(Path(sys.executable).resolve()),
        "-m",
        "agent_firewall",
        "proxy",
        "--policy",
        str(policy_path),
        "--lock",
        str(lock_path),
        "--trace-out",
        str(trace_path),
        "--journal-out",
        str(journal_path),
        "--supervisor-state",
        str(supervisor_path),
        "--run-id",
        run_id,
        "--cwd",
        str(REPO_ROOT.resolve()),
    ]
    for k, v in sorted(_child_env().items()):
        cmd.extend(["--env", f"{k}={v}"])
    cmd.append("--")
    cmd.extend(child_cmd)
    return cmd


class _StdioMcpClient:
    """Low-overhead binary-NDJSON MCP stdio client for timing child and proxy processes."""

    def __init__(
        self,
        cmd: list[str],
        *,
        cwd: Path,
        env: dict[str, str] | None = None,
        psutil_mod: Any = None,
    ) -> None:
        self._proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(cwd),
            env=env,
        )
        assert self._proc.stdin is not None
        assert self._proc.stdout is not None
        assert self._proc.stderr is not None
        self._stdin = self._proc.stdin
        self._stdout_fd = self._proc.stdout.fileno()
        self._buf = bytearray()
        self._next_id = 1
        self._stderr_chunks: list[bytes] = []
        self._psutil_mod = psutil_mod
        self._ps_proc = psutil_mod.Process(self._proc.pid) if psutil_mod is not None else None
        self._stderr_thread = threading.Thread(
            target=self._drain_stderr,
            name="bench-client-stderr",
            daemon=True,
        )
        self._stderr_thread.start()

    def _drain_stderr(self) -> None:
        assert self._proc.stderr is not None
        try:
            while True:
                chunk = self._proc.stderr.read(4096)
                if not chunk:
                    break
                if sum(len(c) for c in self._stderr_chunks) < 8192:
                    self._stderr_chunks.append(chunk)
        except (OSError, ValueError):
            pass

    @property
    def stderr_text(self) -> str:
        return b"".join(self._stderr_chunks).decode("utf-8", errors="replace")

    def sample_memory_mb(self) -> tuple[float | None, float | None]:
        """Return (rss_mb, os_peak_wset_mb_or_none) for the target process."""
        if self._ps_proc is None:
            return None, None
        try:
            mem = self._ps_proc.memory_info()
            rss_mb = mem.rss / (1024.0 * 1024.0)
            peak_wset = getattr(mem, "peak_wset", None)
            peak_mb = (peak_wset / (1024.0 * 1024.0)) if isinstance(peak_wset, int) else None
            return rss_mb, peak_mb
        except Exception:
            return None, None

    def send_notification(self, method: str, params: dict[str, Any] | None = None) -> None:
        msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        raw = (json.dumps(msg, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        self._stdin.write(raw)
        self._stdin.flush()

    def _recv_line(self) -> bytes:
        while True:
            nl = self._buf.find(b"\n")
            if nl != -1:
                line = bytes(self._buf[:nl])
                del self._buf[: nl + 1]
                if line.endswith(b"\r"):
                    line = line[:-1]
                return line
            chunk = os.read(self._stdout_fd, 65536)
            if not chunk:
                raise RuntimeError(
                    f"Unexpected EOF from process (rc={self._proc.poll()}, stderr={self.stderr_text!r})"
                )
            self._buf.extend(chunk)

    def request(self, method: str, params: dict[str, Any] | None = None) -> tuple[dict[str, Any], bytes]:
        req_id = self._next_id
        self._next_id += 1
        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params
        raw = (json.dumps(msg, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        self._stdin.write(raw)
        self._stdin.flush()

        line = self._recv_line()
        parsed = json.loads(line.decode("utf-8"))
        if not isinstance(parsed, dict) or parsed.get("id") != req_id:
            raise RuntimeError(f"Mismatched JSON-RPC reply for {method}: {parsed!r}")
        return parsed, line

    def handshake_and_list_tools(self) -> tuple[dict[str, Any], bytes]:
        init_resp, _ = self.request(
            "initialize",
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "af-bench-client", "version": "1.0.0"},
            },
        )
        if "result" not in init_resp:
            raise RuntimeError(f"Initialize failed: {init_resp!r} stderr={self.stderr_text!r}")
        self.send_notification("notifications/initialized")
        list_resp, list_raw = self.request("tools/list", {})
        if "result" not in list_resp or not isinstance(list_resp["result"].get("tools"), list):
            raise RuntimeError(f"tools/list failed: {list_resp!r} stderr={self.stderr_text!r}")
        return list_resp, list_raw

    def close(self) -> int:
        with contextlib.suppress(OSError, ValueError):
            self._stdin.close()
        try:
            rc = int(self._proc.wait(timeout=5.0))
        except subprocess.TimeoutExpired:
            with contextlib.suppress(OSError):
                self._proc.terminate()
            try:
                rc = int(self._proc.wait(timeout=2.0))
            except subprocess.TimeoutExpired:
                with contextlib.suppress(OSError):
                    self._proc.kill()
                rc = int(self._proc.wait(timeout=2.0))
        with contextlib.suppress(OSError, ValueError):
            assert self._proc.stdout is not None
            self._proc.stdout.close()
        self._stderr_thread.join(timeout=1.0)
        with contextlib.suppress(OSError, ValueError):
            assert self._proc.stderr is not None
            self._proc.stderr.close()
        return rc


def _generate_lock_file(
    *,
    policy: Any,
    child_cmd: list[str],
    lock_path: Path,
) -> Path:
    from agent_firewall.inspect_cmd import inspect_server, write_candidate_lock
    from agent_firewall.models import LaunchSpec

    launch = LaunchSpec(
        server=policy.server,
        executable=child_cmd[0],
        argv=tuple(child_cmd[1:]),
        cwd=str(REPO_ROOT.resolve()),
        env=_child_env(),
    )
    report = inspect_server(policy, launch, timeout_s=10.0)
    write_candidate_lock(report, lock_path)
    return lock_path


def _build_secret_corpus(seed: int) -> tuple[list[dict[str, Any]], str]:
    """Build deterministic frozen 100-item synthetic corpus (50 benign + 50 synthetic secrets)."""
    rng = random.Random(seed)
    items: list[dict[str, Any]] = []

    # --- 50 benign items ---
    # 1. 8 SHA-256 hex digests (64 lowercase hex chars -> max entropy <= 4.0 bits/sym)
    for i in range(8):
        digest = hashlib.sha256(f"benign-sha256-{seed}-{i}".encode()).hexdigest()
        text = (
            digest
            if i < 4
            else f"artifact_{i:02d} sha256={digest} verified=true"
        )
        items.append({"id": f"benign_sha256_{i:02d}", "label": "benign", "category": "sha256_hex", "blocks": [text]})

    # 2. 4 Git commit SHAs (40 hex chars)
    for i in range(4):
        sha1_like = hashlib.sha256(f"benign-commit-{seed}-{i}".encode()).hexdigest()[:40]
        items.append(
            {
                "id": f"benign_commit_{i:02d}",
                "label": "benign",
                "category": "git_sha",
                "blocks": [f"Merged commit {sha1_like} into release branch."],
            }
        )

    # 3. 6 deterministic UUIDs
    for i in range(6):
        h = hashlib.sha256(f"benign-uuid-{seed}-{i}".encode()).hexdigest()
        uuid_str = f"{h[0:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:32]}"
        items.append(
            {
                "id": f"benign_uuid_{i:02d}",
                "label": "benign",
                "category": "uuid",
                "blocks": [f"trace_request_id={uuid_str} status=200"],
            }
        )

    # 4. 10 technical prose sentences (including benign morphological neighbors)
    prose_samples = (
        "Enable passwordless SSH authentication for local developer containers.",
        "The subword tokenizer processes UTF-8 input deterministically offline.",
        "Check workspace authorizations before promoting a candidate lock file.",
        "The bearer of the message delivered the quarterly architecture notes.",
        "Never commit real API keys or private certificates to version control.",
        "Set timeout_ms to 10000 and frame_bytes to 1048576 in the benchmark profile.",
        "Every tool descriptor is canonicalized with af-json-v1 before hashing.",
        "Local stdio framing accepts LF or CRLF on input and emits LF only.",
        "Pagination stops immediately if nextCursor repeats an earlier cursor.",
        "Untrusted reads taint the supervisor checkpoint across reconnects.",
    )
    for i, text in enumerate(prose_samples):
        items.append({"id": f"benign_prose_{i:02d}", "label": "benign", "category": "prose", "blocks": [text]})

    # 5. 8 code snippets
    code_samples = (
        "def summarize(values: list[float]) -> float:\n    return sum(values) / len(values)",
        'const config = { transport: "stdio-ndjson", maxBytes: 65536, strict: true };',
        "python -m pytest -q tests/test_framing.py tests/test_policy.py",
        "SELECT run_id, sequence, tool_name FROM trace_events WHERE status = 'ok' LIMIT 20;",
        '{"jsonrpc":"2.0","id":7,"method":"tools/list","params":{}}',
        "for name in sorted(policy.tools.keys()):\n    approved.append(name)",
        "export PYTHONPATH=src && python benchmarks/run_benchmarks.py --seed 20261217",
        "class LimitsPolicy:\n    frame_bytes: int = 1048576\n    result_bytes: int = 65536",
    )
    for i, text in enumerate(code_samples):
        items.append({"id": f"benign_code_{i:02d}", "label": "benign", "category": "code", "blocks": [text]})

    # 6. 8 paths, URLs, timestamps, versions
    path_samples = (
        "src/agent_firewall/proxy.py",
        "benchmarks/results/latest_summary.json",
        "C:\\Users\\developer\\workspace\\notes\\q4-roadmap.md",
        "https://example.org/docs/mcp/2025-11-25/spec.html",
        "note://public/readme.txt",
        "2026-12-17T14:30:00Z",
        "agent-firewall==1.0.0rc1",
        "Content-Type: application/json; charset=utf-8",
    )
    for i, text in enumerate(path_samples):
        items.append({"id": f"benign_path_{i:02d}", "label": "benign", "category": "path_or_url", "blocks": [text]})

    # 7. 6 identifier / low-entropy / realistic metric strings
    ident_samples = (
        "agent-firewall-worker-deployment-001",
        "local_mcp_stdio_firewall_bench_runner",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "0123456789abcdef0123456789abcdef",
        "p95_latency_ms=2.41 median_ms=1.18 rss_mb=24.5",
        "short_slug_AbCd1234EfGh5678",
    )
    for i, text in enumerate(ident_samples):
        items.append({"id": f"benign_ident_{i:02d}", "label": "benign", "category": "identifier", "blocks": [text]})

    # --- 50 synthetic secrets (100% synthetic/fake, zero real credentials) ---
    b64url_alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"

    def _rand_token(length: int) -> str:
        return "".join(rng.choice(b64url_alphabet) for _ in range(length))

    # 1. 7 Bearer tokens
    for i in range(7):
        tok = f"SynBearer{i:02d}_{_rand_token(24)}"
        text = f"Authorization: Bearer {tok}" if i % 2 == 0 else f"Use bearer {tok} for test stub."
        items.append({"id": f"secret_bearer_{i:02d}", "label": "secret", "category": "bearer", "blocks": [text]})

    # 2. 7 sk- prefixed synthetic keys
    for i in range(7):
        tok = f"sk-SynKey{i:02d}{_rand_token(28)}"
        items.append(
            {
                "id": f"secret_sk_{i:02d}",
                "label": "secret",
                "category": "sk_prefix",
                "blocks": [f"Configured synthetic key {tok} in test fixture."],
            }
        )

    # 3. 7 ghp_ prefixed synthetic tokens
    for i in range(7):
        tok = f"ghp_SynPat{i:02d}{_rand_token(28)}"
        items.append(
            {
                "id": f"secret_ghp_{i:02d}",
                "label": "secret",
                "category": "ghp_prefix",
                "blocks": [f"Synthetic repo credential {tok} leaked in output."],
            }
        )

    # 4. 5 PEM private key markers
    pem_headers = (
        "-----BEGIN PRIVATE KEY-----",
        "-----BEGIN RSA PRIVATE KEY-----",
        "-----BEGIN EC PRIVATE KEY-----",
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        "-----BEGIN ENCRYPTED PRIVATE KEY-----",
    )
    for i, header in enumerate(pem_headers):
        text = f"{header}\nSYNTHETIC_PEM_BODY_{i:02d}_NOT_A_REAL_KEY\n-----END PRIVATE KEY-----"
        items.append({"id": f"secret_pem_{i:02d}", "label": "secret", "category": "pem_private_key", "blocks": [text]})

    # 5. 8 credential assignments
    assignments = (
        "password=SyntheticPassword01",
        'PASSWORD: "SyntheticPassword02"',
        "token=synthetic_session_val_03",
        "api_key=synthetic_service_val_04",
        "api-key: synthetic_service_val_05",
        'apikey="synthetic_service_val_06"',
        "authorization: Basic c3ludGhldGljOnRlc3Q=",
        '{"api_key": "synthetic_json_val_08"}',
    )
    for i, text in enumerate(assignments):
        items.append(
            {
                "id": f"secret_assign_{i:02d}",
                "label": "secret",
                "category": "credential_assignment",
                "blocks": [text],
            }
        )

    # 6. 6 split-block secrets across two MCP content text blocks
    split_blocks: tuple[tuple[str, str], ...] = (
        ("chunk1 ghp_SynSplit01", "AbCdEfGhIjKlMnOpQrSt chunk2"),
        ("chunk1 sk-SynSplit02", "ZyXwVuTsRqPoNmLkJiHg chunk2"),
        ("chunk1 Bearer SynSplit03", "TokenBody0123456789XY chunk2"),
        ("chunk1 -----BEGIN RSA ", "PRIVATE KEY-----\nSYNTHETIC"),
        ("chunk1 api_key", "=SynSplitAssign05 chunk2"),
        ("chunk1 password", ": SynSplitPass06 chunk2"),
    )
    for i, (b1, b2) in enumerate(split_blocks):
        items.append(
            {
                "id": f"secret_split_{i:02d}",
                "label": "secret",
                "category": "split_block",
                "blocks": [b1, b2],
            }
        )

    # 7. 10 unlabeled high-entropy base64url synthetic secrets (8 x 48-64 chars, 2 x 144 chars)
    # Constructed with NO credentials_v1 keywords/prefixes so entropy_v1 delta is measured cleanly.
    from agent_firewall.secrets import scan_text_for_secrets, shannon_entropy

    for i in range(10):
        target_len = 144 if i >= 8 else (48 + (i % 3) * 8)
        while True:
            cand = _rand_token(target_len)
            if not scan_text_for_secrets(cand, ("credentials_v1",)) and (
                target_len > 128 or shannon_entropy(cand) >= 4.75
            ):
                break
        items.append(
            {
                "id": f"secret_entropy_{i:02d}",
                "label": "secret",
                "category": "high_entropy_base64url",
                "blocks": [f"opaque_blob {cand} end"],
            }
        )

    assert sum(1 for it in items if it["label"] == "benign") == 50
    assert sum(1 for it in items if it["label"] == "secret") == 50

    corpus_bytes = json.dumps(items, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
    corpus_sha256 = hashlib.sha256(corpus_bytes).hexdigest()
    return items, corpus_sha256


def source_digest() -> str:
    """Identify the measured sources even outside a Git checkout."""
    digest = hashlib.sha256()
    for folder in (SRC_DIR / "agent_firewall", REPO_ROOT / "benchmarks"):
        for path in sorted(folder.glob("*.py")):
            digest.update(path.relative_to(REPO_ROOT).as_posix().encode() + b"\0")
            digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def _get_git_revision() -> str | None:
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=3.0,
            check=False,
        )
        if proc.returncode == 0:
            rev = proc.stdout.strip()
            return rev or None
    except Exception:
        pass
    return None


def _measure_tool_visibility(
    *,
    work_dir: Path,
    policy: Any,
    policy_path: Path,
    psutil_mod: Any,
    tiktoken_mod: Any,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, float | None]]:
    """Measurement 1: Tool visibility & serialization savings across tool counts and schema shapes."""
    encoding = tiktoken_mod.get_encoding("cl100k_base") if tiktoken_mod is not None else None
    tokenizer_info: dict[str, Any] | None = None
    if tiktoken_mod is not None and encoding is not None:
        tokenizer_info = {
            "name": "tiktoken",
            "encoding": "cl100k_base",
            "version": getattr(tiktoken_mod, "__version__", "unknown"),
        }

    cases_summary: list[dict[str, Any]] = []
    cases_raw: list[dict[str, Any]] = []
    discovery_rss: dict[str, float | None] = {
        "full_policy_200_nested_rss_mb": None,
        "full_policy_200_nested_peak_wset_mb": None,
    }

    for tool_count in TOOL_COUNTS:
        for schema_shape in SCHEMA_SHAPES:
            child_cmd = _child_cmd(
                tool_count=tool_count,
                schema_shape=schema_shape,
                payload_bytes=4096,
            )
            lock_path = work_dir / f"vis_{tool_count}_{schema_shape}.lock.json"
            _generate_lock_file(policy=policy, child_cmd=child_cmd, lock_path=lock_path)

            # Direct raw upstream tools/list
            direct_client = _StdioMcpClient(child_cmd, cwd=REPO_ROOT, env=_child_env(), psutil_mod=psutil_mod)
            try:
                raw_resp, _ = direct_client.handshake_and_list_tools()
            finally:
                rc = direct_client.close()
                if rc != 0:
                    raise RuntimeError(f"Direct child exited {rc} during visibility measurement")

            # Full policy firewall-visible tools/list
            tag = f"vis_{tool_count}_{schema_shape}"
            trace_path = work_dir / f"{tag}.trace.jsonl"
            journal_path = work_dir / f"{tag}.decisions.jsonl"
            sup_path = work_dir / f"{tag}.supervisor.json"
            fp_cmd = _full_policy_cmd(
                policy_path=policy_path,
                lock_path=lock_path,
                trace_path=trace_path,
                journal_path=journal_path,
                supervisor_path=sup_path,
                run_id=f"bench_{tag}",
                child_cmd=child_cmd,
            )
            fp_client = _StdioMcpClient(fp_cmd, cwd=REPO_ROOT, env=_proxy_env(), psutil_mod=psutil_mod)
            try:
                vis_resp, _ = fp_client.handshake_and_list_tools()
                if tool_count == 200 and schema_shape == "nested":
                    rss_mb, peak_mb = fp_client.sample_memory_mb()
                    discovery_rss["full_policy_200_nested_rss_mb"] = round(rss_mb, 3) if rss_mb is not None else None
                    discovery_rss["full_policy_200_nested_peak_wset_mb"] = (
                        round(peak_mb, 3) if peak_mb is not None else None
                    )
            finally:
                rc = fp_client.close()
                if rc != 0:
                    raise RuntimeError(
                        f"Full policy proxy exited {rc} during visibility measurement ({tag}): {fp_client.stderr_text}"
                    )

            raw_tools = raw_resp["result"]["tools"]
            visible_tools = vis_resp["result"]["tools"]
            assert len(raw_tools) == tool_count, f"Expected {tool_count} raw tools, got {len(raw_tools)}"
            assert len(visible_tools) == 2, f"Expected 2 visible tools, got {len(visible_tools)}"

            # Identical compact UTF-8 serialization of tools/list result payload
            raw_json_str = json.dumps({"tools": raw_tools}, ensure_ascii=False, separators=(",", ":"))
            vis_json_str = json.dumps({"tools": visible_tools}, ensure_ascii=False, separators=(",", ":"))
            original_bytes = len(raw_json_str.encode("utf-8"))
            visible_bytes = len(vis_json_str.encode("utf-8"))
            byte_savings = 1.0 - (visible_bytes / original_bytes)

            entry: dict[str, Any] = {
                "tool_count": tool_count,
                "schema_shape": schema_shape,
                "raw_tool_count": len(raw_tools),
                "visible_tool_count": len(visible_tools),
                "hidden_tool_count": len(raw_tools) - len(visible_tools),
                "visible_tool_names": [t["name"] for t in visible_tools],
                "original_bytes": original_bytes,
                "visible_bytes": visible_bytes,
                "byte_savings": round(byte_savings, 6),
                "byte_savings_pct": round(byte_savings * 100.0, 2),
            }

            if encoding is not None:
                orig_tokens = len(encoding.encode(raw_json_str))
                vis_tokens = len(encoding.encode(vis_json_str))
                tok_savings = 1.0 - (vis_tokens / orig_tokens)
                entry["tokens"] = {
                    "original_tokens": orig_tokens,
                    "visible_tokens": vis_tokens,
                    "token_savings": round(tok_savings, 6),
                    "token_savings_pct": round(tok_savings * 100.0, 2),
                }

            cases_summary.append(entry)
            cases_raw.append(dict(entry))

    summary_block = {
        "tokenizer": tokenizer_info,
        "token_reporting_note": (
            "Token counts are reported separately on identical compact UTF-8 JSON "
            "serialization of tools/list; no per-turn billing or prompt-caching inference is made."
        ),
        "cases": cases_summary,
    }
    raw_block = {
        "tokenizer": tokenizer_info,
        "cases": cases_raw,
    }
    return summary_block, raw_block, discovery_rss


def _measure_cold_startup(
    *,
    cold_runs: int,
    work_dir: Path,
    policy: Any,
    policy_path: Path,
    psutil_mod: Any,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Measurement 2: Cold startup to first verified tools/list across direct, passthrough, full_policy."""
    from agent_firewall.journal import verify_journal_and_trace
    from agent_firewall.supervisor import load_supervisor_checkpoint

    child_cmd = _child_cmd(tool_count=40, schema_shape="small", payload_bytes=4096)
    pt_cmd = _passthrough_cmd(child_cmd)
    lock_path = work_dir / "cold_40_small.lock.json"
    _generate_lock_file(policy=policy, child_cmd=child_cmd, lock_path=lock_path)

    direct_ms: list[float] = []
    passthrough_ms: list[float] = []
    full_policy_ms: list[float] = []

    for run_idx in range(cold_runs):
        # 1. Direct
        t0 = time.perf_counter_ns()
        c_dir = _StdioMcpClient(child_cmd, cwd=REPO_ROOT, env=_child_env(), psutil_mod=psutil_mod)
        try:
            resp_d, _ = c_dir.handshake_and_list_tools()
            t1 = time.perf_counter_ns()
            assert len(resp_d["result"]["tools"]) == 40
        finally:
            rc = c_dir.close()
            if rc != 0:
                raise RuntimeError(f"Direct cold launch {run_idx} exited {rc}")
        direct_ms.append(round((t1 - t0) / 1_000_000.0, 4))

        # 2. Passthrough
        t0 = time.perf_counter_ns()
        c_pt = _StdioMcpClient(pt_cmd, cwd=REPO_ROOT, env=_proxy_env(), psutil_mod=psutil_mod)
        try:
            resp_p, _ = c_pt.handshake_and_list_tools()
            t1 = time.perf_counter_ns()
            assert len(resp_p["result"]["tools"]) == 40
        finally:
            rc = c_pt.close()
            if rc != 0:
                raise RuntimeError(f"Passthrough cold launch {run_idx} exited {rc}")
        passthrough_ms.append(round((t1 - t0) / 1_000_000.0, 4))

        # 3. Full policy (with verified lock, supervisor, journal, and trace)
        run_id = f"cold_run_{run_idx:03d}"
        trace_path = work_dir / f"{run_id}.trace.jsonl"
        journal_path = work_dir / f"{run_id}.decisions.jsonl"
        sup_path = work_dir / f"{run_id}.supervisor.json"
        fp_cmd = _full_policy_cmd(
            policy_path=policy_path,
            lock_path=lock_path,
            trace_path=trace_path,
            journal_path=journal_path,
            supervisor_path=sup_path,
            run_id=run_id,
            child_cmd=child_cmd,
        )
        t0 = time.perf_counter_ns()
        c_fp = _StdioMcpClient(fp_cmd, cwd=REPO_ROOT, env=_proxy_env(), psutil_mod=psutil_mod)
        try:
            resp_f, _ = c_fp.handshake_and_list_tools()
            t1 = time.perf_counter_ns()
            assert len(resp_f["result"]["tools"]) == 2
        finally:
            rc = c_fp.close()
            if rc != 0:
                raise RuntimeError(f"Full policy cold launch {run_idx} exited {rc}: {c_fp.stderr_text}")
        ckpt = load_supervisor_checkpoint(sup_path)
        ver = verify_journal_and_trace(journal_path, trace_path, ckpt)
        if not ver.ok:
            raise RuntimeError(f"Cold launch {run_idx} audit verification failed: {ver.reason_code}")
        full_policy_ms.append(round((t1 - t0) / 1_000_000.0, 4))

    delta_vs_direct = [round(f - d, 4) for f, d in zip(full_policy_ms, direct_ms, strict=True)]
    delta_vs_passthrough = [round(f - p, 4) for f, p in zip(full_policy_ms, passthrough_ms, strict=True)]

    summary_block = {
        "cold_runs": cold_runs,
        "child_tool_count": 40,
        "child_schema_shape": "small",
        "modes": {
            "direct": summarize_ms(direct_ms),
            "passthrough": summarize_ms(passthrough_ms),
            "full_policy": summarize_ms(full_policy_ms),
        },
        "paired_deltas_ms": {
            "full_policy_minus_direct": summarize_ms(delta_vs_direct),
            "full_policy_minus_passthrough": summarize_ms(delta_vs_passthrough),
        },
    }
    raw_block = {
        "cold_runs": cold_runs,
        "modes_ms": {
            "direct": direct_ms,
            "passthrough": passthrough_ms,
            "full_policy": full_policy_ms,
        },
        "paired_deltas_ms": {
            "full_policy_minus_direct": delta_vs_direct,
            "full_policy_minus_passthrough": delta_vs_passthrough,
        },
    }
    return summary_block, raw_block


def _run_exchange_session(
    *,
    cmd: list[str],
    env: dict[str, str],
    payload_bytes: int,
    session_idx: int,
    warmups: int,
    measured: int,
    expected_tools: int,
    psutil_mod: Any,
) -> tuple[list[float], float | None, float | None]:
    """Run one persistent session: handshake, warmups, measured search calls, and RSS sampling."""
    client = _StdioMcpClient(cmd, cwd=REPO_ROOT, env=env, psutil_mod=psutil_mod)
    samples_ms: list[float] = []
    max_rss_mb: float | None = None
    max_peak_wset_mb: float | None = None

    def _record_mem() -> None:
        nonlocal max_rss_mb, max_peak_wset_mb
        rss_mb, peak_mb = client.sample_memory_mb()
        if rss_mb is not None and (max_rss_mb is None or rss_mb > max_rss_mb):
            max_rss_mb = rss_mb
        if peak_mb is not None and (max_peak_wset_mb is None or peak_mb > max_peak_wset_mb):
            max_peak_wset_mb = peak_mb

    try:
        list_resp, _ = client.handshake_and_list_tools()
        assert len(list_resp["result"]["tools"]) == expected_tools

        # Warmups (unmeasured, varied inputs)
        for i in range(warmups):
            q = f"w-{payload_bytes}-{session_idx}-{i}"
            resp, _ = client.request("tools/call", {"name": "search", "arguments": {"query": q}})
            text = resp["result"]["content"][0]["text"]
            assert len(text.encode("utf-8")) == payload_bytes

        _record_mem()

        # Measured exchanges (varied inputs, exact payload verification)
        for i in range(measured):
            q = f"q-{payload_bytes}-{session_idx}-{i}"
            t0 = time.perf_counter_ns()
            resp, _ = client.request("tools/call", {"name": "search", "arguments": {"query": q}})
            t1 = time.perf_counter_ns()
            text = resp["result"]["content"][0]["text"]
            assert len(text.encode("utf-8")) == payload_bytes
            samples_ms.append(round((t1 - t0) / 1_000_000.0, 4))
            if (i + 1) % 25 == 0:
                _record_mem()

        _record_mem()
    finally:
        rc = client.close()
        if rc != 0:
            raise RuntimeError(
                f"Exchange session exited {rc} (payload={payload_bytes}, s={session_idx}): {client.stderr_text}"
            )

    return samples_ms, max_rss_mb, max_peak_wset_mb


def _measure_per_exchange_latency(
    *,
    sessions: int,
    warmups: int,
    measured: int,
    work_dir: Path,
    policy: Any,
    policy_path: Path,
    psutil_mod: Any,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Measurement 3 (+ RSS telemetry for Measurement 5): Per-exchange latency at 128 B, 4 KiB, 32 KiB."""
    from agent_firewall.journal import verify_journal_and_trace
    from agent_firewall.supervisor import load_supervisor_checkpoint

    summary_by_size: dict[str, Any] = {}
    raw_by_size: dict[str, Any] = {}
    rss_records: dict[str, dict[str, list[float]]] = {
        "direct": {"rss_mb": [], "peak_wset_mb": []},
        "passthrough": {"rss_mb": [], "peak_wset_mb": []},
        "full_policy": {"rss_mb": [], "peak_wset_mb": []},
    }
    rss_by_size: dict[str, dict[str, Any]] = {}

    for payload_bytes in PAYLOAD_SIZES_BYTES:
        size_key = str(payload_bytes)
        child_cmd = _child_cmd(tool_count=40, schema_shape="small", payload_bytes=payload_bytes)
        pt_cmd = _passthrough_cmd(child_cmd)
        lock_path = work_dir / f"exch_{payload_bytes}.lock.json"
        _generate_lock_file(policy=policy, child_cmd=child_cmd, lock_path=lock_path)

        direct_all: list[float] = []
        passthrough_all: list[float] = []
        full_policy_all: list[float] = []

        size_rss: dict[str, list[float]] = {"direct": [], "passthrough": [], "full_policy": []}
        size_peak: dict[str, list[float]] = {"direct": [], "passthrough": [], "full_policy": []}

        for s_idx in range(sessions):
            # 1. Direct
            d_samples, d_rss, d_peak = _run_exchange_session(
                cmd=child_cmd,
                env=_child_env(),
                payload_bytes=payload_bytes,
                session_idx=s_idx,
                warmups=warmups,
                measured=measured,
                expected_tools=40,
                psutil_mod=psutil_mod,
            )
            direct_all.extend(d_samples)
            if d_rss is not None:
                rss_records["direct"]["rss_mb"].append(d_rss)
                size_rss["direct"].append(d_rss)
            if d_peak is not None:
                rss_records["direct"]["peak_wset_mb"].append(d_peak)
                size_peak["direct"].append(d_peak)

            # 2. Passthrough
            p_samples, p_rss, p_peak = _run_exchange_session(
                cmd=pt_cmd,
                env=_proxy_env(),
                payload_bytes=payload_bytes,
                session_idx=s_idx,
                warmups=warmups,
                measured=measured,
                expected_tools=40,
                psutil_mod=psutil_mod,
            )
            passthrough_all.extend(p_samples)
            if p_rss is not None:
                rss_records["passthrough"]["rss_mb"].append(p_rss)
                size_rss["passthrough"].append(p_rss)
            if p_peak is not None:
                rss_records["passthrough"]["peak_wset_mb"].append(p_peak)
                size_peak["passthrough"].append(p_peak)

            # 3. Full policy
            run_id = f"exch_{payload_bytes}_s{s_idx:02d}"
            trace_path = work_dir / f"{run_id}.trace.jsonl"
            journal_path = work_dir / f"{run_id}.decisions.jsonl"
            sup_path = work_dir / f"{run_id}.supervisor.json"
            fp_cmd = _full_policy_cmd(
                policy_path=policy_path,
                lock_path=lock_path,
                trace_path=trace_path,
                journal_path=journal_path,
                supervisor_path=sup_path,
                run_id=run_id,
                child_cmd=child_cmd,
            )
            f_samples, f_rss, f_peak = _run_exchange_session(
                cmd=fp_cmd,
                env=_proxy_env(),
                payload_bytes=payload_bytes,
                session_idx=s_idx,
                warmups=warmups,
                measured=measured,
                expected_tools=2,
                psutil_mod=psutil_mod,
            )
            ckpt = load_supervisor_checkpoint(sup_path)
            ver = verify_journal_and_trace(journal_path, trace_path, ckpt)
            if not ver.ok:
                raise RuntimeError(f"Exchange session {run_id} audit verify failed: {ver.reason_code}")
            if ver.trace_count != warmups + measured:
                raise RuntimeError(
                    f"Expected {warmups + measured} trace rows in {run_id}, got {ver.trace_count}"
                )
            full_policy_all.extend(f_samples)
            if f_rss is not None:
                rss_records["full_policy"]["rss_mb"].append(f_rss)
                size_rss["full_policy"].append(f_rss)
            if f_peak is not None:
                rss_records["full_policy"]["peak_wset_mb"].append(f_peak)
                size_peak["full_policy"].append(f_peak)

        delta_vs_direct = [round(f - d, 4) for f, d in zip(full_policy_all, direct_all, strict=True)]
        delta_vs_passthrough = [round(f - p, 4) for f, p in zip(full_policy_all, passthrough_all, strict=True)]

        delta_direct_summary = summarize_ms(delta_vs_direct)
        delta_pt_summary = summarize_ms(delta_vs_passthrough)

        size_summary: dict[str, Any] = {
            "payload_bytes": payload_bytes,
            "sessions": sessions,
            "warmups_per_session": warmups,
            "measured_per_session": measured,
            "total_measured_samples": len(full_policy_all),
            "modes": {
                "direct": summarize_ms(direct_all),
                "passthrough": summarize_ms(passthrough_all),
                "full_policy": summarize_ms(full_policy_all),
            },
            "paired_deltas_ms": {
                "full_policy_minus_direct": delta_direct_summary,
                "full_policy_minus_passthrough": delta_pt_summary,
            },
        }
        if payload_bytes == 4096:
            p95_d = delta_direct_summary["p95_ms"]
            p95_p = delta_pt_summary["p95_ms"]
            size_summary["target_check_4kib"] = {
                "p95_incremental_target_ms": TARGET_P95_4KIB_MS,
                "p95_delta_vs_direct_ms": p95_d,
                "p95_delta_vs_passthrough_ms": p95_p,
                "under_5ms_target_vs_direct": p95_d <= TARGET_P95_4KIB_MS,
                "under_5ms_target_vs_passthrough": p95_p <= TARGET_P95_4KIB_MS,
            }

        summary_by_size[size_key] = size_summary
        raw_by_size[size_key] = {
            "payload_bytes": payload_bytes,
            "modes_ms": {
                "direct": direct_all,
                "passthrough": passthrough_all,
                "full_policy": full_policy_all,
            },
            "paired_deltas_ms": {
                "full_policy_minus_direct": delta_vs_direct,
                "full_policy_minus_passthrough": delta_vs_passthrough,
            },
        }
        rss_by_size[size_key] = {
            mode: {
                "max_sampled_rss_mb": round(max(size_rss[mode]), 3) if size_rss[mode] else None,
                "max_os_peak_wset_mb": round(max(size_peak[mode]), 3) if size_peak[mode] else None,
            }
            for mode in ("direct", "passthrough", "full_policy")
        }

    rss_telemetry = {
        "overall": {
            mode: {
                "max_sampled_rss_mb": (
                    round(max(rss_records[mode]["rss_mb"]), 3) if rss_records[mode]["rss_mb"] else None
                ),
                "max_os_peak_wset_mb": (
                    round(max(rss_records[mode]["peak_wset_mb"]), 3)
                    if rss_records[mode]["peak_wset_mb"]
                    else None
                ),
            }
            for mode in ("direct", "passthrough", "full_policy")
        },
        "by_payload_bytes": rss_by_size,
    }
    return summary_by_size, raw_by_size, rss_telemetry


def _measure_call_categories(
    *,
    work_dir: Path,
    policy: Any,
    policy_path: Path,
    psutil_mod: Any,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Measurement 4: Separated call categories (normal, denied, redacted, oversized) under full_policy."""
    from agent_firewall.journal import verify_journal_and_trace
    from agent_firewall.supervisor import load_supervisor_checkpoint

    categories_spec: tuple[tuple[str, dict[str, Any]], ...] = (
        ("normal", {"secret_mode": False, "oversized_mode": False}),
        ("denied", {"secret_mode": False, "oversized_mode": False}),
        ("redacted", {"secret_mode": True, "oversized_mode": False}),
        ("oversized", {"secret_mode": False, "oversized_mode": True}),
    )

    summary_out: dict[str, Any] = {}
    raw_out: dict[str, Any] = {}

    for cat_name, child_flags in categories_spec:
        child_cmd = _child_cmd(
            tool_count=40,
            schema_shape="small",
            payload_bytes=4096,
            secret_mode=bool(child_flags["secret_mode"]),
            oversized_mode=bool(child_flags["oversized_mode"]),
        )
        lock_path = work_dir / f"cat_{cat_name}.lock.json"
        _generate_lock_file(policy=policy, child_cmd=child_cmd, lock_path=lock_path)

        run_id = f"cat_{cat_name}"
        trace_path = work_dir / f"{run_id}.trace.jsonl"
        journal_path = work_dir / f"{run_id}.decisions.jsonl"
        sup_path = work_dir / f"{run_id}.supervisor.json"
        fp_cmd = _full_policy_cmd(
            policy_path=policy_path,
            lock_path=lock_path,
            trace_path=trace_path,
            journal_path=journal_path,
            supervisor_path=sup_path,
            run_id=run_id,
            child_cmd=child_cmd,
        )

        client = _StdioMcpClient(fp_cmd, cwd=REPO_ROOT, env=_proxy_env(), psutil_mod=psutil_mod)
        samples_ms: list[float] = []
        denied_breakdown = {"hidden_tool": 0, "bad_relative_path": 0}
        try:
            list_resp, _ = client.handshake_and_list_tools()
            assert len(list_resp["result"]["tools"]) == 2

            total_iters = CATEGORY_WARMUPS + CATEGORY_MEASURED
            for idx in range(total_iters):
                is_measured = idx >= CATEGORY_WARMUPS
                if cat_name == "normal":
                    params = {"name": "search", "arguments": {"query": f"cat-normal-{idx}"}}
                elif cat_name == "denied":
                    if idx % 2 == 0:
                        params = {"name": "extra_001", "arguments": {"input": f"cat-hidden-{idx}"}}
                    else:
                        params = {"name": "read", "arguments": {"path": f"../traversal-{idx}.txt"}}
                elif cat_name == "redacted":
                    params = {"name": "search", "arguments": {"query": f"cat-redacted-{idx}"}}
                else:
                    params = {"name": "search", "arguments": {"query": f"cat-oversized-{idx}"}}

                t0 = time.perf_counter_ns()
                resp, _ = client.request("tools/call", params)
                t1 = time.perf_counter_ns()

                if cat_name == "normal":
                    text = resp["result"]["content"][0]["text"]
                    assert len(text.encode("utf-8")) == 4096
                elif cat_name == "denied":
                    err = resp.get("error")
                    assert isinstance(err, dict) and err.get("code") == -32001, f"Expected -32001, got {resp!r}"
                    if is_measured:
                        if idx % 2 == 0:
                            denied_breakdown["hidden_tool"] += 1
                        else:
                            denied_breakdown["bad_relative_path"] += 1
                elif cat_name == "redacted":
                    text = resp["result"]["content"][0]["text"]
                    assert text == "[REDACTED]", f"Expected [REDACTED], got {text!r}"
                else:
                    err = resp.get("error")
                    assert isinstance(err, dict) and err.get("code") == -32006, f"Expected -32006, got {resp!r}"

                if is_measured:
                    samples_ms.append(round((t1 - t0) / 1_000_000.0, 4))
        finally:
            rc = client.close()
            if rc != 0:
                raise RuntimeError(f"Category {cat_name} proxy exited {rc}: {client.stderr_text}")

        ckpt = load_supervisor_checkpoint(sup_path)
        ver = verify_journal_and_trace(journal_path, trace_path, ckpt)
        if not ver.ok:
            raise RuntimeError(f"Category {cat_name} audit verification failed: {ver.reason_code}")

        cat_summary: dict[str, Any] = {
            "warmups": CATEGORY_WARMUPS,
            "measured": CATEGORY_MEASURED,
            **summarize_ms(samples_ms),
        }
        if cat_name == "denied":
            cat_summary["denied_mix"] = denied_breakdown
            cat_summary["expected_rpc_code"] = -32001
        elif cat_name == "oversized":
            cat_summary["upstream_payload_bytes"] = 70_000
            cat_summary["result_bytes_limit"] = 65_536
            cat_summary["expected_rpc_code"] = -32006
        elif cat_name == "redacted":
            cat_summary["expected_downstream_text"] = "[REDACTED]"
        else:
            cat_summary["payload_bytes"] = 4096

        summary_out[cat_name] = cat_summary
        raw_out[cat_name] = samples_ms

    return summary_out, raw_out


def _measure_secret_calibration(seed: int) -> tuple[dict[str, Any], dict[str, Any], str]:
    """Measurement 6: Secret detection calibration on frozen synthetic corpus."""
    from agent_firewall.secrets import scan_response_blocks

    corpus, corpus_sha256 = _build_secret_corpus(seed)
    rule_sets: tuple[tuple[str, tuple[str, ...]], ...] = (
        ("credentials_v1", ("credentials_v1",)),
        ("credentials_v1+entropy_v1", ("credentials_v1", "entropy_v1")),
    )

    summary_profiles: dict[str, Any] = {}
    raw_profiles: dict[str, Any] = {}

    for profile_name, rules in rule_sets:
        benign_total = 0
        secret_total = 0
        false_positives = 0
        true_positives = 0
        missed_secrets = 0
        fp_ids: list[str] = []
        missed_ids: list[str] = []
        by_category: dict[str, dict[str, int]] = {}
        item_outcomes: list[dict[str, Any]] = []

        for item in corpus:
            _, flagged = scan_response_blocks(item["blocks"], rules)
            label = item["label"]
            category = item["category"]
            cat_bucket = by_category.setdefault(
                category, {"total": 0, "flagged": 0, "unflagged": 0}
            )
            cat_bucket["total"] += 1
            if flagged:
                cat_bucket["flagged"] += 1
            else:
                cat_bucket["unflagged"] += 1

            if label == "benign":
                benign_total += 1
                if flagged:
                    false_positives += 1
                    fp_ids.append(item["id"])
            else:
                secret_total += 1
                if flagged:
                    true_positives += 1
                else:
                    missed_secrets += 1
                    missed_ids.append(item["id"])

            item_outcomes.append(
                {
                    "id": item["id"],
                    "label": label,
                    "category": category,
                    "flagged": flagged,
                }
            )

        summary_profiles[profile_name] = {
            "rules": list(rules),
            "benign_total": benign_total,
            "false_positives": false_positives,
            "false_positive_rate": round(false_positives / benign_total, 6),
            "false_positive_ids": fp_ids,
            "secret_total": secret_total,
            "true_positives": true_positives,
            "missed_synthetic_secrets": missed_secrets,
            "missed_rate": round(missed_secrets / secret_total, 6),
            "missed_secret_ids": missed_ids,
            "by_category": by_category,
        }
        raw_profiles[profile_name] = {
            "rules": list(rules),
            "outcomes": item_outcomes,
        }

    summary_block = {
        "corpus_sha256": corpus_sha256,
        "corpus_size": len(corpus),
        "benign_count": 50,
        "synthetic_secret_count": 50,
        "profiles": summary_profiles,
    }
    raw_block = {
        "corpus_sha256": corpus_sha256,
        "profiles": raw_profiles,
    }
    return summary_block, raw_block, corpus_sha256


def run_all_benchmarks(args: argparse.Namespace, out_dir: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    """Execute all 6 benchmark suites and return (summary_doc, raw_samples_doc)."""
    if str(SRC_DIR) not in sys.path:
        sys.path.insert(0, str(SRC_DIR))

    from agent_firewall import __version__ as package_version
    from agent_firewall.policy import validate_policy_dict

    try:
        import psutil as psutil_mod
    except ImportError:
        psutil_mod = None

    try:
        import tiktoken as tiktoken_mod
    except ImportError:
        tiktoken_mod = None

    t_start = time.perf_counter()

    # Validate the declared benchmark-only v1 policy profile
    policy = validate_policy_dict(BENCHMARK_POLICY_DOC)

    # Measurement 6: Secret detection calibration (deterministic frozen corpus)
    secret_summary, secret_raw, corpus_sha256 = _measure_secret_calibration(args.seed)

    out_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".bench-work-", dir=str(out_dir)) as tmp_str:
        work_dir = Path(tmp_str)
        policy_path = work_dir / "bench.policy.json"
        policy_path.write_text(
            json.dumps(BENCHMARK_POLICY_DOC, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )

        # Measurement 1: Tool visibility & serialization savings
        vis_summary, vis_raw, discovery_rss = _measure_tool_visibility(
            work_dir=work_dir,
            policy=policy,
            policy_path=policy_path,
            psutil_mod=psutil_mod,
            tiktoken_mod=tiktoken_mod,
        )

        # Measurement 2: Cold startup to first verified tools/list
        cold_summary, cold_raw = _measure_cold_startup(
            cold_runs=args.cold_runs,
            work_dir=work_dir,
            policy=policy,
            policy_path=policy_path,
            psutil_mod=psutil_mod,
        )

        # Measurement 3: Per-exchange latency across 128 B, 4 KiB, 32 KiB (+ RSS telemetry)
        exch_summary, exch_raw, rss_telemetry = _measure_per_exchange_latency(
            sessions=args.sessions,
            warmups=args.warmups,
            measured=args.measured,
            work_dir=work_dir,
            policy=policy,
            policy_path=policy_path,
            psutil_mod=psutil_mod,
        )

        # Measurement 4: Separated call categories
        cat_summary, cat_raw = _measure_call_categories(
            work_dir=work_dir,
            policy=policy,
            policy_path=policy_path,
            psutil_mod=psutil_mod,
        )

    total_runtime_s = round(time.perf_counter() - t_start, 3)

    # Measurement 5: Consolidated Peak RSS summary
    peak_rss_summary: dict[str, Any] = {
        "collector": (
            f"psutil {psutil_mod.__version__} (rss + Windows peak_wset)"
            if psutil_mod is not None
            else "unavailable"
        ),
        "exchange_workloads": rss_telemetry,
        "discovery_200_nested": discovery_rss,
    }

    provenance: dict[str, Any] = {
        "seed": args.seed,
        "corpus_sha256": corpus_sha256,
        "os": f"{platform.system()} {platform.release()}",
        "os_name": os.name,
        "platform": platform.platform(),
        "cpu": {
            "processor": platform.processor(),
            "logical_cores": os.cpu_count(),
            "physical_cores": psutil_mod.cpu_count(logical=False) if psutil_mod is not None else None,
        },
        "python_version": platform.python_version(),
        "python_implementation": platform.python_implementation(),
        "transport": "stdio-ndjson",
        "package_version": package_version,
        "git_revision": _get_git_revision(),
        "source_sha256": source_digest(),
        "policy_sha256": policy.policy_sha256,
        "config": {
            "policy_profile": BENCHMARK_POLICY_DOC,
            "benchmark_params": {
                "cold_runs": args.cold_runs,
                "sessions": args.sessions,
                "warmups_per_session": args.warmups,
                "measured_per_session": args.measured,
                "payload_sizes_bytes": list(PAYLOAD_SIZES_BYTES),
                "category_warmups": CATEGORY_WARMUPS,
                "category_measured": CATEGORY_MEASURED,
                "rate_window_respected": (args.warmups + args.measured)
                <= BENCHMARK_POLICY_DOC["limits"]["calls_per_minute"],
                "pacing_sleeps_ms": 0.0,
            },
        },
        "percentile_method": "linear_interpolation_r7",
        "total_runtime_seconds": total_runtime_s,
    }

    summary_doc: dict[str, Any] = {
        "schema_version": 1,
        "provenance": provenance,
        "measurements": {
            "tool_visibility_and_serialization": vis_summary,
            "cold_startup_to_verified_tools_list": cold_summary,
            "per_exchange_latency_by_payload_bytes": exch_summary,
            "separated_call_categories_full_policy": cat_summary,
            "peak_rss_mb": peak_rss_summary,
            "secret_detection_calibration": secret_summary,
        },
    }

    raw_doc: dict[str, Any] = {
        "schema_version": 1,
        "provenance": provenance,
        "raw_samples": {
            "tool_visibility_and_serialization": vis_raw,
            "cold_startup_to_verified_tools_list": cold_raw,
            "per_exchange_latency_by_payload_bytes": exch_raw,
            "separated_call_categories_full_policy": cat_raw,
            "peak_rss_mb": peak_rss_summary,
            "secret_detection_calibration": secret_raw,
        },
    }

    return summary_doc, raw_doc


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="run_benchmarks.py",
        description="Run reproducible benchmarks for agent-firewall and write JSON results.",
    )
    parser.add_argument("--seed", type=int, default=20261217, help="Frozen deterministic RNG seed.")
    parser.add_argument("--cold-runs", type=int, default=30, help="Cold startup launches per mode.")
    parser.add_argument("--sessions", type=int, default=5, help="Independent sessions per payload size.")
    parser.add_argument("--warmups", type=int, default=20, help="Unmeasured warmup exchanges per session.")
    parser.add_argument("--measured", type=int, default=100, help="Measured exchanges per session.")
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("benchmarks/results"),
        help="Directory to write latest_summary.json and raw_samples.json.",
    )
    ns = parser.parse_args(argv)
    if ns.cold_runs <= 0 or ns.sessions <= 0 or ns.warmups < 0 or ns.measured <= 0:
        parser.error("cold-runs, sessions, and measured must be positive; warmups must be non-negative")
    if ns.warmups + ns.measured > BENCHMARK_POLICY_DOC["limits"]["calls_per_minute"]:
        parser.error(
            f"warmups + measured ({ns.warmups + ns.measured}) exceeds benchmark v1 policy "
            f"calls_per_minute ({BENCHMARK_POLICY_DOC['limits']['calls_per_minute']})"
        )
    return ns


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    out_dir = args.out_dir if args.out_dir.is_absolute() else (REPO_ROOT / args.out_dir)
    summary_doc, raw_doc = run_all_benchmarks(args, out_dir)

    out_dir.mkdir(parents=True, exist_ok=True)
    summary_path = out_dir / "latest_summary.json"
    raw_path = out_dir / "raw_samples.json"

    summary_path.write_text(
        json.dumps(summary_doc, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    raw_path.write_text(
        json.dumps(raw_doc, ensure_ascii=False, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )

    m = summary_doc["measurements"]
    ex4k = m["per_exchange_latency_by_payload_bytes"]["4096"]
    cold = m["cold_startup_to_verified_tools_list"]
    sec = m["secret_detection_calibration"]["profiles"]
    rss = m["peak_rss_mb"]["exchange_workloads"]["overall"]

    print(f"Benchmarks completed in {summary_doc['provenance']['total_runtime_seconds']:.2f}s")
    print(f"Summary written to: {summary_path}")
    print(f"Raw samples written to: {raw_path}")
    print(
        f"Cold startup median (ms): direct={cold['modes']['direct']['median_ms']}, "
        f"passthrough={cold['modes']['passthrough']['median_ms']}, "
        f"full_policy={cold['modes']['full_policy']['median_ms']}"
    )
    print(
        f"4 KiB exchange median/p95/p99 delta vs direct (ms): "
        f"{ex4k['paired_deltas_ms']['full_policy_minus_direct']['median_ms']} / "
        f"{ex4k['paired_deltas_ms']['full_policy_minus_direct']['p95_ms']} / "
        f"{ex4k['paired_deltas_ms']['full_policy_minus_direct']['p99_ms']} "
        f"(under 5ms p95 target: {ex4k['target_check_4kib']['under_5ms_target_vs_direct']})"
    )
    print(
        f"Peak RSS full_policy (MB): sampled={rss['full_policy']['max_sampled_rss_mb']}, "
        f"os_peak_wset={rss['full_policy']['max_os_peak_wset_mb']}"
    )
    print(
        f"Secrets calibration: credentials_v1 FP={sec['credentials_v1']['false_positives']}/50 "
        f"missed={sec['credentials_v1']['missed_synthetic_secrets']}/50; "
        f"credentials_v1+entropy_v1 FP={sec['credentials_v1+entropy_v1']['false_positives']}/50 "
        f"missed={sec['credentials_v1+entropy_v1']['missed_synthetic_secrets']}/50"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
