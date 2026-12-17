"""Real integration tests against agent-evidence-core 1.0.0 in the test environment."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from importlib.util import find_spec
from pathlib import Path
from typing import Any

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[1]
_FIREWALL_SRC = _REPO_ROOT / "src"
_EXAMPLES_DIR = _REPO_ROOT / "examples"

_EXPECTED_DEMO_SESSIONS: tuple[str, ...] = ("h1", "h2", "h3", "h4", "healthy_candidate")


def _require_agent_evidence() -> None:
    if find_spec("agent_evidence") is None:
        message = "Install agent-evidence-core==1.0.0 to run integration tests"
        if os.environ.get("CI") or os.environ.get("AF_REQUIRE_EVIDENCE"):
            pytest.fail(message)
        pytest.skip(message)


def _firewall_env() -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(_FIREWALL_SRC), env.get("PYTHONPATH")]))
    return env


def _evidence_env() -> dict[str, str]:
    _require_agent_evidence()
    return dict(os.environ)


def _run_firewall(args: list[str], *, cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "agent_firewall", *args],
        cwd=str(cwd),
        env=_firewall_env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        timeout=60,
    )


def _run_evidence(args: list[str], *, cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "agent_evidence.cli", *args],
        cwd=str(cwd),
        env=_evidence_env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        timeout=60,
    )


def _prepare_isolated_workspace(tmp_path: Path) -> Path:
    """Copy fresh example files into an isolated workspace directory."""
    work = tmp_path / "workspace"
    work.mkdir(parents=True, exist_ok=True)
    for name in ("policy.json", "evidence-policy.json", "claims.json", "baseline.jsonl"):
        shutil.copy2(_EXAMPLES_DIR / name, work / name)
    return work


def _generate_verified_demo_and_commitment(work: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    """Run live 5-session demo, verify every session, and create a fresh commitment.json."""
    demo_proc = _run_firewall(
        [
            "demo",
            "--policy",
            "policy.json",
            "--trace-out",
            "trace.jsonl",
            "--artifacts-dir",
            str(work / "artifacts"),
        ],
        cwd=work,
    )
    assert demo_proc.returncode == 0, demo_proc.stderr
    demo_summary = json.loads(demo_proc.stdout)
    assert demo_summary["all_supervisors_verified"] is True
    assert demo_summary["total_trace_rows"] == 12
    assert demo_summary["child_call_counters"]["total"] == 12

    commit_proc = _run_evidence(
        [
            "commit",
            "--input",
            "trace.jsonl",
            "--baseline",
            "baseline.jsonl",
            "--policy",
            "evidence-policy.json",
            "--root",
            ".",
            "--output",
            "commitment.json",
        ],
        cwd=work,
    )
    assert commit_proc.returncode == 0, commit_proc.stderr
    commitment_doc = json.loads((work / "commitment.json").read_text(encoding="utf-8"))
    return demo_summary, commitment_doc


def test_agent_evidence_version_is_1_0_0(tmp_path: Path) -> None:
    """Confirm the real sibling agent-evidence-core installation reports exact version 1.0.0."""
    _require_agent_evidence()
    proc = subprocess.run(
        [sys.executable, "-c", "import agent_evidence; print(agent_evidence.__version__)"],
        cwd=str(tmp_path),
        env=_evidence_env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "1.0.0"

    cli_ver = _run_evidence(["--version"], cwd=tmp_path)
    assert cli_ver.returncode == 0, cli_ver.stderr
    assert "1.0.0" in cli_ver.stdout


def test_happy_path_five_live_sessions_verify_commit_and_gate_allow(tmp_path: Path) -> None:
    """End-to-end README flow: demo (5 live sessions) -> verify all 5 -> commit -> gate == ALLOW."""
    _require_agent_evidence()
    work = _prepare_isolated_workspace(tmp_path)

    demo_summary, commitment = _generate_verified_demo_and_commitment(work)

    # Confirm all 5 isolated sessions ran through real child processes (12 total calls)
    assert [s["run_id"] for s in demo_summary["sessions"]] == list(_EXPECTED_DEMO_SESSIONS)
    assert demo_summary["child_call_counters"]["total"] == 12
    assert sum(demo_summary["child_call_counters"]["by_tool"].values()) == 12
    assert demo_summary["all_supervisors_verified"] is True

    # Run `agent-firewall verify` independently on EVERY one of the 5 sessions
    for run_id in _EXPECTED_DEMO_SESSIONS:
        ver_proc = _run_firewall(
            [
                "verify",
                "--journal",
                f"artifacts/{run_id}.decisions.jsonl",
                "--trace",
                f"artifacts/{run_id}.trace.jsonl",
                "--supervisor-state",
                f"artifacts/{run_id}.supervisor.json",
            ],
            cwd=work,
        )
        assert ver_proc.returncode == 0, f"verify failed for {run_id}: {ver_proc.stderr} {ver_proc.stdout}"
        ver_doc = json.loads(ver_proc.stdout)
        assert ver_doc["ok"] is True
        assert ver_doc["release_allowed"] is False
        assert ver_doc["closed"] is True
        assert ver_doc["run_id"] == run_id

    # Verify commitment pins trace, baseline, and policy
    committed_inputs = commitment.get("inputs", {})
    assert {"trace", "baseline", "policy"}.issubset(committed_inputs.keys())

    # Run real `agent-evidence gate` with commitment -> exit 0 and status == ALLOW
    gate_proc = _run_evidence(
        [
            "gate",
            "--input",
            "trace.jsonl",
            "--baseline",
            "baseline.jsonl",
            "--policy",
            "evidence-policy.json",
            "--claims",
            "claims.json",
            "--root",
            ".",
            "--commitment",
            "commitment.json",
        ],
        cwd=work,
    )
    assert gate_proc.returncode == 0, f"gate failed: stdout={gate_proc.stdout} stderr={gate_proc.stderr}"
    decision = json.loads(gate_proc.stdout)
    assert decision["status"] == "ALLOW"

    # The release check binds the gate to one verified run, not the combined demo.
    trace = "artifacts/h1.trace.jsonl"
    args = ["verify", "--journal", "artifacts/h1.decisions.jsonl", "--trace", trace,
            "--supervisor-state", "artifacts/h1.supervisor.json", "--release",
            "--baseline", "baseline.jsonl", "--claims", "claims.json",
            "--evidence-policy", "evidence-policy.json", "--commitment", "commitment.json"]
    wrong = _run_firewall(args, cwd=work)
    assert wrong.returncode == 1
    assert json.loads(wrong.stdout)["release_allowed"] is False
    commit = _run_evidence(["commit", "--input", trace, "--baseline", "baseline.jsonl",
                            "--policy", "evidence-policy.json", "--root", ".",
                            "--output", "single.json"], cwd=work)
    assert commit.returncode == 0
    allowed = _run_firewall([*args[:-1], "single.json"], cwd=work)
    assert allowed.returncode == 0, allowed.stderr + allowed.stdout
    assert json.loads(allowed.stdout)["release_allowed"] is True
    claims = json.loads((work / "claims.json").read_text(encoding="utf-8"))
    claims["claims"][0]["run_id"] = "absent"
    (work / "claims.json").write_text(json.dumps(claims), encoding="utf-8")
    rejected = _run_firewall([*args[:-1], "single.json"], cwd=work)
    assert rejected.returncode == 1
    assert json.loads(rejected.stdout)["release_allowed"] is False


def test_negative_control_missing_commitment_returns_review(tmp_path: Path) -> None:
    """Negative control 1: gate without --commitment exits 2 with REVIEW (INPUTS_NOT_COMMITTED)."""
    _require_agent_evidence()
    work = _prepare_isolated_workspace(tmp_path)
    _generate_verified_demo_and_commitment(work)

    gate_proc = _run_evidence(
        [
            "gate",
            "--input",
            "trace.jsonl",
            "--baseline",
            "baseline.jsonl",
            "--policy",
            "evidence-policy.json",
            "--claims",
            "claims.json",
            "--root",
            ".",
        ],
        cwd=work,
    )
    assert gate_proc.returncode == 2, f"Expected exit 2, got {gate_proc.returncode}: {gate_proc.stdout}"
    decision = json.loads(gate_proc.stdout)
    assert decision["status"] == "REVIEW"
    assert "INPUTS_NOT_COMMITTED" in decision.get("reason_codes", [])


def test_negative_control_unsupported_claim_returns_review(tmp_path: Path) -> None:
    """Negative control 2: unsupported claim with valid commitment exits 2 with REVIEW."""
    _require_agent_evidence()
    work = _prepare_isolated_workspace(tmp_path)
    _generate_verified_demo_and_commitment(work)

    # Claim an event sequence / test_passed that is NOT supported by the 12-row trace
    unsupported_claims = {
        "claims": [
            {
                "id": "phantom-step",
                "kind": "tool_succeeded",
                "run_id": "h1",
                "event_sequence": 99,
                "tool_name": "search",
                "statement": "Claimed step 99 succeeded despite never running.",
            },
            {
                "id": "phantom-tests",
                "kind": "test_passed",
                "run_id": "h1",
                "event_sequence": 2,
                "tool_name": "pytest",
                "statement": "Claimed pytest suite passed in h1.",
            },
        ]
    }
    (work / "unsupported-claims.json").write_text(
        json.dumps(unsupported_claims, indent=2) + "\n", encoding="utf-8"
    )

    gate_proc = _run_evidence(
        [
            "gate",
            "--input",
            "trace.jsonl",
            "--baseline",
            "baseline.jsonl",
            "--policy",
            "evidence-policy.json",
            "--claims",
            "unsupported-claims.json",
            "--root",
            ".",
            "--commitment",
            "commitment.json",
        ],
        cwd=work,
    )
    assert gate_proc.returncode == 2, f"Expected exit 2, got {gate_proc.returncode}: {gate_proc.stdout}"
    decision = json.loads(gate_proc.stdout)
    assert decision["status"] == "REVIEW"
    assert decision["status"] != "ALLOW"


def test_negative_control_tampered_trace_after_commit_returns_block(tmp_path: Path) -> None:
    """Negative control 3: mutating trace.jsonl after commit exits 1 with BLOCK (never ALLOW)."""
    _require_agent_evidence()
    work = _prepare_isolated_workspace(tmp_path)
    _generate_verified_demo_and_commitment(work)

    # Tamper 1 row in trace.jsonl after commitment.json was created
    trace_path = work / "trace.jsonl"
    orig_bytes = trace_path.read_bytes()
    tampered_bytes = orig_bytes.replace(b'"status":"ok"', b'"status":"error"', 1)
    assert tampered_bytes != orig_bytes
    trace_path.write_bytes(tampered_bytes)

    gate_proc = _run_evidence(
        [
            "gate",
            "--input",
            "trace.jsonl",
            "--baseline",
            "baseline.jsonl",
            "--policy",
            "evidence-policy.json",
            "--claims",
            "claims.json",
            "--root",
            ".",
            "--commitment",
            "commitment.json",
        ],
        cwd=work,
    )
    assert gate_proc.returncode == 1, f"Expected exit 1, got {gate_proc.returncode}: {gate_proc.stdout}"
    decision = json.loads(gate_proc.stdout)
    assert decision["status"] == "BLOCK"
    assert decision["status"] != "ALLOW"


def test_negative_control_altered_commitment_returns_block(tmp_path: Path) -> None:
    """Negative control 4: altering a pinned digest in commitment.json exits 1 with BLOCK."""
    _require_agent_evidence()
    work = _prepare_isolated_workspace(tmp_path)
    _, commitment_doc = _generate_verified_demo_and_commitment(work)

    # Flip one hex digit in the committed trace SHA-256 digest
    orig_digest: str = commitment_doc["inputs"]["trace"]
    flipped_char = "0" if orig_digest[0] != "0" else "1"
    commitment_doc["inputs"]["trace"] = flipped_char + orig_digest[1:]
    (work / "altered-commitment.json").write_text(
        json.dumps(commitment_doc, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    gate_proc = _run_evidence(
        [
            "gate",
            "--input",
            "trace.jsonl",
            "--baseline",
            "baseline.jsonl",
            "--policy",
            "evidence-policy.json",
            "--claims",
            "claims.json",
            "--root",
            ".",
            "--commitment",
            "altered-commitment.json",
        ],
        cwd=work,
    )
    assert gate_proc.returncode == 1, f"Expected exit 1, got {gate_proc.returncode}: {gate_proc.stdout}"
    decision = json.loads(gate_proc.stdout)
    assert decision["status"] == "BLOCK"
    assert decision["status"] != "ALLOW"


def test_negative_control_denial_demo_trace_and_journal_accuracy(tmp_path: Path) -> None:
    """Negative control 5: denial demo emits sanitized error trace rows and accurate journal denials."""
    _require_agent_evidence()
    work = _prepare_isolated_workspace(tmp_path)

    denial_proc = _run_firewall(
        [
            "demo",
            "--scenario",
            "denial",
            "--policy",
            "policy.json",
            "--trace-out",
            "denial-trace.jsonl",
            "--artifacts-dir",
            str(work / "denial-artifacts"),
        ],
        cwd=work,
    )
    assert denial_proc.returncode == 0, denial_proc.stderr
    summary = json.loads(denial_proc.stdout)
    assert summary["scenario"] == "denial"
    assert summary["run_a_read_only"]["visible_tools"] == ["read", "search"]
    assert summary["run_a_read_only"]["calls_denied"] == 1
    assert summary["run_a_read_only"]["child_call_counters"]["by_tool"] == {"read": 1}
    assert summary["run_b_restricted_clean_control"]["send_succeeded"] is True
    assert summary["run_b_restricted_clean_control"]["child_call_counters"]["by_tool"] == {"send": 1}
    assert summary["run_b_restricted_tainted_reconnect"]["tainted_persisted"] is True
    assert summary["run_b_restricted_tainted_reconnect"]["send_dispatched_count"] == 0
    assert summary["run_c_description_drift"]["closed_cleanly"] is False
    assert summary["run_c_description_drift"]["tools_list_exposed"] is False

    # Check sanitized six-field denial trace rows
    trace_lines = (work / "denial-trace.jsonl").read_text(encoding="utf-8").splitlines()
    trace_rows = [json.loads(line) for line in trace_lines]
    assert len(trace_rows) == 4
    expected_keys = {"run_id", "sequence", "event_type", "tool_name", "status", "approval_state"}
    for row in trace_rows:
        assert set(row.keys()) == expected_keys
        assert row["event_type"] == "tool_call"
        assert row["approval_state"] == "not_required"

    # Run A: seq 1 read ok, seq 2 hidden send -> unknown_tool error
    assert trace_rows[0]["run_id"] == "demo_run_a" and trace_rows[0]["tool_name"] == "read" and trace_rows[0]["status"] == "ok"
    assert trace_rows[1]["run_id"] == "demo_run_a" and trace_rows[1]["tool_name"] == "unknown_tool" and trace_rows[1]["status"] == "error"
    # Run B2: seq 1 read ok, seq 2 tainted send -> send error
    assert trace_rows[2]["run_id"] == "demo_run_b_tainted" and trace_rows[2]["tool_name"] == "read" and trace_rows[2]["status"] == "ok"
    assert trace_rows[3]["run_id"] == "demo_run_b_tainted" and trace_rows[3]["tool_name"] == "send" and trace_rows[3]["status"] == "error"

    # Verify private journals record the exact denial reasons with dispatched=False
    journal_a = [
        json.loads(line)
        for line in (work / "denial-artifacts" / "run_a.decisions.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    term_a_deny = next(r for r in journal_a if r["phase"] == "terminal" and r["sequence"] == 2)
    assert term_a_deny["disposition"] == "deny"
    assert term_a_deny["dispatched"] is False
    assert term_a_deny["reason_code"] == "TOOL_NOT_ALLOWED"
    assert term_a_deny["status"] == "error"

    journal_b2 = [
        json.loads(line)
        for line in (work / "denial-artifacts" / "run_b2.decisions.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    term_b2_deny = next(r for r in journal_b2 if r["phase"] == "terminal" and r["sequence"] == 2)
    assert term_b2_deny["disposition"] == "deny"
    assert term_b2_deny["dispatched"] is False
    assert term_b2_deny["reason_code"] == "TAINTED"
    assert term_b2_deny["status"] == "error"

    # Both denials preserve integrity while failing the policy check.
    for name, sup_name in (("run_a", "sup_a.json"), ("run_b2", "sup_b2.json")):
        v_proc = _run_firewall(
            [
                "verify",
                "--journal",
                f"denial-artifacts/{name}.decisions.jsonl",
                "--trace",
                f"denial-artifacts/{name}.trace.jsonl",
                "--supervisor-state",
                f"denial-artifacts/{sup_name}",
            ],
            cwd=work,
        )
        assert v_proc.returncode == 1, v_proc.stderr
        v_doc = json.loads(v_proc.stdout)
        assert v_doc["integrity_verified"] is True and v_doc["closed"] is True
        assert v_doc["ok"] is False and v_doc["policy_compliant"] is False
        assert v_doc["release_allowed"] is False
