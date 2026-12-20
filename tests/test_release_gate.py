"""Offline tests for .github/release_gate.py (green CI for the same SHA before publish)."""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

_ROOT = Path(__file__).resolve().parents[1]
_SHA = "12e30a9fb0dcec35c3473f194626d6a731a57d94"
_OTHER_SHA = "28bdd8e0a5f0c1e5d6b7a8c9d0e1f2a3b4c5d6e7"
_PATH = ".github/workflows/ci.yml"


def _load_gate() -> ModuleType:
    spec = importlib.util.spec_from_file_location("release_gate", _ROOT / ".github" / "release_gate.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["release_gate"] = module
    spec.loader.exec_module(module)
    return module


gate = _load_gate()


def _run(**overrides: Any) -> dict[str, Any]:
    run: dict[str, Any] = {
        "id": 1001,
        "run_number": 17,
        "run_attempt": 1,
        "head_sha": _SHA,
        "head_branch": "main",
        "event": "push",
        "path": _PATH,
        "status": "completed",
        "conclusion": "success",
        "html_url": "https://github.com/o/r/actions/runs/1001",
    }
    run.update(overrides)
    return run


def _jobs(**overrides: Any) -> list[dict[str, Any]]:
    names = [
        *(f"Test ({os_name}, Python 3.{minor})" for os_name in ("ubuntu-latest", "macos-latest", "windows-latest")
          for minor in range(10, 15)),
        "Evidence integration (hash-pinned, Python 3.12)",
        "Static analysis & security checks",
        "Clean wheel smoke test & offline Action validation",
    ]
    jobs = [{"name": n, "status": "completed", "conclusion": "success", "head_sha": _SHA, "run_id": 1001,
             "run_attempt": 1, "id": 5000 + k} for k, n in enumerate(names)]
    for name, patch in overrides.items():
        for job in jobs:
            if job["name"].startswith(name):
                job.update(patch)
    return jobs


def _decide(runs: Sequence[Mapping[str, Any]], jobs: list[dict[str, Any]] | None = None) -> Any:
    job_list = _jobs() if jobs is None else jobs
    return gate.evaluate(runs, lambda _run: job_list, sha=_SHA, branch="main", workflow_path=_PATH)


def test_green_run_for_the_same_sha_passes() -> None:
    decision = _decide([_run()])
    assert (decision.ok, decision.reason, decision.run_id) == (True, "CI_GREEN", 1001)


def test_missing_run_is_refused() -> None:
    assert _decide([]).reason == "CI_RUN_MISSING"


@pytest.mark.parametrize("status", ["queued", "in_progress", "waiting", "requested", "pending"])
def test_running_run_is_refused(status: str) -> None:
    decision = _decide([_run(status=status, conclusion=None)])
    assert (decision.ok, decision.reason) == (False, "CI_RUN_NOT_COMPLETED")


@pytest.mark.parametrize("conclusion", ["failure", "cancelled", "timed_out", "skipped", "neutral", "action_required", None])
def test_unsuccessful_run_is_refused(conclusion: str | None) -> None:
    decision = _decide([_run(conclusion=conclusion)])
    assert (decision.ok, decision.reason) == (False, "CI_RUN_NOT_SUCCESSFUL")


@pytest.mark.parametrize(
    "foreign",
    [
        {"head_sha": _OTHER_SHA},
        {"head_branch": "feature"},
        {"event": "pull_request"},
        {"event": "workflow_dispatch"},
        {"path": ".github/workflows/release.yml"},
        {"path": ".github/workflows/ci.yml@refs/heads/other"},
    ],
)
def test_green_run_of_another_commit_branch_event_or_workflow_never_counts(foreign: dict[str, Any]) -> None:
    decision = _decide([_run(**foreign)])
    assert (decision.ok, decision.reason) == (False, "CI_RUN_MISSING")


def test_newest_run_decides_even_if_an_older_one_was_green() -> None:
    older_green = _run(id=1, run_number=16)
    newer_failed = _run(id=2, run_number=17, conclusion="failure")
    decision = _decide([older_green, newer_failed])
    assert (decision.reason, decision.run_id) == ("CI_RUN_NOT_SUCCESSFUL", 2)


def test_newest_attempt_decides_within_one_run() -> None:
    first = _run(id=1001, run_number=17, run_attempt=1, conclusion="failure")
    rerun = _run(id=1001, run_number=17, run_attempt=2, conclusion="success")
    assert _decide([rerun, first]).ok is True
    assert _decide([_run(run_attempt=2, conclusion="failure"), _run(run_attempt=1)]).ok is False


def test_failed_or_skipped_job_is_refused_even_when_run_says_success() -> None:
    for patch in ({"conclusion": "failure"}, {"conclusion": "skipped"}, {"status": "in_progress", "conclusion": None}):
        decision = _decide([_run()], _jobs(**{"Evidence integration": patch}))
        assert (decision.ok, decision.reason) == (False, "CI_JOB_NOT_SUCCESSFUL")


def test_job_for_another_sha_is_refused() -> None:
    decision = _decide([_run()], _jobs(**{"Static analysis": {"head_sha": _OTHER_SHA}}))
    assert decision.reason == "CI_JOB_FOREIGN_SHA"


@pytest.mark.parametrize("prefix", list(gate.REQUIRED_JOB_PREFIXES))
def test_missing_required_job_is_refused(prefix: str) -> None:
    jobs = [job for job in _jobs() if not job["name"].startswith(prefix)]
    decision = _decide([_run()], jobs)
    assert (decision.ok, decision.reason) == (False, "CI_REQUIRED_JOB_MISSING")


def test_run_without_jobs_is_refused() -> None:
    assert _decide([_run()], []).reason == "CI_JOBS_MISSING"


def test_required_job_prefixes_match_ci_workflow_job_names() -> None:
    ci = (_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    names = re.findall(r"^    name: (.+)$", ci, re.M)
    for prefix in gate.REQUIRED_JOB_PREFIXES:
        assert any(name.startswith(prefix) for name in names), prefix


# ---------------------------------------------------------------------------
# CLI and API plumbing with an injected fetch (no network)
# ---------------------------------------------------------------------------


class _FakeApi:
    def __init__(self, runs: list[dict[str, Any]], jobs: list[dict[str, Any]], total: int | None = None) -> None:
        self.runs, self.jobs, self.total = runs, jobs, total
        self.paths: list[str] = []

    def __call__(self, path: str) -> Any:
        self.paths.append(path)
        if "/actions/workflows/" in path:
            return {"total_count": len(self.runs), "workflow_runs": self.runs}
        if "/jobs" in path:
            return {"total_count": len(self.jobs) if self.total is None else self.total, "jobs": self.jobs}
        raise AssertionError(path)


def _main(api: Any, capsys: pytest.CaptureFixture[str], *extra: str) -> tuple[int, dict[str, Any]]:
    code = gate.main(["--repo", "o/r", "--sha", _SHA, *extra], fetch=api)
    return code, json.loads(capsys.readouterr().out)


def test_cli_green(capsys: pytest.CaptureFixture[str]) -> None:
    api = _FakeApi([_run()], _jobs())
    code, out = _main(api, capsys)
    assert (code, out["ok"], out["reason"]) == (0, True, "CI_GREEN")
    assert api.paths[0].startswith(f"/repos/o/r/actions/workflows/ci.yml/runs?head_sha={_SHA}&event=push")
    assert api.paths[1] == "/repos/o/r/actions/runs/1001/jobs?filter=all&per_page=100&page=1"


def test_cli_refusal_exit_code(capsys: pytest.CaptureFixture[str]) -> None:
    code, out = _main(_FakeApi([_run(conclusion="failure")], _jobs()), capsys)
    assert (code, out["reason"]) == (1, "CI_RUN_NOT_SUCCESSFUL")


def test_cli_inconsistent_jobs_pagination_is_an_api_error(capsys: pytest.CaptureFixture[str]) -> None:
    code, out = _main(_FakeApi([_run()], _jobs(), total=40), capsys)
    assert (code, out["reason"]) == (2, "API_ERROR")


def test_cli_api_failure_fails_closed(capsys: pytest.CaptureFixture[str]) -> None:
    def broken(_path: str) -> Any:
        raise OSError("network down")

    code, out = _main(broken, capsys)
    assert (code, out["ok"], out["reason"]) == (2, False, "API_ERROR")


def test_cli_malformed_payload_fails_closed(capsys: pytest.CaptureFixture[str]) -> None:
    code, out = _main(lambda _path: {"unexpected": True}, capsys)
    assert (code, out["reason"]) == (2, "API_ERROR")


@pytest.mark.parametrize(
    "args",
    [
        ["--repo", "o/r", "--sha", "12e30a9"],
        ["--repo", "o/r", "--sha", _SHA.upper()],
        ["--repo", "o/r/../x", "--sha", _SHA],
        ["--repo", "o/r", "--sha", _SHA, "--workflow", "../ci.yml"],
    ],
)
def test_cli_rejects_invalid_arguments(args: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    code = gate.main(args, fetch=_FakeApi([_run()], _jobs()))
    assert code == 2
    assert json.loads(capsys.readouterr().out)["reason"] == "USAGE_ERROR"


def test_cli_without_token_is_a_usage_error(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.delenv("GH_TOKEN", raising=False)
    assert gate.main(["--repo", "o/r", "--sha", _SHA]) == 2
    assert json.loads(capsys.readouterr().out)["reason"] == "USAGE_ERROR"


@pytest.mark.parametrize("url", ["http://api.github.com", "file:///etc/passwd", "ftp://x", "https://"])
def test_make_fetch_requires_https(url: str) -> None:
    with pytest.raises(ValueError):
        gate.make_fetch(url, "token")


# ---------------------------------------------------------------------------
# Wiring in release.yml
# ---------------------------------------------------------------------------


def test_release_workflow_builds_only_after_the_ci_gate() -> None:
    text = (_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    jobs = re.split(r"^  (?=[a-z][a-z0-9-]*:\n)", text.split("\njobs:\n", 1)[1], flags=re.M)
    by_name = {block.split(":", 1)[0]: block for block in jobs if block.strip()}
    assert list(by_name) == ["ci-gate", "build", "publish"]
    gate_job = by_name["ci-gate"]
    assert "python -I -S .github/release_gate.py" in gate_job
    assert '--sha "${{ github.sha }}"' in gate_job
    assert re.search(r"permissions:\n\s+actions: read\n\s+contents: read\n", gate_job)
    assert "id-token" not in gate_job
    assert re.search(r"^    needs: ci-gate$", by_name["build"], re.M)
    assert re.search(r"^    needs: build$", by_name["publish"], re.M)


# ---------------------------------------------------------------------------
# Partial reruns ("Re-run failed jobs"): jobs kept from earlier attempts count
# ---------------------------------------------------------------------------


def _attempt_jobs(attempt: int, **overrides: Any) -> list[dict[str, Any]]:
    jobs = _jobs(**overrides)
    for job in jobs:
        job["run_attempt"] = attempt
        job["id"] += 100 * attempt
    return jobs


def test_partial_rerun_that_recovered_passes() -> None:
    first = _attempt_jobs(1, **{"Evidence integration": {"conclusion": "failure"}})
    rerun = [j for j in _attempt_jobs(2) if j["name"].startswith("Evidence integration")]
    decision = gate.evaluate([_run(run_attempt=2)], lambda _run: first + rerun, sha=_SHA, branch="main",
                             workflow_path=_PATH)
    assert (decision.ok, decision.reason) == (True, "CI_GREEN")


def test_partial_rerun_that_failed_again_is_refused() -> None:
    first = _attempt_jobs(1, **{"Evidence integration": {"conclusion": "failure"}})
    rerun = [j for j in _attempt_jobs(2, **{"Evidence integration": {"conclusion": "failure"}})
             if j["name"].startswith("Evidence integration")]
    decision = gate.evaluate([_run(run_attempt=2, conclusion="failure")], lambda _run: first + rerun,
                             sha=_SHA, branch="main", workflow_path=_PATH)
    assert decision.ok is False


def test_latest_attempt_of_each_job_decides_even_when_run_says_success() -> None:
    first = _attempt_jobs(1)
    rerun = [j for j in _attempt_jobs(2, **{"Static analysis": {"conclusion": "failure"}})
             if j["name"].startswith("Static analysis")]
    decision = gate.evaluate([_run(run_attempt=2)], lambda _run: rerun + first, sha=_SHA, branch="main",
                             workflow_path=_PATH)
    assert (decision.ok, decision.reason) == (False, "CI_JOB_NOT_SUCCESSFUL")


def test_job_from_a_later_attempt_than_the_run_or_another_run_is_refused() -> None:
    later = _attempt_jobs(1) + [dict(_attempt_jobs(3)[0])]
    assert _decide([_run(run_attempt=2)], later).reason == "CI_JOB_INCONSISTENT"
    foreign = _attempt_jobs(1)
    foreign[0]["run_id"] = 999
    assert _decide([_run()], foreign).reason == "CI_JOB_INCONSISTENT"


def test_cli_collects_jobs_of_all_attempts_across_pages(capsys: pytest.CaptureFixture[str]) -> None:
    first = _attempt_jobs(1, **{"Evidence integration": {"conclusion": "failure"}})
    rerun = [j for j in _attempt_jobs(2) if j["name"].startswith("Evidence integration")]
    all_jobs = first + rerun
    paths: list[str] = []

    def api(path: str) -> Any:
        paths.append(path)
        if "/actions/workflows/" in path:
            return {"total_count": 1, "workflow_runs": [_run(run_attempt=2)]}
        page = int(re.search(r"[?&]page=(\d+)", path).group(1))  # type: ignore[union-attr]
        chunk = all_jobs[(page - 1) * 10: page * 10]
        return {"total_count": len(all_jobs), "jobs": chunk}

    gate_per_page = gate.JOBS_PER_PAGE
    try:
        gate.JOBS_PER_PAGE = 10
        code, out = _main(api, capsys)
    finally:
        gate.JOBS_PER_PAGE = gate_per_page
    assert (code, out["reason"]) == (0, "CI_GREEN")
    job_paths = [p for p in paths if "/jobs" in p]
    assert job_paths == [f"/repos/o/r/actions/runs/1001/jobs?filter=all&per_page=10&page={n}" for n in (1, 2)]
