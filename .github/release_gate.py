"""Release gate: require a green CI run for exactly the commit being released.

Used by ``.github/workflows/release.yml`` before anything is built or published.
Standard library only; run as ``python -I -S .github/release_gate.py ...``.

The gate passes only when the newest ``push`` run of the CI workflow for the release
commit on the release branch is completed with conclusion ``success`` and the latest
execution of every one of its jobs succeeded, including the jobs the release workflow
does not repeat (evidence integration, static analysis, the clean-wheel smoke test).
Jobs are read across all attempts of the run, so a run recovered with "Re-run failed
jobs" counts the jobs that succeeded in an earlier attempt. Everything else fails
closed: no run, a run still queued or in progress, a failed, cancelled or skipped run
or job, a missing required job, a job of another run or of a newer attempt than the
run's own, a run for another commit, branch, event or workflow, inconsistent
pagination, or an API error.

Exit codes: 0 gate passed, 1 gate refused, 2 usage or API error. One JSON object is
printed on stdout either way.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

# Job-name prefixes that must appear (and succeed) in the CI run. They mirror the job
# names in .github/workflows/ci.yml; tests/test_release_gate.py keeps the two in step.
REQUIRED_JOB_PREFIXES: tuple[str, ...] = (
    "Test (",
    "Evidence integration",
    "Static analysis",
    "Clean wheel smoke test",
)

# Jobs are read for all attempts of a run, page by page, so that a run recovered with
# "Re-run failed jobs" still counts the jobs that succeeded in an earlier attempt.
JOBS_PER_PAGE = 100
MAX_JOB_PAGES = 20

_SHA_RE = re.compile(r"[0-9a-f]{40}")
_REPO_RE = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
_WORKFLOW_RE = re.compile(r"[A-Za-z0-9_.-]+\.ya?ml")


@dataclass(frozen=True)
class GateDecision:
    ok: bool
    reason: str
    detail: str
    run_id: int | None = None
    run_url: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "reason": self.reason,
            "detail": self.detail,
            "run_id": self.run_id,
            "run_url": self.run_url,
        }


def _run_sort_key(run: Mapping[str, Any]) -> tuple[int, int]:
    number = run.get("run_number")
    attempt = run.get("run_attempt", 1)
    return (number if type(number) is int else -1, attempt if type(attempt) is int else -1)


def select_run(
    runs: Sequence[Mapping[str, Any]], *, sha: str, branch: str, workflow_path: str
) -> Mapping[str, Any] | None:
    """Return the newest push run of ``workflow_path`` for ``sha`` on ``branch``, if any.

    Runs for other commits, branches, events or workflows are ignored even if the API
    returned them, so a green run of another commit can never satisfy the gate.
    """
    matching = [
        run
        for run in runs
        if run.get("head_sha") == sha
        and run.get("head_branch") == branch
        and run.get("event") == "push"
        and run.get("path") == workflow_path
    ]
    if not matching:
        return None
    return max(matching, key=_run_sort_key)


def latest_job_executions(
    jobs: Sequence[Mapping[str, Any]], *, run_id: int | None, run_attempt: int
) -> list[Mapping[str, Any]] | None:
    """Keep the latest execution of each job name across attempts.

    Returns ``None`` when a job does not belong to this run, names an attempt newer than
    the run's own, or lacks a name or an integer attempt (inconsistent API data).
    """
    latest: dict[str, Mapping[str, Any]] = {}
    for job in jobs:
        name, attempt, job_id = job.get("name"), job.get("run_attempt"), job.get("id", 0)
        if not isinstance(name, str) or type(attempt) is not int or type(job_id) is not int:
            return None
        if job.get("run_id") != run_id or not 1 <= attempt <= run_attempt:
            return None
        current = latest.get(name)
        if current is None or (attempt, job_id) > (current["run_attempt"], current.get("id", 0)):
            latest[name] = job
    return list(latest.values())


def evaluate(
    runs: Sequence[Mapping[str, Any]],
    jobs_for_run: Callable[[Mapping[str, Any]], Sequence[Mapping[str, Any]]],
    *,
    sha: str,
    branch: str,
    workflow_path: str,
    required_job_prefixes: Sequence[str] = REQUIRED_JOB_PREFIXES,
) -> GateDecision:
    """Pure decision over API data; ``jobs_for_run`` returns the jobs of one run."""
    run = select_run(runs, sha=sha, branch=branch, workflow_path=workflow_path)
    if run is None:
        return GateDecision(
            False, "CI_RUN_MISSING", f"no push run of {workflow_path} for {sha} on {branch}"
        )
    run_id = run.get("id") if type(run.get("id")) is int else None
    run_url = run.get("html_url") if isinstance(run.get("html_url"), str) else None

    def refuse(reason: str, detail: str) -> GateDecision:
        return GateDecision(False, reason, detail, run_id, run_url)

    if run.get("status") != "completed":
        return refuse("CI_RUN_NOT_COMPLETED", f"newest run status is {run.get('status')!r}")
    if run.get("conclusion") != "success":
        return refuse("CI_RUN_NOT_SUCCESSFUL", f"newest run conclusion is {run.get('conclusion')!r}")

    run_attempt = run.get("run_attempt", 1)
    if type(run_attempt) is not int or run_attempt < 1:
        return refuse("CI_RUN_INCONSISTENT", "run without a valid run_attempt")
    latest = latest_job_executions(list(jobs_for_run(run)), run_id=run_id, run_attempt=run_attempt)
    if latest is None:
        return refuse("CI_JOB_INCONSISTENT", "a job belongs to another run or attempt, or lacks a name")
    jobs = latest
    if not jobs:
        return refuse("CI_JOBS_MISSING", "the run reports no jobs")
    for job in jobs:
        name = job.get("name")
        if job.get("status") != "completed" or job.get("conclusion") != "success":
            return refuse(
                "CI_JOB_NOT_SUCCESSFUL",
                f"job {name!r} is {job.get('status')!r}/{job.get('conclusion')!r}",
            )
        if job.get("head_sha", sha) != sha:
            return refuse("CI_JOB_FOREIGN_SHA", f"job {name!r} ran for another commit")
    names: list[str] = [name for name in (job.get("name") for job in jobs) if isinstance(name, str)]
    for prefix in required_job_prefixes:
        if not any(name.startswith(prefix) for name in names):
            return refuse("CI_REQUIRED_JOB_MISSING", f"no successful job named {prefix!r}...")
    return GateDecision(True, "CI_GREEN", f"{len(jobs)} jobs succeeded for {sha}", run_id, run_url)


# ---------------------------------------------------------------------------
# GitHub REST API access (thin, injectable for tests)
# ---------------------------------------------------------------------------

Fetch = Callable[[str], Any]


def make_fetch(api_url: str, token: str, timeout: float = 30.0) -> Fetch:
    """Return a JSON GET function bound to ``api_url``; only https is accepted."""
    parsed = urllib.parse.urlsplit(api_url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError("GitHub API URL must be an https URL")
    base = api_url.rstrip("/")

    def fetch(path: str) -> Any:
        if not path.startswith("/"):
            raise ValueError("API path must start with '/'")
        request = urllib.request.Request(  # noqa: S310 - scheme checked above
            base + path,
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {token}",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "agent-firewall-release-gate",
            },
        )
        with urllib.request.urlopen(request, timeout=timeout) as response:  # nosec B310 # noqa: S310
            return json.loads(response.read().decode("utf-8"))

    return fetch


def gather(
    fetch: Fetch, *, repo: str, sha: str, workflow: str
) -> tuple[list[Mapping[str, Any]], Callable[[Mapping[str, Any]], list[Mapping[str, Any]]]]:
    query = urllib.parse.urlencode(
        {"head_sha": sha, "event": "push", "per_page": "100", "exclude_pull_requests": "true"}
    )
    payload = fetch(f"/repos/{repo}/actions/workflows/{workflow}/runs?{query}")
    runs = payload.get("workflow_runs") if isinstance(payload, dict) else None
    if not isinstance(runs, list):
        raise ValueError("unexpected workflow runs payload")

    def jobs_for_run(run: Mapping[str, Any]) -> list[Mapping[str, Any]]:
        run_id = run.get("id")
        if type(run_id) is not int:
            raise ValueError("workflow run without an integer id")
        collected: list[Mapping[str, Any]] = []
        for page in range(1, MAX_JOB_PAGES + 1):
            payload = fetch(
                f"/repos/{repo}/actions/runs/{run_id}/jobs?filter=all&per_page={JOBS_PER_PAGE}&page={page}"
            )
            jobs = payload.get("jobs") if isinstance(payload, dict) else None
            total = payload.get("total_count") if isinstance(payload, dict) else None
            if not isinstance(jobs, list) or type(total) is not int:
                raise ValueError("unexpected jobs payload")
            collected.extend(jobs)
            if len(collected) == total:
                return collected
            if not jobs or len(collected) > total:
                raise ValueError("jobs pagination is inconsistent")
        raise ValueError("too many job pages")

    return runs, jobs_for_run


def main(argv: Sequence[str] | None = None, *, fetch: Fetch | None = None) -> int:
    parser = argparse.ArgumentParser(description="Require green CI for the release commit.")
    parser.add_argument("--repo", required=True, help="owner/name")
    parser.add_argument("--sha", required=True, help="full 40-character commit SHA")
    parser.add_argument("--branch", default="main")
    parser.add_argument("--workflow", default="ci.yml", help="workflow file name under .github/workflows")
    ns = parser.parse_args(argv)

    def emit(decision: dict[str, Any], code: int) -> int:
        sys.stdout.write(json.dumps(decision, sort_keys=True) + "\n")
        return code

    if not _REPO_RE.fullmatch(ns.repo) or not _SHA_RE.fullmatch(ns.sha) or not _WORKFLOW_RE.fullmatch(ns.workflow):
        return emit({"ok": False, "reason": "USAGE_ERROR", "detail": "invalid --repo, --sha or --workflow"}, 2)
    try:
        if fetch is None:
            token = os.environ.get("GH_TOKEN", "")
            if not token:
                return emit({"ok": False, "reason": "USAGE_ERROR", "detail": "GH_TOKEN is not set"}, 2)
            fetch = make_fetch(os.environ.get("GITHUB_API_URL", "https://api.github.com"), token)
        runs, jobs_for_run = gather(fetch, repo=ns.repo, sha=ns.sha, workflow=ns.workflow)
        decision = evaluate(
            runs,
            jobs_for_run,
            sha=ns.sha,
            branch=ns.branch,
            workflow_path=f".github/workflows/{ns.workflow}",
        )
    except (OSError, ValueError) as exc:  # urllib errors are OSError subclasses
        return emit({"ok": False, "reason": "API_ERROR", "detail": type(exc).__name__}, 2)
    return emit(decision.as_dict(), 0 if decision.ok else 1)


if __name__ == "__main__":
    raise SystemExit(main())
