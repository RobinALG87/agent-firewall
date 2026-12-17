# Contributing to agent-firewall

Thanks for helping. `agent-firewall` is a small, security-sensitive project, so changes are reviewed conservatively.

## Development setup

```
python -m pip install -e ".[dev]"
```

Python 3.10 or newer. On Windows, invoke tools as `python -m <tool>`.

## Checks to run before opening a PR

```
python -m pytest -p no:cacheprovider
python -m ruff check src tests benchmarks
python -m mypy --platform linux --python-version 3.10 src/agent_firewall
python -m bandit -r src/agent_firewall -ll
```

### Evidence integration tests

These need hash-pinned third-party packages and must not run in your normal dev environment. Use a separate virtual environment (mirrors the `evidence-integration` CI job):

```
python -m venv .venv-evidence
.venv-evidence/bin/python -m pip install pytest
.venv-evidence/bin/python -m pip install --only-binary=:all: --require-hashes -r .github/requirements-evidence.txt
AF_REQUIRE_EVIDENCE=1 .venv-evidence/bin/python -m pytest tests/test_evidence_integration.py
```

On Windows use `.venv-evidence\Scripts\python.exe` and set `AF_REQUIRE_EVIDENCE=1` in the environment first.

## Non-negotiables

- Zero runtime dependencies: `dependencies = []` in `pyproject.toml` stays empty (standard library only).
- Fail closed: when in doubt, deny. Do not add paths that forward on error or ambiguity.
- Do not weaken durability: keep `fsync` behaviour and SQLite `synchronous=FULL` as they are.
- Security reports go through [SECURITY.md](SECURITY.md) (private vulnerability reporting), never public issues.

## Maintainer release checklist

1. Confirm CI is green on `main` for all jobs and platforms.
2. Update the version in `pyproject.toml` and `src/agent_firewall/__init__.py` (a test checks they match) and update `CHANGELOG.md`.
3. Make sure the `pypi` GitHub environment (with required reviewers) and the PyPI trusted publisher for `release.yml` are configured.
4. Merge, then create a tag `vX.Y.Z` matching the version.
5. A human creates a GitHub Release from that tag. Publishing the release triggers `release.yml`, which tests, builds, verifies the version equals the tag, and waits for approval of the `pypi` environment before publishing.
