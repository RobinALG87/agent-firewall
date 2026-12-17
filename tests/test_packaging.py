"""Packaging invariants: version single-source consistency, zero runtime deps, typed marker."""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any

import agent_firewall

_ROOT = Path(__file__).resolve().parents[1]
_PYPROJECT = _ROOT / "pyproject.toml"


def _load_pyproject() -> dict[str, Any] | None:
    if sys.version_info >= (3, 11):
        import tomllib

        with _PYPROJECT.open("rb") as fh:
            return tomllib.load(fh)
    return None  # Python 3.10 has no tomllib; callers fall back to regex


def test_pyproject_version_matches_package_version() -> None:
    data = _load_pyproject()
    if data is not None:
        version = data["project"]["version"]
    else:
        match = re.search(r'^version\s*=\s*"([^"]+)"', _PYPROJECT.read_text(encoding="utf-8"), re.M)
        assert match is not None
        version = match.group(1)
    assert version == agent_firewall.__version__


def test_zero_runtime_dependencies() -> None:
    data = _load_pyproject()
    if data is not None:
        assert data["project"]["dependencies"] == []
    else:
        text = _PYPROJECT.read_text(encoding="utf-8")
        assert re.search(r"^dependencies\s*=\s*\[\s*\]\s*$", text, re.M)


def test_py_typed_marker_exists() -> None:
    assert (Path(agent_firewall.__file__).parent / "py.typed").is_file()
