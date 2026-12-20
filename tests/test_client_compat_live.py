"""Live re-capture against the official MCP Python SDK, when it is installed.

The SDK is not a dependency of this project and is not installed in the default CI
environment, so this test skips there. Where an ``mcp`` version with a stored fixture
under ``tests/fixtures/transcripts/`` is installed, it re-runs the capture script and
requires the newly recorded wire frames to equal the stored fixture exactly. The
offline replay of the same fixtures runs everywhere (``tests/test_proxy.py``).
"""

from __future__ import annotations

import importlib.metadata
import json
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("mcp")

_ROOT = Path(__file__).resolve().parents[1]
_CAPTURE = _ROOT / "tests" / "compat" / "capture_mcp_sdk_transcript.py"


def test_live_mcp_python_sdk_matches_stored_transcript(tmp_path: Path) -> None:
    version = importlib.metadata.version("mcp")
    fixture_path = _ROOT / "tests" / "fixtures" / "transcripts" / f"mcp-python-sdk-{version}.json"
    if not fixture_path.exists():
        pytest.skip(f"no stored transcript for mcp {version}; capture one with {_CAPTURE.name}")
    out = tmp_path / "live.json"
    proc = subprocess.run(
        [sys.executable, str(_CAPTURE), "--out", str(out)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
        cwd=_ROOT,
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    live = json.loads(out.read_text(encoding="utf-8"))
    stored = json.loads(fixture_path.read_text(encoding="utf-8"))
    assert live["wire"] == stored["wire"]
    assert live["child_counters"] == stored["child_counters"]
    assert live["verify"] == stored["verify"]
    assert live["observations"] == stored["observations"]
