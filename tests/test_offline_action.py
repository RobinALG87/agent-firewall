"""Only the pinned Action tree supplies Python modules."""

import json
import os
import subprocess
import sys
from pathlib import Path


def test_offline_action_uses_trusted_package(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parents[1]
    script = root / ".github" / "offline_check.py"
    (tmp_path / "policy.json").write_bytes((root / "examples" / "policy.json").read_bytes())
    (tmp_path / "agent_firewall.py").write_text("raise AssertionError('checkout imported')")
    (tmp_path / "sitecustomize.py").write_text("print('unexpected site import')")
    result = subprocess.run(
        [sys.executable, "-I", "-S", str(script), "validate", "--policy", "policy.json"],
        cwd=tmp_path, env={**os.environ, "PYTHONPATH": str(tmp_path)},
        capture_output=True, text=True, timeout=15, check=True,
    )
    assert json.loads(result.stdout)["status"] == "ok"
