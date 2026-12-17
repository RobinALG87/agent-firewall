"""Entrypoint for the pinned composite Action. Treat the checkout as data."""

import runpy
import sys
from pathlib import Path

if not (sys.flags.isolated and sys.flags.no_site):
    raise SystemExit("Run offline_check.py with python -I -S")
if sys.argv[1:2] not in (["validate"], ["verify"]) or "--release" in sys.argv:
    raise SystemExit("Expected offline validation or verification")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
runpy.run_module("agent_firewall", run_name="__main__", alter_sys=True)
