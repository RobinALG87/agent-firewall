"""Module entry point for ``python -m agent_firewall``."""

from __future__ import annotations

import sys

from agent_firewall.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
