## What and why

<!-- Short description of the change and the reason for it. -->

## Checklist

- [ ] `python -m pytest -p no:cacheprovider` passes
- [ ] `python -m ruff check src tests benchmarks` passes
- [ ] `python -m mypy --platform linux --python-version 3.10 src/agent_firewall` passes
- [ ] No runtime dependencies added; fail-closed behaviour and durability settings unchanged
- [ ] CHANGELOG updated if the change is user-visible
