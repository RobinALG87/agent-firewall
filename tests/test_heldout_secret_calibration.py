"""The held-out secret calibration (benchmarks/heldout_secrets.py) is reproducible and stored.

These tests do not judge the detectors; they pin what the frozen profiles do on a corpus
that was never used to tune them, so a detector change cannot silently alter the
published numbers.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType

_ROOT = Path(__file__).resolve().parents[1]


def _load(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


heldout = _load("heldout_secrets", _ROOT / "benchmarks" / "heldout_secrets.py")


def test_stored_result_matches_a_fresh_measurement() -> None:
    stored = heldout.RESULT_PATH.read_text(encoding="utf-8")
    fresh = heldout.render(heldout.measure())
    assert fresh == stored, (
        "held-out calibration changed: if a detector change is intended, run "
        "`PYTHONPATH=src python benchmarks/heldout_secrets.py --write` and update the docs"
    )


def test_corpus_is_deterministic_and_balanced() -> None:
    first, second = heldout.build_corpus(), heldout.build_corpus()
    assert first == second
    assert heldout.corpus_sha256(first) == json.loads(heldout.RESULT_PATH.read_text(encoding="utf-8"))["corpus_sha256"]
    ids = [s.id for s in first]
    assert len(ids) == len(set(ids))
    counts: dict[str, int] = {}
    for sample in first:
        counts[sample.category] = counts.get(sample.category, 0) + 1
        assert sample.label in {"secret", "benign"}
        assert (sample.kind == "benign") == (sample.label == "benign")
        assert sample.kind in {"benign", "detectable", "known_gap", "evasion"}
        assert sample.parts and all(isinstance(p, str) and p for p in sample.parts)
    assert set(counts.values()) == {heldout.PER_CATEGORY}


def test_heldout_corpus_shares_no_text_with_the_frozen_development_corpus() -> None:
    bench = _load("run_benchmarks", _ROOT / "benchmarks" / "run_benchmarks.py")
    frozen, _ = bench._build_secret_corpus(20261217)
    frozen_texts = {block for item in frozen for block in item["blocks"]}
    heldout_texts = {part for sample in heldout.build_corpus() for part in sample.parts}
    assert not frozen_texts & heldout_texts


def test_stored_result_contains_no_sample_text() -> None:
    stored = heldout.RESULT_PATH.read_text(encoding="utf-8")
    for sample in heldout.build_corpus():
        for part in sample.parts:
            assert part not in stored
    for marker in ("sk-", "ghp_", "AKIA", "xoxb-", "BEGIN", "Bearer"):
        assert marker not in stored
