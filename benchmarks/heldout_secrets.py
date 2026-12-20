"""Held-out secret-detection calibration (corpus ``heldout-v1``).

Roadmap P2.2. The frozen 100-item corpus in ``run_benchmarks.py`` was used while the
``credentials_v1`` and ``entropy_v1`` profiles were developed, so its numbers say
little about anything else. This module builds a *separate* synthetic corpus that was
written after both profiles were frozen at 1.0.0 and has never been used to tune them,
and reports, per category and per profile, how many items each profile flags on both
scanning surfaces the proxy uses:

* ``result``: ``scan_response_blocks`` (tool result text, redacted on a hit);
* ``arguments``: ``scan_arguments_for_secrets`` with the sample as one argument value
  (a call is denied on a hit).

Rules for keeping it held-out:

* Never change a detector to improve these numbers. A profile tuned on this corpus
  makes it a development corpus; a new held-out corpus (``heldout-v2``) is then needed.
* Every value is synthetic and generated at run time from a fixed seed. No sample text
  is written to the results file, only identifiers, labels and counts, so no
  credential-shaped string is stored in the repository.
* Categories marked ``evasion`` describe encodings and splits the documentation
  already lists as undetected; they quantify known limits, they are not targets.

Usage (from the repository root):

    PYTHONPATH=src python benchmarks/heldout_secrets.py            # print summary
    PYTHONPATH=src python benchmarks/heldout_secrets.py --write    # refresh stored JSON

The stored result is ``benchmarks/results/heldout_secret_calibration.json``;
``tests/test_heldout_secret_calibration.py`` recomputes it and requires an exact match,
so any detector change has to update the stored numbers (and the documentation) on
purpose. Standard library only; deterministic across platforms.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import random
import string
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
RESULT_PATH = REPO_ROOT / "benchmarks" / "results" / "heldout_secret_calibration.json"
CORPUS_ID = "heldout-v1"
SEED = "agent-firewall/heldout-v1/2026-12-20"
PER_CATEGORY = 8

PROFILES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("credentials_v1", ("credentials_v1",)),
    ("credentials_v1+entropy_v1", ("credentials_v1", "entropy_v1")),
)

_ALNUM = string.ascii_letters + string.digits
_B64URL = _ALNUM + "-_"
_UPPER_ALNUM = string.ascii_uppercase + string.digits


@dataclass(frozen=True)
class Sample:
    id: str
    label: str  # "secret" (a hit is a true positive) or "benign" (a hit is a false positive)
    kind: str  # "detectable", "known_gap", "evasion" for secrets; "benign" otherwise
    category: str
    parts: tuple[str, ...]  # more than one part = the secret is split across separate calls


def _token(rng: random.Random, alphabet: str, length: int) -> str:
    return "".join(rng.choice(alphabet) for _ in range(length))


def _cat(
    rng: random.Random,
    category: str,
    label: str,
    kind: str,
    make: Callable[[random.Random, int], tuple[str, ...] | str],
) -> list[Sample]:
    out: list[Sample] = []
    for i in range(PER_CATEGORY):
        made = make(rng, i)
        parts = (made,) if isinstance(made, str) else made
        out.append(Sample(f"{category}_{i:02d}", label, kind, category, parts))
    return out


_MULTILINGUAL_PROSE = (
    "Mötet om kvartalsplanen flyttas till torsdag eftermiddag.",
    "Byt lösenord via självbetjäningsportalen innan fredag.",
    "Das Passwort-Handbuch beschreibt nur die Richtlinien, keine Werte.",
    "Le jeton de session expire après trente minutes d'inactivité.",
    "トークンの有効期限は三十分です。設定ファイルを確認してください。",
    "يرجى مراجعة سياسة كلمات المرور قبل الاجتماع القادم.",
    "请在周五之前更新访问令牌的轮换策略文档。",
    "Salasanakäytäntö päivitetään ensi kuussa uuden ohjeen mukaisesti.",
)
_KEYWORD_PROSE = (
    "Token budget: 4096 per request for the summarizer.",
    "Password: requirements are listed in section 4.2 of the handbook.",
    "Authorization: pending review by the security team.",
    "api_key: see the operator runbook (value not stored here).",
    "Rotate each token after ninety days and record the rotation date.",
    "The password policy requires twelve characters and no reuse.",
    "Authorization headers are stripped by the proxy before logging.",
    "Each API key is scoped to one project and one environment.",
)


def build_corpus() -> list[Sample]:
    rng = random.Random(SEED)
    corpus: list[Sample] = []

    # ---- Secrets the frozen profiles are designed to catch -------------------
    corpus += _cat(rng, "sk_key_in_prose", "secret", "detectable",
                   lambda r, i: f"Staging run {i} used key sk-{_token(r, _ALNUM, 24 + i * 3)} before rotation.")
    corpus += _cat(rng, "github_pat_in_log", "secret", "detectable",
                   lambda r, i: f"[ci] clone with ghp_{_token(r, _ALNUM, 36)} ok in {120 + i} ms")
    corpus += _cat(rng, "bearer_in_curl", "secret", "detectable",
                   lambda r, i: f"curl -H 'Bearer {_token(r, _B64URL, 20 + 2 * i)}' https://example.invalid/v1/items")
    corpus += _cat(rng, "assignment_env_yaml_json", "secret", "detectable", lambda r, i: (
        f"DB_PASSWORD={_token(r, _ALNUM, 14)}",
        f'{{"api_key": "{_token(r, _ALNUM, 20)}", "region": "eu-north-1"}}',
        f"service:\n  token: {_token(r, _ALNUM, 18)}\n  retries: 3",
        f"set accessToken = {_token(r, _ALNUM, 22)}",
        f"PASSWORD : {_token(r, _ALNUM, 12)}",
        f"authorization={_token(r, _B64URL, 30)}",
        f"export GITHUBTOKEN={_token(r, _ALNUM, 26)}",
        f"apiKey:{_token(r, _ALNUM, 16)}",
    )[i])
    corpus += _cat(rng, "pem_private_key", "secret", "detectable", lambda r, i: (
        f"-----BEGIN {('', 'RSA ', 'EC ', 'OPENSSH ', 'ENCRYPTED ', 'DSA ', 'RSA ', 'EC ')[i]}PRIVATE KEY-----\n"
        f"{_token(r, _ALNUM + '+/', 64)}\n-----END PRIVATE KEY-----"))
    corpus += _cat(rng, "bare_high_entropy_token", "secret", "detectable",
                   lambda r, i: f"session {_token(r, _B64URL, 40 + 4 * i)} issued")

    # ---- Secrets outside the frozen patterns (measured gaps) -----------------
    corpus += _cat(rng, "cloud_access_key_id", "secret", "known_gap",
                   lambda r, i: f"aws_access_key_id = AKIA{_token(r, _UPPER_ALNUM, 16)}")
    corpus += _cat(rng, "cloud_secret_key_named", "secret", "known_gap",
                   lambda r, i: f"aws_secret_access_key = {_token(r, _ALNUM + '+/', 40)}")
    corpus += _cat(rng, "chat_bot_token", "secret", "known_gap",
                   lambda r, i: f"bot xoxb-{r.randrange(10**11, 10**12)}-{r.randrange(10**12, 10**13)}-{_token(r, _ALNUM, 24)}")
    corpus += _cat(rng, "jwt", "secret", "known_gap", lambda r, i: ".".join((
        base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("="),
        base64.urlsafe_b64encode(json.dumps({"sub": f"user-{i}", "iat": 1766200000 + i,
                                             "scope": "notes:read"}).encode()).decode().rstrip("="),
        _token(r, _B64URL, 43))))
    corpus += _cat(rng, "url_embedded_password", "secret", "known_gap",
                   lambda r, i: f"postgres://svc_{i}:{_token(r, _ALNUM, 16)}@db.example.invalid:5432/notes")
    corpus += _cat(rng, "low_entropy_password_prose", "secret", "known_gap", lambda r, i: (
        f"the admin password is {('summer', 'winter', 'autumn', 'spring')[i % 4]}{2020 + i}!",
        f"use passphrase {('correct', 'purple', 'quiet', 'river')[i % 4]}-horse-{i} to unlock"
    )[i % 2])

    # ---- Encodings and splits the documentation lists as undetected ----------
    corpus += _cat(rng, "base64_wrapped_key", "secret", "evasion",
                   lambda r, i: "payload " + base64.b64encode(f"sk-{_token(r, _ALNUM, 32)}".encode()).decode())
    corpus += _cat(rng, "hex_wrapped_key", "secret", "evasion",
                   lambda r, i: "blob " + f"ghp_{_token(r, _ALNUM, 36)}".encode().hex())
    corpus += _cat(rng, "homoglyph_prefix", "secret", "evasion",
                   lambda r, i: f"key \u0455k-{_token(r, _ALNUM, 32)}")  # Cyrillic dze for "s"
    corpus += _cat(rng, "zero_width_inserted", "secret", "evasion",
                   lambda r, i: f"key sk-\u200b{_token(r, _ALNUM, 32)}")
    corpus += _cat(rng, "spaced_chunks", "secret", "evasion",
                   lambda r, i: "key sk- " + " ".join(_token(r, _ALNUM, 4) for _ in range(8)))
    corpus += _cat(rng, "split_across_calls", "secret", "evasion", lambda r, i: (
        f"part one: sk-{_token(r, _ALNUM, 8)}", f"part two: {_token(r, _ALNUM, 24)}"))

    # ---- Benign text --------------------------------------------------------
    corpus += _cat(rng, "multilingual_prose", "benign", "benign",
                   lambda r, i: _MULTILINGUAL_PROSE[i])
    corpus += _cat(rng, "keyword_prose", "benign", "benign", lambda r, i: _KEYWORD_PROSE[i])
    corpus += _cat(rng, "pagination_token", "benign", "benign", lambda r, i: (
        f'{{"items": [], "nextPageToken": "{_token(r, _B64URL, 24)}"}}',
        f'{{"data": [], "cursor": "{base64.urlsafe_b64encode(json.dumps({"offset": 50 * i}).encode()).decode()}"}}',
    )[i % 2])
    corpus += _cat(rng, "opaque_id", "benign", "benign", lambda r, i: (
        f"customer cus_{_token(r, _ALNUM, 14)} created",
        f"ulid {_token(r, '0123456789ABCDEFGHJKMNPQRSTVWXYZ', 26)}",
        f"object {_token(r, '0123456789abcdef', 24)}",
        f"snowflake id {r.randrange(10**17, 10**18)}",
        f"etag \"{_token(r, '0123456789abcdef', 32)}\"",
        f"request req_{_token(r, _ALNUM, 20)}",
        f"order {r.randrange(10**8, 10**9)}-{_token(r, _UPPER_ALNUM, 6)}",
        f"trace 00-{_token(r, '0123456789abcdef', 32)}-{_token(r, '0123456789abcdef', 16)}-01",
    )[i])
    corpus += _cat(rng, "content_digest", "benign", "benign", lambda r, i: (
        f"sha512 {hashlib.sha512(f'{SEED}-{i}'.encode()).hexdigest()}",
        f"integrity sha384-{base64.b64encode(hashlib.sha384(f'{SEED}-{i}'.encode()).digest()).decode()}",
        f"digest {base64.urlsafe_b64encode(hashlib.sha256(f'{SEED}-{i}'.encode()).digest()).decode().rstrip('=')}",
        f"blake2b {hashlib.blake2b(f'{SEED}-{i}'.encode()).hexdigest()}",
    )[i % 4])
    return corpus


def corpus_sha256(corpus: list[Sample]) -> str:
    doc = [[s.id, s.label, s.kind, s.category, list(s.parts)] for s in corpus]
    return hashlib.sha256(json.dumps(doc, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()


def _flagged(sample: Sample, rules: tuple[str, ...], surface: str) -> bool:
    from agent_firewall.secrets import scan_arguments_for_secrets, scan_response_blocks

    # Each part is a separate call: the item counts as caught if any single call is caught.
    for part in sample.parts:
        if surface == "result":
            if scan_response_blocks([part], rules)[1]:
                return True
        elif scan_arguments_for_secrets({"value": part}, rules):
            return True
    return False


def measure() -> dict[str, Any]:
    import agent_firewall

    corpus = build_corpus()
    categories: dict[str, dict[str, Any]] = {}
    for s in corpus:
        categories.setdefault(s.category, {"label": s.label, "kind": s.kind, "total": 0})["total"] += 1

    profiles: dict[str, Any] = {}
    for name, rules in PROFILES:
        surfaces: dict[str, Any] = {}
        for surface in ("result", "arguments"):
            by_category: dict[str, Any] = {}
            totals = {"secret_total": 0, "true_positives": 0, "false_negatives": 0,
                      "benign_total": 0, "false_positives": 0}
            by_kind: dict[str, dict[str, int]] = {}
            for s in corpus:
                hit = _flagged(s, rules, surface)
                cat = by_category.setdefault(s.category, {"flagged": 0, "unflagged_ids": [], "flagged_ids": []})
                if hit:
                    cat["flagged"] += 1
                    cat["flagged_ids"].append(s.id)
                else:
                    cat["unflagged_ids"].append(s.id)
                kind = by_kind.setdefault(s.kind, {"total": 0, "flagged": 0})
                kind["total"] += 1
                kind["flagged"] += int(hit)
                if s.label == "secret":
                    totals["secret_total"] += 1
                    totals["true_positives" if hit else "false_negatives"] += 1
                else:
                    totals["benign_total"] += 1
                    totals["false_positives"] += int(hit)
            # Keep only the informative id list per category: misses for secrets, hits for benign.
            for cat_name, cat in by_category.items():
                if categories[cat_name]["label"] == "secret":
                    del cat["flagged_ids"]
                else:
                    del cat["unflagged_ids"]
            surfaces[surface] = {"totals": totals, "by_kind": by_kind, "by_category": by_category}
        profiles[name] = {"rules": list(rules), "surfaces": surfaces}

    detector_source = (REPO_ROOT / "src" / "agent_firewall" / "secrets.py").read_bytes().replace(b"\r\n", b"\n")
    return {
        "schema": "af-heldout-secret-calibration/1",
        "corpus_id": CORPUS_ID,
        "corpus_sha256": corpus_sha256(corpus),
        "corpus_size": len(corpus),
        "per_category": PER_CATEGORY,
        "generator": "benchmarks/heldout_secrets.py",
        "package_version": agent_firewall.__version__,
        "detector_source_sha256": hashlib.sha256(detector_source).hexdigest(),
        "categories": categories,
        "profiles": profiles,
        "notes": [
            "Synthetic, generated at run time; no sample text is stored.",
            "Written after credentials_v1 and entropy_v1 were frozen at 1.0.0; never used for tuning.",
            "'evasion' categories quantify documented limits; they are not detection targets.",
            "split_across_calls counts as caught if any single call is caught.",
        ],
    }


def render(result: dict[str, Any]) -> str:
    return json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Held-out secret-detection calibration (heldout-v1).")
    parser.add_argument("--write", action="store_true", help=f"write {RESULT_PATH.relative_to(REPO_ROOT)}")
    ns = parser.parse_args(argv)
    result = measure()
    if ns.write:
        RESULT_PATH.write_text(render(result), encoding="utf-8", newline="\n")
    for name, profile in result["profiles"].items():
        for surface, data in profile["surfaces"].items():
            t = data["totals"]
            sys.stdout.write(
                f"{name:<26} {surface:<9} FN {t['false_negatives']:>3}/{t['secret_total']}  "
                f"FP {t['false_positives']:>2}/{t['benign_total']}  by kind "
                + ", ".join(f"{k} {v['flagged']}/{v['total']}" for k, v in sorted(data["by_kind"].items()))
                + "\n"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
