"""Deterministic, bounded, stdlib-only secret detection and response redaction."""

from __future__ import annotations

import math
import re
from collections import Counter

from agent_firewall.errors import ConfigError

SUPPORTED_SECRET_RULES: frozenset[str] = frozenset({"credentials_v1", "entropy_v1"})

# Frozen deterministic Shannon entropy parameters (docs/THREATS.md)
ENTROPY_MIN_LEN = 32
ENTROPY_MAX_LEN = 128
ENTROPY_THRESHOLD = 4.5
ENTROPY_PRECISION = 6

# Bounded linear-time ASCII patterns for credentials_v1 (no user regex)
_BEARER_RE = re.compile(
    r"(?<![A-Za-z0-9])bearer[ \t\r\n]+[A-Za-z0-9_.+/=-]{16,256}",
    re.ASCII | re.IGNORECASE,
)
_SK_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_.+/=-]{16,}",
    re.ASCII,
)
_GHP_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9])ghp_[A-Za-z0-9_.+/=-]{16,}",
    re.ASCII,
)
_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]{0,64})PRIVATE KEY-----",
    re.ASCII,
)
_CREDENTIAL_IDENT_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:password|token|api[_-]?key|authorization)(?![A-Za-z0-9])",
    re.ASCII | re.IGNORECASE,
)
_CREDENTIAL_ASSIGNMENT_RE = re.compile(
    r"""(?<![A-Za-z0-9])(?:password|token|api[_-]?key|authorization)(?![A-Za-z0-9])["']?[ \t\r\n]*[:=][ \t\r\n]*["']?[^\s"';,}\])]""",
    re.ASCII | re.IGNORECASE,
)

# camelCase / PascalCase word boundaries (lower/digit -> Upper, and ACRONYM -> Word).
# Credential field names are additionally searched in a view of the text with "_"
# inserted at these boundaries, so accessToken, dbPassword, SessionToken, and APIKey
# are found with the same keyword set and the same boundary rules as snake_case names.
_CAMEL_BOUNDARY_RE = re.compile(
    r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])",
    re.ASCII,
)
# ALLCAPS concatenations such as DBPASSWORD or GITHUBTOKEN: the uppercase keyword as a
# suffix of a longer uppercase run (case-sensitive, fixed-width lookbehind, linear time).
_CAPS_SUFFIX_KEYWORDS = r"(?<=[A-Z])(?:PASSWORD|TOKEN|API[_-]?KEY|AUTHORIZATION)(?![A-Za-z0-9])"
_CAPS_SUFFIX_IDENT_RE = re.compile(_CAPS_SUFFIX_KEYWORDS, re.ASCII)
_CAPS_SUFFIX_ASSIGNMENT_RE = re.compile(
    _CAPS_SUFFIX_KEYWORDS + r"""["']?[ \t\r\n]*[:=][ \t\r\n]*["']?[^\s"';,}\])]""",
    re.ASCII,
)

# Contiguous base64url runs for entropy_v1
_BASE64URL_RUN_RE = re.compile(
    r"[A-Za-z0-9_-]{32,}",
    re.ASCII,
)


def _validate_rules(rules: tuple[str, ...]) -> None:
    for rule in rules:
        if rule not in SUPPORTED_SECRET_RULES:
            raise ConfigError("SECRET_RULE_UNKNOWN", f"Unsupported secret rule: {rule}")


def shannon_entropy(token: str) -> float:
    """Compute Shannon entropy in bits per symbol, deterministically rounded."""
    if not token:
        return 0.0
    length = len(token)
    counts = Counter(token)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, ENTROPY_PRECISION)


def _camel_split_view(text: str) -> str | None:
    """Return text with "_" inserted at camelCase/PascalCase boundaries, or None if unchanged."""
    if _CAMEL_BOUNDARY_RE.search(text) is None:
        return None
    return _CAMEL_BOUNDARY_RE.sub("_", text)


def _has_credential_assignment(text: str) -> bool:
    """Credential field assignment in snake_case, camelCase, PascalCase, or ALLCAPS form."""
    if _CREDENTIAL_ASSIGNMENT_RE.search(text) is not None:
        return True
    if _CAPS_SUFFIX_ASSIGNMENT_RE.search(text) is not None:
        return True
    view = _camel_split_view(text)
    return view is not None and _CREDENTIAL_ASSIGNMENT_RE.search(view) is not None


def is_credential_identifier(name: str) -> bool:
    """Return True if identifier/key name refers to a credential field (ASCII case-insensitive).

    Matches snake_case/kebab-case names (api_key, db_password), camelCase and PascalCase
    names (accessToken, SessionToken, APIKey), and ALLCAPS concatenations (DBPASSWORD).
    """
    if not name:
        return False
    if _CREDENTIAL_IDENT_RE.search(name) is not None:
        return True
    if _CAPS_SUFFIX_IDENT_RE.search(name) is not None:
        return True
    view = _camel_split_view(name)
    return view is not None and _CREDENTIAL_IDENT_RE.search(view) is not None


def scan_text_for_secrets(text: str, rules: tuple[str, ...]) -> list[str]:
    """Scan text using enabled rules and return deterministic hit codes (never secret content)."""
    _validate_rules(rules)
    hits: list[str] = []

    if "credentials_v1" in rules:
        if _BEARER_RE.search(text) is not None:
            hits.append("credentials_v1:bearer")
        if _SK_PREFIX_RE.search(text) is not None:
            hits.append("credentials_v1:sk_prefix")
        if _GHP_PREFIX_RE.search(text) is not None:
            hits.append("credentials_v1:ghp_prefix")
        if _PEM_PRIVATE_KEY_RE.search(text) is not None:
            hits.append("credentials_v1:pem_private_key")
        if _has_credential_assignment(text):
            hits.append("credentials_v1:credential_assignment")

    if "entropy_v1" in rules:
        has_high_entropy = False
        has_long_run = False
        for match in _BASE64URL_RUN_RE.finditer(text):
            run = match.group(0)
            run_len = len(run)
            if run_len > ENTROPY_MAX_LEN:
                has_long_run = True
            elif run_len >= ENTROPY_MIN_LEN and shannon_entropy(run) >= ENTROPY_THRESHOLD:
                has_high_entropy = True
            if has_high_entropy and has_long_run:
                break
        if has_high_entropy:
            hits.append("entropy_v1:high_entropy")
        if has_long_run:
            hits.append("entropy_v1:long_run")

    return hits


def scan_arguments_for_secrets(args: dict[str, str], rules: tuple[str, ...]) -> list[str]:
    """Inspect argument keys, values, key=value pairs, and values joined across arguments.

    Values are also scanned joined with "\\n" and with "" in sorted key order, mirroring
    how result text blocks are scanned across block boundaries, so a secret split over
    several arguments (for example "Bearer" + token, or "sk-" + key body) is detected.

    The ``entropy_v1`` detector is not applied to the ""-joined view: concatenating
    unrelated values creates artificial long base64url runs (for example two short
    customer and invoice IDs) that no single argument contains. Entropy still runs on
    every key, every value, every key=value pair and the "\\n"-joined view, where the
    newline ends each run.
    """
    _validate_rules(rules)
    seen: set[str] = set()
    hits: list[str] = []

    def _add(code: str) -> None:
        if code not in seen:
            seen.add(code)
            hits.append(code)

    sorted_keys = sorted(args.keys())
    for key in sorted_keys:
        value = args[key]
        if "credentials_v1" in rules and is_credential_identifier(key):
            _add("credentials_v1:credential_identifier")
        for code in scan_text_for_secrets(key, rules):
            _add(code)
        for code in scan_text_for_secrets(value, rules):
            _add(code)
        for code in scan_text_for_secrets(f"{key}={value}", rules):
            _add(code)

    if len(sorted_keys) > 1:
        ordered_values = [args[key] for key in sorted_keys]
        for code in scan_text_for_secrets("\n".join(ordered_values), rules):
            _add(code)
        concat_rules = tuple(rule for rule in rules if rule != "entropy_v1")
        if concat_rules:
            for code in scan_text_for_secrets("".join(ordered_values), concat_rules):
                _add(code)

    return hits


def scan_response_blocks(blocks: list[str], rules: tuple[str, ...]) -> tuple[str, bool]:
    """Join and scan response text blocks across boundaries; redact entire payload on any hit."""
    _validate_rules(rules)
    joined_newline = "\n".join(blocks)
    if scan_text_for_secrets(joined_newline, rules):
        return ("[REDACTED]", True)
    if len(blocks) > 1:
        joined_concat = "".join(blocks)
        if scan_text_for_secrets(joined_concat, rules):
            return ("[REDACTED]", True)
    return (joined_newline, False)
