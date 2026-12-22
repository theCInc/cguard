"""Exact numeric, currency, percentage, date, and identifier extraction for grounding."""

from __future__ import annotations

import re
from dataclasses import dataclass

_CURRENCY_RE = re.compile(
    r"(?:USD|EUR|GBP|JPY|CHF|\$|€|£)\s*\d[\d,]*(?:\.\d{1,2})?(?:\s*(?:k|m|b|million|billion|thousand))?",
    re.IGNORECASE,
)
_PERCENT_RE = re.compile(r"\b\d+(?:\.\d+)?%")
_NUMBER_RE = re.compile(r"(?<![A-Za-z0-9-])\d[\d,]*(?:\.\d+)?(?![A-Za-z0-9-])")
_ID_RE = re.compile(
    r"\b(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    r"|(?:INV|ORD|PO|TXN|CUST|USR|TKT|CASE|REF|PRJ|DOC|ACC)-[A-Z0-9-]{3,})\b",
    re.IGNORECASE,
)
_ISO_DATE_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}\b")
_URL_RE = re.compile(r"https?://[^\s'\"<>)\]]+", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class ExtractedFact:
    kind: str  # currency | percent | number | identifier | date | url
    raw: str
    normalized: str


_MULT_MAP = {
    "k": 1_000.0,
    "thousand": 1_000.0,
    "m": 1_000_000.0,
    "million": 1_000_000.0,
    "b": 1_000_000_000.0,
    "billion": 1_000_000_000.0,
}


def normalize_numeric(raw: str) -> str:
    """Normalize currencies/commas/multipliers into a canonical numeric string."""
    s = raw.strip().lower().replace(",", "").replace("$", "").replace("€", "").replace("£", "")
    for cur in ("usd", "eur", "gbp", "jpy", "chf"):
        s = s.replace(cur, "")
    s = s.strip().rstrip("%")
    mult = 1.0
    for suffix, factor in _MULT_MAP.items():
        if s.endswith(suffix):
            head = s[: -len(suffix)].strip()
            try:
                float(head)
                s = head
                mult = factor
                break
            except ValueError:
                pass
    try:
        val = float(s) * mult
        if val.is_integer():
            return str(int(val))
        return f"{val:.4f}".rstrip("0").rstrip(".")
    except ValueError:
        return s


def extract_facts(text: str, *, include_small_numbers: bool = False) -> list[ExtractedFact]:
    """Extract verifiable facts (currencies, percents, numbers, IDs, dates, URLs) from text."""
    facts: list[ExtractedFact] = []
    seen_spans: list[tuple[int, int]] = []

    def overlaps(start: int, end: int) -> bool:
        return any(not (end <= s or start >= e) for s, e in seen_spans)

    for kind, regex, norm_fn in (
        ("url", _URL_RE, lambda s: s.lower().rstrip(".,;:")),
        ("identifier", _ID_RE, lambda s: s.upper()),
        ("date", _ISO_DATE_RE, lambda s: s),
        ("currency", _CURRENCY_RE, normalize_numeric),
        ("percent", _PERCENT_RE, normalize_numeric),
    ):
        for m in regex.finditer(text):
            if overlaps(m.start(), m.end()):
                continue
            raw = m.group(0)
            facts.append(ExtractedFact(kind=kind, raw=raw, normalized=norm_fn(raw)))
            seen_spans.append((m.start(), m.end()))

    for m in _NUMBER_RE.finditer(text):
        if overlaps(m.start(), m.end()):
            continue
        raw = m.group(0)
        norm = normalize_numeric(raw)
        if not include_small_numbers:
            try:
                num = float(norm)
                if num.is_integer() and 0 <= num <= 10 and "." not in raw and "," not in raw:
                    continue
            except ValueError:
                continue
        facts.append(ExtractedFact(kind="number", raw=raw, normalized=norm))
        seen_spans.append((m.start(), m.end()))

    return facts


def numeric_values_in(text: str) -> set[str]:
    """Return canonical numeric/date/ID/URL values present in source text."""
    return {f.normalized for f in extract_facts(text, include_small_numbers=True)}
