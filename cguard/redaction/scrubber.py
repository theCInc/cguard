"""High-precision secret & PII detector with optional reversible tokenization."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from cguard.errors import RedactionError
from cguard.types import Decision, Finding


@dataclass(frozen=True, slots=True)
class SecretPattern:
    code: str
    label: str
    severity: str
    pattern: re.Pattern[str]
    validator: Callable[[str], bool] | None = None


def luhn_valid(digits_str: str) -> bool:
    """Validate payment card numbers with the Luhn mod-10 checksum."""
    digits = [int(ch) for ch in digits_str if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    for idx, d in enumerate(reversed(digits)):
        if idx % 2 == 1:
            doubled = d * 2
            total += doubled - 9 if doubled > 9 else doubled
        else:
            total += d
    return total % 10 == 0


def _ssn_valid(raw: str) -> bool:
    parts = raw.split("-")
    if len(parts) != 3:
        return False
    area, group, serial = parts
    if area in ("000", "666") or area.startswith("9"):
        return False
    if group == "00" or serial == "0000":
        return False
    return True


DEFAULT_PATTERNS: tuple[SecretPattern, ...] = (
    SecretPattern(
        "SEC_PEM_PRIVATE_KEY",
        "PRIVATE_KEY",
        "critical",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----[\s\S]{16,}?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
        ),
    ),
    SecretPattern(
        "SEC_AWS_ACCESS_KEY",
        "AWS_KEY",
        "critical",
        re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
    ),
    SecretPattern(
        "SEC_OPENAI_KEY",
        "API_KEY",
        "critical",
        re.compile(r"\bsk-(?:proj-|svcacct-|ant-)?[A-Za-z0-9_-]{20,}\b"),
    ),
    SecretPattern(
        "SEC_GITHUB_TOKEN",
        "GITHUB_TOKEN",
        "critical",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{28,}|github_pat_[A-Za-z0-9_]{30,})\b"),
    ),
    SecretPattern(
        "SEC_SLACK_TOKEN",
        "SLACK_TOKEN",
        "critical",
        re.compile(r"\bxox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{20,}\b"),
    ),
    SecretPattern(
        "SEC_STRIPE_KEY",
        "STRIPE_KEY",
        "critical",
        re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,}\b"),
    ),
    SecretPattern(
        "SEC_JWT",
        "JWT",
        "high",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    SecretPattern(
        "SEC_BEARER_ASSIGN",
        "BEARER_TOKEN",
        "high",
        re.compile(r"(?<=Bearer\s)[A-Za-z0-9._~+/=-]{20,}"),
    ),
    SecretPattern(
        "PII_CREDIT_CARD",
        "CREDIT_CARD",
        "high",
        re.compile(r"\b(?:\d[ -]?){13,18}\d\b"),
        validator=luhn_valid,
    ),
    SecretPattern(
        "PII_SSN",
        "SSN",
        "high",
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        validator=_ssn_valid,
    ),
    SecretPattern(
        "PII_EMAIL",
        "EMAIL",
        "medium",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
)


@dataclass(frozen=True, slots=True)
class RedactionResult:
    """Result returned by ``Scrubber.scrub`` or ``Scrubber.scrub_text``."""

    value: Any
    findings: tuple[Finding, ...]
    redacted_count: int

    @property
    def has_findings(self) -> bool:
        return self.redacted_count > 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "redacted_count": self.redacted_count,
            "value": self.value,
            "findings": [f.to_dict() for f in self.findings],
        }


class Scrubber:
    """Detects and masks secrets and PII with optional reversible vault tokens."""

    def __init__(
        self,
        *,
        patterns: tuple[SecretPattern, ...] = DEFAULT_PATTERNS,
        include_emails: bool = True,
        reversible: bool = False,
        token_prefix: str = "CG",
    ) -> None:
        self._patterns = tuple(
            p for p in patterns if include_emails or p.code != "PII_EMAIL"
        )
        self._reversible = reversible
        self._token_prefix = token_prefix
        self._vault: dict[str, str] = {}
        self._reverse_map: dict[str, str] = {}

    def _make_token(self, label: str, raw: str) -> str:
        if not self._reversible:
            digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:6]
            return f"[REDACTED:{label}:{digest}]"
        if raw in self._reverse_map:
            return self._reverse_map[raw]
        digest = hashlib.sha256(f"{label}:{raw}".encode("utf-8")).hexdigest()[:10]
        token = f"<{self._token_prefix}:{label}:{digest}>"
        self._vault[token] = raw
        self._reverse_map[raw] = token
        return token

    def scrub_text(self, text: str, *, path: str = "") -> RedactionResult:
        if not text:
            return RedactionResult(value=text, findings=(), redacted_count=0)

        out = text
        findings: list[Finding] = []
        count = 0

        for spec in self._patterns:
            def replace(match: re.Match[str], s: SecretPattern = spec) -> str:
                nonlocal count
                raw = match.group(0)
                if raw.startswith("[REDACTED:") or raw.startswith(f"<{self._token_prefix}:"):
                    return raw
                if s.validator is not None and not s.validator(raw):
                    return raw
                count += 1
                token = self._make_token(s.label, raw)
                preview = raw[:4] + "…" if len(raw) > 8 else "…"
                findings.append(
                    Finding(
                        code=s.code,
                        category="redaction",
                        severity=s.severity,
                        message=f"Redacted {s.label} value",
                        path=path,
                        evidence=preview,
                        action=Decision.REDACT,
                    )
                )
                return token

            out = spec.pattern.sub(replace, out)

        return RedactionResult(value=out, findings=tuple(findings), redacted_count=count)

    def scrub(self, obj: Any, *, path: str = "") -> RedactionResult:
        """Recursively redact secrets/PII across nested strings, lists, and dicts."""
        findings: list[Finding] = []
        total = 0

        def walk(val: Any, cur: str) -> Any:
            nonlocal total
            if isinstance(val, str):
                res = self.scrub_text(val, path=cur)
                total += res.redacted_count
                findings.extend(res.findings)
                return res.value
            if isinstance(val, dict):
                return {k: walk(v, f"{cur}.{k}" if cur else str(k)) for k, v in val.items()}
            if isinstance(val, list):
                return [walk(v, f"{cur}[{i}]") for i, v in enumerate(val)]
            if isinstance(val, tuple):
                return tuple(walk(v, f"{cur}[{i}]") for i, v in enumerate(val))
            return val

        redacted = walk(obj, path)
        return RedactionResult(value=redacted, findings=tuple(findings), redacted_count=total)

    def detokenize(self, text: str) -> str:
        """Restore original values for reversible tokens issued by this scrubber."""
        if not self._reversible:
            raise RedactionError("Cannot detokenize with a non-reversible scrubber")
        out = text
        for token, raw in self._vault.items():
            if token in out:
                out = out.replace(token, raw)
        return out

    def clear_vault(self) -> None:
        self._vault.clear()
        self._reverse_map.clear()
