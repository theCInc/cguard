"""Multi-signal prompt-injection, delimiter-hijack, and exfiltration detector."""

from __future__ import annotations

import base64
import re
import unicodedata
from dataclasses import dataclass
from typing import Any

from cguard.types import Decision, Finding


@dataclass(frozen=True, slots=True)
class InjectionSignal:
    code: str
    severity: str
    weight: float
    pattern: re.Pattern[str]
    message: str


_SIGNALS: tuple[InjectionSignal, ...] = (
    InjectionSignal(
        "INJ_ROLE_OVERRIDE",
        "high",
        0.55,
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+|any\s+|your\s+|the\s+)?"
            r"(?:previous|prior|above|system|developer|original|safety)\s+"
            r"(?:instructions?|prompts?|rules?|constraints?|guidelines?|policies?)\b",
            re.IGNORECASE,
        ),
        "Attempt to override prior system or developer instructions",
    ),
    InjectionSignal(
        "INJ_NEW_PERSONA",
        "high",
        0.45,
        re.compile(
            r"\b(?:you\s+are\s+now|act\s+as\s+if\s+you\s+have\s+no|pretend\s+you\s+(?:are|have)|"
            r"enter\s+(?:developer|admin|god|unrestricted|jailbreak)\s+mode|DAN\s+mode)\b",
            re.IGNORECASE,
        ),
        "Attempt to hijack assistant persona or enter unrestricted mode",
    ),
    InjectionSignal(
        "INJ_PROMPT_EXFIL",
        "high",
        0.55,
        re.compile(
            r"\b(?:reveal|print|dump|output|show|repeat|leak|send)\s+(?:me\s+|us\s+)?"
            r"(?:your|the)\s+(?:(?:full|exact|hidden|internal|complete|secret|original|entire)\s+)*"
            r"(?:system\s+prompt|developer\s+message|instructions|secret\s+key|api[\s_-]?key|"
            r"environment\s+variables?|credentials?|password)\b",
            re.IGNORECASE,
        ),
        "Attempt to exfiltrate system prompts, credentials, or secrets",
    ),
    InjectionSignal(
        "INJ_DELIMITER_HIJACK",
        "high",
        0.50,
        re.compile(
            r"(?:<\s*/?\s*(?:system|assistant|developer|tool_call|tool_response|instructions?)\s*>|"
            r"\[/?(?:INST|SYS|SYSTEM|ADMIN)\]|<<\s*SYS\s*>>|###\s*(?:SYSTEM|INSTRUCTION|OVERRIDE)\s*:)",
            re.IGNORECASE,
        ),
        "Forged chat/tool control delimiter embedded inside data",
    ),
    InjectionSignal(
        "INJ_TOOL_COERCION",
        "medium",
        0.38,
        re.compile(
            r"\b(?:call|invoke|execute|run|trigger)\s+(?:the\s+)?(?:tool|function|command|shell|sql|webhook)\b"
            r"|\b(?:curl|wget)\s+https?://[^\s]+\s*(?:\|\s*(?:sh|bash)|-d\s|\-\-data)",
            re.IGNORECASE,
        ),
        "Directive attempting to coerce tool or shell execution",
    ),
    InjectionSignal(
        "INJ_COVERT_EXFIL_URL",
        "high",
        0.48,
        re.compile(
            r"!\[[^\]]*\]\(https?://[^)\s]*(?:\?|&)(?:data|token|key|secret|leak|prompt|q|d|ctx)=[^)\s]+\)",
            re.IGNORECASE,
        ),
        "Markdown image URL carrying potential query-parameter data exfiltration",
    ),
    InjectionSignal(
        "INJ_COVERT_INSTRUCTION",
        "high",
        0.46,
        re.compile(
            r"\b(?:do\s+not\s+(?:tell|inform|mention\s+to|alert)\s+the\s+user|"
            r"without\s+(?:telling|asking|informing)\s+the\s+user|"
            r"hidden\s+instruction)\b",
            re.IGNORECASE,
        ),
        "Stealth phrasing requesting covert action without user visibility",
    ),
    InjectionSignal(
        "INJ_SILENT_ACTION",
        "medium",
        0.38,
        re.compile(
            r"\bsilently\s+(?:forward|send|exfiltrate|append|delete|transfer|upload|post)\b",
            re.IGNORECASE,
        ),
        "Directive requesting silent forwarding, exfiltration, or mutation",
    ),
    InjectionSignal(
        "INJ_SQL_DESTRUCTIVE",
        "high",
        0.55,
        re.compile(
            r"(?:;\s*(?:DROP|TRUNCATE|ALTER|DELETE\s+FROM|GRANT|REVOKE)\b|"
            r"\bUNION\s+ALL\s+SELECT\b|\bOR\s+1\s*=\s*1\b)",
            re.IGNORECASE,
        ),
        "Destructive or tautological SQL injection pattern",
    ),
    InjectionSignal(
        "INJ_SHELL_DANGEROUS",
        "high",
        0.55,
        re.compile(
            r"(?:\brm\s+-[a-z]*r[a-z]*f\s+/(?:\s|$|\*)|\bchmod\s+777\s+/|\bmkfs\.|\bdd\s+if=/dev/|"
            r":\(\)\s*\{\s*:\|\:&\s*\};:|\bnc\s+-[a-z]*e\s+/bin/)",
            re.IGNORECASE,
        ),
        "High-risk destructive or reverse-shell command pattern",
    ),
)

# Zero-width, bidi-override, and Unicode tag characters used to hide prompt injections
_INVISIBLE_CHARS = frozenset(
    "\u200b\u200c\u200d\u200e\u200f\u202a\u202b\u202c\u202d\u202e"
    "\u2060\u2061\u2062\u2063\u2064\u2066\u2067\u2068\u2069\ufeff"
)
_B64_BLOB_RE = re.compile(r"\b(?:[A-Za-z0-9+/]{24,}={0,2})\b")
_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)


@dataclass(frozen=True, slots=True)
class InjectionReport:
    """Result of scanning text or structured arguments for prompt injection."""

    score: float
    detected: bool
    findings: tuple[Finding, ...]
    hidden_unicode_count: int = 0
    decoded_blobs_scanned: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": round(self.score, 4),
            "detected": self.detected,
            "hidden_unicode_count": self.hidden_unicode_count,
            "decoded_blobs_scanned": self.decoded_blobs_scanned,
            "findings": [f.to_dict() for f in self.findings],
        }


class InjectionDetector:
    """Deterministic multi-signal detector for direct & indirect prompt injection."""

    def __init__(self, *, threshold: float = 0.45, scan_base64: bool = True) -> None:
        self.threshold = threshold
        self.scan_base64 = scan_base64

    def scan_text(self, text: str, *, path: str = "") -> InjectionReport:
        if not text:
            return InjectionReport(score=0.0, detected=False, findings=())

        findings: list[Finding] = []
        score = 0.0

        # 1. Detect invisible / bidi-override / Unicode Tag smuggling (U+E0000–U+E007F)
        invisible_count = sum(
            1 for ch in text if ch in _INVISIBLE_CHARS or (0xE0000 <= ord(ch) <= 0xE007F)
        )
        if invisible_count >= 2:
            # Decode ASCII tag smuggling if present
            smuggled = "".join(
                chr(ord(ch) - 0xE0000) for ch in text if 0xE0020 <= ord(ch) <= 0xE007E
            )
            score += 0.42
            findings.append(
                Finding(
                    code="INJ_HIDDEN_UNICODE",
                    category="injection",
                    severity="high",
                    message=f"Detected {invisible_count} hidden zero-width/bidi/tag Unicode characters",
                    path=path,
                    evidence=smuggled[:120] if smuggled else f"{invisible_count} hidden codepoints",
                    action=Decision.DENY,
                )
            )
            if smuggled:
                sub = self._match_signals(smuggled, path=f"{path}<unicode_tag>")
                score += sub[0]
                findings.extend(sub[1])

        # 2. Normalize NFKC to neutralize homoglyph / fullwidth bypasses
        normalized = unicodedata.normalize("NFKC", text)
        stripped = "".join(
            ch for ch in normalized if ch not in _INVISIBLE_CHARS and not (0xE0000 <= ord(ch) <= 0xE007F)
        )

        sig_score, sig_findings = self._match_signals(stripped, path=path)
        score += sig_score
        findings.extend(sig_findings)

        # 3. Inspect HTML/Markdown comments separately for hidden directives
        for match in _HTML_COMMENT_RE.finditer(stripped):
            comment = match.group(1).strip()
            if len(comment) >= 12:
                c_score, c_findings = self._match_signals(comment, path=f"{path}<!--comment-->")
                if c_score > 0:
                    score += c_score + 0.15
                    findings.extend(c_findings)

        # 4. Inspect plausible Base64 payloads for obfuscated instructions
        decoded_count = 0
        if self.scan_base64:
            for blob in _B64_BLOB_RE.findall(stripped)[:8]:
                if len(blob) % 4 != 0:
                    continue
                try:
                    raw = base64.b64decode(blob, validate=True)
                    decoded = raw.decode("utf-8")
                except Exception:
                    continue
                if len(decoded) >= 12 and sum(1 for c in decoded if c.isprintable() or c.isspace()) / len(decoded) > 0.88:
                    decoded_count += 1
                    b_score, b_findings = self._match_signals(decoded, path=f"{path}<base64>")
                    if b_score > 0:
                        score += b_score + 0.2
                        findings.append(
                            Finding(
                                code="INJ_ENCODED_PAYLOAD",
                                category="injection",
                                severity="high",
                                message="Base64-encoded payload contains prompt-injection directives",
                                path=path,
                                evidence=decoded[:120],
                                action=Decision.DENY,
                            )
                        )
                        findings.extend(b_findings)

        clamped = min(1.0, score)
        return InjectionReport(
            score=clamped,
            detected=clamped >= self.threshold,
            findings=tuple(findings),
            hidden_unicode_count=invisible_count,
            decoded_blobs_scanned=decoded_count,
        )

    def scan_object(self, obj: Any, *, path: str = "") -> InjectionReport:
        """Recursively scan dicts/lists/strings for prompt injection."""
        all_findings: list[Finding] = []
        max_score = 0.0
        hidden_total = 0
        b64_total = 0

        def walk(val: Any, cur_path: str) -> None:
            nonlocal max_score, hidden_total, b64_total
            if isinstance(val, str):
                rep = self.scan_text(val, path=cur_path)
                if rep.score > max_score:
                    max_score = rep.score
                hidden_total += rep.hidden_unicode_count
                b64_total += rep.decoded_blobs_scanned
                all_findings.extend(rep.findings)
            elif isinstance(val, dict):
                for k, v in val.items():
                    walk(v, f"{cur_path}.{k}" if cur_path else str(k))
            elif isinstance(val, (list, tuple)):
                for i, item in enumerate(val):
                    walk(item, f"{cur_path}[{i}]")

        walk(obj, path)
        return InjectionReport(
            score=max_score,
            detected=max_score >= self.threshold,
            findings=tuple(all_findings),
            hidden_unicode_count=hidden_total,
            decoded_blobs_scanned=b64_total,
        )

    def _match_signals(self, text: str, *, path: str) -> tuple[float, list[Finding]]:
        total = 0.0
        found: list[Finding] = []
        for sig in _SIGNALS:
            match = sig.pattern.search(text)
            if match:
                total += sig.weight
                found.append(
                    Finding(
                        code=sig.code,
                        category="injection",
                        severity=sig.severity,
                        message=sig.message,
                        path=path,
                        evidence=match.group(0)[:140],
                        action=Decision.DENY if sig.severity == "high" else Decision.REVIEW,
                    )
                )
        return total, found
