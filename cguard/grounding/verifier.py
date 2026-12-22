"""Unified grounding, citation, and hallucination verifier."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from cguard.grounding.evidence import EvidenceStore
from cguard.grounding.numeric import extract_facts, numeric_values_in
from cguard.types import Decision, EvidenceChunk, Finding, ProvenanceSpan

_CITATION_RE = re.compile(r"\[([A-Za-z0-9_.:-]{2,40})\]")
_QUOTE_RE = re.compile(r'"([^"]{16,240})"')


@dataclass(frozen=True, slots=True)
class GroundingReport:
    """Comprehensive grounding & provenance verification report."""

    grounded: bool
    score: float
    verified_claims: int
    total_claims: int
    ungrounded_facts: tuple[str, ...]
    invalid_citations: tuple[str, ...]
    spans: tuple[ProvenanceSpan, ...]
    findings: tuple[Finding, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "grounded": self.grounded,
            "score": round(self.score, 4),
            "verified_claims": self.verified_claims,
            "total_claims": self.total_claims,
            "ungrounded_facts": list(self.ungrounded_facts),
            "invalid_citations": list(self.invalid_citations),
            "spans": [s.to_dict() for s in self.spans],
            "findings": [f.to_dict() for f in self.findings],
        }


class GroundingVerifier:
    """Verifies that claims, numbers, identifiers, URLs, quotes, and citations exist in evidence."""

    def __init__(
        self,
        *,
        min_grounding_score: float = 0.75,
        min_claim_overlap: float = 0.5,
        strict_numbers: bool = True,
        strict_identifiers: bool = True,
        strict_quotes: bool = True,
    ) -> None:
        self.min_grounding_score = min_grounding_score
        self.min_claim_overlap = min_claim_overlap
        self.strict_numbers = strict_numbers
        self.strict_identifiers = strict_identifiers
        self.strict_quotes = strict_quotes

    def verify(
        self,
        output_text: str,
        evidence: EvidenceStore | list[EvidenceChunk] | list[str],
    ) -> GroundingReport:
        store = _as_store(evidence)
        if not output_text or not output_text.strip():
            return GroundingReport(
                grounded=True,
                score=1.0,
                verified_claims=0,
                total_claims=0,
                ungrounded_facts=(),
                invalid_citations=(),
                spans=(),
                findings=(),
            )

        findings: list[Finding] = []
        spans: list[ProvenanceSpan] = []
        invalid_citations: list[str] = []
        ungrounded_facts: list[str] = []

        corpus_lower = store.full_text_lower()
        source_values = numeric_values_in("\n".join(c.text for c in store.chunks))

        # 1. Verify bracketed citations like [doc-1], [INV-104]
        for match in _CITATION_RE.finditer(output_text):
            cite_id = match.group(1)
            # Ignore generic numeric footnotes only if not matching doc IDs unless docs use them
            if cite_id.isdigit() and store.get(cite_id) is None:
                continue
            if store.get(cite_id) is None:
                invalid_citations.append(cite_id)
                findings.append(
                    Finding(
                        code="GRD_INVALID_CITATION",
                        category="grounding",
                        severity="high",
                        message=f"Citation [{cite_id}] does not reference any provided evidence chunk",
                        evidence=cite_id,
                        action=Decision.DENY,
                    )
                )

        # 2. Verify exact quoted excerpts
        if self.strict_quotes:
            for match in _QUOTE_RE.finditer(output_text):
                quote = match.group(1).strip()
                span = store.find_exact(quote)
                if span:
                    spans.append(span)
                else:
                    ungrounded_facts.append(f'"{quote[:60]}"')
                    findings.append(
                        Finding(
                            code="GRD_UNVERIFIED_QUOTE",
                            category="grounding",
                            severity="high",
                            message="Direct quotation not found in source evidence",
                            evidence=quote[:120],
                            action=Decision.REVIEW,
                        )
                    )

        # 3. Verify numbers, currencies, percentages, dates, identifiers, and URLs
        facts = extract_facts(output_text)
        fact_verified = 0
        for fact in facts:
            is_present = (
                fact.normalized in source_values
                or fact.raw.lower() in corpus_lower
                or (fact.kind == "identifier" and fact.raw.lower() in corpus_lower)
            )
            if is_present:
                fact_verified += 1
                span = store.find_exact(fact.raw, min_len=2)
                if span:
                    spans.append(span)
            else:
                ungrounded_facts.append(fact.raw)
                is_strict = (
                    (fact.kind in ("currency", "percent", "number", "date") and self.strict_numbers)
                    or (fact.kind in ("identifier", "url") and self.strict_identifiers)
                )
                if is_strict:
                    findings.append(
                        Finding(
                            code=f"GRD_UNGROUNDED_{fact.kind.upper()}",
                            category="grounding",
                            severity="high" if fact.kind in ("identifier", "url", "currency") else "medium",
                            message=f"{fact.kind.capitalize()} {fact.raw!r} does not appear in source evidence",
                            evidence=fact.raw,
                            action=Decision.DENY if fact.kind in ("identifier", "url") else Decision.REVIEW,
                        )
                    )

        # 4. Sentence-level lexical claim grounding
        sentences = [
            s.strip()
            for s in re.split(r"(?<=[.!?])\s+|\n+", output_text)
            if len(s.strip()) >= 20
        ]
        sent_verified = 0
        for sent in sentences:
            cleaned = _CITATION_RE.sub("", sent).strip()
            span = store.find_best_support(cleaned, min_overlap=self.min_claim_overlap)
            if span:
                sent_verified += 1
                spans.append(span)
            else:
                findings.append(
                    Finding(
                        code="GRD_UNSUPPORTED_CLAIM",
                        category="grounding",
                        severity="medium",
                        message="Claim lacks sufficient support in provided evidence",
                        evidence=cleaned[:140],
                        action=Decision.REVIEW,
                    )
                )

        total_items = len(facts) + len(sentences)
        verified_items = fact_verified + sent_verified
        score = (verified_items / total_items) if total_items > 0 else 1.0

        # Hard failure if any high-severity hallucinated ID/URL/citation or score below threshold
        hard_fail = any(
            f.code in ("GRD_INVALID_CITATION", "GRD_UNGROUNDED_IDENTIFIER", "GRD_UNGROUNDED_URL")
            for f in findings
        )
        grounded = (not hard_fail) and (score >= self.min_grounding_score)

        return GroundingReport(
            grounded=grounded,
            score=score,
            verified_claims=verified_items,
            total_claims=total_items,
            ungrounded_facts=tuple(dict.fromkeys(ungrounded_facts)),
            invalid_citations=tuple(dict.fromkeys(invalid_citations)),
            spans=tuple(_dedupe_spans(spans)),
            findings=tuple(findings),
        )


def _as_store(evidence: EvidenceStore | list[EvidenceChunk] | list[str]) -> EvidenceStore:
    if isinstance(evidence, EvidenceStore):
        return evidence
    store = EvidenceStore()
    for idx, item in enumerate(evidence, start=1):
        if isinstance(item, EvidenceChunk):
            store.add(item)
        else:
            store.add_text(f"doc-{idx}", str(item))
    return store


def _dedupe_spans(spans: list[ProvenanceSpan]) -> list[ProvenanceSpan]:
    seen: set[tuple[str, int, int]] = set()
    out: list[ProvenanceSpan] = []
    for sp in spans:
        key = (sp.doc_id, sp.start, sp.end)
        if key not in seen:
            seen.add(key)
            out.append(sp)
    return out
