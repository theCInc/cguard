"""Indexed evidence store and span/n-gram matching for grounding checks."""

from __future__ import annotations

import re
from dataclasses import dataclass

from cguard.types import EvidenceChunk, ProvenanceSpan, TrustLevel

_WORD_RE = re.compile(r"[a-z0-9]+")
_STOPWORDS = frozenset(
    {
        "the", "and", "for", "with", "that", "this", "from", "are", "was", "were",
        "been", "have", "has", "had", "not", "but", "into", "about", "than", "then",
        "they", "their", "them", "will", "would", "could", "should", "which", "while",
        "where", "when", "what", "who", "also", "such", "only", "more", "most", "some",
    }
)


def tokenize_content(text: str) -> list[str]:
    return [w for w in _WORD_RE.findall(text.lower()) if len(w) >= 2 and w not in _STOPWORDS]


@dataclass(frozen=True, slots=True)
class ChunkMatch:
    chunk: EvidenceChunk
    span: ProvenanceSpan


class EvidenceStore:
    """In-memory corpus of source evidence chunks supporting exact & lexical lookup."""

    def __init__(self, chunks: list[EvidenceChunk] | None = None) -> None:
        self._chunks: list[EvidenceChunk] = []
        self._by_id: dict[str, EvidenceChunk] = {}
        self._lower_texts: dict[str, str] = {}
        self._token_sets: dict[str, frozenset[str]] = {}
        for ch in chunks or ():
            self.add(ch)

    def add(self, chunk: EvidenceChunk) -> None:
        self._chunks.append(chunk)
        self._by_id[chunk.doc_id] = chunk
        self._lower_texts[chunk.doc_id] = chunk.text.lower()
        self._token_sets[chunk.doc_id] = frozenset(tokenize_content(chunk.text))

    def add_text(
        self,
        doc_id: str,
        text: str,
        *,
        title: str = "",
        source_uri: str = "",
        trust: TrustLevel = TrustLevel.INTERNAL_TOOL,
    ) -> EvidenceChunk:
        chunk = EvidenceChunk(doc_id=doc_id, text=text, title=title, source_uri=source_uri, trust=trust)
        self.add(chunk)
        return chunk

    def get(self, doc_id: str) -> EvidenceChunk | None:
        return self._by_id.get(doc_id)

    @property
    def chunks(self) -> tuple[EvidenceChunk, ...]:
        return tuple(self._chunks)

    def full_text_lower(self) -> str:
        return "\n".join(self._lower_texts.values())

    def find_exact(self, snippet: str, *, min_len: int = 4) -> ProvenanceSpan | None:
        needle = " ".join(snippet.lower().split())
        if len(needle) < min_len:
            return None
        for ch in self._chunks:
            lower = self._lower_texts[ch.doc_id]
            pos = lower.find(snippet.lower().strip())
            if pos >= 0:
                end = pos + len(snippet.strip())
                return ProvenanceSpan(
                    doc_id=ch.doc_id,
                    start=pos,
                    end=end,
                    excerpt=ch.text[pos:end],
                    confidence=1.0,
                )
            # Normalized whitespace fallback
            norm_lower = " ".join(lower.split())
            if needle in norm_lower:
                return ProvenanceSpan(
                    doc_id=ch.doc_id,
                    start=0,
                    end=min(len(ch.text), 200),
                    excerpt=ch.text[:200],
                    confidence=0.95,
                )
        return None

    def find_best_support(self, claim: str, *, min_overlap: float = 0.5) -> ProvenanceSpan | None:
        """Locate the chunk/sentence with the strongest lexical & bigram support for ``claim``."""
        claim_tokens = tokenize_content(claim)
        if not claim_tokens:
            return None
        claim_set = frozenset(claim_tokens)
        claim_bigrams = frozenset(zip(claim_tokens, claim_tokens[1:])) if len(claim_tokens) >= 2 else frozenset()

        best_score = 0.0
        best_span: ProvenanceSpan | None = None

        for ch in self._chunks:
            if not (self._token_sets[ch.doc_id] & claim_set):
                continue
            # Check sentence windows for sharp provenance spans
            for m in re.finditer(r"[^.!?\n]+[.!?]?", ch.text):
                sent = m.group(0).strip()
                if len(sent) < 8:
                    continue
                s_tokens = tokenize_content(sent)
                if not s_tokens:
                    continue
                s_set = frozenset(s_tokens)
                uni = len(claim_set & s_set) / len(claim_set)
                bi = 0.0
                if claim_bigrams and len(s_tokens) >= 2:
                    s_bi = frozenset(zip(s_tokens, s_tokens[1:]))
                    bi = len(claim_bigrams & s_bi) / len(claim_bigrams)
                score = 0.7 * uni + 0.3 * bi if claim_bigrams else uni
                if score > best_score:
                    best_score = score
                    best_span = ProvenanceSpan(
                        doc_id=ch.doc_id,
                        start=m.start(),
                        end=m.end(),
                        excerpt=sent[:240],
                        confidence=min(1.0, score),
                    )

        if best_span and best_score >= min_overlap:
            return best_span
        return None
