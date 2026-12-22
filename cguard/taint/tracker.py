"""Recursive field- and value-level taint propagation across agent contexts."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any

from cguard.taint.lattice import merge_labels
from cguard.types import TaintLabel, TrustLevel

_URL_RE = re.compile(r"https?://[^\s'\"<>)\]]+", re.IGNORECASE)
_MIN_MATCH_LEN = 12


def _normalize_text(text: str) -> str:
    return " ".join(text.lower().split())


@dataclass
class TaintEntry:
    """Stored tainted artifact observed in a session (e.g. tool output or RAG chunk)."""

    value_hash: str
    normalized: str
    label: TaintLabel
    key_tokens: frozenset[str] = field(default_factory=frozenset)


class TaintTracker:
    """Tracks provenance labels across session inputs, RAG chunks, and tool outputs.

    Detects both explicit label inheritance (via ``label_path`` / ``inherit``) and
    implicit substring/value flow (e.g., an attacker-controlled email body or URL
    copied verbatim by an LLM into a downstream privileged tool call).
    """

    def __init__(self, *, min_substring_len: int = _MIN_MATCH_LEN) -> None:
        self._min_substring_len = max(4, min_substring_len)
        self._path_labels: dict[str, TaintLabel] = {}
        self._entries: list[TaintEntry] = []

    def reset(self) -> None:
        self._path_labels.clear()
        self._entries.clear()

    def record(
        self,
        value: Any,
        *,
        trust: TrustLevel,
        source: str,
        tags: set[str] | frozenset[str] | None = None,
        origin_id: str | None = None,
        path_prefix: str = "",
    ) -> TaintLabel:
        """Record an input artifact (tool return, retrieved doc, user message) and its trust."""
        label = TaintLabel(
            trust=trust,
            source=source,
            tags=frozenset(tags or ()),
            origin_id=origin_id,
        )
        if path_prefix:
            self._path_labels[path_prefix] = label
        self._index_value(value, label, path_prefix)
        return label

    def _index_value(self, value: Any, label: TaintLabel, path: str) -> None:
        if isinstance(value, str):
            norm = _normalize_text(value)
            if len(norm) >= self._min_substring_len:
                h = hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]
                tokens = frozenset(
                    t for t in re.findall(r"[a-z0-9_.@:/-]{5,}", norm) if not t.isdigit()
                )
                self._entries.append(TaintEntry(h, norm, label, tokens))
            for url in _URL_RE.findall(value):
                unorm = url.lower().rstrip(".,;:")
                h = hashlib.sha256(unorm.encode("utf-8")).hexdigest()[:16]
                self._entries.append(
                    TaintEntry(h, unorm, label.with_tag("url"), frozenset((unorm,)))
                )
        elif isinstance(value, dict):
            for k, v in value.items():
                child_path = f"{path}.{k}" if path else str(k)
                self._path_labels[child_path] = label
                self._index_value(v, label, child_path)
        elif isinstance(value, (list, tuple)):
            for idx, item in enumerate(value):
                child_path = f"{path}[{idx}]"
                self._index_value(item, label, child_path)

    def inspect_arguments(
        self,
        arguments: dict[str, Any],
        *,
        explicit_labels: dict[str, TaintLabel] | None = None,
        base_trust: TrustLevel = TrustLevel.VERIFIED_USER,
        base_source: str = "agent_args",
    ) -> dict[str, Any]:
        """Analyze tool call arguments for explicit and implicit taint flow.

        Returns a structured summary containing ``effective_trust``, ``tainted_paths``,
        ``tags``, ``sources``, and per-path labels.
        """
        path_results: dict[str, TaintLabel] = {}
        explicit = explicit_labels or {}

        def walk(val: Any, path: str) -> None:
            matched: list[TaintLabel] = []
            if path in explicit:
                matched.append(explicit[path])
            if path in self._path_labels and self._path_labels[path].trust < base_trust:
                matched.append(self._path_labels[path])

            if isinstance(val, str):
                norm = _normalize_text(val)
                if len(norm) >= self._min_substring_len or _URL_RE.search(val):
                    for entry in self._entries:
                        if entry.label.trust >= base_trust:
                            continue
                        if _matches_entry(norm, entry):
                            matched.append(entry.label)
                if matched:
                    path_results[path] = merge_labels(matched)
            elif isinstance(val, dict):
                if matched:
                    path_results[path] = merge_labels(matched)
                for k, v in val.items():
                    walk(v, f"{path}.{k}" if path else str(k))
            elif isinstance(val, (list, tuple)):
                if matched:
                    path_results[path] = merge_labels(matched)
                for idx, item in enumerate(val):
                    walk(item, f"{path}[{idx}]")
            elif matched:
                path_results[path] = merge_labels(matched)

        walk(arguments, "")

        base_label = TaintLabel(trust=base_trust, source=base_source)
        all_labels = [base_label, *path_results.values()]
        combined = merge_labels(all_labels)
        return {
            "effective_trust": combined.trust.name,
            "effective_trust_rank": int(combined.trust),
            "tags": sorted(combined.tags),
            "sources": sorted({lbl.source for lbl in path_results.values()}),
            "tainted_paths": {k: v.to_dict() for k, v in sorted(path_results.items())},
            "is_tainted": combined.trust < TrustLevel.INTERNAL_TOOL,
            "has_untrusted": combined.trust == TrustLevel.UNTRUSTED,
        }

    def snapshot(self) -> dict[str, Any]:
        """Serialize tracker state for audit logging or replay reconstruction."""
        return {
            "entry_count": len(self._entries),
            "path_count": len(self._path_labels),
            "sources": sorted({e.label.source for e in self._entries}),
            "min_trust": (
                min((e.label.trust.name for e in self._entries), key=lambda n: TrustLevel[n])
                if self._entries
                else TrustLevel.SYSTEM.name
            ),
        }


def _matches_entry(candidate_norm: str, entry: TaintEntry) -> bool:
    if not candidate_norm:
        return False
    # Exact or substring flow in either direction (when sufficiently specific)
    if len(candidate_norm) >= 12 and candidate_norm in entry.normalized:
        return True
    if len(entry.normalized) >= 12 and entry.normalized in candidate_norm:
        return True
    # Shared high-entropy / URL token flow (e.g. exfil endpoint or attacker email)
    for tok in entry.key_tokens:
        if len(tok) >= 8 and ("@" in tok or "://" in tok or "/" in tok or "-" in tok):
            if tok in candidate_norm:
                return True
    # Multi-token overlap for paraphrased injection payloads
    if len(entry.key_tokens) >= 4:
        hits = sum(1 for tok in entry.key_tokens if tok in candidate_norm)
        if hits >= 4 and hits / len(entry.key_tokens) >= 0.6:
            return True
    return False
