"""Formal information-flow trust lattice helpers."""

from __future__ import annotations

from collections.abc import Iterable

from cguard.types import TaintLabel, TrustLevel


def combine_trust(*levels: TrustLevel) -> TrustLevel:
    """Least-upper-bound in taint space == least-trusted level (minimum rank)."""
    if not levels:
        return TrustLevel.SYSTEM
    return min(levels)


def merge_labels(labels: Iterable[TaintLabel], *, default_source: str = "derived") -> TaintLabel:
    """Propagate provenance across derived values: trust degrades to least-trusted input."""
    materialized = list(labels)
    if not materialized:
        return TaintLabel(trust=TrustLevel.SYSTEM, source=default_source)
    min_trust = min(lbl.trust for lbl in materialized)
    tags: set[str] = set()
    sources: list[str] = []
    origin_ids: list[str] = []
    for lbl in materialized:
        tags.update(lbl.tags)
        if lbl.source not in sources:
            sources.append(lbl.source)
        if lbl.origin_id and lbl.origin_id not in origin_ids:
            origin_ids.append(lbl.origin_id)
    joined_source = sources[0] if len(sources) == 1 else f"merged({','.join(sources[:4])})"
    return TaintLabel(
        trust=min_trust,
        source=joined_source,
        tags=frozenset(tags),
        origin_id=origin_ids[0] if len(origin_ids) == 1 else None,
        timestamp=max(lbl.timestamp for lbl in materialized),
    )


def can_flow(source_trust: TrustLevel, min_required_trust: TrustLevel) -> bool:
    """Return True iff data at ``source_trust`` may enter a sink requiring ``min_required_trust``."""
    return source_trust >= min_required_trust


def is_tainted(label: TaintLabel | TrustLevel, *, threshold: TrustLevel = TrustLevel.INTERNAL_TOOL) -> bool:
    """Return True when trust is strictly below ``threshold`` (default: external/untrusted)."""
    trust = label.trust if isinstance(label, TaintLabel) else label
    return trust < threshold
