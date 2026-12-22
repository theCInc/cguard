"""Core immutable data models shared across all cguard subsystems."""

from __future__ import annotations

import hashlib
import json
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import Any


class TrustLevel(IntEnum):
    """Total-ordered information-flow trust lattice.

    Higher numeric value means MORE trusted. When combining values, the join
    (least-trusted) trust level is ``min(a, b)``.
    """

    UNTRUSTED = 0
    EXTERNAL_DATA = 1
    INTERNAL_TOOL = 2
    VERIFIED_USER = 3
    SYSTEM = 4

    @classmethod
    def from_str(cls, value: str) -> TrustLevel:
        key = value.strip().upper().replace("-", "_")
        if key not in cls.__members__:
            raise ValueError(
                f"Unknown trust level {value!r}; expected one of {', '.join(cls.__members__)}"
            )
        return cls[key]


class Decision(str, Enum):
    """Outcome produced by a policy evaluation or runtime check."""

    ALLOW = "allow"
    REDACT = "redact"
    REVIEW = "review"
    DENY = "deny"

    @property
    def severity(self) -> int:
        return _DECISION_SEVERITY[self]

    @property
    def is_blocking(self) -> bool:
        return self in (Decision.DENY, Decision.REVIEW)

    @classmethod
    def strictest(cls, *decisions: Decision) -> Decision:
        if not decisions:
            return cls.ALLOW
        return max(decisions, key=lambda d: d.severity)


_DECISION_SEVERITY: dict[Decision, int] = {
    Decision.ALLOW: 0,
    Decision.REDACT: 1,
    Decision.REVIEW: 2,
    Decision.DENY: 3,
}


class SideEffect(str, Enum):
    """Declared side-effect class of a tool invocation."""

    READ = "read"
    WRITE = "write"
    DELETE = "delete"
    EXTERNAL_NETWORK = "external_network"
    EXEC = "exec"
    FINANCIAL = "financial"
    COMMUNICATION = "communication"


@dataclass(frozen=True, slots=True)
class TaintLabel:
    """Provenance and taint metadata attached to any data item or field."""

    trust: TrustLevel
    source: str
    tags: frozenset[str] = field(default_factory=frozenset)
    origin_id: str | None = None
    timestamp: float = field(default_factory=time.time)

    def with_tag(self, *new_tags: str) -> TaintLabel:
        return TaintLabel(
            trust=self.trust,
            source=self.source,
            tags=self.tags.union(new_tags),
            origin_id=self.origin_id,
            timestamp=self.timestamp,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "trust": self.trust.name,
            "trust_rank": int(self.trust),
            "source": self.source,
            "tags": sorted(self.tags),
            "origin_id": self.origin_id,
            "timestamp": self.timestamp,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TaintLabel:
        return cls(
            trust=TrustLevel.from_str(str(data["trust"])),
            source=str(data.get("source", "unknown")),
            tags=frozenset(str(t) for t in data.get("tags", ())),
            origin_id=data.get("origin_id"),
            timestamp=float(data.get("timestamp", time.time())),
        )


@dataclass(frozen=True, slots=True)
class EvidenceChunk:
    """Indexed source text chunk used by the grounding verifier."""

    doc_id: str
    text: str
    title: str = ""
    source_uri: str = ""
    trust: TrustLevel = TrustLevel.INTERNAL_TOOL
    metadata: dict[str, Any] = field(default_factory=dict)

    def content_hash(self) -> str:
        return hashlib.sha256(self.text.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        return {
            "doc_id": self.doc_id,
            "title": self.title,
            "source_uri": self.source_uri,
            "trust": self.trust.name,
            "text": self.text,
            "content_hash": self.content_hash(),
            "metadata": self.metadata,
        }


@dataclass(frozen=True, slots=True)
class ProvenanceSpan:
    """Exact character span tying a verified claim back to source evidence."""

    doc_id: str
    start: int
    end: int
    excerpt: str
    confidence: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "doc_id": self.doc_id,
            "start": self.start,
            "end": self.end,
            "excerpt": self.excerpt,
            "confidence": round(self.confidence, 4),
        }


@dataclass(frozen=True, slots=True)
class ToolCall:
    """Normalized representation of an agent tool invocation."""

    name: str
    arguments: dict[str, Any] = field(default_factory=dict)
    call_id: str = field(default_factory=lambda: f"call_{uuid.uuid4().hex[:12]}")
    actor: str = "agent"
    role: str = "assistant"
    session_id: str = "default"
    side_effect: SideEffect | None = None
    estimated_cost_usd: float = 0.0
    metadata: dict[str, Any] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)

    def fingerprint(self) -> str:
        canonical = json.dumps(
            {"name": self.name, "arguments": self.arguments},
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]

    def to_dict(self) -> dict[str, Any]:
        return {
            "call_id": self.call_id,
            "name": self.name,
            "arguments": self.arguments,
            "actor": self.actor,
            "role": self.role,
            "session_id": self.session_id,
            "side_effect": self.side_effect.value if self.side_effect else None,
            "estimated_cost_usd": self.estimated_cost_usd,
            "metadata": self.metadata,
            "timestamp": self.timestamp,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ToolCall:
        se_raw = data.get("side_effect")
        return cls(
            name=str(data["name"]),
            arguments=dict(data.get("arguments", {})),
            call_id=str(data.get("call_id") or f"call_{uuid.uuid4().hex[:12]}"),
            actor=str(data.get("actor", "agent")),
            role=str(data.get("role", "assistant")),
            session_id=str(data.get("session_id", "default")),
            side_effect=SideEffect(se_raw) if se_raw else None,
            estimated_cost_usd=float(data.get("estimated_cost_usd", 0.0)),
            metadata=dict(data.get("metadata", {})),
            timestamp=float(data.get("timestamp", time.time())),
        )


@dataclass(frozen=True, slots=True)
class Finding:
    """Single explainable finding emitted by any detector, validator, or rule."""

    code: str
    category: str
    severity: str
    message: str
    path: str = ""
    evidence: str = ""
    action: Decision = Decision.ALLOW
    rule_id: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "category": self.category,
            "severity": self.severity,
            "message": self.message,
            "path": self.path,
            "evidence": self.evidence,
            "action": self.action.value,
            "rule_id": self.rule_id,
            "metadata": self.metadata,
        }


@dataclass(frozen=True, slots=True)
class RuleTrace:
    """Explains how one policy rule evaluated against an event."""

    rule_id: str
    matched: bool
    action: Decision
    priority: int
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "matched": self.matched,
            "action": self.action.value,
            "priority": self.priority,
            "reason": self.reason,
        }


@dataclass(frozen=True, slots=True)
class Verdict:
    """Final deterministic verdict produced for a tool call or model output."""

    decision: Decision
    reason: str
    findings: tuple[Finding, ...] = ()
    matched_rules: tuple[str, ...] = ()
    rule_traces: tuple[RuleTrace, ...] = ()
    redacted_payload: Any | None = None
    taint_summary: dict[str, Any] = field(default_factory=dict)
    latency_ms: float = 0.0
    policy_id: str = ""
    policy_version: str = ""
    verdict_id: str = field(default_factory=lambda: f"vrd_{uuid.uuid4().hex[:12]}")
    timestamp: float = field(default_factory=time.time)

    @property
    def allowed(self) -> bool:
        return self.decision in (Decision.ALLOW, Decision.REDACT)

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict_id": self.verdict_id,
            "decision": self.decision.value,
            "allowed": self.allowed,
            "reason": self.reason,
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "matched_rules": list(self.matched_rules),
            "findings": [f.to_dict() for f in self.findings],
            "rule_traces": [t.to_dict() for t in self.rule_traces],
            "redacted_payload": self.redacted_payload,
            "taint_summary": self.taint_summary,
            "latency_ms": round(self.latency_ms, 3),
            "timestamp": self.timestamp,
        }


def canonical_json(obj: Any) -> str:
    """Serialize any JSON-like value deterministically for hashing and replay."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def sha256_hex(data: str | bytes) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()
