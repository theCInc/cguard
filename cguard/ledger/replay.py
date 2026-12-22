"""Deterministic flight recorder & policy regression replay engine."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cguard.errors import ReplayError
from cguard.ledger.store import AuditLedger, LedgerEvent
from cguard.policy.ast import Policy
from cguard.policy.engine import PolicyEngine
from cguard.taint.injection import InjectionDetector
from cguard.types import Decision, ToolCall


@dataclass(frozen=True, slots=True)
class ReplayDiffItem:
    seq: int
    tool: str
    session_id: str
    old_decision: Decision
    new_decision: Decision
    old_reason: str
    new_reason: str
    new_rules: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "tool": self.tool,
            "session_id": self.session_id,
            "old_decision": self.old_decision.value,
            "new_decision": self.new_decision.value,
            "change": f"{self.old_decision.value}->{self.new_decision.value}",
            "old_reason": self.old_reason,
            "new_reason": self.new_reason,
            "new_rules": list(self.new_rules),
        }


@dataclass(frozen=True, slots=True)
class ReplayReport:
    policy_id: str
    policy_version: str
    total_events: int
    replayed_tool_calls: int
    unchanged: int
    tightened: int
    relaxed: int
    diffs: tuple[ReplayDiffItem, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "total_events": self.total_events,
            "replayed_tool_calls": self.replayed_tool_calls,
            "unchanged": self.unchanged,
            "tightened": self.tightened,
            "relaxed": self.relaxed,
            "diff_count": len(self.diffs),
            "diffs": [d.to_dict() for d in self.diffs],
        }


class ReplayEngine:
    """Re-evaluates historical tool-call traces against a candidate policy version."""

    def __init__(self, policy: Policy) -> None:
        self.policy = policy
        self._engine = PolicyEngine(policy)
        self._injector = InjectionDetector(threshold=policy.injection_threshold)

    def replay_events(self, events: list[LedgerEvent]) -> ReplayReport:
        diffs: list[ReplayDiffItem] = []
        unchanged = 0
        tightened = 0
        relaxed = 0
        replayed = 0

        for ev in events:
            if ev.event_type != "tool_call":
                continue
            replayed += 1
            call = ToolCall.from_dict(ev.payload)
            old_v = ev.verdict
            old_dec = Decision(str(old_v.get("decision", "allow")))
            old_reason = str(old_v.get("reason", ""))
            taint_summary = dict(old_v.get("taint_summary") or {}) or None

            verdict = self._engine.evaluate(call, taint_summary=taint_summary)
            new_dec = verdict.decision
            new_reason = verdict.reason

            if self.policy.scan_injection:
                inj = self._injector.scan_object(call.arguments)
                if inj.detected and Decision.DENY.severity > new_dec.severity:
                    new_dec = Decision.DENY
                    new_reason = f"Prompt injection detected (score={inj.score:.2f})"

            if new_dec == old_dec:
                unchanged += 1
            else:
                if new_dec.severity > old_dec.severity:
                    tightened += 1
                else:
                    relaxed += 1
                diffs.append(
                    ReplayDiffItem(
                        seq=ev.seq,
                        tool=call.name,
                        session_id=call.session_id,
                        old_decision=old_dec,
                        new_decision=new_dec,
                        old_reason=old_reason,
                        new_reason=new_reason,
                        new_rules=verdict.matched_rules,
                    )
                )

        return ReplayReport(
            policy_id=self.policy.policy_id,
            policy_version=self.policy.version,
            total_events=len(events),
            replayed_tool_calls=replayed,
            unchanged=unchanged,
            tightened=tightened,
            relaxed=relaxed,
            diffs=tuple(diffs),
        )

    def replay_ledger(self, ledger: AuditLedger, *, session_id: str | None = None) -> ReplayReport:
        events = ledger.query(session_id=session_id, event_type="tool_call", limit=1_000_000)
        return self.replay_events(events)

    def replay_jsonl(self, path: str | Path) -> ReplayReport:
        p = Path(path)
        events: list[LedgerEvent] = []
        try:
            with p.open("r", encoding="utf-8") as f:
                for line_no, raw in enumerate(f, start=1):
                    s = raw.strip()
                    if not s:
                        continue
                    data = json.loads(s)
                    events.append(
                        LedgerEvent(
                            seq=int(data.get("seq", line_no)),
                            event_type=str(data.get("event_type", "tool_call")),
                            session_id=str(data.get("session_id", "default")),
                            timestamp=float(data.get("timestamp", 0.0)),
                            payload=dict(data.get("payload", {})),
                            verdict=dict(data.get("verdict", {})),
                            prev_hash=str(data.get("prev_hash", "")),
                            entry_hash=str(data.get("entry_hash", "")),
                        )
                    )
        except (OSError, json.JSONDecodeError, KeyError, ValueError) as exc:
            raise ReplayError(f"Failed to load replay JSONL {path}: {exc}") from exc
        return self.replay_events(events)
