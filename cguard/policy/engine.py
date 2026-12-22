"""Deterministic policy evaluation engine with explainable rule traces."""

from __future__ import annotations

import re
import time
from typing import Any

from cguard.policy.ast import (
    BinaryExpr,
    BoolLiteral,
    ComparisonExpr,
    ExistsExpr,
    Expr,
    NotExpr,
    Policy,
    Rule,
)
from cguard.types import Decision, Finding, RuleTrace, ToolCall, TrustLevel, Verdict

_MISSING = object()


def _resolve_field(ctx: dict[str, Any], field_path: str) -> Any:
    """Resolve dotted field paths safely (e.g. ``args.amount``, ``taint.sources``)."""
    cur: Any = ctx
    for part in field_path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return _MISSING
    return cur


def _coerce_trust(val: Any) -> int | None:
    if isinstance(val, TrustLevel):
        return int(val)
    if isinstance(val, int) and not isinstance(val, bool):
        return val
    if isinstance(val, str):
        key = val.strip().upper().replace("-", "_")
        if key in TrustLevel.__members__:
            return int(TrustLevel[key])
    return None


def _compare(actual: Any, op: str, expected: Any) -> bool:
    if actual is _MISSING:
        return op == "!=" and expected is not None

    # Allow semantic comparisons on TrustLevel names/ranks
    t_actual = _coerce_trust(actual) if isinstance(actual, (TrustLevel, str)) else None
    t_expected = _coerce_trust(expected) if isinstance(expected, (TrustLevel, str)) else None
    if t_actual is not None and t_expected is not None and op in ("<", "<=", ">", ">=", "==", "!="):
        actual_cmp: Any = t_actual
        expected_cmp: Any = t_expected
    else:
        actual_cmp = actual
        expected_cmp = expected

    if op == "==":
        return actual_cmp == expected_cmp
    if op == "!=":
        return actual_cmp != expected_cmp
    if op in ("<", "<=", ">", ">="):
        if isinstance(actual_cmp, (int, float)) and isinstance(expected_cmp, (int, float)):
            if isinstance(actual_cmp, bool) or isinstance(expected_cmp, bool):
                return False
            if op == "<":
                return actual_cmp < expected_cmp
            if op == "<=":
                return actual_cmp <= expected_cmp
            if op == ">":
                return actual_cmp > expected_cmp
            return actual_cmp >= expected_cmp
        return False
    if op == "in":
        if isinstance(expected, (list, tuple, set, frozenset)):
            return actual in expected
        if isinstance(expected, str) and isinstance(actual, str):
            return actual in expected
        return False
    if op == "not_in":
        if isinstance(expected, (list, tuple, set, frozenset)):
            return actual not in expected
        if isinstance(expected, str) and isinstance(actual, str):
            return actual not in expected
        return True
    if op == "contains":
        if isinstance(actual, (list, tuple, set, frozenset)):
            return expected in actual
        if isinstance(actual, str) and isinstance(expected, str):
            return expected.lower() in actual.lower()
        return False
    if op == "matches":
        if isinstance(actual, str) and isinstance(expected, str):
            return re.search(expected, actual, re.IGNORECASE) is not None
        return False
    if op == "startswith":
        return isinstance(actual, str) and isinstance(expected, str) and actual.startswith(expected)
    if op == "endswith":
        return isinstance(actual, str) and isinstance(expected, str) and actual.endswith(expected)
    return False


def eval_expr(expr: Expr, ctx: dict[str, Any]) -> bool:
    if isinstance(expr, BoolLiteral):
        return expr.value
    if isinstance(expr, NotExpr):
        return not eval_expr(expr.operand, ctx)
    if isinstance(expr, BinaryExpr):
        if expr.op == "and":
            return eval_expr(expr.left, ctx) and eval_expr(expr.right, ctx)
        return eval_expr(expr.left, ctx) or eval_expr(expr.right, ctx)
    if isinstance(expr, ExistsExpr):
        return _resolve_field(ctx, expr.field) is not _MISSING
    if isinstance(expr, ComparisonExpr):
        actual = _resolve_field(ctx, expr.field)
        return _compare(actual, expr.op, expr.value)
    return False


class PolicyEngine:
    """Evaluates rules deterministically by priority descending, then strictest action."""

    def __init__(self, policy: Policy) -> None:
        self.policy = policy
        self._ordered_rules: tuple[Rule, ...] = tuple(
            sorted(
                (r for r in policy.rules if r.enabled),
                key=lambda r: (-r.priority, -r.action.severity, r.rule_id),
            )
        )

    def build_context(
        self,
        call: ToolCall,
        *,
        taint_summary: dict[str, Any] | None = None,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        ts = taint_summary or {
            "effective_trust": TrustLevel.VERIFIED_USER.name,
            "effective_trust_rank": int(TrustLevel.VERIFIED_USER),
            "tags": [],
            "sources": [],
            "is_tainted": False,
            "has_untrusted": False,
        }
        ctx: dict[str, Any] = {
            "tool": call.name,
            "actor": call.actor,
            "role": call.role,
            "session": call.session_id,
            "side_effect": call.side_effect.value if call.side_effect else "",
            "cost": call.estimated_cost_usd,
            "args": call.arguments,
            "metadata": call.metadata,
            "trust": ts.get("effective_trust", TrustLevel.VERIFIED_USER.name),
            "taint": ts,
            "is_tainted": bool(ts.get("is_tainted", False)),
            "has_untrusted": bool(ts.get("has_untrusted", False)),
        }
        if extra:
            ctx.update(extra)
        return ctx

    def evaluate(
        self,
        call: ToolCall,
        *,
        taint_summary: dict[str, Any] | None = None,
        extra_context: dict[str, Any] | None = None,
    ) -> Verdict:
        start = time.perf_counter()
        ctx = self.build_context(call, taint_summary=taint_summary, extra=extra_context)

        traces: list[RuleTrace] = []
        matched: list[Rule] = []
        findings: list[Finding] = []

        for rule in self._ordered_rules:
            hit = eval_expr(rule.condition, ctx)
            traces.append(
                RuleTrace(
                    rule_id=rule.rule_id,
                    matched=hit,
                    action=rule.action,
                    priority=rule.priority,
                    reason=rule.reason,
                )
            )
            if hit:
                matched.append(rule)
                if rule.action != Decision.ALLOW:
                    findings.append(
                        Finding(
                            code=f"POLICY_{rule.action.value.upper()}",
                            category="policy",
                            severity="high" if rule.action == Decision.DENY else "medium",
                            message=rule.reason or f"Matched rule {rule.rule_id}",
                            path=call.name,
                            evidence=rule.rule_id,
                            action=rule.action,
                            rule_id=rule.rule_id,
                        )
                    )

        if matched:
            top_priority = matched[0].priority
            top_group = [r for r in matched if r.priority == top_priority]
            chosen = max(top_group, key=lambda r: r.action.severity)
            final_decision = chosen.action
            reason = chosen.reason or f"Matched rule {chosen.rule_id}"
            matched_ids = tuple(r.rule_id for r in matched)
        else:
            final_decision = self.policy.default_action
            reason = f"Default policy action ({final_decision.value})"
            matched_ids = ()

        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return Verdict(
            decision=final_decision,
            reason=reason,
            findings=tuple(findings),
            matched_rules=matched_ids,
            rule_traces=tuple(traces),
            taint_summary=taint_summary or {},
            latency_ms=elapsed_ms,
            policy_id=self.policy.policy_id,
            policy_version=self.policy.version,
        )
