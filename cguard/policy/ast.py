"""Immutable AST definitions for the declarative cguard Policy DSL."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from cguard.types import Decision


class Expr:
    """Base class for boolean policy expressions."""


@dataclass(frozen=True, slots=True)
class BoolLiteral(Expr):
    value: bool


@dataclass(frozen=True, slots=True)
class NotExpr(Expr):
    operand: Expr


@dataclass(frozen=True, slots=True)
class BinaryExpr(Expr):
    op: str  # "and" | "or"
    left: Expr
    right: Expr


@dataclass(frozen=True, slots=True)
class ComparisonExpr(Expr):
    field: str
    op: str  # == | != | < | <= | > | >= | in | not_in | contains | matches | startswith | endswith
    value: Any


@dataclass(frozen=True, slots=True)
class ExistsExpr(Expr):
    field: str


@dataclass(frozen=True, slots=True)
class Rule:
    rule_id: str
    action: Decision
    condition: Expr
    priority: int = 50
    reason: str = ""
    enabled: bool = True
    tags: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.rule_id,
            "action": self.action.value,
            "priority": self.priority,
            "reason": self.reason,
            "enabled": self.enabled,
            "tags": list(self.tags),
        }


@dataclass(frozen=True, slots=True)
class BudgetConfig:
    max_calls_per_minute: int | None = None
    max_tool_calls_per_session: int | None = None
    max_cost_usd_per_session: float | None = None
    max_mutations_per_session: int | None = None
    max_repeated_identical_calls: int | None = 3
    window_seconds: float = 60.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_calls_per_minute": self.max_calls_per_minute,
            "max_tool_calls_per_session": self.max_tool_calls_per_session,
            "max_cost_usd_per_session": self.max_cost_usd_per_session,
            "max_mutations_per_session": self.max_mutations_per_session,
            "max_repeated_identical_calls": self.max_repeated_identical_calls,
            "window_seconds": self.window_seconds,
        }


@dataclass(frozen=True, slots=True)
class Policy:
    policy_id: str
    version: str = "1.0.0"
    default_action: Decision = Decision.ALLOW
    rules: tuple[Rule, ...] = ()
    description: str = ""
    budget: BudgetConfig = field(default_factory=BudgetConfig)
    scan_injection: bool = True
    redact_secrets: bool = True
    injection_threshold: float = 0.45

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.policy_id,
            "version": self.version,
            "description": self.description,
            "default_action": self.default_action.value,
            "scan_injection": self.scan_injection,
            "redact_secrets": self.redact_secrets,
            "injection_threshold": self.injection_threshold,
            "budget": self.budget.to_dict(),
            "rules": [r.to_dict() for r in self.rules],
        }
