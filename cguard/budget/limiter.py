"""Sliding-window rate limits, session budgets, mutation ceilings & loop detection."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass

from cguard.policy.ast import BudgetConfig
from cguard.types import Decision, Finding, SideEffect, ToolCall

_MUTATING_EFFECTS = frozenset(
    {
        SideEffect.WRITE,
        SideEffect.DELETE,
        SideEffect.EXEC,
        SideEffect.FINANCIAL,
        SideEffect.COMMUNICATION,
        SideEffect.EXTERNAL_NETWORK,
    }
)


@dataclass
class _SessionState:
    timestamps: deque[float]
    total_calls: int = 0
    total_cost_usd: float = 0.0
    total_mutations: int = 0
    fingerprint_counts: dict[str, int] | None = None

    def __post_init__(self) -> None:
        if self.fingerprint_counts is None:
            self.fingerprint_counts = {}


class BudgetLimiter:
    """Thread-safe per-session rate, spend, mutation, and infinite-loop limiter."""

    def __init__(self, config: BudgetConfig) -> None:
        self.config = config
        self._lock = threading.Lock()
        self._sessions: dict[str, _SessionState] = defaultdict(lambda: _SessionState(deque()))

    def check_and_record(self, call: ToolCall, *, now: float | None = None, dry_run: bool = False) -> list[Finding]:
        ts = time.time() if now is None else now
        cfg = self.config
        findings: list[Finding] = []

        with self._lock:
            state = self._sessions[call.session_id]
            window = max(1.0, cfg.window_seconds)
            cutoff = ts - window
            while state.timestamps and state.timestamps[0] < cutoff:
                state.timestamps.popleft()

            # 1. Sliding-window rate limit
            if cfg.max_calls_per_minute is not None and len(state.timestamps) >= cfg.max_calls_per_minute:
                findings.append(
                    Finding(
                        code="BUDGET_RATE_LIMIT",
                        category="budget",
                        severity="high",
                        message=f"Rate limit exceeded ({cfg.max_calls_per_minute} calls / {int(window)}s)",
                        path=call.session_id,
                        evidence=f"{len(state.timestamps)} calls in window",
                        action=Decision.DENY,
                    )
                )

            # 2. Session total call cap
            if cfg.max_tool_calls_per_session is not None and state.total_calls >= cfg.max_tool_calls_per_session:
                findings.append(
                    Finding(
                        code="BUDGET_MAX_CALLS",
                        category="budget",
                        severity="high",
                        message=f"Session tool-call cap exceeded ({cfg.max_tool_calls_per_session})",
                        path=call.session_id,
                        evidence=str(state.total_calls),
                        action=Decision.DENY,
                    )
                )

            # 3. Session USD spend cap
            projected_cost = state.total_cost_usd + max(0.0, call.estimated_cost_usd)
            if cfg.max_cost_usd_per_session is not None and projected_cost > cfg.max_cost_usd_per_session:
                findings.append(
                    Finding(
                        code="BUDGET_MAX_COST",
                        category="budget",
                        severity="high",
                        message=(
                            f"Projected cost ${projected_cost:.2f} exceeds session budget "
                            f"${cfg.max_cost_usd_per_session:.2f}"
                        ),
                        path=call.session_id,
                        evidence=f"${projected_cost:.2f}",
                        action=Decision.DENY,
                    )
                )

            # 4. Cumulative side-effect mutation ceiling
            is_mutation = call.side_effect in _MUTATING_EFFECTS or any(
                call.name.endswith(sfx)
                for sfx in (".write", ".delete", ".update", ".create", ".send", ".push", ".refund", ".pay")
            )
            if (
                cfg.max_mutations_per_session is not None
                and is_mutation
                and state.total_mutations >= cfg.max_mutations_per_session
            ):
                findings.append(
                    Finding(
                        code="BUDGET_MAX_MUTATIONS",
                        category="budget",
                        severity="high",
                        message=f"Session mutation ceiling exceeded ({cfg.max_mutations_per_session})",
                        path=call.session_id,
                        evidence=str(state.total_mutations),
                        action=Decision.REVIEW,
                    )
                )

            # 5. Infinite retry / loop thrash detector
            fp = call.fingerprint()
            assert state.fingerprint_counts is not None
            seen_count = state.fingerprint_counts.get(fp, 0)
            if (
                cfg.max_repeated_identical_calls is not None
                and seen_count >= cfg.max_repeated_identical_calls
            ):
                findings.append(
                    Finding(
                        code="BUDGET_LOOP_DETECTED",
                        category="budget",
                        severity="high",
                        message=(
                            f"Repeated identical call to {call.name!r} detected "
                            f"({seen_count + 1}x; limit {cfg.max_repeated_identical_calls})"
                        ),
                        path=call.name,
                        evidence=fp,
                        action=Decision.DENY,
                    )
                )

            # Record usage only when not dry-run and not hard-denied
            if not dry_run and not any(f.action == Decision.DENY for f in findings):
                state.timestamps.append(ts)
                state.total_calls += 1
                state.total_cost_usd += max(0.0, call.estimated_cost_usd)
                if is_mutation:
                    state.total_mutations += 1
                state.fingerprint_counts[fp] = seen_count + 1

        return findings

    def session_stats(self, session_id: str) -> dict[str, int | float]:
        with self._lock:
            state = self._sessions.get(session_id)
            if not state:
                return {"calls": 0, "cost_usd": 0.0, "mutations": 0, "unique_calls": 0}
            return {
                "calls": state.total_calls,
                "cost_usd": round(state.total_cost_usd, 4),
                "mutations": state.total_mutations,
                "unique_calls": len(state.fingerprint_counts or {}),
            }

    def reset(self, session_id: str | None = None) -> None:
        with self._lock:
            if session_id is None:
                self._sessions.clear()
            else:
                self._sessions.pop(session_id, None)
