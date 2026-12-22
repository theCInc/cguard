"""High-level CGuard runtime facade unifying taint, injection, redaction, policy, budget, grounding & ledger."""

from __future__ import annotations

import functools
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, ParamSpec, TypeVar

from cguard.budget.limiter import BudgetLimiter
from cguard.errors import (
    GroundingError,
    PolicyViolationError,
    ReviewRequiredError,
    SchemaValidationError,
)
from cguard.grounding.evidence import EvidenceStore
from cguard.grounding.verifier import GroundingVerifier
from cguard.ledger.replay import ReplayEngine, ReplayReport
from cguard.ledger.store import AuditLedger
from cguard.policy.ast import Policy
from cguard.policy.builtins import get_builtin_policy
from cguard.policy.engine import PolicyEngine
from cguard.policy.parser import load_policy
from cguard.redaction.scrubber import Scrubber
from cguard.schema.repair import extract_json
from cguard.schema.validator import SchemaValidator
from cguard.taint.injection import InjectionDetector
from cguard.taint.tracker import TaintTracker
from cguard.types import (
    Decision,
    EvidenceChunk,
    Finding,
    SideEffect,
    TaintLabel,
    ToolCall,
    TrustLevel,
    Verdict,
)

P = ParamSpec("P")
R = TypeVar("R")


class CGuardSession:
    """Isolated per-conversation / per-workflow session sharing a parent CGuard policy & ledger."""

    def __init__(self, guard: CGuard, session_id: str) -> None:
        self.guard = guard
        self.session_id = session_id
        self.taint = TaintTracker()
        self.evidence = EvidenceStore()

    def ingest_context(
        self,
        value: Any,
        *,
        source: str,
        trust: TrustLevel = TrustLevel.EXTERNAL_DATA,
        tags: set[str] | frozenset[str] | None = None,
        doc_id: str | None = None,
    ) -> TaintLabel:
        """Register retrieved RAG chunks, emails, web pages, or tool outputs into session taint & evidence."""
        label = self.taint.record(value, trust=trust, source=source, tags=tags, origin_id=doc_id)
        if isinstance(value, str) and value.strip():
            self.evidence.add_text(doc_id or source, value, trust=trust)
        return label

    def check_tool_call(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
        *,
        side_effect: SideEffect | None = None,
        actor: str = "agent",
        role: str = "assistant",
        estimated_cost_usd: float = 0.0,
        explicit_taint: dict[str, TaintLabel] | None = None,
        dry_run: bool = False,
        enforce: bool = False,
    ) -> Verdict:
        call = ToolCall(
            name=name,
            arguments=arguments or {},
            actor=actor,
            role=role,
            session_id=self.session_id,
            side_effect=side_effect,
            estimated_cost_usd=estimated_cost_usd,
        )
        return self.guard.check_tool_call(
            call,
            tracker=self.taint,
            explicit_taint=explicit_taint,
            dry_run=dry_run,
            enforce=enforce,
        )

    def check_output(
        self,
        output: Any,
        *,
        schema: dict[str, Any] | None = None,
        invariants: list[tuple[str, Callable[[Any], tuple[bool, str] | bool]]] | None = None,
        allow_json_repair: bool = True,
        verify_grounding: bool = False,
        min_grounding_score: float = 0.75,
        enforce: bool = False,
    ) -> Verdict:
        return self.guard.check_output(
            output,
            session_id=self.session_id,
            schema=schema,
            invariants=invariants,
            allow_json_repair=allow_json_repair,
            evidence=self.evidence if verify_grounding else None,
            min_grounding_score=min_grounding_score,
            enforce=enforce,
        )

    def stats(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "budget": self.guard.limiter.session_stats(self.session_id),
            "taint": self.taint.snapshot(),
            "evidence_chunks": len(self.evidence.chunks),
        }


class CGuard:
    """Deterministic runtime firewall for AI agents and structured model outputs."""

    def __init__(
        self,
        policy: Policy | str | Path = "strict_enterprise",
        *,
        ledger_path: str | Path | None = None,
        include_emails_in_redaction: bool = True,
        reversible_redaction: bool = False,
        dry_run: bool = False,
    ) -> None:
        if isinstance(policy, Policy):
            self.policy = policy
        elif isinstance(policy, Path) or (isinstance(policy, str) and ("/" in policy or policy.endswith((".policy", ".json")))):
            self.policy = load_policy(policy)
        else:
            self.policy = get_builtin_policy(policy)

        self.dry_run = dry_run
        self.engine = PolicyEngine(self.policy)
        self.limiter = BudgetLimiter(self.policy.budget)
        self.injector = InjectionDetector(threshold=self.policy.injection_threshold)
        self.scrubber = Scrubber(
            include_emails=include_emails_in_redaction,
            reversible=reversible_redaction,
        )
        self.ledger: AuditLedger | None = (
            AuditLedger(ledger_path, scrubber=self.scrubber) if ledger_path is not None else None
        )
        self.default_tracker = TaintTracker()

    @classmethod
    def from_builtin(cls, name: str, **kwargs: Any) -> CGuard:
        return cls(get_builtin_policy(name), **kwargs)

    @classmethod
    def from_file(cls, path: str | Path, **kwargs: Any) -> CGuard:
        return cls(load_policy(path), **kwargs)

    def session(self, session_id: str) -> CGuardSession:
        return CGuardSession(self, session_id)

    def check_tool_call(
        self,
        call: ToolCall | str,
        arguments: dict[str, Any] | None = None,
        *,
        tracker: TaintTracker | None = None,
        explicit_taint: dict[str, TaintLabel] | None = None,
        dry_run: bool | None = None,
        enforce: bool = False,
        extra_context: dict[str, Any] | None = None,
    ) -> Verdict:
        start = time.perf_counter()
        if isinstance(call, str):
            call = ToolCall(name=call, arguments=arguments or {})

        effective_dry_run = self.dry_run if dry_run is None else dry_run
        active_tracker = tracker or self.default_tracker
        taint_summary = active_tracker.inspect_arguments(
            call.arguments, explicit_labels=explicit_taint
        )

        findings: list[Finding] = []
        decision = Decision.ALLOW
        reason = "Allowed"
        redacted_payload: Any | None = None

        # 1. Prompt-injection scan on tool arguments
        if self.policy.scan_injection:
            inj = self.injector.scan_object(call.arguments)
            findings.extend(inj.findings)
            if inj.detected:
                decision = Decision.strictest(decision, Decision.DENY)
                reason = f"Prompt injection detected (score={inj.score:.2f})"

        # 2. Policy DSL rule evaluation
        pol_verdict = self.engine.evaluate(
            call, taint_summary=taint_summary, extra_context=extra_context
        )
        findings.extend(pol_verdict.findings)
        if pol_verdict.decision.severity > decision.severity:
            decision = pol_verdict.decision
            reason = pol_verdict.reason
        elif decision == Decision.ALLOW and pol_verdict.reason:
            reason = pol_verdict.reason

        # 3. Budget, rate limit, mutation ceiling & loop thrash detection
        budget_findings = self.limiter.check_and_record(call, dry_run=effective_dry_run)
        findings.extend(budget_findings)
        for bf in budget_findings:
            if bf.action.severity > decision.severity:
                decision = bf.action
                reason = bf.message

        # 4. Secret/PII scrubbing
        if self.policy.redact_secrets:
            scrub = self.scrubber.scrub(call.arguments)
            if scrub.has_findings:
                findings.extend(scrub.findings)
                redacted_payload = scrub.value
                if decision == Decision.ALLOW:
                    decision = Decision.REDACT
                    reason = f"Redacted {scrub.redacted_count} sensitive value(s) from tool arguments"

        verdict = Verdict(
            decision=decision,
            reason=reason,
            findings=tuple(findings),
            matched_rules=pol_verdict.matched_rules,
            rule_traces=pol_verdict.rule_traces,
            redacted_payload=redacted_payload,
            taint_summary=taint_summary,
            latency_ms=(time.perf_counter() - start) * 1000.0,
            policy_id=self.policy.policy_id,
            policy_version=self.policy.version,
        )

        if self.ledger is not None and not effective_dry_run:
            self.ledger.record_tool_call(call, verdict)

        if enforce:
            if verdict.decision == Decision.DENY:
                raise PolicyViolationError(verdict.reason, verdict=verdict)
            if verdict.decision == Decision.REVIEW:
                raise ReviewRequiredError(verdict.reason, verdict=verdict)

        return verdict

    def check_output(
        self,
        output: Any,
        *,
        session_id: str = "default",
        schema: dict[str, Any] | None = None,
        invariants: list[tuple[str, Callable[[Any], tuple[bool, str] | bool]]] | None = None,
        allow_json_repair: bool = True,
        evidence: EvidenceStore | list[EvidenceChunk] | list[str] | None = None,
        min_grounding_score: float = 0.75,
        enforce: bool = False,
    ) -> Verdict:
        """Validate model output across schema, invariants, grounding, injection & secret scrubbing."""
        start = time.perf_counter()
        findings: list[Finding] = []
        decision = Decision.ALLOW
        reasons: list[str] = []
        parsed_data = output
        redacted_payload: Any | None = None

        # 1. Schema extraction, optional repair, and Draft-2020-12 validation
        if schema is not None:
            if isinstance(output, str):
                ext = extract_json(output, allow_repair=allow_json_repair)
                if not ext.ok:
                    findings.append(
                        Finding(
                            code="SCHEMA_INVALID_JSON",
                            category="schema",
                            severity="high",
                            message=f"Could not parse JSON output: {ext.error}",
                            action=Decision.DENY,
                        )
                    )
                    decision = Decision.DENY
                    reasons.append("Output is not valid JSON")
                else:
                    parsed_data = ext.data
                    if ext.repairs:
                        findings.append(
                            Finding(
                                code="SCHEMA_REPAIRED_JSON",
                                category="schema",
                                severity="low",
                                message=f"Applied syntactic JSON repair: {', '.join(ext.repairs)}",
                                action=Decision.ALLOW,
                            )
                        )
            if decision != Decision.DENY:
                sv = SchemaValidator(schema, invariants=invariants).validate(parsed_data)
                if not sv.valid:
                    findings.extend(sv.findings)
                    decision = Decision.strictest(decision, Decision.DENY)
                    reasons.append(f"Schema validation failed ({len(sv.findings)} issue(s))")

        # 2. Grounding & citation verification
        if evidence is not None:
            if schema is not None and isinstance(parsed_data, (dict, list)):
                leaf_values: list[str] = []

                def collect_leaves(node: Any) -> None:
                    if isinstance(node, dict):
                        for v in node.values():
                            collect_leaves(v)
                    elif isinstance(node, list):
                        for item in node:
                            collect_leaves(item)
                    elif node is not None and not isinstance(node, bool):
                        leaf_values.append(str(node))

                collect_leaves(parsed_data)
                text_for_ground = " ".join(leaf_values)
                gv = GroundingVerifier(min_grounding_score=min_grounding_score).verify(
                    text_for_ground, evidence
                )
            else:
                text_for_ground = output if isinstance(output, str) else str(parsed_data)
                gv = GroundingVerifier(min_grounding_score=min_grounding_score).verify(
                    text_for_ground, evidence
                )
            if not gv.grounded:
                findings.extend(gv.findings)
                has_deny = any(f.action == Decision.DENY for f in gv.findings)
                grd_dec = Decision.DENY if has_deny else Decision.REVIEW
                decision = Decision.strictest(decision, grd_dec)
                reasons.append(f"Grounding verification failed (score={gv.score:.2f})")

        # 3. Secret/PII scrubbing
        if self.policy.redact_secrets:
            scrub = self.scrubber.scrub(parsed_data)
            if scrub.has_findings:
                findings.extend(scrub.findings)
                redacted_payload = scrub.value
                if decision == Decision.ALLOW:
                    decision = Decision.REDACT
                reasons.append(f"Redacted {scrub.redacted_count} sensitive value(s)")

        verdict = Verdict(
            decision=decision,
            reason="; ".join(reasons) if reasons else "Output verified",
            findings=tuple(findings),
            redacted_payload=redacted_payload,
            latency_ms=(time.perf_counter() - start) * 1000.0,
            policy_id=self.policy.policy_id,
            policy_version=self.policy.version,
        )

        if self.ledger is not None and not self.dry_run:
            self.ledger.append(
                "model_output",
                {"session_id": session_id, "output_preview": str(output)[:500]},
                verdict,
                session_id=session_id,
            )

        if enforce:
            if any(f.category == "schema" and f.action == Decision.DENY for f in findings):
                raise SchemaValidationError(verdict.reason, details=verdict.to_dict())
            if any(f.category == "grounding" and f.action in (Decision.DENY, Decision.REVIEW) for f in findings):
                raise GroundingError(verdict.reason, details=verdict.to_dict())
            if verdict.decision == Decision.DENY:
                raise PolicyViolationError(verdict.reason, verdict=verdict)
            if verdict.decision == Decision.REVIEW:
                raise ReviewRequiredError(verdict.reason, verdict=verdict)

        return verdict

    def wrap_tool(
        self,
        name: str | None = None,
        *,
        side_effect: SideEffect | None = None,
        estimated_cost_usd: float = 0.0,
        session_id: str = "default",
        taint_result_as: TrustLevel | None = None,
    ) -> Callable[[Callable[P, R]], Callable[P, R]]:
        """Decorator enforcing policy checks before a Python tool executes."""

        def decorator(fn: Callable[P, R]) -> Callable[P, R]:
            tool_name = name or fn.__name__

            @functools.wraps(fn)
            def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
                arg_map = dict(kwargs)
                if args:
                    arg_map["_positional"] = list(args)
                call = ToolCall(
                    name=tool_name,
                    arguments=arg_map,
                    side_effect=side_effect,
                    estimated_cost_usd=estimated_cost_usd,
                    session_id=session_id,
                )
                verdict = self.check_tool_call(call, enforce=True)
                if verdict.decision == Decision.REDACT and isinstance(verdict.redacted_payload, dict):
                    clean_kwargs = {
                        k: v for k, v in verdict.redacted_payload.items() if k != "_positional"
                    }
                    result = fn(*args, **clean_kwargs)  # type: ignore[arg-type]
                else:
                    result = fn(*args, **kwargs)
                if taint_result_as is not None:
                    self.default_tracker.record(
                        result, trust=taint_result_as, source=f"tool:{tool_name}"
                    )
                return result

            return wrapper

        return decorator

    def replay(self, candidate_policy: Policy | str | Path) -> ReplayReport:
        """Replay this guard's audit ledger against a candidate policy."""
        if self.ledger is None:
            raise ValueError("Cannot replay without an attached AuditLedger")
        pol = (
            candidate_policy
            if isinstance(candidate_policy, Policy)
            else (
                load_policy(candidate_policy)
                if "/" in str(candidate_policy) or str(candidate_policy).endswith((".policy", ".json"))
                else get_builtin_policy(str(candidate_policy))
            )
        )
        return ReplayEngine(pol).replay_ledger(self.ledger)

    def close(self) -> None:
        if self.ledger is not None:
            self.ledger.close()
