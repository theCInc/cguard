"""Structured exception hierarchy for cguard."""

from __future__ import annotations

from typing import Any


class CGuardError(Exception):
    """Base exception for all cguard errors."""

    code: str = "CGUARD_ERROR"

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details: dict[str, Any] = details or {}

    def to_dict(self) -> dict[str, Any]:
        return {
            "error": self.code,
            "message": self.message,
            "details": self.details,
        }


class PolicyParseError(CGuardError):
    """Raised when a policy DSL file or declarative JSON policy is invalid."""

    code = "POLICY_PARSE_ERROR"

    def __init__(
        self,
        message: str,
        *,
        line: int | None = None,
        column: int | None = None,
        source: str | None = None,
    ) -> None:
        details: dict[str, Any] = {}
        if line is not None:
            details["line"] = line
        if column is not None:
            details["column"] = column
        if source is not None:
            details["source"] = source
        super().__init__(message, details=details)
        self.line = line
        self.column = column
        self.source = source


class PolicyViolationError(CGuardError):
    """Raised when an enforced call or output is blocked by policy."""

    code = "POLICY_VIOLATION"

    def __init__(self, message: str, *, verdict: Any | None = None) -> None:
        details: dict[str, Any] = {}
        if verdict is not None and hasattr(verdict, "to_dict"):
            details["verdict"] = verdict.to_dict()
        super().__init__(message, details=details)
        self.verdict = verdict


class ReviewRequiredError(CGuardError):
    """Raised when policy requires explicit human sign-off before execution."""

    code = "REVIEW_REQUIRED"

    def __init__(self, message: str, *, verdict: Any | None = None) -> None:
        details: dict[str, Any] = {}
        if verdict is not None and hasattr(verdict, "to_dict"):
            details["verdict"] = verdict.to_dict()
        super().__init__(message, details=details)
        self.verdict = verdict


class SchemaValidationError(CGuardError):
    """Raised when structured output fails schema or invariant validation."""

    code = "SCHEMA_VALIDATION_ERROR"


class GroundingError(CGuardError):
    """Raised when required claims or identifiers lack source evidence."""

    code = "GROUNDING_ERROR"


class TaintViolationError(CGuardError):
    """Raised when untrusted data crosses a protected sink boundary."""

    code = "TAINT_VIOLATION"


class BudgetExceededError(CGuardError):
    """Raised when rate, cost, mutation, or loop thresholds are exceeded."""

    code = "BUDGET_EXCEEDED"


class LedgerIntegrityError(CGuardError):
    """Raised when the hash-chained audit ledger fails tamper verification."""

    code = "LEDGER_INTEGRITY_ERROR"


class ReplayError(CGuardError):
    """Raised when replay artifacts are malformed or cannot be re-evaluated."""

    code = "REPLAY_ERROR"


class RedactionError(CGuardError):
    """Raised when secret/PII redaction or detokenization fails."""

    code = "REDACTION_ERROR"
