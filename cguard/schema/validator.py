"""Pure-Python JSON Schema Draft-2020-12 subset validator + cross-field invariants."""

from __future__ import annotations

import datetime as _dt
import ipaddress
import math
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from cguard.types import Decision, Finding

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_DATETIME_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:\d{2})?$"
)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _matches_type(value: Any, expected: str) -> bool:
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return _is_int(value)
    if expected == "number":
        return _is_number(value)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "array":
        return isinstance(value, list)
    if expected == "object":
        return isinstance(value, dict)
    if expected == "null":
        return value is None
    return False


def _check_format(value: str, fmt: str) -> bool:
    if fmt == "email":
        return bool(_EMAIL_RE.match(value))
    if fmt == "uuid":
        return bool(_UUID_RE.match(value))
    if fmt == "date":
        if not _DATE_RE.match(value):
            return False
        try:
            _dt.date.fromisoformat(value)
            return True
        except ValueError:
            return False
    if fmt == "date-time":
        if not _DATETIME_RE.match(value):
            return False
        try:
            _dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
            return True
        except ValueError:
            return False
    if fmt == "uri":
        parsed = urlparse(value)
        return parsed.scheme in ("http", "https") and bool(parsed.netloc)
    if fmt == "ipv4":
        try:
            ipaddress.IPv4Address(value)
            return True
        except ValueError:
            return False
    if fmt == "ipv6":
        try:
            ipaddress.IPv6Address(value)
            return True
        except ValueError:
            return False
    return True


InvariantFn = Callable[[Any], tuple[bool, str] | bool]


@dataclass(frozen=True, slots=True)
class SchemaValidationReport:
    """Validation outcome with structured field-level findings."""

    valid: bool
    findings: tuple[Finding, ...]
    data: Any = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "error_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }


class SchemaValidator:
    """Validates LLM structured outputs against JSON Schema Draft-2020-12 subsets.

    Supported keywords: ``type``, ``properties``, ``required``, ``additionalProperties``,
    ``items``, ``prefixItems``, ``minItems``, ``maxItems``, ``uniqueItems``,
    ``minLength``, ``maxLength``, ``pattern``, ``format``, ``enum``, ``const``,
    ``minimum``, ``maximum``, ``exclusiveMinimum``, ``exclusiveMaximum``, ``multipleOf``,
    ``allOf``, ``anyOf``, ``oneOf``, ``not``, ``if``/``then``/``else``, ``$ref``/``$defs``.

    Also accepts user-supplied cross-field business invariants (``invariants``).
    """

    def __init__(
        self,
        schema: dict[str, Any],
        *,
        invariants: list[tuple[str, InvariantFn]] | None = None,
        strict_objects: bool = False,
    ) -> None:
        self.schema = schema
        self._defs: dict[str, Any] = dict(schema.get("$defs") or schema.get("definitions") or {})
        self._invariants: list[tuple[str, InvariantFn]] = list(invariants or ())
        self._strict_objects = strict_objects

    def validate(self, data: Any) -> SchemaValidationReport:
        findings: list[Finding] = []
        self._validate_node(data, self.schema, "$", findings)

        if not findings:
            for name, fn in self._invariants:
                result = fn(data)
                if isinstance(result, tuple):
                    ok, msg = result
                else:
                    ok, msg = bool(result), f"Invariant {name!r} failed"
                if not ok:
                    findings.append(
                        Finding(
                            code="SCHEMA_INVARIANT_FAILED",
                            category="schema",
                            severity="high",
                            message=msg,
                            path="$",
                            evidence=name,
                            action=Decision.DENY,
                        )
                    )

        return SchemaValidationReport(valid=not findings, findings=tuple(findings), data=data)

    def _resolve_ref(self, ref: str) -> dict[str, Any]:
        for prefix in ("#/$defs/", "#/definitions/"):
            if ref.startswith(prefix):
                key = ref[len(prefix) :]
                if key in self._defs:
                    return self._defs[key]
        raise ValueError(f"Unsupported or missing $ref: {ref!r}")

    def _err(self, findings: list[Finding], code: str, path: str, msg: str, evidence: Any = "") -> None:
        findings.append(
            Finding(
                code=code,
                category="schema",
                severity="high",
                message=msg,
                path=path,
                evidence=str(evidence)[:120],
                action=Decision.DENY,
            )
        )

    def _validate_node(
        self, value: Any, schema: dict[str, Any] | bool, path: str, findings: list[Finding]
    ) -> None:
        if isinstance(schema, bool):
            if not schema:
                self._err(findings, "SCHEMA_FALSE", path, "Schema forbids any value here", value)
            return

        if "$ref" in schema:
            self._validate_node(value, self._resolve_ref(schema["$ref"]), path, findings)
            return

        if "const" in schema and value != schema["const"]:
            self._err(
                findings,
                "SCHEMA_CONST",
                path,
                f"Expected constant {schema['const']!r}",
                value,
            )

        if "enum" in schema and not any(
            value == choice and type(value) is type(choice) for choice in schema["enum"]
        ):
            self._err(
                findings,
                "SCHEMA_ENUM",
                path,
                f"Value must be one of {schema['enum']!r}",
                value,
            )

        if "type" in schema:
            expected_types = schema["type"]
            if isinstance(expected_types, str):
                expected_types = [expected_types]
            if not any(_matches_type(value, t) for t in expected_types):
                self._err(
                    findings,
                    "SCHEMA_TYPE",
                    path,
                    f"Expected type {' | '.join(expected_types)}, got {type(value).__name__}",
                    value,
                )
                return

        if isinstance(value, str):
            if "minLength" in schema and len(value) < schema["minLength"]:
                self._err(findings, "SCHEMA_MIN_LENGTH", path, f"Length < minLength ({schema['minLength']})", value)
            if "maxLength" in schema and len(value) > schema["maxLength"]:
                self._err(findings, "SCHEMA_MAX_LENGTH", path, f"Length > maxLength ({schema['maxLength']})", value)
            if "pattern" in schema and not re.search(schema["pattern"], value):
                self._err(findings, "SCHEMA_PATTERN", path, f"Does not match pattern {schema['pattern']!r}", value)
            if "format" in schema and not _check_format(value, schema["format"]):
                self._err(findings, "SCHEMA_FORMAT", path, f"Invalid format {schema['format']!r}", value)

        if _is_number(value):
            if "minimum" in schema and value < schema["minimum"]:
                self._err(findings, "SCHEMA_MINIMUM", path, f"Value {value} < minimum {schema['minimum']}", value)
            if "maximum" in schema and value > schema["maximum"]:
                self._err(findings, "SCHEMA_MAXIMUM", path, f"Value {value} > maximum {schema['maximum']}", value)
            if "exclusiveMinimum" in schema and value <= schema["exclusiveMinimum"]:
                self._err(
                    findings,
                    "SCHEMA_EXCL_MIN",
                    path,
                    f"Value {value} <= exclusiveMinimum {schema['exclusiveMinimum']}",
                    value,
                )
            if "exclusiveMaximum" in schema and value >= schema["exclusiveMaximum"]:
                self._err(
                    findings,
                    "SCHEMA_EXCL_MAX",
                    path,
                    f"Value {value} >= exclusiveMaximum {schema['exclusiveMaximum']}",
                    value,
                )
            if "multipleOf" in schema:
                step = float(schema["multipleOf"])
                if step > 0 and abs((value / step) - round(value / step)) > 1e-9:
                    self._err(findings, "SCHEMA_MULTIPLE", path, f"Value {value} not multiple of {step}", value)

        if isinstance(value, list):
            if "minItems" in schema and len(value) < schema["minItems"]:
                self._err(findings, "SCHEMA_MIN_ITEMS", path, f"Array length < minItems ({schema['minItems']})", len(value))
            if "maxItems" in schema and len(value) > schema["maxItems"]:
                self._err(findings, "SCHEMA_MAX_ITEMS", path, f"Array length > maxItems ({schema['maxItems']})", len(value))
            if schema.get("uniqueItems"):
                seen: list[Any] = []
                for idx, item in enumerate(value):
                    if any(item == prev and type(item) is type(prev) for prev in seen):
                        self._err(findings, "SCHEMA_UNIQUE_ITEMS", f"{path}[{idx}]", "Duplicate item in unique array", item)
                    else:
                        seen.append(item)
            if "prefixItems" in schema:
                for idx, sub in enumerate(schema["prefixItems"]):
                    if idx < len(value):
                        self._validate_node(value[idx], sub, f"{path}[{idx}]", findings)
            if "items" in schema:
                start = len(schema.get("prefixItems", ()))
                for idx in range(start, len(value)):
                    self._validate_node(value[idx], schema["items"], f"{path}[{idx}]", findings)

        if isinstance(value, dict):
            props = schema.get("properties", {})
            for req in schema.get("required", ()):
                if req not in value:
                    self._err(findings, "SCHEMA_REQUIRED", f"{path}.{req}", f"Missing required property {req!r}")
            for key, sub in props.items():
                if key in value:
                    self._validate_node(value[key], sub, f"{path}.{key}", findings)
            addl = schema.get("additionalProperties", False if self._strict_objects and props else True)
            for key, val in value.items():
                if key not in props:
                    if addl is False:
                        self._err(findings, "SCHEMA_ADDITIONAL_PROP", f"{path}.{key}", f"Unexpected property {key!r}", key)
                    elif isinstance(addl, dict):
                        self._validate_node(val, addl, f"{path}.{key}", findings)

        # Combinators
        for sub in schema.get("allOf", ()):
            self._validate_node(value, sub, path, findings)

        if "anyOf" in schema:
            if not any(self._sub_valid(value, sub) for sub in schema["anyOf"]):
                self._err(findings, "SCHEMA_ANY_OF", path, "Value did not satisfy anyOf branch", value)

        if "oneOf" in schema:
            matches = sum(1 for sub in schema["oneOf"] if self._sub_valid(value, sub))
            if matches != 1:
                self._err(findings, "SCHEMA_ONE_OF", path, f"Value matched {matches} oneOf branches (expected 1)", value)

        if "not" in schema and self._sub_valid(value, schema["not"]):
            self._err(findings, "SCHEMA_NOT", path, "Value matched forbidden 'not' schema", value)

        if "if" in schema:
            branch = schema.get("then") if self._sub_valid(value, schema["if"]) else schema.get("else")
            if branch is not None:
                self._validate_node(value, branch, path, findings)

    def _sub_valid(self, value: Any, schema: dict[str, Any] | bool) -> bool:
        tmp: list[Finding] = []
        self._validate_node(value, schema, "$", tmp)
        return not tmp
