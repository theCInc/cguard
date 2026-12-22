"""Deterministic JSON extraction & syntax-repair diagnostics for LLM text outputs."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

_FENCE_RE = re.compile(r"```(?:json|JSON)?\s*([\s\S]*?)```")
_TRAILING_COMMA_RE = re.compile(r",\s*([}\]])")


@dataclass(frozen=True, slots=True)
class ExtractResult:
    """Result of extracting and optionally repairing JSON emitted by a model."""

    ok: bool
    data: Any = None
    raw_json: str = ""
    repairs: tuple[str, ...] = ()
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "data": self.data,
            "repairs": list(self.repairs),
            "error": self.error,
        }


def extract_json(text: str, *, allow_repair: bool = True) -> ExtractResult:
    """Extract a JSON object or array from model text without unsafe eval().

    Applies strictly syntactic, non-semantic repairs when ``allow_repair=True``:
    - strips markdown ```json code fences
    - slices the outermost balanced ``{...}`` or ``[...]`` span from surrounding prose
    - removes trailing commas before ``}`` or ``]``
    - closes unclosed brackets/braces on truncated responses (flagged explicitly in ``repairs``)
    """
    if not isinstance(text, str) or not text.strip():
        return ExtractResult(ok=False, error="Empty model output")

    repairs: list[str] = []
    candidate = text.strip()

    # Fast path: strict JSON as-is
    try:
        return ExtractResult(ok=True, data=json.loads(candidate), raw_json=candidate, repairs=())
    except json.JSONDecodeError as exc:
        initial_err = str(exc)

    if not allow_repair:
        return ExtractResult(ok=False, error=initial_err)

    # 1. Strip markdown fence if present
    fence = _FENCE_RE.search(candidate)
    if fence:
        candidate = fence.group(1).strip()
        repairs.append("strip_markdown_fence")
        try:
            return ExtractResult(ok=True, data=json.loads(candidate), raw_json=candidate, repairs=tuple(repairs))
        except json.JSONDecodeError:
            pass

    # 2. Extract outermost object/array span from prose
    span = _slice_outer_json(candidate)
    if span and span != candidate:
        candidate = span
        repairs.append("extract_outer_json_span")
        try:
            return ExtractResult(ok=True, data=json.loads(candidate), raw_json=candidate, repairs=tuple(repairs))
        except json.JSONDecodeError:
            pass

    # 3. Strip trailing commas
    no_trailing = _TRAILING_COMMA_RE.sub(r"\1", candidate)
    if no_trailing != candidate:
        candidate = no_trailing
        repairs.append("remove_trailing_commas")
        try:
            return ExtractResult(ok=True, data=json.loads(candidate), raw_json=candidate, repairs=tuple(repairs))
        except json.JSONDecodeError:
            pass

    # 4. Close unclosed containers if truncated mid-stream
    balanced, closed_note = _close_truncated_containers(candidate)
    if closed_note:
        repairs.append(closed_note)
        balanced = _TRAILING_COMMA_RE.sub(r"\1", balanced)
        try:
            return ExtractResult(ok=True, data=json.loads(balanced), raw_json=balanced, repairs=tuple(repairs))
        except json.JSONDecodeError as exc:
            return ExtractResult(ok=False, error=str(exc), repairs=tuple(repairs))

    return ExtractResult(ok=False, error=initial_err, repairs=tuple(repairs))


def _slice_outer_json(text: str) -> str | None:
    start = -1
    for i, ch in enumerate(text):
        if ch in "{[":
            start = i
            break
    if start == -1:
        return None
    stack: list[str] = []
    in_str = False
    escape = False
    for i in range(start, len(text)):
        ch = text[i]
        if in_str:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "{[":
            stack.append("}" if ch == "{" else "]")
        elif ch in "}]":
            if stack and stack[-1] == ch:
                stack.pop()
                if not stack:
                    return text[start : i + 1]
    return text[start:]


def _close_truncated_containers(text: str) -> tuple[str, str]:
    stack: list[str] = []
    in_str = False
    escape = False
    for ch in text:
        if in_str:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "{[":
            stack.append("}" if ch == "{" else "]")
        elif ch in "}]" and stack and stack[-1] == ch:
            stack.pop()
    suffix = ""
    notes: list[str] = []
    if in_str:
        suffix += '"'
        notes.append("close_string")
    if stack:
        suffix += "".join(reversed(stack))
        notes.append("close_containers")
    if not notes:
        return text, ""
    return text + suffix, "+".join(notes)
