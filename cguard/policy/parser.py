"""Safe hand-written lexer & recursive-descent parser for Policy DSL and JSON policies.

Never invokes ``eval()``, ``exec()``, or dynamic code generation.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cguard.errors import PolicyParseError
from cguard.policy.ast import (
    BinaryExpr,
    BoolLiteral,
    BudgetConfig,
    ComparisonExpr,
    ExistsExpr,
    Expr,
    NotExpr,
    Policy,
    Rule,
)
from cguard.types import Decision


@dataclass(frozen=True, slots=True)
class Token:
    kind: str  # IDENT | STRING | NUMBER | OP | LPAREN | RPAREN | LBRACK | RBRACK | COMMA | COLON | EOF
    value: Any
    line: int
    col: int


_TWO_CHAR_OPS = {"==", "!=", "<=", ">="}
_SINGLE_CHAR = {
    "(": "LPAREN",
    ")": "RPAREN",
    "[": "LBRACK",
    "]": "RBRACK",
    ",": "COMMA",
    ":": "COLON",
    "<": "OP",
    ">": "OP",
}
_KEYWORDS_AS_OP = {"in", "contains", "matches", "startswith", "endswith"}


def tokenize(source: str) -> list[Token]:
    tokens: list[Token] = []
    i = 0
    n = len(source)
    line = 1
    col = 1

    while i < n:
        ch = source[i]
        if ch in " \t\r":
            i += 1
            col += 1
            continue
        if ch == "\n":
            i += 1
            line += 1
            col = 1
            continue
        if ch == "#":
            while i < n and source[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            while i < n and source[i] != "\n":
                i += 1
            continue

        if ch in ('"', "'"):
            quote = ch
            start_line, start_col = line, col
            i += 1
            col += 1
            buf: list[str] = []
            closed = False
            while i < n:
                c = source[i]
                if c == "\\" and i + 1 < n:
                    nxt = source[i + 1]
                    buf.append({"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"', "'": "'"}.get(nxt, nxt))
                    i += 2
                    col += 2
                    continue
                if c == quote:
                    i += 1
                    col += 1
                    closed = True
                    break
                if c == "\n":
                    line += 1
                    col = 1
                else:
                    col += 1
                buf.append(c)
                i += 1
            if not closed:
                raise PolicyParseError("Unterminated string literal", line=start_line, column=start_col)
            tokens.append(Token("STRING", "".join(buf), start_line, start_col))
            continue

        if source[i : i + 2] in _TWO_CHAR_OPS:
            tokens.append(Token("OP", source[i : i + 2], line, col))
            i += 2
            col += 2
            continue

        if ch in _SINGLE_CHAR:
            tokens.append(Token(_SINGLE_CHAR[ch], ch, line, col))
            i += 1
            col += 1
            continue

        if ch.isdigit() or (ch == "-" and i + 1 < n and source[i + 1].isdigit()):
            start_col = col
            start = i
            if ch == "-":
                i += 1
                col += 1
            while i < n and source[i].isdigit():
                i += 1
                col += 1
            is_float = False
            if i < n and source[i] == "." and i + 1 < n and source[i + 1].isdigit():
                is_float = True
                i += 1
                col += 1
                while i < n and source[i].isdigit():
                    i += 1
                    col += 1
            raw = source[start:i]
            tokens.append(Token("NUMBER", float(raw) if is_float else int(raw), line, start_col))
            continue

        if ch.isalpha() or ch == "_":
            start_col = col
            start = i
            while i < n and (source[i].isalnum() or source[i] in "_.-"):
                i += 1
                col += 1
            ident = source[start:i]
            tokens.append(Token("IDENT", ident, line, start_col))
            continue

        raise PolicyParseError(f"Unexpected character {ch!r}", line=line, column=col)

    tokens.append(Token("EOF", None, line, col))
    return tokens


class _Parser:
    def __init__(self, tokens: list[Token]) -> None:
        self._tokens = tokens
        self._pos = 0

    def peek(self, offset: int = 0) -> Token:
        idx = self._pos + offset
        if idx >= len(self._tokens):
            return self._tokens[-1]
        return self._tokens[idx]

    def advance(self) -> Token:
        tok = self._tokens[self._pos]
        self._pos += 1
        return tok

    def match_ident(self, word: str) -> bool:
        tok = self.peek()
        if tok.kind == "IDENT" and tok.value == word:
            self._pos += 1
            return True
        return False

    def expect_kind(self, kind: str) -> Token:
        tok = self.peek()
        if tok.kind != kind:
            raise PolicyParseError(
                f"Expected {kind}, got {tok.kind} ({tok.value!r})",
                line=tok.line,
                column=tok.col,
            )
        return self.advance()

    def expect_ident(self, word: str | None = None) -> Token:
        tok = self.expect_kind("IDENT")
        if word is not None and tok.value != word:
            raise PolicyParseError(
                f"Expected keyword {word!r}, got {tok.value!r}",
                line=tok.line,
                column=tok.col,
            )
        return tok

    def parse_policy(self) -> Policy:
        self.expect_ident("policy")
        policy_id = self.expect_kind("STRING").value
        version = "1.0.0"
        default_action = Decision.ALLOW
        description = ""
        scan_injection = True
        redact_secrets = True
        injection_threshold = 0.45
        budget_kwargs: dict[str, Any] = {}
        rules: list[Rule] = []

        while self.peek().kind == "IDENT":
            kw = self.peek().value
            if kw == "version":
                self.advance()
                version = self.expect_kind("STRING").value
            elif kw == "default":
                self.advance()
                default_action = self._parse_action()
            elif kw == "description":
                self.advance()
                description = self.expect_kind("STRING").value
            elif kw == "scan_injection":
                self.advance()
                scan_injection = self._parse_bool()
            elif kw == "redact_secrets":
                self.advance()
                redact_secrets = self._parse_bool()
            elif kw == "injection_threshold":
                self.advance()
                injection_threshold = float(self.expect_kind("NUMBER").value)
            elif kw == "budget":
                self.advance()
                while self.peek().kind == "IDENT" and self.peek().value in (
                    "max_calls_per_minute",
                    "max_tool_calls_per_session",
                    "max_cost_usd_per_session",
                    "max_mutations_per_session",
                    "max_repeated_identical_calls",
                    "window_seconds",
                ):
                    bkey = self.advance().value
                    budget_kwargs[bkey] = self.expect_kind("NUMBER").value
            else:
                break

        while self.peek().kind != "EOF":
            rules.append(self._parse_rule())

        return Policy(
            policy_id=policy_id,
            version=version,
            default_action=default_action,
            rules=tuple(rules),
            description=description,
            budget=BudgetConfig(**budget_kwargs),
            scan_injection=scan_injection,
            redact_secrets=redact_secrets,
            injection_threshold=injection_threshold,
        )

    def _parse_bool(self) -> bool:
        tok = self.expect_kind("IDENT")
        if tok.value.lower() == "true":
            return True
        if tok.value.lower() == "false":
            return False
        raise PolicyParseError(f"Expected true/false, got {tok.value!r}", line=tok.line, column=tok.col)

    def _parse_action(self) -> Decision:
        tok = self.expect_kind("IDENT")
        try:
            return Decision(tok.value.lower())
        except ValueError as exc:
            raise PolicyParseError(
                f"Unknown action {tok.value!r}; expected allow|redact|review|deny",
                line=tok.line,
                column=tok.col,
            ) from exc

    def _parse_rule(self) -> Rule:
        self.expect_ident("rule")
        rule_id = self.expect_kind("IDENT").value
        priority = 50
        if self.match_ident("priority"):
            priority = int(self.expect_kind("NUMBER").value)
        tags: list[str] = []
        if self.match_ident("tags"):
            tags = [str(v) for v in self._parse_list()]
        self.expect_kind("COLON")

        action = self._parse_action()
        self.expect_ident("when")
        condition = self._parse_or()

        reason = ""
        if self.match_ident("reason"):
            reason = self.expect_kind("STRING").value

        return Rule(
            rule_id=rule_id,
            action=action,
            condition=condition,
            priority=priority,
            reason=reason,
            tags=tuple(tags),
        )

    def _parse_or(self) -> Expr:
        left = self._parse_and()
        while self.match_ident("or"):
            right = self._parse_and()
            left = BinaryExpr("or", left, right)
        return left

    def _parse_and(self) -> Expr:
        left = self._parse_unary()
        while self.match_ident("and"):
            right = self._parse_unary()
            left = BinaryExpr("and", left, right)
        return left

    def _parse_unary(self) -> Expr:
        if self.match_ident("not"):
            return NotExpr(self._parse_unary())
        return self._parse_primary()

    def _parse_primary(self) -> Expr:
        tok = self.peek()
        if tok.kind == "LPAREN":
            self.advance()
            expr = self._parse_or()
            self.expect_kind("RPAREN")
            return expr
        if tok.kind == "IDENT":
            if tok.value == "true":
                self.advance()
                return BoolLiteral(True)
            if tok.value == "false":
                self.advance()
                return BoolLiteral(False)
            if tok.value == "exists":
                self.advance()
                field = self.expect_kind("IDENT").value
                return ExistsExpr(field)
            field = self.advance().value
            return self._parse_comparison(field)
        raise PolicyParseError(
            f"Expected condition expression, got {tok.kind} ({tok.value!r})",
            line=tok.line,
            column=tok.col,
        )

    def _parse_comparison(self, field: str) -> ComparisonExpr:
        tok = self.peek()
        if tok.kind == "OP":
            op = self.advance().value
        elif tok.kind == "IDENT" and tok.value == "not" and self.peek(1).kind == "IDENT" and self.peek(1).value == "in":
            self.advance()
            self.advance()
            op = "not_in"
        elif tok.kind == "IDENT" and tok.value in _KEYWORDS_AS_OP:
            op = self.advance().value
        else:
            raise PolicyParseError(
                f"Expected comparison operator after {field!r}, got {tok.value!r}",
                line=tok.line,
                column=tok.col,
            )

        value = self._parse_value()
        if op == "matches":
            if not isinstance(value, str):
                raise PolicyParseError("matches operator requires a regex string", line=tok.line, column=tok.col)
            try:
                re.compile(value)
            except re.error as exc:
                raise PolicyParseError(f"Invalid regex {value!r}: {exc}", line=tok.line, column=tok.col) from exc
        return ComparisonExpr(field=field, op=op, value=value)

    def _parse_value(self) -> Any:
        tok = self.peek()
        if tok.kind in ("STRING", "NUMBER"):
            return self.advance().value
        if tok.kind == "LBRACK":
            return self._parse_list()
        if tok.kind == "IDENT":
            val = self.advance().value
            if val == "true":
                return True
            if val == "false":
                return False
            if val == "null":
                return None
            return val
        raise PolicyParseError(
            f"Expected literal value, got {tok.kind} ({tok.value!r})",
            line=tok.line,
            column=tok.col,
        )

    def _parse_list(self) -> list[Any]:
        self.expect_kind("LBRACK")
        items: list[Any] = []
        if self.peek().kind != "RBRACK":
            items.append(self._parse_value())
            while self.peek().kind == "COMMA":
                self.advance()
                if self.peek().kind == "RBRACK":
                    break
                items.append(self._parse_value())
        self.expect_kind("RBRACK")
        return items


def parse_policy_dsl(source: str) -> Policy:
    """Parse a cguard Policy DSL string into an immutable ``Policy`` AST."""
    tokens = tokenize(source)
    return _Parser(tokens).parse_policy()


def parse_policy_json(data: dict[str, Any]) -> Policy:
    """Load a declarative JSON policy dictionary into a ``Policy`` AST."""
    if not isinstance(data, dict) or "id" not in data:
        raise PolicyParseError("JSON policy must be an object containing 'id'")
    rules: list[Rule] = []
    for raw_rule in data.get("rules", ()):
        if "when" in raw_rule and isinstance(raw_rule["when"], str):
            snippet = (
                f'policy "_tmp" rule {raw_rule["id"]} '
                f'priority {int(raw_rule.get("priority", 50))}: '
                f'{raw_rule.get("action", "deny")} when {raw_rule["when"]} '
                f'reason {json.dumps(str(raw_rule.get("reason", "")))}'
            )
            cond = parse_policy_dsl(snippet).rules[0].condition
        else:
            cond = _parse_json_expr(raw_rule.get("condition", {"always": True}))
        rules.append(
            Rule(
                rule_id=str(raw_rule["id"]),
                action=Decision(str(raw_rule["action"]).lower()),
                condition=cond,
                priority=int(raw_rule.get("priority", 50)),
                reason=str(raw_rule.get("reason", "")),
                enabled=bool(raw_rule.get("enabled", True)),
                tags=tuple(str(t) for t in raw_rule.get("tags", ())),
            )
        )
    budget_raw = data.get("budget", {}) or {}
    return Policy(
        policy_id=str(data["id"]),
        version=str(data.get("version", "1.0.0")),
        default_action=Decision(str(data.get("default_action", "allow")).lower()),
        rules=tuple(rules),
        description=str(data.get("description", "")),
        budget=BudgetConfig(
            max_calls_per_minute=budget_raw.get("max_calls_per_minute"),
            max_tool_calls_per_session=budget_raw.get("max_tool_calls_per_session"),
            max_cost_usd_per_session=budget_raw.get("max_cost_usd_per_session"),
            max_mutations_per_session=budget_raw.get("max_mutations_per_session"),
            max_repeated_identical_calls=budget_raw.get("max_repeated_identical_calls", 3),
            window_seconds=float(budget_raw.get("window_seconds", 60.0)),
        ),
        scan_injection=bool(data.get("scan_injection", True)),
        redact_secrets=bool(data.get("redact_secrets", True)),
        injection_threshold=float(data.get("injection_threshold", 0.45)),
    )


def _parse_json_expr(node: dict[str, Any]) -> Expr:
    if "always" in node:
        return BoolLiteral(bool(node["always"]))
    if "all" in node:
        items = [_parse_json_expr(x) for x in node["all"]]
        expr = items[0]
        for nxt in items[1:]:
            expr = BinaryExpr("and", expr, nxt)
        return expr
    if "any" in node:
        items = [_parse_json_expr(x) for x in node["any"]]
        expr = items[0]
        for nxt in items[1:]:
            expr = BinaryExpr("or", expr, nxt)
        return expr
    if "not" in node:
        return NotExpr(_parse_json_expr(node["not"]))
    if "exists" in node:
        return ExistsExpr(str(node["exists"]))
    if "field" in node and "op" in node:
        op = str(node["op"])
        val = node.get("value")
        if op == "matches" and isinstance(val, str):
            try:
                re.compile(val)
            except re.error as exc:
                raise PolicyParseError(f"Invalid regex {val!r}: {exc}") from exc
        return ComparisonExpr(str(node["field"]), op, val)
    raise PolicyParseError(f"Invalid JSON condition node: {node!r}")


def load_policy(path: str | Path) -> Policy:
    """Load a policy from a ``.policy`` DSL file or ``.json`` file."""
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    if p.suffix.lower() == ".json":
        return parse_policy_json(json.loads(text))
    return parse_policy_dsl(text)
