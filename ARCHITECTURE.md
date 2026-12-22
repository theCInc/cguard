# Architecture

`cguard` is structured as a modular, zero-dependency Python 3.11+ library. Each subsystem can be used standalone or composed through `CGuard`.

## Core Invariants

1. **No dynamic code execution:** Policy parsing (`cguard/policy/parser.py`) uses a hand-written lexer and recursive-descent parser producing immutable AST dataclasses. No `eval()`, `exec()`, or `compile()`.
2. **Fail-strict precedence:** Rules evaluate in `(-priority, -action.severity, rule_id)` order. Within the highest matching priority tier, the strictest action (`DENY > REVIEW > REDACT > ALLOW`) wins.
3. **Monotonic taint degradation:** Trust values form a total order (`UNTRUSTED=0 < EXTERNAL_DATA=1 < INTERNAL_TOOL=2 < VERIFIED_USER=3 < SYSTEM=4`). Combining values always takes `min(trusts)`.
4. **Pre-storage scrubbing:** `AuditLedger` scrubs payloads and verdicts before hashing and persisting to SQLite so secrets never leak into audit logs.
5. **Deterministic canonical hashing:** Ledger records serialize with `json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=False)` before SHA-256 hashing over `{seq, event_type, session_id, timestamp, payload, verdict, prev_hash}`.

## Module Breakdown

| Package | Responsibility |
| --- | --- |
| `cguard.types` | Immutable dataclasses (`TrustLevel`, `Decision`, `SideEffect`, `TaintLabel`, `EvidenceChunk`, `ProvenanceSpan`, `ToolCall`, `Finding`, `RuleTrace`, `Verdict`) and canonical JSON/SHA-256 helpers |
| `cguard.errors` | Structured exception hierarchy serializable via `.to_dict()` |
| `cguard.taint` | Trust lattice operations, explicit & implicit value/URL/email taint propagation (`TaintTracker`), and multi-signal prompt-injection detector (`InjectionDetector`) with NFKC normalization, HTML comments, Base64 decoding, and Unicode Tag (`U+E0000–U+E007F`) smuggling detection |
| `cguard.redaction` | Regex + validator secret/PII scrubber (Luhn card checksum, SSN validity rules, PEM keys, API tokens, JWTs, emails) with optional reversible in-memory vault |
| `cguard.schema` | Pure-Python JSON Schema Draft-2020-12 subset validator + cross-field business invariants + deterministic syntactic JSON extractor/repairer |
| `cguard.grounding` | `EvidenceStore` sentence/span indexer, canonical numeric/currency/date/ID/URL extractor, and `GroundingVerifier` emitting provenance spans and hallucination findings |
| `cguard.policy` | Policy AST, safe recursive-descent DSL & JSON parser, deterministic `PolicyEngine` with explainable `RuleTrace` output, and built-in packs |
| `cguard.budget` | Thread-safe sliding-window rate limiter, per-session call/cost/mutation caps, and repeated-call loop thrash detector |
| `cguard.ledger` | Thread-safe append-only SHA-256 hash-chained SQLite `AuditLedger` with tamper detection, JSONL export, and `ReplayEngine` diff reporting |
| `cguard.intercept` | High-level `CGuard` / `CGuardSession` facade (`@wrap_tool`), `MCPFirewallProxy` JSON-RPC 2.0 stdio interceptor, and stdlib `ThreadingHTTPServer` sidecar |
| `cguard.benchmarks` | Deterministic 30-case adversarial and benign regression corpus |
| `cguard.cli` | `argparse` CLI entrypoint (`cguard`) |

## Structured Output Grounding

When `CGuard.check_output()` receives both a `schema` and `evidence`, it validates the parsed JSON against the schema first, then extracts **leaf scalar values** (skipping JSON field keys such as `invoice_id` or `amount`) before calling `GroundingVerifier`. This prevents schema property names from penalizing grounded structured extractions.

## Concurrency Model

- `BudgetLimiter` and `AuditLedger` guard mutable state with `threading.Lock`.
- `MCPFirewallProxy` synchronizes pending RPC ID tracking and stdout writes across the upstream reader thread and main writer loop.
- `CGuardSession` instances isolate per-conversation `TaintTracker` and `EvidenceStore` state while sharing the parent policy, budget limiter, and audit ledger.
