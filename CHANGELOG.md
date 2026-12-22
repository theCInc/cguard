# Changelog

All notable changes to `cguard` will be documented in this file.

## [0.1.0] - 2026-12-22

### Added
- Core immutable data models (`TrustLevel`, `Decision`, `SideEffect`, `TaintLabel`, `EvidenceChunk`, `ProvenanceSpan`, `ToolCall`, `Finding`, `RuleTrace`, `Verdict`) and structured exceptions.
- Trust lattice and recursive `TaintTracker` supporting explicit label inheritance and implicit substring/URL/email-token propagation.
- Multi-signal `InjectionDetector` (role overrides, persona hijack, prompt exfiltration, forged delimiters, HTML comments, Base64 payloads, Unicode Tag/bidi/zero-width smuggling, covert Markdown exfil URLs, destructive SQL/shell).
- `Scrubber` for secret/PII detection and masking (PEM keys, AWS, OpenAI, GitHub, Slack, Stripe, JWT, Bearer, Luhn-checked credit cards, SSN, emails) with optional reversible vault tokenization.
- Pure-Python JSON Schema Draft-2020-12 subset `SchemaValidator`, cross-field invariants, and syntactic `extract_json` repair helper.
- `EvidenceStore`, canonical numeric/currency/date/ID/URL fact extractor, and `GroundingVerifier` with provenance spans.
- Safe hand-written recursive-descent Policy DSL and JSON policy loader with 4 built-in packs (`strict_enterprise`, `mcp_safe`, `finance_ops`, `code_exec_sandbox`).
- Thread-safe `BudgetLimiter` (sliding-window rate limits, session call/cost/mutation caps, loop thrash detection).
- Append-only SHA-256 hash-chained SQLite `AuditLedger`, integrity verification, JSONL export, and `ReplayEngine` policy regression differ.
- `CGuard` / `CGuardSession` facade with `@wrap_tool`, live `MCPFirewallProxy` JSON-RPC stdio interceptor, and stdlib HTTP/JSON sidecar API (`cguard serve`).
- Full `cguard` CLI, 30-case regression benchmark (`cguard bench`), interactive demo (`cguard demo`), 4 runnable examples, and 57-test suite.
