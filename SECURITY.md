# Security Policy

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately to **security@cinc.ci**. Do not open public GitHub issues for exploitable vulnerabilities.

Include:
- Affected version and module
- Minimal reproduction case (policy, input, or MCP message)
- Expected vs. actual verdict or behavior

We aim to acknowledge reports within 2 business days.

## Threat Model & Honest Limitations

`cguard` provides deterministic defense-in-depth for AI agents and structured model outputs:
- Enforces policy checks before tool execution and redacts detected credentials/PII before storage or forwarding.
- Tracks explicit and implicit taint from external/untrusted sources into protected tool sinks.
- Verifies structured outputs against JSON Schema, business invariants, and source evidence.
- Detects tampering inside its own SHA-256 hash-chained SQLite audit ledger.

**Out of scope / residual risks:**
- `cguard` is not an OS/container sandbox and does not replace least-privilege credentials or network egress controls.
- Heuristic injection detection cannot guarantee stopping every semantically paraphrased or multilingual jailbreak; always combine detection with sink-level policies (`deny` / `review`) and taint rules.
- Hash-chaining detects post-hoc modifications to records in SQLite, but without an external root-hash anchor, an attacker with full write access to the database could rewrite the entire chain from `seq = 1`. Periodically anchor `head_hash` to external immutable storage.
- The stdlib HTTP sidecar (`cguard serve`) is designed for localhost or private VPC deployment behind TLS termination; do not expose it unauthenticated on the public internet.
