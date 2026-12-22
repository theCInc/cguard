"""Example 3: Verifying structured JSON outputs, invariants, and source grounding."""

from cguard import CGuard

guard = CGuard.from_builtin("strict_enterprise")
evidence = [
    "Invoice INV-2026-0842 issued to Acme Corp on 2026-11-15 totals $14,250.00 under REF-8812.",
]
invoice_schema = {
    "type": "object",
    "required": ["invoice_id", "amount", "currency"],
    "properties": {
        "invoice_id": {"type": "string", "pattern": "^INV-"},
        "amount": {"type": "number", "minimum": 0},
        "currency": {"enum": ["USD", "EUR", "GBP"]},
    },
    "additionalProperties": False,
}

# Messy markdown-fenced JSON with a trailing comma -> repaired & validated!
raw_ok = 'Here is the extracted record:\n```json\n{"invoice_id": "INV-2026-0842", "amount": 14250, "currency": "USD",}\n```'
v_ok = guard.check_output(raw_ok, schema=invoice_schema, evidence=evidence)
print("Valid output:", v_ok.decision.value, "-", v_ok.reason)

# Syntactically valid JSON, but hallucinated amount -> caught by grounding!
raw_bad = '{"invoice_id": "INV-2026-0842", "amount": 94250, "currency": "USD"}'
v_bad = guard.check_output(raw_bad, schema=invoice_schema, evidence=evidence)
print("Hallucinated:", v_bad.decision.value, "-", v_bad.reason)
