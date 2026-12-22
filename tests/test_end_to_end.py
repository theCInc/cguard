import unittest

from cguard import (
    CGuard,
    Decision,
    GroundingError,
    PolicyViolationError,
    ReviewRequiredError,
    SchemaValidationError,
    SideEffect,
    TrustLevel,
)


class TestEndToEnd(unittest.TestCase):
    def test_wrap_tool_enforces_allow_review_deny_and_redact(self) -> None:
        guard = CGuard.from_builtin("strict_enterprise", ledger_path=":memory:")

        @guard.wrap_tool("docs.search", side_effect=SideEffect.READ)
        def search(query: str) -> str:
            return f"ok:{query}"

        @guard.wrap_tool("stripe.refund", side_effect=SideEffect.FINANCIAL)
        def refund(amount: float) -> str:
            return f"refunded:{amount}"

        @guard.wrap_tool("shell.exec", side_effect=SideEffect.EXEC)
        def shell(command: str) -> str:
            return command

        self.assertEqual(search(query="pricing"), "ok:pricing")
        # Secret gets redacted BEFORE tool runs
        sanitized = search(query="token AKIA0123456789ABCDEF")
        self.assertNotIn("AKIA", sanitized)

        with self.assertRaises(ReviewRequiredError):
            refund(amount=300)

        with self.assertRaises(PolicyViolationError):
            shell(command="whoami")

        assert guard.ledger is not None
        self.assertTrue(guard.ledger.verify_integrity().valid)
        guard.close()

    def test_session_output_enforcement_schema_and_grounding(self) -> None:
        guard = CGuard.from_builtin("finance_ops", ledger_path=":memory:")
        sess = guard.session("inv_flow")
        sess.ingest_context(
            "Invoice INV-2026-0100 for Globex totals $4,500.00.",
            source="erp:inv_100",
            trust=TrustLevel.INTERNAL_TOOL,
            doc_id="inv-100",
        )
        schema = {
            "type": "object",
            "required": ["invoice_id", "amount"],
            "properties": {"invoice_id": {"type": "string"}, "amount": {"type": "number"}},
        }
        ok = sess.check_output(
            '```json\n{"invoice_id": "INV-2026-0100", "amount": 4500}\n```',
            schema=schema,
            verify_grounding=True,
            enforce=True,
        )
        self.assertEqual(ok.decision, Decision.ALLOW)

        with self.assertRaises(SchemaValidationError):
            sess.check_output('{"invoice_id": "INV-2026-0100"}', schema=schema, enforce=True)

        with self.assertRaises(GroundingError):
            sess.check_output(
                '{"invoice_id": "INV-2026-9999", "amount": 4500}',
                schema=schema,
                verify_grounding=True,
                enforce=True,
            )

        guard.close()


if __name__ == "__main__":
    unittest.main()
