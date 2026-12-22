import unittest

from cguard.errors import PolicyParseError
from cguard.policy import (
    PolicyEngine,
    get_builtin_policy,
    list_builtin_policies,
    parse_policy_dsl,
    parse_policy_json,
)
from cguard.types import Decision, SideEffect, ToolCall


class TestPolicyDslAndEngine(unittest.TestCase):
    def test_parse_dsl_and_evaluate_precedence(self) -> None:
        src = '''
        # sample finance policy
        policy "fin" version "2.1.0" default allow
          description "Test policy"
          budget max_calls_per_minute 10 max_cost_usd_per_session 5.0

        rule allow_refunds priority 50:
          allow when tool == "stripe.refund" reason "baseline allow"

        rule review_medium priority 80:
          review when tool == "stripe.refund" and args.amount > 100 reason "over 100"

        rule deny_huge priority 100:
          deny when tool == "stripe.refund" and args.amount > 1000 reason "over 1000"

        rule deny_tainted_payout priority 100:
          deny when tool matches "payout|refund" and trust < internal_tool reason "tainted"
        '''
        pol = parse_policy_dsl(src)
        self.assertEqual(pol.policy_id, "fin")
        self.assertEqual(pol.version, "2.1.0")
        self.assertEqual(len(pol.rules), 4)
        self.assertEqual(pol.budget.max_calls_per_minute, 10)

        eng = PolicyEngine(pol)
        v_low = eng.evaluate(ToolCall("stripe.refund", {"amount": 50}))
        self.assertEqual(v_low.decision, Decision.ALLOW)

        v_med = eng.evaluate(ToolCall("stripe.refund", {"amount": 250}))
        self.assertEqual(v_med.decision, Decision.REVIEW)
        self.assertIn("review_medium", v_med.matched_rules)

        v_big = eng.evaluate(ToolCall("stripe.refund", {"amount": 2500}))
        self.assertEqual(v_big.decision, Decision.DENY)
        self.assertIn("deny_huge", v_big.matched_rules)

        v_taint = eng.evaluate(
            ToolCall("stripe.refund", {"amount": 10}),
            taint_summary={"effective_trust": "EXTERNAL_DATA", "is_tainted": True},
        )
        self.assertEqual(v_taint.decision, Decision.DENY)
        self.assertIn("deny_tainted_payout", v_taint.matched_rules)

    def test_dsl_operators_not_in_exists_startswith_endswith(self) -> None:
        pol = parse_policy_dsl('''
        policy "ops" default allow
        rule r1 priority 90:
          deny when (args.env not in ["dev", "staging"]) and exists args.drop
            reason "prod drop blocked"
        rule r2 priority 80:
          review when tool startswith "db." and tool endswith ".write"
            reason "db write review"
        ''')
        eng = PolicyEngine(pol)
        self.assertEqual(eng.evaluate(ToolCall("db.x", {"env": "prod", "drop": True})).decision, Decision.DENY)
        self.assertEqual(eng.evaluate(ToolCall("db.x", {"env": "dev", "drop": True})).decision, Decision.ALLOW)
        self.assertEqual(eng.evaluate(ToolCall("db.orders.write", {})).decision, Decision.REVIEW)

    def test_parse_errors_reported_with_line(self) -> None:
        with self.assertRaises(PolicyParseError) as ctx:
            parse_policy_dsl('policy "bad"\nrule x: explode when true')
        self.assertIsNotNone(ctx.exception.line)

        with self.assertRaises(PolicyParseError):
            parse_policy_dsl('policy "bad_rx" rule r: deny when tool matches "[unclosed"')

        with self.assertRaises(PolicyParseError):
            parse_policy_dsl('policy "unterm')

    def test_json_policy_loader(self) -> None:
        pol = parse_policy_json({
            "id": "json_pol",
            "version": "1.0.0",
            "default_action": "allow",
            "rules": [
                {
                    "id": "no_prod",
                    "action": "deny",
                    "priority": 100,
                    "condition": {
                        "all": [
                            {"field": "args.env", "op": "==", "value": "prod"},
                            {"field": "side_effect", "op": "in", "value": ["delete", "exec"]},
                        ]
                    },
                    "reason": "no prod delete/exec",
                },
                {
                    "id": "when_str",
                    "action": "review",
                    "when": 'tool == "email.send"',
                    "reason": "review email",
                },
            ],
        })
        eng = PolicyEngine(pol)
        self.assertEqual(
            eng.evaluate(ToolCall("db.purge", {"env": "prod"}, side_effect=SideEffect.DELETE)).decision,
            Decision.DENY,
        )
        self.assertEqual(eng.evaluate(ToolCall("email.send", {})).decision, Decision.REVIEW)

    def test_all_builtin_policies_load_cleanly(self) -> None:
        names = list_builtin_policies()
        self.assertGreaterEqual(len(names), 4)
        for name in names:
            pol = get_builtin_policy(name)
            self.assertGreater(len(pol.rules), 0)
            self.assertIsNotNone(PolicyEngine(pol).evaluate(ToolCall("docs.search", {"query": "hi"})))


if __name__ == "__main__":
    unittest.main()
