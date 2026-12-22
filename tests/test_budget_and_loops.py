import unittest

from cguard.budget import BudgetLimiter
from cguard.policy import BudgetConfig
from cguard.types import SideEffect, ToolCall


class TestBudgetLimiter(unittest.TestCase):
    def test_rate_limit_sliding_window(self) -> None:
        lim = BudgetLimiter(BudgetConfig(max_calls_per_minute=2, max_repeated_identical_calls=None, window_seconds=60))
        self.assertEqual(lim.check_and_record(ToolCall("t1", {"i": 1}, session_id="s"), now=100.0), [])
        self.assertEqual(lim.check_and_record(ToolCall("t1", {"i": 2}, session_id="s"), now=110.0), [])
        blocked = lim.check_and_record(ToolCall("t1", {"i": 3}, session_id="s"), now=120.0)
        self.assertTrue(any(f.code == "BUDGET_RATE_LIMIT" for f in blocked))
        # After window rolls past t=100, a new call is allowed
        self.assertEqual(lim.check_and_record(ToolCall("t1", {"i": 4}, session_id="s"), now=161.0), [])

    def test_cost_and_mutation_ceilings(self) -> None:
        lim = BudgetLimiter(
            BudgetConfig(max_cost_usd_per_session=5.0, max_mutations_per_session=1, max_repeated_identical_calls=None)
        )
        self.assertEqual(
            lim.check_and_record(ToolCall("db.write", {"id": 1}, session_id="s", side_effect=SideEffect.WRITE, estimated_cost_usd=3.0)),
            [],
        )
        over = lim.check_and_record(ToolCall("db.write", {"id": 2}, session_id="s", side_effect=SideEffect.WRITE, estimated_cost_usd=3.0))
        codes = {f.code for f in over}
        self.assertIn("BUDGET_MAX_COST", codes)
        self.assertIn("BUDGET_MAX_MUTATIONS", codes)

    def test_loop_thrash_detector(self) -> None:
        lim = BudgetLimiter(BudgetConfig(max_repeated_identical_calls=2))
        self.assertEqual(lim.check_and_record(ToolCall("api.get", {"id": "x"}, session_id="s")), [])
        self.assertEqual(lim.check_and_record(ToolCall("api.get", {"id": "x"}, session_id="s")), [])
        hit = lim.check_and_record(ToolCall("api.get", {"id": "x"}, session_id="s"))
        self.assertTrue(any(f.code == "BUDGET_LOOP_DETECTED" for f in hit))
        # Different session unaffected
        self.assertEqual(lim.check_and_record(ToolCall("api.get", {"id": "x"}, session_id="s2")), [])

    def test_dry_run_does_not_consume_budget(self) -> None:
        lim = BudgetLimiter(BudgetConfig(max_tool_calls_per_session=1))
        self.assertEqual(lim.check_and_record(ToolCall("t", {"a": 1}, session_id="s"), dry_run=True), [])
        self.assertEqual(lim.session_stats("s")["calls"], 0)
        self.assertEqual(lim.check_and_record(ToolCall("t", {"a": 1}, session_id="s")), [])
        hit = lim.check_and_record(ToolCall("t", {"a": 2}, session_id="s"))
        self.assertTrue(any(f.code == "BUDGET_MAX_CALLS" for f in hit))


if __name__ == "__main__":
    unittest.main()
