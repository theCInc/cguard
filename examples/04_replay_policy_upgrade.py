"""Example 4: Replaying historical traces before shipping a stricter policy."""

from cguard import CGuard, parse_policy_dsl

v1 = parse_policy_dsl('''
policy "support" version "1.0.0" default allow
rule allow_refunds priority 50:
  allow when tool == "stripe.refund" reason "v1 auto-approves refunds"
''')

v2 = parse_policy_dsl('''
policy "support" version "2.0.0" default allow
rule review_refunds priority 80:
  review when tool == "stripe.refund" and args.amount > 250 reason "v2 gates refunds over $250"
''')

guard = CGuard(v1, ledger_path=":memory:")
guard.check_tool_call("stripe.refund", {"amount": 90})
guard.check_tool_call("stripe.refund", {"amount": 750})
guard.check_tool_call("docs.search", {"query": "return window"})

diff = guard.replay(v2)
print(diff.to_dict())
guard.close()
