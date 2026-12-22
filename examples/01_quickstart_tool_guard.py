"""Example 1: Guarding Python agent tools with @guard.wrap_tool."""

from cguard import CGuard, PolicyViolationError, ReviewRequiredError, SideEffect

guard = CGuard.from_builtin("strict_enterprise", ledger_path=":memory:")


@guard.wrap_tool("crm.lookup", side_effect=SideEffect.READ)
def lookup_account(account_id: str) -> dict[str, str]:
    return {"account_id": account_id, "tier": "enterprise", "status": "active"}


@guard.wrap_tool("stripe.refund", side_effect=SideEffect.FINANCIAL)
def issue_refund(account_id: str, amount: float) -> str:
    return f"Refunded ${amount:.2f} to {account_id}"


@guard.wrap_tool("shell.exec", side_effect=SideEffect.EXEC)
def run_shell(command: str) -> str:
    return command


print("1.", lookup_account(account_id="ACC-1024"))

try:
    issue_refund(account_id="ACC-1024", amount=350.0)
except ReviewRequiredError as exc:
    print("2. Review required:", exc.message)

try:
    run_shell(command="cat /etc/passwd")
except PolicyViolationError as exc:
    print("3. Blocked:", exc.message)

assert guard.ledger is not None
print("4. Ledger integrity:", guard.ledger.verify_integrity().to_dict())
guard.close()
