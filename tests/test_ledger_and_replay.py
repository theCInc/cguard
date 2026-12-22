import sqlite3
import tempfile
import unittest
from pathlib import Path

from cguard.errors import LedgerIntegrityError
from cguard.ledger import AuditLedger, ReplayEngine
from cguard.policy import parse_policy_dsl
from cguard.types import Decision, ToolCall, Verdict


class TestLedgerAndReplay(unittest.TestCase):
    def test_hash_chain_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "audit.db"
            ledger = AuditLedger(db)
            ledger.record_tool_call(
                ToolCall("docs.search", {"query": "SLA"}, session_id="s1"),
                Verdict(Decision.ALLOW, "ok"),
            )
            ledger.record_tool_call(
                ToolCall("stripe.refund", {"amount": 400, "secret": "sk-proj-" + "X" * 28}, session_id="s1"),
                Verdict(Decision.REVIEW, "review"),
            )
            # Secret scrubbed before writing to ledger
            evs = ledger.query(session_id="s1")
            self.assertNotIn("XXXXXXXX", str(evs[1].payload))
            self.assertTrue(ledger.verify_integrity().valid)

            # Export JSONL
            out_jsonl = Path(tmp) / "trace.jsonl"
            self.assertEqual(ledger.export_jsonl(out_jsonl), 2)
            ledger.close()

            # Tamper directly in SQLite and ensure detection fires
            conn = sqlite3.connect(db)
            conn.execute("UPDATE audit_events SET payload_json = '{\"tampered\":true}' WHERE seq = 1")
            conn.commit()
            conn.close()

            tampered = AuditLedger(db)
            rep = tampered.verify_integrity()
            self.assertFalse(rep.valid)
            self.assertEqual(rep.broken_at_seq, 1)
            with self.assertRaises(LedgerIntegrityError):
                tampered.verify_integrity(raise_on_error=True)
            tampered.close()

    def test_replay_detects_tightened_and_relaxed_diffs(self) -> None:
        ledger = AuditLedger(":memory:")
        ledger.record_tool_call(
            ToolCall("stripe.refund", {"amount": 900}, session_id="s1"),
            Verdict(Decision.ALLOW, "v1 allow"),
        )
        ledger.record_tool_call(
            ToolCall("docs.search", {"query": "ok"}, session_id="s1"),
            Verdict(Decision.REVIEW, "v1 review"),
        )
        ledger.record_tool_call(
            ToolCall("crm.get", {"id": "ACC-1"}, session_id="s1"),
            Verdict(Decision.ALLOW, "v1 allow"),
        )

        v2 = parse_policy_dsl('''
        policy "v2" version "2.0.0" default allow
        rule review_big priority 90:
          review when tool == "stripe.refund" and args.amount > 500 reason "cap"
        ''')
        rep = ReplayEngine(v2).replay_ledger(ledger)
        self.assertEqual(rep.replayed_tool_calls, 3)
        self.assertEqual(rep.unchanged, 1)
        self.assertEqual(rep.tightened, 1)
        self.assertEqual(rep.relaxed, 1)
        self.assertEqual(len(rep.diffs), 2)
        ledger.close()

    def test_replay_jsonl_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger = AuditLedger(":memory:")
            ledger.record_tool_call(
                ToolCall("shell.exec", {"command": "rm -rf /"}, session_id="s1"),
                Verdict(Decision.ALLOW, "old"),
            )
            jl = Path(tmp) / "t.jsonl"
            ledger.export_jsonl(jl)
            ledger.close()

            pol = parse_policy_dsl('policy "p" rule d: deny when tool == "shell.exec" reason "no"')
            rep = ReplayEngine(pol).replay_jsonl(jl)
            self.assertEqual(rep.tightened, 1)


if __name__ == "__main__":
    unittest.main()
