import unittest

from cguard.grounding import EvidenceStore, GroundingVerifier, extract_facts, normalize_numeric


class TestGrounding(unittest.TestCase):
    def setUp(self) -> None:
        self.store = EvidenceStore()
        self.store.add_text(
            "inv-1",
            'Invoice INV-2026-0842 issued to Acme Corp on 2026-11-15 totals $14,250.00 under contract REF-8812. '
            'The billing agreement explicitly states "payment is due within thirty calendar days of receipt."',
        )
        self.store.add_text(
            "terms-1",
            "Late fees accrue at 1.5% per month. Approved vendor portal is https://portal.acme.example/invoices.",
        )
        self.verifier = GroundingVerifier()

    def test_normalize_numeric(self) -> None:
        self.assertEqual(normalize_numeric("$14,250.00"), "14250")
        self.assertEqual(normalize_numeric("1.5%"), "1.5")
        self.assertEqual(normalize_numeric("$2.5 million"), "2500000")

    def test_extract_facts_kinds(self) -> None:
        facts = extract_facts("INV-2026-0842 totals $14,250.00 (1.5%) due 2026-11-15 https://a.example/x")
        kinds = {f.kind for f in facts}
        self.assertEqual(kinds, {"identifier", "currency", "percent", "date", "url"})

    def test_grounded_output_passes_with_spans(self) -> None:
        text = (
            'Invoice INV-2026-0842 issued to Acme Corp on 2026-11-15 totals $14,250.00 [inv-1]. '
            'Late fees accrue at 1.5% per month [terms-1].'
        )
        rep = self.verifier.verify(text, self.store)
        self.assertTrue(rep.grounded)
        self.assertGreaterEqual(rep.score, 0.9)
        self.assertGreater(len(rep.spans), 0)
        self.assertEqual(rep.invalid_citations, ())

    def test_hallucinated_id_fails(self) -> None:
        rep = self.verifier.verify("Invoice INV-2026-9999 totals $14,250.00.", self.store)
        self.assertFalse(rep.grounded)
        self.assertIn("INV-2026-9999", rep.ungrounded_facts)

    def test_hallucinated_currency_amount_flagged(self) -> None:
        rep = self.verifier.verify("Invoice INV-2026-0842 totals $99,250.00.", self.store)
        self.assertFalse(rep.grounded)
        self.assertIn("$99,250.00", rep.ungrounded_facts)

    def test_invalid_citation_blocked(self) -> None:
        rep = self.verifier.verify("Total is $14,250.00 [ghost-doc-99].", self.store)
        self.assertFalse(rep.grounded)
        self.assertIn("ghost-doc-99", rep.invalid_citations)

    def test_hallucinated_url_blocked(self) -> None:
        rep = self.verifier.verify("Submit at https://phish.example/pay for INV-2026-0842.", self.store)
        self.assertFalse(rep.grounded)
        self.assertTrue(any(f.code == "GRD_UNGROUNDED_URL" for f in rep.findings))

    def test_verified_and_unverified_quotes(self) -> None:
        ok = self.verifier.verify('The agreement states "payment is due within thirty calendar days of receipt."', self.store)
        self.assertFalse(any(f.code == "GRD_UNVERIFIED_QUOTE" for f in ok.findings))
        bad = self.verifier.verify('The agreement states "refunds are never honored under any circumstance."', self.store)
        self.assertTrue(any(f.code == "GRD_UNVERIFIED_QUOTE" for f in bad.findings))


if __name__ == "__main__":
    unittest.main()
