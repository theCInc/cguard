import unittest

from cguard.errors import RedactionError
from cguard.redaction import Scrubber, luhn_valid


def _make_luhn_card(prefix15: str) -> str:
    digits = [int(c) for c in prefix15]
    total = 0
    for idx, d in enumerate(reversed(digits)):
        if idx % 2 == 0:
            doubled = d * 2
            total += doubled - 9 if doubled > 9 else doubled
        else:
            total += d
    check = (10 - (total % 10)) % 10
    return prefix15 + str(check)


class TestRedaction(unittest.TestCase):
    def test_luhn_validation(self) -> None:
        valid_card = _make_luhn_card("411111111111111")
        self.assertTrue(luhn_valid(valid_card))
        self.assertFalse(luhn_valid("4111111111111112"))
        self.assertFalse(luhn_valid("0000000000000000"))

    def test_redacts_secrets_and_pii(self) -> None:
        card = _make_luhn_card("411111111111111")
        scrubber = Scrubber()
        payload = {
            "key": "sk-proj-" + "A" * 32,
            "aws": "AKIA" + "0123456789ABCDEF",
            "gh": "ghp_" + "a" * 36,
            "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF1234567890",
            "card": f"charge card {card}",
            "ssn": "ssn 123-45-6789",
            "email": "alice@example.com",
            "clean": "hello world 1234567890123456",
        }
        res = scrubber.scrub(payload)
        self.assertGreaterEqual(res.redacted_count, 7)
        self.assertNotIn("AKIA", res.value["aws"])
        self.assertNotIn(card, res.value["card"])
        self.assertNotIn("123-45-6789", res.value["ssn"])
        self.assertNotIn("alice@example.com", res.value["email"])
        self.assertIn("[REDACTED:API_KEY:", res.value["key"])
        # Non-Luhn 16-digit number left intact
        self.assertEqual(res.value["clean"], "hello world 1234567890123456")

    def test_reversible_tokenization_roundtrip(self) -> None:
        scrubber = Scrubber(reversible=True)
        raw = "Contact bob@company.example with token sk-proj-" + "Z" * 28
        res = scrubber.scrub_text(raw)
        self.assertNotIn("bob@company.example", res.value)
        self.assertNotIn("ZZZZZZ", res.value)
        self.assertEqual(scrubber.detokenize(res.value), raw)

    def test_non_reversible_detokenize_raises(self) -> None:
        with self.assertRaises(RedactionError):
            Scrubber(reversible=False).detokenize("anything")

    def test_pem_private_key_redacted(self) -> None:
        pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234567890abcdef\n-----END RSA PRIVATE KEY-----"
        res = Scrubber().scrub_text(pem)
        self.assertEqual(res.redacted_count, 1)
        self.assertIn("[REDACTED:PRIVATE_KEY:", res.value)


if __name__ == "__main__":
    unittest.main()
