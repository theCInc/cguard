import unittest

from cguard.schema import SchemaValidator, extract_json


class TestSchemaValidator(unittest.TestCase):
    def test_valid_complex_schema(self) -> None:
        schema = {
            "type": "object",
            "$defs": {
                "money": {
                    "type": "object",
                    "required": ["amount", "currency"],
                    "properties": {
                        "amount": {"type": "number", "exclusiveMinimum": 0},
                        "currency": {"enum": ["USD", "EUR", "GBP"]},
                    },
                    "additionalProperties": False,
                }
            },
            "required": ["id", "email", "total", "date", "tags"],
            "properties": {
                "id": {"type": "string", "pattern": r"^INV-\d+$"},
                "email": {"type": "string", "format": "email"},
                "total": {"$ref": "#/$defs/money"},
                "date": {"type": "string", "format": "date"},
                "tags": {"type": "array", "minItems": 1, "uniqueItems": True, "items": {"type": "string"}},
            },
            "additionalProperties": False,
        }
        data = {
            "id": "INV-104",
            "email": "billing@example.com",
            "total": {"amount": 250.5, "currency": "USD"},
            "date": "2026-12-01",
            "tags": ["enterprise", "net30"],
        }
        self.assertTrue(SchemaValidator(schema).validate(data).valid)

    def test_rejects_bad_types_additional_props_and_formats(self) -> None:
        schema = {
            "type": "object",
            "required": ["count", "url"],
            "properties": {
                "count": {"type": "integer", "minimum": 1, "maximum": 10},
                "url": {"type": "string", "format": "uri"},
            },
            "additionalProperties": False,
        }
        bad = {"count": True, "url": "javascript:alert(1)", "extra": 123}
        rep = SchemaValidator(schema).validate(bad)
        self.assertFalse(rep.valid)
        codes = {f.code for f in rep.findings}
        self.assertIn("SCHEMA_TYPE", codes)
        self.assertIn("SCHEMA_FORMAT", codes)
        self.assertIn("SCHEMA_ADDITIONAL_PROP", codes)

    def test_combinators_and_conditionals(self) -> None:
        schema = {
            "type": "object",
            "if": {"properties": {"kind": {"const": "refund"}}},
            "then": {"required": ["reason"]},
            "oneOf": [
                {"properties": {"a": {"type": "integer"}}, "required": ["a"]},
                {"properties": {"b": {"type": "string"}}, "required": ["b"]},
            ],
        }
        self.assertFalse(SchemaValidator(schema).validate({"kind": "refund", "a": 1}).valid)
        self.assertTrue(SchemaValidator(schema).validate({"kind": "refund", "a": 1, "reason": "damaged"}).valid)
        self.assertFalse(SchemaValidator(schema).validate({"kind": "note", "a": 1, "b": "both"}).valid)

    def test_cross_field_invariant(self) -> None:
        schema = {"type": "object", "properties": {"subtotal": {"type": "number"}, "tax": {"type": "number"}, "total": {"type": "number"}}}
        inv = [("sum_matches", lambda d: (abs(d["subtotal"] + d["tax"] - d["total"]) < 0.01, "total must equal subtotal + tax"))]
        v = SchemaValidator(schema, invariants=inv)
        self.assertTrue(v.validate({"subtotal": 100, "tax": 8.5, "total": 108.5}).valid)
        rep = v.validate({"subtotal": 100, "tax": 8.5, "total": 120})
        self.assertFalse(rep.valid)
        self.assertEqual(rep.findings[0].code, "SCHEMA_INVARIANT_FAILED")

    def test_enum_bool_int_distinction(self) -> None:
        rep = SchemaValidator({"enum": [1, 2]}).validate(True)
        self.assertFalse(rep.valid)


class TestExtractAndRepairJson(unittest.TestCase):
    def test_strict_json(self) -> None:
        res = extract_json('{"ok": true}')
        self.assertTrue(res.ok)
        self.assertEqual(res.repairs, ())

    def test_markdown_fence_and_trailing_comma(self) -> None:
        raw = 'Result below:\n```json\n{"id": "INV-1", "items": [1, 2,],}\n```\nDone.'
        res = extract_json(raw)
        self.assertTrue(res.ok)
        self.assertEqual(res.data, {"id": "INV-1", "items": [1, 2]})
        self.assertTrue(res.repairs)

    def test_truncated_object_repair(self) -> None:
        raw = '{"name": "Acme", "values": [1, 2'
        res = extract_json(raw)
        self.assertTrue(res.ok)
        self.assertEqual(res.data, {"name": "Acme", "values": [1, 2]})
        self.assertTrue(any("close_containers" in r for r in res.repairs))

    def test_repair_disabled(self) -> None:
        self.assertFalse(extract_json('```json\n{"a": 1}\n```', allow_repair=False).ok)

    def test_empty_input(self) -> None:
        self.assertFalse(extract_json("   ").ok)


if __name__ == "__main__":
    unittest.main()
