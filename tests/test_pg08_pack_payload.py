"""Independent canonical vectors for the shipped inert domain packs."""

from hashlib import sha256
import json
from pathlib import Path
import unittest

from proofgate_packs import PackValidationError, load_pack, validate_pack
from proofgate_proposals.pack_payload import canonicalize_pack_payload


_PACKS = Path(__file__).resolve().parents[1] / "app" / "fixtures" / "packs"
_SCOPE = "OPERACIONES"
_PURCHASE_ACTION = "purchase_order"
_DEPLOY_ACTION = "deploy_application"
_INT64_MAX = 2**63 - 1


def raw(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8")


def purchase():
    return {
        "order_id": "OC101", "supplier_id": "supplier-a", "scope_id": _SCOPE,
        "quote_version_id": "quote-OC101-base-v1", "currency": "USD",
        "lines": [
            {"description": "Cafe\u0301", "line_id": "b", "quantity": 2, "unit_price_cents": 400},
            {"line_id": "a", "description": "", "quantity": 1, "unit_price_cents": 50},
        ],
    }


def deployment():
    return {
        "target": "Aplicacio\u0301n de prueba", "commit": "a" * 40, "artifact_digest": "b" * 64,
        "config_revision": "config-1", "environment": "staging",
    }


def purchase_vector():
    return (
        '{"action_type":"purchase_order","payload":{"amount_cents":850,"currency":"USD","lines":'
        '[{"description":"Café","line_id":"b","quantity":2,"unit_price_cents":400},'
        '{"description":"","line_id":"a","quantity":1,"unit_price_cents":50}],"order_id":"OC101",'
        '"quote_version_id":"quote-OC101-base-v1","schema_version":"proofgate.purchase.v1",'
        '"scope_id":"OPERACIONES","supplier_id":"supplier-a"},"schema_id":"proofgate.purchase.v1","schema_version":1}'
    )


def deployment_vector():
    return (
        '{"action_type":"deploy_application","payload":{"artifact_digest":"' + "b" * 64 +
        '","commit":"' + "a" * 40 + '","config_revision":"config-1","environment":"staging",'
        '"target":"Aplicación de prueba"},"schema_id":"proofgate.devops-fiction.v2","schema_version":1}'
    )


def revised_pack(original, *, update_schema=None):
    files = dict(original.files)
    manifest = original.manifest
    manifest["version"] += 1
    if update_schema is not None:
        member = manifest["action_types"][_DEPLOY_ACTION]["schema"]
        schema = json.loads(files[member])
        update_schema(schema)
        files[member] = raw(schema)
        manifest["files"][member] = sha256(files[member]).hexdigest()
    del manifest["manifest_sha256"]
    body = json.dumps(manifest, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    manifest["manifest_sha256"] = sha256(body).hexdigest()
    return validate_pack(raw(manifest), files)


class PackPayloadTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.purchases = load_pack(_PACKS / "compras" / "1")
        cls.devops = load_pack(_PACKS / "devops" / "1")

    def canonical(self, value, *, pack=None, action=_DEPLOY_ACTION, scope=_SCOPE):
        payload = value if isinstance(value, bytes) else raw(value)
        return canonicalize_pack_payload(self.devops if pack is None else pack,
                                         action_type=action, scope_id=scope, payload=payload)

    def expect_rejected(self, value, code, **context):
        with self.assertRaises(PackValidationError) as raised:
            self.canonical(value, **context)
        self.assertEqual(raised.exception.code, code)

    def test_purchase_vector_derives_total_and_keeps_line_order(self):
        fields = purchase()
        draft = self.canonical(fields, pack=self.purchases, action=_PURCHASE_ACTION)
        self.assertEqual(draft.canonical_payload, purchase_vector())
        self.assertEqual(draft.payload_hash, "45fac634a31412218a76b64b7348f7323ad2630006e672801e256cf6de28093f")
        self.assertEqual((draft.pack_id, draft.pack_version, draft.pack_digest, draft.scope_id),
                         ("compras", 1, self.purchases.digest, _SCOPE))
        fields["lines"].reverse()
        reordered = self.canonical(fields, pack=self.purchases, action=_PURCHASE_ACTION)
        self.assertNotEqual(draft.payload_hash, reordered.payload_hash)

    def test_devops_vector_binds_schema_and_normalizes_valid_key_permutations(self):
        fields = deployment()
        draft = self.canonical(fields)
        self.assertEqual(draft.canonical_payload, deployment_vector())
        self.assertEqual(draft.payload_hash, "9c4f4bd2766651cc92de3f88cb23888a94ce31141ce786011715e1ce8ed9bcf2")
        self.assertEqual((draft.action_type, draft.schema_id, draft.schema_version),
                         (_DEPLOY_ACTION, "proofgate.devops-fiction.v2", 1))
        fields["target"] = "Aplicación de prueba"
        self.assertEqual(self.canonical(dict(reversed(fields.items()))), draft)

    def test_devops_material_fields_change_the_digest(self):
        original = self.canonical(deployment())
        for name, replacement in (
            ("commit", "c" * 40), ("artifact_digest", "d" * 64), ("config_revision", "config-2"),
            ("target", "otra-aplicación-ficticia"), ("environment", "production"),
        ):
            with self.subTest(field=name):
                changed = self.canonical({**deployment(), name: replacement})
                self.assertNotEqual(changed.payload_hash, original.payload_hash)
                self.assertEqual(json.loads(changed.canonical_payload)["payload"][name], replacement)

    def test_pack_version_is_separate_and_schema_version_is_hashed(self):
        original = self.canonical(deployment())
        same_schema = self.canonical(deployment(), pack=revised_pack(self.devops))
        revised = revised_pack(self.devops, update_schema=lambda schema: schema.update(schema_version=2))
        new_schema = self.canonical(deployment(), pack=revised)
        self.assertEqual(same_schema.pack_version, 2)
        self.assertNotEqual(same_schema.pack_digest, original.pack_digest)
        self.assertEqual(same_schema.payload_hash, original.payload_hash)
        self.assertEqual(new_schema.schema_version, 2)
        self.assertNotEqual(new_schema.payload_hash, original.payload_hash)

    def test_honors_optional_fields_and_types_in_a_validated_schema(self):
        def extra_fields(schema):
            schema["payload"]["properties"].update({
                "dry_run": {"type": "boolean"},
                "replicas": {"type": "integer", "unit": "count", "minimum": 1, "maximum": 3},
                "planned_at": {"type": "string", "format": "utc_datetime"},
            })

        pack = revised_pack(self.devops, update_schema=extra_fields)
        fields = {**deployment(), "dry_run": False, "replicas": 2, "planned_at": "2026-11-22T12:00:00Z"}
        draft = self.canonical(fields, pack=pack)
        self.assertEqual(json.loads(draft.canonical_payload)["payload"]["dry_run"], False)
        self.assertEqual(self.canonical(deployment(), pack=pack).payload_hash,
                         self.canonical(deployment()).payload_hash)
        for name, value in (("dry_run", 0), ("replicas", "2"), ("replicas", 4), ("planned_at", "tomorrow")):
            with self.subTest(field=name, value=value):
                self.expect_rejected({**fields, name: value}, "INVALID_PAYLOAD", pack=pack)

    def test_optional_array_enforces_type_and_inclusive_size_bounds(self):
        def add_labels(schema):
            schema["payload"]["properties"]["labels"] = {
                "type": "array", "maxItems": 2, "items": {"type": "string"},
            }

        pack = revised_pack(self.devops, update_schema=add_labels)
        for labels in ([], ["blue", "green"]):
            with self.subTest(labels=labels):
                draft = self.canonical({**deployment(), "labels": labels}, pack=pack)
                self.assertEqual(json.loads(draft.canonical_payload)["payload"]["labels"], labels)
        for labels in ("blue", ["blue", "green", "red"]):
            with self.subTest(labels=labels):
                self.expect_rejected({**deployment(), "labels": labels}, "INVALID_PAYLOAD", pack=pack)

    def test_reject_action_or_scope_outside_declared_context(self):
        self.expect_rejected(deployment(), "ACTION_TYPE_UNKNOWN", action=_PURCHASE_ACTION)
        self.expect_rejected(deployment(), "PAYLOAD_SCOPE_MISMATCH", scope="SERVICIOS")
        self.expect_rejected({**purchase(), "scope_id": "SERVICIOS"}, "PAYLOAD_SCOPE_MISMATCH",
                             pack=self.purchases, action=_PURCHASE_ACTION)

    def test_reject_invalid_wire_json_before_schema(self):
        for value, code in (
            (b'{"target":"\xff"}', "INVALID_JSON"),
            (b'{"target":"\\ud800"}', "INVALID_JSON"),
            (b'{"payload":{"field":1,"field":2}}', "DUPLICATE_JSON_KEY"),
            (b'{"value":1.0}', "INVALID_JSON"),
            (b'{"value":NaN}', "INVALID_JSON"),
            (b'{"value":9223372036854775808}', "INVALID_JSON"),
            (b" " * (32 * 1024 + 1), "PACK_LIMIT"),
        ):
            with self.subTest(code=code, size=len(value)):
                self.expect_rejected(value, code)
        with self.assertRaises(PackValidationError) as raised:
            canonicalize_pack_payload(self.devops, action_type=_DEPLOY_ACTION, scope_id=_SCOPE, payload=deployment())
        self.assertEqual(raised.exception.code, "INVALID_JSON")

    def test_reject_closed_schema_and_invalid_deployment_bindings(self):
        for name, value in (
            ("operator_role", "publisher"), ("authority", {"role": "operator"}), ("amount_cents", 850),
            ("commit", "branch-name"), ("commit", "a" * 64), ("commit", "A" * 40),
            ("artifact_digest", "a" * 40), ("artifact_digest", "g" * 64),
            ("config_revision", " "), ("target", ""), ("environment", "real-host"),
        ):
            with self.subTest(field=name, value=value):
                self.expect_rejected({**deployment(), name: value}, "INVALID_PAYLOAD")
        fields = deployment()
        del fields["commit"]
        self.expect_rejected(fields, "INVALID_PAYLOAD")

    def test_reject_purchase_claims_invalid_types_and_overflow(self):
        for name, value in (("amount_cents", 850), ("schema_version", "proofgate.purchase.v1"),
                            ("authority", {"role": "operator"})):
            with self.subTest(field=name):
                self.expect_rejected({**purchase(), name: value}, "INVALID_PAYLOAD",
                                     pack=self.purchases, action=_PURCHASE_ACTION)
        for quantity, price in ((True, 400), (1, 0), (2, _INT64_MAX), (1, _INT64_MAX)):
            with self.subTest(quantity=quantity, price=price):
                fields = purchase()
                fields["lines"][0].update(quantity=quantity, unit_price_cents=price)
                self.expect_rejected(fields, "INVALID_PAYLOAD",
                                     pack=self.purchases, action=_PURCHASE_ACTION)
        fields = purchase()
        fields["lines"][0]["line_id"] = fields["lines"][1]["line_id"]
        self.expect_rejected(fields, "INVALID_PAYLOAD", pack=self.purchases, action=_PURCHASE_ACTION)
