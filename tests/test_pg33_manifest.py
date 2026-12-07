"""Offline configuration tests. Successful validation confers no authority."""

from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from proofgate_packs import PackValidationError, load_pack, validate_pack


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "app" / "fixtures" / "packs"
ACTION = "actions/deployment.schema.json"
EVIDENCE = "evidence/test-report.schema.json"
AUTHORITY = "authority.json"
FIRST = "rules/report-present.json"
SECOND = "rules/coverage.json"
DIGEST = "manifest_sha256"


def encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def signed(config, documents):
    entries = {path: encode(document) for path, document in documents.items()}
    config = deepcopy(config)
    config["files"] = {path: sha256(content).hexdigest() for path, content in entries.items()}
    config[DIGEST] = sha256(encode(config)).hexdigest()
    return encode(config), entries


def closed_schema(schema_id, properties, **metadata):
    return {
        "schema_id": schema_id, "schema_version": 1, "resource_key": ["id"],
        "payload": {
            "type": "object", "properties": properties, "required": list(properties),
            "additionalProperties": False,
        },
        **metadata,
    }


def proposal():
    valid_text = {"type": "string"}
    valid_count = {"type": "integer", "unit": "percent", "minimum": 0, "maximum": 100}
    observed = {"source": "evidence", "type": "test_report", "field": "coverage_pct"}
    selector = {"action_type": "deploy_application", "scopes": ["production"], "environment": "production"}
    config = {
        "schema_version": 1, "pack_id": "devops", "version": 1,
        "core_contract_range": {"min": 1, "max_exclusive": 2}, "operator_registry_version": 1,
        "action_types": {"deploy_application": {"schema": ACTION, "scopes": ["production"],
                                                 "adapter": {"id": "simulated_deployment", "version": 1}}},
        "evidence_types": {"test_report": {"schema": EVIDENCE, "scopes": ["production"]}},
        "rules": [SECOND, FIRST], "authority": AUTHORITY,
    }
    documents = {
        ACTION: closed_schema("fixture.deploy.v1", {"id": valid_text, "environment": valid_text},
                              material_fields=["id", "environment"]),
        EVIDENCE: closed_schema(
            "fixture.report.v1", {"id": valid_text, "coverage_pct": valid_count},
            origins=["fictional_fixture"], bindings=["id"],
        ),
        AUTHORITY: {"scopes": ["production"], "roles": {
            "publisher": {"operations": ["PUBLISH_PACK"], "scopes": ["production"]},
        }},
        FIRST: {
            "rule_id": "report_present", "version": 1, "operator": {"id": "exists", "version": 1},
            "inputs": {"value": observed}, "params": {}, "selector": selector, "requires": [],
        },
        SECOND: {
            "rule_id": "coverage_min", "version": 1, "operator": {"id": "gte_int", "version": 1},
            "inputs": {"observed": observed}, "params": {"minimum": 80, "unit": "percent"},
            "selector": selector, "requires": [{"id": "report_present", "version": 1}],
        },
    }
    return config, documents


class ManifestTests(unittest.TestCase):
    def reject(self, code, raw, files, path=None):
        with self.assertRaises(PackValidationError) as caught:
            validate_pack(raw, files)
        self.assertEqual(caught.exception.code, code, str(caught.exception))
        self.assertTrue(caught.exception.path.startswith("$"))
        if path is not None:
            self.assertIn(path, caught.exception.path)
        return caught.exception

    def test_canonical_hash_evidence_and_topology(self):
        raw, files = signed(*proposal())
        packed = validate_pack(raw, files)
        self.assertEqual((packed.pack_id, packed.version, packed.scopes), ("devops", 1, ("production",)))
        self.assertEqual(packed.rule_order, (("report_present", 1), ("coverage_min", 1)))
        self.assertEqual(packed.digest, packed.manifest[DIGEST])
        self.assertEqual(packed.manifest_bytes, raw)
        self.assertEqual(packed.version, validate_pack(json.dumps(json.loads(raw), indent=2).encode(), files).version)
        packed.documents[SECOND]["params"]["minimum"] = 0
        files[SECOND] = b"tamper"
        self.assertEqual(packed.documents[SECOND]["params"]["minimum"], 80)

    def test_strict_json_and_untrusted_diagnostics(self):
        raw, files = signed(*proposal())
        for text, code in (
            (b'{"pack_id":"a","pack_id":"b"}', "DUPLICATE_JSON_KEY"),
            (b'{"outer":{"X-secret-never-log":3,"X-secret-never-log":2}}', "DUPLICATE_JSON_KEY"),
            (b'{"version":NaN}', "INVALID_JSON"),
            (b'{"version":1.0}', "INVALID_JSON"),
            (b'{"version":"\xff"}', "INVALID_JSON"),
            (b'{"name":"\\ud800"}', "INVALID_JSON"),
            (b"[" * 35 + b"0" + b"]" * 35, "PACK_LIMIT"),
            (b" " * 100_000, "PACK_LIMIT"),
        ):
            with self.subTest(code=code, prefix=text[:15]):
                error = self.reject(code, text, files)
                self.assertNotIn("X-secret-never-log", str(error))
        data = json.loads(raw)
        data["version"] = True
        self.reject("INVALID_FIELD", encode(data), files, ".version")

    def test_exact_files_paths_and_hashes(self):
        config, documents = proposal()
        raw, files = signed(config, documents)
        self.reject("FILE_SET_MISMATCH", raw, {**files, "unexpected.py": b"code"}, ".files")
        self.reject("FILE_HASH_MISMATCH", raw, {**files, SECOND: b"{}"}, ".files")
        data = json.loads(raw)
        data[DIGEST] = "0" * 64
        self.reject("MANIFEST_HASH_MISMATCH", encode(data), files, ".manifest_sha256")
        for path in ("../authority.json", "https://invalid.invalid/x.json", "rules\\escape.json"):
            with self.subTest(path=path):
                self.reject("INVALID_PATH", *signed(config, {**documents, path: {}}), ".files")

    def test_configuration_cannot_extend_registry_or_authority(self):
        for area, key, value, code in (
            (None, "operator_registry_version", 2, "REGISTRY_INCOMPATIBLE"),
            (None, "core_contract_range", {"min": 2, "max_exclusive": 3}, "CORE_INCOMPATIBLE"),
            (SECOND, "operator", {"id": "eval", "version": 1}, "OPERATOR_UNKNOWN"),
            (SECOND, "operator", {"id": "gte_int", "version": 2}, "OPERATOR_UNKNOWN"),
            (SECOND, "code", "arbitrary", "INVALID_FIELD"),
            (AUTHORITY, "roles", {"agent": {"operations": ["PUBLISH_PACK"], "scopes": ["production"]}},
             "AUTHORITY_OPERATION_FORBIDDEN"),
        ):
            with self.subTest(area=area, key=key):
                config, docs = proposal()
                (config if area is None else docs[area])[key] = value
                self.reject(code, *signed(config, docs))
        config, docs = proposal()
        config["action_types"]["deploy_application"]["adapter"]["id"] = "arbitrary_import"
        self.reject("ADAPTER_UNKNOWN", *signed(config, docs), ".adapter")

    def test_closed_schema_input_type_scope_and_unit(self):
        for change, code in (
            (lambda docs: docs[EVIDENCE]["payload"].update(additionalProperties=True), "SCHEMA_INVALID"),
            (lambda docs: docs[EVIDENCE]["payload"]["properties"]["coverage_pct"].update(unit="usd_cents"),
             "INPUT_UNIT_MISMATCH"),
            (lambda docs: docs[SECOND]["inputs"]["observed"].update(field="absent"), "REFERENCE_UNKNOWN"),
            (lambda docs: docs[SECOND]["inputs"]["observed"].update(type="foreign_report"), "REFERENCE_UNKNOWN"),
            (lambda docs: docs[SECOND]["inputs"]["observed"].update(field="id"), "INPUT_TYPE_MISMATCH"),
            (lambda docs: docs[SECOND]["params"].update(minimum=True), "INVALID_FIELD"),
            (lambda docs: docs[SECOND]["selector"].update(scopes=["staging"]), "REFERENCE_UNKNOWN"),
            (lambda docs: docs[SECOND]["selector"].update(shell="arbitrary"), "INVALID_FIELD"),
        ):
            with self.subTest(code=code):
                config, docs = proposal()
                change(docs)
                self.reject(code, *signed(config, docs))

    def test_schema_identity_and_provenance_bindings_are_exact(self):
        config, docs = proposal()
        docs[EVIDENCE]["schema_id"] = docs[ACTION]["schema_id"]
        self.reject("SCHEMA_ID_DUPLICATE", *signed(config, docs), ".schema")

        config, docs = proposal()
        docs[EVIDENCE]["bindings"].append("coverage_pct")
        docs[EVIDENCE]["payload"]["required"].remove("coverage_pct")
        self.reject("SCHEMA_INVALID", *signed(config, docs), ".bindings")

        config, docs = proposal()
        docs[EVIDENCE]["origins"] = ["unverified_remote_origin"]
        self.reject("SCHEMA_INVALID", *signed(config, docs), ".origins")

    def test_distinct_approvals_requires_positive_count(self):
        config, docs = proposal()
        docs[EVIDENCE]["payload"]["properties"]["approvals"] = {
            "type": "array", "items": {"type": "string"}, "maxItems": 10,
        }
        docs[SECOND]["operator"] = {"id": "distinct_approvals", "version": 1}
        docs[SECOND]["inputs"] = {
            "approvals": {"source": "evidence", "type": "test_report", "field": "approvals"},
        }
        docs[AUTHORITY]["roles"]["security"] = {"operations": ["APPROVE"], "scopes": ["production"]}
        docs[SECOND]["params"] = {"minimum": 0, "roles": ["security"]}
        self.reject("INVALID_FIELD", *signed(config, docs), ".params.minimum")
        docs[SECOND]["params"]["minimum"] = 1
        validate_pack(*signed(config, docs))
        docs[SECOND]["params"]["roles"] = ["publisher"]
        self.reject("AUTHORITY_OPERATION_FORBIDDEN", *signed(config, docs), ".params.roles")
        docs[SECOND]["params"]["roles"] = ["security"]
        docs[AUTHORITY]["scopes"].append("staging")
        docs[AUTHORITY]["roles"]["security"]["scopes"] = ["staging"]
        self.reject("REFERENCE_CONTEXT", *signed(config, docs), ".params.roles")

    def test_distinct_approvals_can_select_only_the_typed_native_ledger_slot(self):
        config, docs = proposal()
        docs[SECOND]["operator"] = {"id": "distinct_approvals", "version": 1}
        docs[SECOND]["inputs"] = {"approvals": {"source": "native_approvals"}}
        docs[SECOND]["params"] = {"minimum": 1, "roles": ["security"]}
        docs[AUTHORITY]["roles"]["security"] = {"operations": ["APPROVE"], "scopes": ["production"]}
        loaded = validate_pack(*signed(config, docs))
        self.assertEqual(loaded.documents[SECOND]["inputs"], {"approvals": {"source": "native_approvals"}})
        docs[SECOND]["inputs"]["approvals"]["field"] = "approved_by"
        self.reject("INVALID_FIELD", *signed(config, docs), ".inputs.approvals")
        config, docs = proposal()
        docs[FIRST]["inputs"] = {"value": {"source": "native_approvals"}}
        self.reject("REFERENCE_UNKNOWN", *signed(config, docs), ".inputs.value.source")

    def test_owner_source_selection_is_closed_and_cyclic_dependencies_are_rejected(self):
        config, docs = proposal()
        for value in ({"mode": "ACTION_VERSION", "field": "id"},
                      {"mode": "SCOPE_SOURCE", "sources": {"production": "fixture-policy"}}):
            docs[EVIDENCE]["selection"] = value
            validated = validate_pack(*signed(config, docs))
            self.assertEqual(validated.documents[EVIDENCE]["selection"], value)
        docs[EVIDENCE]["selection"] = {"mode": "ACTION_SOURCE", "field": "unknown_argument"}
        self.reject("REFERENCE_UNKNOWN", *signed(config, docs), ".inputs")
        docs[EVIDENCE]["selection"] = {"mode": "EVIDENCE_SOURCE", "evidence_type": "test_report", "field": "id"}
        self.reject("SELECTION_CYCLE", *signed(config, docs), ".selection")
        docs[EVIDENCE]["selection"] = {"mode": "SCOPE_SOURCE", "sources": {"foreign": "fixture-policy"}}
        self.reject("REFERENCE_CONTEXT", *signed(config, docs), ".selection.sources")

    def test_approval_threshold_uses_typed_action_and_same_unit_evidence(self):
        config, docs = proposal()
        docs[ACTION]["payload"]["properties"]["limit"] = {"type": "integer", "unit": "percent"}
        reference = {"source": "evidence", "type": "test_report", "field": "coverage_pct"}
        docs[SECOND]["operator"] = {"id": "distinct_approvals", "version": 1}
        docs[SECOND]["inputs"] = {"approvals": {"source": "native_approvals"}}
        condition = {"field": "limit", "threshold": reference, "unit": "percent", "additional": 1}
        docs[SECOND]["params"] = {"minimum": 1, "roles": ["security"], "additional_above": condition}
        docs[AUTHORITY]["roles"]["security"] = {"operations": ["APPROVE"], "scopes": ["production"]}
        validate_pack(*signed(config, docs))
        condition["threshold"] = {"source": "evidence", "type": "test_report", "field": "id"}
        self.reject("INPUT_UNIT_MISMATCH", *signed(config, docs), ".threshold")
        condition["threshold"] = 90
        docs[SECOND]["params"]["minimum"] = (2**63) - 1
        self.reject("INVALID_FIELD", *signed(config, docs), ".additional")

    def test_state_in_declares_allowed_values_of_same_boolean_type(self):
        config, docs = proposal()
        docs[EVIDENCE]["payload"]["properties"]["active"] = {"type": "boolean"}
        docs[SECOND]["operator"] = {"id": "state_in", "version": 1}
        docs[SECOND]["inputs"] = {"observed": {"source": "evidence", "type": "test_report", "field": "active"}}
        docs[SECOND]["params"] = {"allowed": [True]}
        validate_pack(*signed(config, docs))
        docs[SECOND]["params"]["allowed"] = ["active"]
        self.reject("INPUT_TYPE_MISMATCH", *signed(config, docs), ".params.allowed")

    def test_dependency_cycles_missing_versions_and_ambiguous_id(self):
        for reference in ({"id": "coverage_min", "version": 1}, {"id": "report_present", "version": 1}):
            with self.subTest(reference=reference):
                config, docs = proposal()
                docs[FIRST]["requires"] = [reference]
                self.reject("RULE_CYCLE", *signed(config, docs), ".rules")
        config, docs = proposal()
        docs[SECOND]["requires"][0]["version"] = 2
        self.reject("REFERENCE_UNKNOWN", *signed(config, docs), ".requires")
        docs[SECOND]["rule_id"] = docs[FIRST]["rule_id"]
        self.reject("RULE_ID_DUPLICATE", *signed(config, docs), ".rule_id")

    def test_pack_examples_from_disk(self):
        expected = [
            ("compras", "purchase_order", ("OPERACIONES", "SERVICIOS")),
            ("devops", "deploy_application", ("OPERACIONES",)),
        ]
        for pack_id, action, scopes in expected:
            with self.subTest(pack_id=pack_id):
                packed = load_pack(FIXTURES / pack_id / "1")
                self.assertEqual((packed.pack_id, packed.version, packed.scopes), (pack_id, 1, scopes))
                self.assertEqual(tuple(packed.manifest["action_types"]), (action,))
                self.assertGreaterEqual(len(packed.rule_order), 2)

    def test_loader_rejects_symlink_and_unlisted_file(self):
        raw, files = signed(*proposal())
        with TemporaryDirectory() as scratch:
            root = Path(scratch) / "pack"
            root.mkdir()
            (root / "manifest.json").write_bytes(raw)
            for relative, value in files.items():
                path = root / relative
                path.parent.mkdir(exist_ok=True)
                path.write_bytes(value)
            stray = root / "rules/extra.py"
            stray.write_text("not admitted", encoding="utf-8")
            with self.assertRaises(PackValidationError) as caught:
                load_pack(root)
            self.assertEqual(caught.exception.code, "FILE_SET_MISMATCH")
            stray.unlink()
            other = Path(scratch) / "outside.json"
            other.write_bytes(files[SECOND])
            (root / SECOND).unlink()
            (root / SECOND).symlink_to(other)
            with self.assertRaises(PackValidationError) as caught:
                load_pack(root)
            self.assertEqual(caught.exception.code, "FILE_UNSAFE")
