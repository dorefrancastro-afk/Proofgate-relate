"""Contract cases for a detached, neutral historical VERIFY dossier."""

from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from proofgate_evidence import v2_dossier
from proofgate_evidence.integrity import EvidenceError, sha256
from proofgate_evidence.v2_dossier import (
    HistoricalCheckObservation, HistoricalDossierPins, HistoricalVerifyProjection,
    prepare_historical_dossier,
)
from proofgate_evidence.v2_manifest import HistoricalRuntimePins, prepare_historical_manifest


class HistoricalRoutesComparisonTest(unittest.TestCase):
    def setUp(self):
        self.check_id = self.fixture_check_id("catalog_rule", 1)
        self.executes = [["Action", "publication", "EXECUTES", "ActionRevision", "revision"]]
        self.verify = [
            ["Action", "publication", "VERIFIED_BY", "Decision", "verify-document"],
            ["Decision", "verify-document", "DEPENDS_ON", "CheckResult", self.check_id],
        ]
        self.check_revision = ["CheckResult", self.check_id, "DEPENDS_ON", "ActionRevision", "revision"]
        self.check_rule = ["CheckResult", self.check_id, "DEPENDS_ON", "RuleVersion", "document:catalog_rule@1"]
        self.routes = self._route_bytes([self.executes, [*self.verify, self.check_revision],
                                        [*self.verify, self.check_rule]])
        self.row = {
            "workspace_id": "fixture-workspace", "session_id": "fixture-session", "scope_id": "DOCUMENTS",
            "scope_revision": "scope-1", "action_id": "publication", "revision_id": "revision",
            "decision_id": "verify-document", "pack_id": "document", "evaluator_version": "proofgate.declarative.v2",
            "payload_hash": "b" * 64, "pack_digest": "c" * 64, "evaluation_contract_sha256": "d" * 64,
            "action_revision": 2, "decision_sequence": 1, "pack_version": 1,
            "effective_at": "2026-11-22T12:00:01Z", "knowledge_cutoff_sequence": 14,
            "evaluation_operation": "VERIFY", "status": "VALIDATED", "coverage_status": "COMPLETE",
        }
        self.runtime = HistoricalRuntimePins("proofgate.declarative.v2", 1, 1, "3.12.14", "1.2.0", "e" * 64)
        header = prepare_historical_manifest(self.row, self.runtime)
        self.projection = HistoricalVerifyProjection(
            header, (HistoricalCheckObservation(self.check_id, "catalog_rule", 1, "f" * 64, "PASS", "0" * 64),),
            sha256(self.routes),
        )
        self.pins = HistoricalDossierPins("fixture-workspace", "fixture-session", "DOCUMENTS",
                                        header.sha256, self.runtime)
        self.dossier = prepare_historical_dossier(self.projection, pins=self.pins)

    @staticmethod
    def fixture_check_id(rule, version, *, decision="verify-document"):
        coordinates = ("proofgate.declarative.v2", "fixture-workspace", "fixture-session",
                       decision, rule, version, "f" * 64)
        return sha256(json.dumps(coordinates, separators=(",", ":")).encode())

    def test_a_documentary_check_must_belong_to_the_header_and_exact_rule(self):
        (check,) = self.projection.checks
        for row in (
            replace(check, check_id=self.fixture_check_id(check.rule_id, check.rule_revision, decision="other-verify")),
            replace(check, rule_revision=2),
            replace(check, rule_sha256="a" * 64),
        ):
            with self.subTest(row=row), self.assertRaisesRegex(EvidenceError, "V2_DOSSIER_CHECK_ID_MISMATCH"):
                prepare_historical_dossier(replace(self.projection, checks=(row,)), pins=self.pins)

    def test_two_versions_of_the_same_rule_are_not_a_valid_inventory(self):
        (check,) = self.projection.checks
        other = replace(check, check_id=self.fixture_check_id(check.rule_id, 2), rule_revision=2)
        with self.assertRaisesRegex(EvidenceError, "V2_DOSSIER_DUPLICATE_CHECK"):
            prepare_historical_dossier(replace(self.projection, checks=(check, other)), pins=self.pins)

    @staticmethod
    def _contract_bytes(proof):
        return json.dumps(proof, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()

    def _inventory_material(self):
        (first,) = self.projection.checks
        second = replace(first, check_id=self.fixture_check_id("review_rule", 1),
                         rule_id="review_rule", row_sha256="1" * 64)
        rows = (first, second)
        subject = {key: value for key, value in self.row.items() if key != "evaluation_contract_sha256"}
        planned = [{
            "rule_id": row.rule_id, "rule_version": row.rule_revision, "rule_sha256": row.rule_sha256,
            "check": {"id": row.check_id, "label": "CheckResult"},
            "rule": {"id": f"document:{row.rule_id}@{row.rule_revision}", "label": "RuleVersion"},
            "authority_refs": [], "event_refs": [],
        } for row in rows]
        proof = {
            "version": 1, "record": subject | {"evaluated_at": subject["effective_at"]},
            "checks": [[row.check_id, row.row_sha256] for row in rows], "planned_inputs": planned,
            "limitations": [], "plan_limitations": [],
        }
        return rows, proof

    def _inventory_fixture(self, rows, pin_bytes):
        header = prepare_historical_manifest(self.row | {"evaluation_contract_sha256": sha256(pin_bytes)}, self.runtime)
        self.pins = replace(self.pins, header_sha256=header.sha256)
        projection = replace(self.projection, header=header, checks=rows)
        self._cli_fixture(prepare_historical_dossier(projection, pins=self.pins))
        return self.root / f"{self.child.name}.verify-contract.json"

    def test_cli_corroborates_the_exact_ordered_inventory_without_writing(self):
        rows, proof = self._inventory_material()
        for historical in (proof, proof | {"coverage_contract_version": 2, "selector_dependencies": []}):
            raw = self._contract_bytes(historical)
            sibling = self._inventory_fixture(rows, raw)
            sibling.write_bytes(raw)
            before = self._custody_snapshot()
            result = self._dossier_cli("--check-inventory")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(json.loads(result.stdout), {"status": "CHECK_INVENTORY_VERIFIED", "check_count": 2})
            self.assertEqual(self._custody_snapshot(), before)

    def _combined_supplements(self, **route_fields):
        rows, proof = self._inventory_material()
        raw = self._contract_bytes(proof | {"checks": proof["checks"][:1],
                                           "planned_inputs": proof["planned_inputs"][:1]} | route_fields)
        sibling = self._inventory_fixture(rows[:1], raw)
        sibling.write_bytes(raw)
        return sibling, self._fixture_supplement()

    def test_cli_can_corroborate_both_supplements_for_the_same_dossier(self):
        sibling, routes_pin = self._combined_supplements(paths=json.loads(self.routes))
        before = self._custody_snapshot()
        result = self._dossier_cli("--check-inventory", "--routes-sha256", routes_pin)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads(result.stdout), {
            "status": "CHECK_INVENTORY_VERIFIED", "check_count": 1, "path_count": 3,
        })
        self.assertEqual(self._custody_snapshot(), before)

        sibling.write_bytes(b"")
        self._assert_cli_abstains("INCOMPLETE", "VERIFY_CONTRACT_MISSING",
                                  "--check-inventory", "--routes-sha256", routes_pin)

    def test_cli_combined_requires_routes_from_the_pinned_verify_contract(self):
        cases = (
            ("absent", {}, "INCOMPLETE", "VERIFY_CONTRACT_ROUTES_MISSING"),
            ("empty", {"paths": []}, "INCOMPLETE", "VERIFY_CONTRACT_ROUTES_MISSING"),
            ("invalid path", {"paths": [self.executes, []]}, "INCOMPLETE", "VERIFY_CONTRACT_ROUTES_INVALID"),
            ("reordered paths", {"paths": json.loads(self.routes)[::-1]},
             "DIFFERENT", "VERIFY_CONTRACT_ROUTES_MISMATCH"),
        )
        for name, route_fields, status, reason in cases:
            with self.subTest(paths=name):
                _, routes_pin = self._combined_supplements(**route_fields)
                before = self._custody_snapshot()
                for flags, expected in (
                    (("--check-inventory",), {"status": "CHECK_INVENTORY_VERIFIED", "check_count": 1}),
                    (("--routes-sha256", routes_pin),
                     {"status": "ROUTE_DOCUMENT_INTEGRITY_VERIFIED", "path_count": 3}),
                ):
                    result = self._dossier_cli(*flags)
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertEqual(json.loads(result.stdout), expected)
                self.assertEqual(self._custody_snapshot(), before)
                self._assert_cli_abstains(status, reason, "--check-inventory", "--routes-sha256", routes_pin)

    def test_cli_detects_omitted_reordered_or_changed_checks_even_with_a_new_manifest_pin(self):
        rows, proof = self._inventory_material()
        raw = self._contract_bytes(proof)
        for checks in (rows[:1], rows[::-1], (rows[0], replace(rows[1], row_sha256="8" * 64))):
            self._inventory_fixture(checks, raw).write_bytes(raw)
            self._assert_cli_abstains("DIFFERENT", "VERIFY_CHECK_INVENTORY_MISMATCH", "--check-inventory")

    def test_cli_check_inventory_requires_original_supported_bound_material(self):
        rows, proof = self._inventory_material()
        raw = self._contract_bytes(proof)
        sibling = self._inventory_fixture(rows, raw)
        self._assert_cli_abstains("INCOMPLETE", "VERIFY_CONTRACT_MISSING", "--check-inventory")
        sibling.write_bytes(b"")
        self._assert_cli_abstains("INCOMPLETE", "VERIFY_CONTRACT_MISSING", "--check-inventory")
        sibling.write_bytes(raw + b"\\n")
        self._assert_cli_abstains("DIFFERENT", "VERIFY_CONTRACT_DIGEST_MISMATCH", "--check-inventory")
        for mutated, status, code in (
            (proof | {"version": 3}, "INCOMPLETE", "VERIFY_CONTRACT_UNSUPPORTED"),
            (proof | {"record": None, "coverage_contract_version": 2, "selector_dependencies": []},
             "INCOMPLETE", "VERIFY_CONTRACT_INVALID"),
            ({key: value for key, value in proof.items() if key != "checks"},
             "INCOMPLETE", "VERIFY_CONTRACT_INVENTORY_INVALID"),
            (proof | {"record": proof["record"] | {"knowledge_cutoff_sequence": 15}},
             "DIFFERENT", "VERIFY_CONTRACT_SUBJECT_MISMATCH"),
            (proof | {"planned_inputs": proof["planned_inputs"][::-1]},
             "DIFFERENT", "VERIFY_CHECK_RULE_MISMATCH"),
            (proof | {"planned_inputs": [proof["planned_inputs"][0] | {"rule_version": True},
                                          proof["planned_inputs"][1]]},
             "DIFFERENT", "VERIFY_CHECK_RULE_MISMATCH"),
        ):
            changed = self._contract_bytes(mutated)
            self._inventory_fixture(rows, changed).write_bytes(changed)
            self._assert_cli_abstains(status, code, "--check-inventory")

    def compare(self, routes, *, projection=True, files=True, pins=None, manifest_sha256=None):
        return v2_dossier.compare_historical_dossier_routes(
            dict(self.dossier.files) if files is True else files,
            routes,
            self.projection if projection is True else projection,
            manifest_sha256=manifest_sha256 or self.dossier.manifest_sha256,
            pins=pins or self.pins,
        )

    @staticmethod
    def _route_bytes(paths):
        return json.dumps(paths, ensure_ascii=False, separators=(",", ":")).encode()

    def _bound_fixture(self, paths, projection=None):
        raw = self._route_bytes(paths)
        # Use self-consistent test pins for inert documents.
        projection = replace(projection or self.projection, validated_paths_sha256=sha256(raw))
        return raw, projection, prepare_historical_dossier(projection, pins=self.pins)

    def compare_custody_fixture(self, paths, projection=None):
        raw, projection, dossier = self._bound_fixture(paths, projection)
        return self.compare(raw, projection=projection, files=dict(dossier.files),
                            manifest_sha256=dossier.manifest_sha256)

    def _cli_fixture(self, dossier=None):
        dossier = self.dossier if dossier is None else dossier
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="pg20 route custody ")))
        self.child = self.root / dossier.manifest_sha256
        self.child.mkdir(mode=0o700)
        for name, raw in dossier.files:
            (self.child / name).write_bytes(raw)
        self.supplement = self.root / f"{dossier.manifest_sha256}.routes.json"
        self.route_document = {
            "schema_version": "proofgate.evidence.v2.verify-routes.1",
            "manifest_sha256": dossier.manifest_sha256, "header_sha256": self.pins.header_sha256,
            "routes": json.loads(self.routes),
        }

    def _fixture_supplement(self):
        raw = (json.dumps(self.route_document, ensure_ascii=False, sort_keys=True,
                          separators=(",", ":")) + "\n").encode()
        self.supplement.write_bytes(raw)
        return sha256(raw)

    def _dossier_cli(self, *supplement_args):
        args = {
            "root": self.root, "manifest-sha256": self.child.name,
            "workspace-id": self.pins.workspace_id, "session-id": self.pins.session_id, "scope-id": self.pins.scope_id,
            "header-sha256": self.pins.header_sha256, "evaluator-version": self.runtime.evaluator_version,
            "core-contract-version": self.runtime.core_contract_version,
            "operator-registry-version": self.runtime.operator_registry_version,
            "python-version": self.runtime.python_version, "relate-version": self.runtime.relate_version,
            "software-lock-sha256": self.runtime.software_lock_sha256,
        }
        flags = [item for key, value in args.items() for item in (f"--{key}", str(value))]
        return subprocess.run([sys.executable, "-B", "-m", "proofgate", "verify-dossier", *flags, *supplement_args],
                              timeout=15, capture_output=True, text=True)

    def _custody_snapshot(self):
        return {str(path.relative_to(self.root)): (path.read_bytes(), path.stat().st_mode, path.stat().st_mtime_ns)
                for path in self.root.rglob("*") if path.is_file()}

    def test_cli_matches_exact_custodied_routes_without_touching_the_documents(self):
        self._cli_fixture()
        digest = self._fixture_supplement()
        self.assertEqual(digest, "864b746cdf7703eca865f2d61fa983401ba9a1e8b45a7bb397845453a2df01f9")
        before = self._custody_snapshot()
        result = self._dossier_cli("--routes-sha256", digest)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads(result.stdout), {"status": "ROUTE_DOCUMENT_INTEGRITY_VERIFIED", "path_count": 3})
        self.assertEqual(self._custody_snapshot(), before)

    def _assert_cli_abstains(self, status, reason, *supplement_args):
        before = self._custody_snapshot()
        result = self._dossier_cli(*supplement_args)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertEqual(json.loads(result.stdout), {"status": status, "error": {"code": reason}})
        self.assertEqual(self._custody_snapshot(), before)

    def test_cli_missing_pin_or_supplement_stays_incomplete(self):
        self._cli_fixture()
        base = self._dossier_cli()
        self.assertEqual(base.returncode, 0, base.stderr)
        self.assertEqual(json.loads(base.stdout), {"status": "DOCUMENT_INTEGRITY_VERIFIED"})
        self._assert_cli_abstains("INCOMPLETE", "ROUTE_SUPPLEMENT_PIN_MISSING", "--routes-sha256")
        self._assert_cli_abstains("INCOMPLETE", "ROUTE_SUPPLEMENT_PIN_INVALID", "--routes-sha256", "fixture")
        self._assert_cli_abstains("INCOMPLETE", "ROUTE_MATERIAL_MISSING", "--routes-sha256", "1" * 64)

    def test_cli_identical_paths_from_a_different_cut_do_not_match(self):
        self._cli_fixture()
        later = prepare_historical_manifest(self.row | {"knowledge_cutoff_sequence": 15}, self.runtime)
        later_dossier = prepare_historical_dossier(
            replace(self.projection, header=later), pins=replace(self.pins, header_sha256=later.sha256),
        )
        self.route_document.update(header_sha256=later.sha256, manifest_sha256=later_dossier.manifest_sha256)
        self._assert_cli_abstains("DIFFERENT", "ROUTE_SUPPLEMENT_BINDING_MISMATCH",
                                  "--routes-sha256", self._fixture_supplement())

    def test_cli_distinguishes_supplement_digest_from_archived_route_digest(self):
        self._cli_fixture()
        keeper = self._fixture_supplement()
        self.route_document["routes"].reverse()
        different = self._fixture_supplement()
        self._assert_cli_abstains("DIFFERENT", "ROUTE_SUPPLEMENT_DIGEST_MISMATCH", "--routes-sha256", keeper)
        self._assert_cli_abstains("DIFFERENT", "ROUTE_BYTES_DIFFER", "--routes-sha256", different)

    def test_cli_pinned_paths_for_wrong_subject_are_incomplete(self):
        self.routes = self.routes.replace(b'"revision"', b'"other-revision"')
        malformed = prepare_historical_dossier(
            replace(self.projection, validated_paths_sha256=sha256(self.routes)), pins=self.pins,
        )
        self._cli_fixture(malformed)
        self._assert_cli_abstains("INCOMPLETE", "ROUTE_DOCUMENT_INVALID",
                                  "--routes-sha256", self._fixture_supplement())

    def test_cli_requires_each_check_to_link_its_exact_revision_and_rule(self):
        paths = json.loads(self.routes)
        for label, changed in (
            ("missing check revision", [paths[0], paths[2]]),
            ("missing check rule", paths[:2]),
            ("duplicate witness", [*paths, paths[-1]]),
            ("wrong rule", [*paths[:2], [*self.verify, [*self.check_rule[:-1], "document:other_rule@1"]]]),
            ("wrong rule version", [*paths[:2], [*self.verify, [*self.check_rule[:-1], "document:catalog_rule@2"]]]),
            ("foreign pack", [*paths[:2], [*self.verify, [*self.check_rule[:-1], "other:catalog_rule@1"]]]),
            ("extra rule", [*paths, [*self.verify, [*self.check_rule[:-1], "document:catalog_rule@2"]]]),
        ):
            with self.subTest(label=label):
                _, _, dossier = self._bound_fixture(changed)
                self._cli_fixture(dossier)
                self.route_document["routes"] = changed
                self._assert_cli_abstains("INCOMPLETE", "ROUTE_DOCUMENT_INVALID",
                                          "--routes-sha256", self._fixture_supplement())

    def test_cli_requires_each_archived_approval_to_bind_revision_and_authority(self):
        paths = json.loads(self.routes)
        approval_path = [*self.verify, ["CheckResult", self.check_id, "DEPENDS_ON", "Approval", "fixture-approval"]]
        target = [*approval_path, ["Approval", "fixture-approval", "APPROVES", "ActionRevision", "revision"]]
        grant = [*approval_path, ["Approval", "fixture-approval", "AUTHORIZED_BY", "SourceVersion", "fixture-grant"]]
        second_grant = [*grant[:-1], [*grant[-1][:-1], "other-fixture-grant"]]

        complete = [*paths, target, grant]
        _, _, dossier = self._bound_fixture(complete)
        self._cli_fixture(dossier)
        self.route_document["routes"] = complete
        pin = self._fixture_supplement()
        before = self._custody_snapshot()
        result = self._dossier_cli("--routes-sha256", pin)
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        self.assertEqual(json.loads(result.stdout), {"status": "ROUTE_DOCUMENT_INTEGRITY_VERIFIED", "path_count": 5})
        self.assertEqual(self._custody_snapshot(), before)

        for branches in ((target,), (grant,), (approval_path,), (target, grant, second_grant)):
            with self.subTest(branches=branches):
                changed = [*paths, *branches]
                _, _, dossier = self._bound_fixture(changed)
                self._cli_fixture(dossier)
                self.route_document["routes"] = changed
                self._assert_cli_abstains("INCOMPLETE", "ROUTE_DOCUMENT_INVALID",
                                          "--routes-sha256", self._fixture_supplement())

    def test_cli_origin_reference_disagreement_preserves_the_custodied_route_digest(self):
        # The existing route digest binds the original source reference in each witness.
        source = ["CheckResult", self.check_id, "DEPENDS_ON", "SourceVersion", "document-review-v1"]
        paths = [*json.loads(self.routes), [*self.verify, source]]
        _, _, dossier = self._bound_fixture(paths)
        self._cli_fixture(dossier)
        self.route_document["routes"] = deepcopy(paths)
        pin = self._fixture_supplement()
        before = self._custody_snapshot()
        result = self._dossier_cli("--routes-sha256", pin)
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        self.assertEqual(json.loads(result.stdout), {"status": "ROUTE_DOCUMENT_INTEGRITY_VERIFIED", "path_count": 4})
        self.assertEqual(self._custody_snapshot(), before)

        self.route_document["routes"][-1][-1][-1] = "document-review-v2"
        self._assert_cli_abstains("DIFFERENT", "ROUTE_BYTES_DIFFER", "--routes-sha256", self._fixture_supplement())

    def test_cli_rejects_ambiguous_supplement_even_if_pinned(self):
        self._cli_fixture()
        self._fixture_supplement()
        raw = self.supplement.read_bytes().replace(b'{', b'{"routes":[],', 1)
        self.supplement.write_bytes(raw)
        self._assert_cli_abstains("INCOMPLETE", "ROUTE_SUPPLEMENT_INVALID", "--routes-sha256", sha256(raw))

    def test_cli_does_not_compare_against_an_unverified_base_dossier(self):
        self._cli_fixture()
        digest = self._fixture_supplement()
        observations = self.child / "verification.json"
        observations.write_bytes(observations.read_bytes() + b" ")
        self._assert_cli_abstains("INCOMPLETE", "V2_DOSSIER_MANIFEST_MISMATCH", "--routes-sha256", digest)

    def test_exact_pinned_routes_match(self):
        result = self.compare(self.routes)
        self.assertEqual((result.status, result.reason, result.path_count), ("MATCHED", None, 3))
        self.assertEqual(set(vars(result)), {"status", "reason", "path_count"})

    def test_missing_material_stays_incomplete(self):
        for routes, projection, files in (
            (None, True, True),
            (b"", True, True),
            (self.routes, None, True),
            (self.routes, True, None),
            (self.routes, True, {"manifest.json": dict(self.dossier.files)["manifest.json"]}),
        ):
            with self.subTest(routes=bool(routes), projection=projection, files=type(files)):
                result = self.compare(routes, projection=projection, files=files)
                self.assertEqual((result.status, result.path_count), ("INCOMPLETE", None))

    def test_same_count_with_changed_bytes_is_different(self):
        changed = self.routes.replace(b'"revision"', b'"later-revision"')
        paths = json.loads(self.routes)
        reordered = self._route_bytes(paths[1:] + paths[:1])
        for routes in (changed, reordered, self.routes + b'\n'):
            with self.subTest(routes=routes):
                result = self.compare(routes)
                self.assertEqual((result.status, result.reason, result.path_count),
                                 ("DIFFERENT", "ROUTE_BYTES_DIFFER", None))

    def test_different_cut_or_context_cannot_validate_same_routes(self):
        later = prepare_historical_manifest(self.row | {"knowledge_cutoff_sequence": 15}, self.runtime)
        for options in (
            {"projection": replace(self.projection, header=later)},
            {"pins": replace(self.pins, scope_id="OTHER")},
            {"pins": replace(self.pins, workspace_id="other-workspace")},
            {"manifest_sha256": "1" * 64},
        ):
            with self.subTest(options=tuple(options)):
                result = self.compare(self.routes, **options)
                self.assertEqual((result.status, result.path_count), ("INCOMPLETE", None))

    def test_check_or_route_pin_disagreement_cannot_validate(self):
        (check,) = self.projection.checks
        for projection in (
            replace(self.projection, checks=(replace(check, row_sha256="2" * 64),)),
            replace(self.projection, validated_paths_sha256="2" * 64),
        ):
            with self.subTest(projection=projection):
                result = self.compare(self.routes, projection=projection)
                self.assertEqual((result.status, result.reason, result.path_count),
                                 ("INCOMPLETE", "NATIVE_PROJECTION_DIFFERS", None))

    def test_pinned_paths_must_belong_to_the_exact_verify(self):
        paths = json.loads(self.routes)
        root, linked = self.verify
        foreign_check = "b" * 64
        variants = {
            "missing_revision": paths[1:],
            "missing_check": [self.executes, [root]],
            "foreign_action": [[["Action", "other-action", *self.executes[0][2:]]],
                               [["Action", "other-action", *root[2:]], linked, self.check_rule]],
            "foreign_revision": [[[*self.executes[0][:-1], "other-revision"]], *paths[1:]],
            "foreign_decision": [self.executes, [[*root[:-1], "other-decision"],
                                                  ["Decision", "other-decision", *linked[2:]], self.check_rule]],
            "foreign_check": [*paths, [root, [*linked[:-1], foreign_check]]],
            "foreign_revision_through_check": [*paths, [*self.verify, [*self.check_revision[:-1], "other-revision"]]],
            "foreign_check_through_prerequisite": [*paths, [*self.verify,
                ["CheckResult", self.check_id, "DEPENDS_ON", "CheckResult", foreign_check],
            ]],
            "duplicate_path": [*paths, paths[2]],
            "discontinuous": [*paths, [root, ["CheckResult", self.check_id, "DEPENDS_ON", "SourceVersion", "source"]]],
            "untyped": [*paths, [root, [*linked[:2], "TARGETS", *linked[3:]]]],
            "cycle": [*paths, [*self.verify, ["CheckResult", self.check_id, "DEPENDS_ON", "CheckResult", self.check_id]]],
        }
        for case, routes in variants.items():
            with self.subTest(case=case):
                result = self.compare_custody_fixture(routes)
                self.assertEqual((result.status, result.reason, result.path_count),
                                 ("INCOMPLETE", "ROUTE_DOCUMENT_INVALID", None))

    def test_a_known_prerequisite_still_requires_an_exact_direct_decision_link(self):
        original = self.projection.checks[0]
        prerequisite = replace(original, check_id=self.fixture_check_id("required_context", 1), rule_id="required_context")
        step = ["CheckResult", original.check_id, "DEPENDS_ON", "CheckResult", prerequisite.check_id]
        dependency = [*self.verify, step]
        prior_revision = [*self.check_revision[:1], prerequisite.check_id, *self.check_revision[2:]]
        prior_rule = ["CheckResult", prerequisite.check_id, "DEPENDS_ON", "RuleVersion", "document:required_context@1"]
        paths = [*json.loads(self.routes), [*dependency, prior_revision], [*dependency, prior_rule]]
        projection = replace(self.projection, checks=(original, prerequisite))
        incomplete = self.compare_custody_fixture(paths, projection)
        self.assertEqual((incomplete.status, incomplete.reason, incomplete.path_count),
                         ("INCOMPLETE", "ROUTE_DOCUMENT_INVALID", None))

        direct = [self.verify[0], [*self.verify[1][:-1], prerequisite.check_id]]
        paths.extend(([*direct, prior_revision], [*direct, prior_rule]))
        rule_step = ["RuleVersion", self.check_rule[-1], "REQUIRES_RULE", "RuleVersion", prior_rule[-1]]
        mirrored = [path + [rule_step] if path[-1] == self.check_rule else path for path in paths]
        for unpaired in (paths, [path for path in mirrored if step not in path]):
            incomplete = self.compare_custody_fixture(unpaired, projection)
            self.assertEqual((incomplete.status, incomplete.reason, incomplete.path_count),
                             ("INCOMPLETE", "ROUTE_DOCUMENT_INVALID", None))
        complete = self.compare_custody_fixture(mirrored, projection)
        self.assertEqual((complete.status, complete.reason, complete.path_count), ("MATCHED", None, 7))

    def test_exact_rule_bindings_cannot_be_swapped_between_checks(self):
        original, = self.projection.checks
        other = replace(original, check_id=self.fixture_check_id("other_rule", 2), rule_id="other_rule", rule_revision=2)
        other_verify = [self.verify[0], [*self.verify[1][:-1], other.check_id]]
        other_revision = ["CheckResult", other.check_id, *self.check_revision[2:]]
        paths = [self.executes, [*self.verify, self.check_revision], [*other_verify, other_revision],
                 [*self.verify, [*self.check_rule[:-1], "document:other_rule@2"]],
                 [*other_verify, ["CheckResult", other.check_id, *self.check_rule[2:]]]]
        result = self.compare_custody_fixture(paths, replace(self.projection, checks=(original, other)))
        self.assertEqual((result.status, result.reason, result.path_count),
                         ("INCOMPLETE", "ROUTE_DOCUMENT_INVALID", None))

    def test_step_budget_counts_shared_segments_of_distinct_paths(self):
        paths = [*json.loads(self.routes),
                 *([*self.verify, ["CheckResult", self.check_id, "DEPENDS_ON", "SourceVersion", source]]
                   for source in ("document-source", "authority-source"))]
        with patch.object(v2_dossier, "_MAX_VERIFY_EDGES", 12):
            limited = self.compare_custody_fixture(paths)
        self.assertEqual((limited.status, limited.reason, limited.path_count),
                         ("INCOMPLETE", "ROUTE_DOCUMENT_INVALID", None))
        with patch.object(v2_dossier, "_MAX_VERIFY_EDGES", 13):
            complete = self.compare_custody_fixture(paths)
        self.assertEqual((complete.status, complete.reason, complete.path_count), ("MATCHED", None, 5))

    def test_malformed_path_material_stays_incomplete_even_if_pinned(self):
        for invalid in (b'[]', b'[[]]', b'[[["Action","publication"]]]'):
            with self.subTest(raw=invalid):
                projection = replace(self.projection, validated_paths_sha256=sha256(invalid))
                self.dossier = prepare_historical_dossier(projection, pins=self.pins)
                result = self.compare(invalid, projection=projection)
                self.assertEqual((result.status, result.reason, result.path_count),
                                 ("INCOMPLETE", "ROUTE_DOCUMENT_INVALID", None))
