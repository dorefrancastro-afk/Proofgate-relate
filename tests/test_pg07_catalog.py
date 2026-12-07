"""Resolve applicable pack rule versions at an authorized native cut."""

from datetime import timedelta
from hashlib import sha256
import unittest

import test_pg33_catalog as fixture

from proofgate.commands import ResultStatus
from proofgate_packs import validate_pack
from proofgate_packs.catalog import ResolveCatalog


def add_rule(pack, version=2, rule_id="new_quote_requirement"):
    manifest, files = pack.manifest, dict(pack.files)
    manifest["version"] = version
    new_rule = dict(pack.documents[manifest["rules"][0]], rule_id=rule_id)
    filename = rule_id.replace("_", "-")
    path = f"rules/{filename}.json"
    files[path] = fixture.canonical(new_rule)
    manifest["rules"].append(path)
    manifest["files"][path] = sha256(files[path]).hexdigest()
    manifest.pop("manifest_sha256")
    manifest["manifest_sha256"] = sha256(fixture.canonical(manifest)).hexdigest()
    return validate_pack(fixture.canonical(manifest), files)


class CatalogResolutionTests(unittest.TestCase):
    def setUp(self):
        case = fixture.PackCatalogTests()
        case.setUp()
        self.addCleanup(case.doCleanups)
        self.case = case

    def resolve(self, owner, pack, action, **options):
        return self.case.submit(owner, ResolveCatalog(pack.pack_id, fixture.SCOPE, action, **options),
                                actor=fixture.REVIEWER, operation="RESOLVE_CATALOG")

    def test_future_rule_enters_at_valid_cut_without_legacy_dependency_edges(self):
        case = self.case
        with case.worker() as owner:
            first = case.activation(owner, case.purchase, None, fixture.T0)
            future = add_rule(case.purchase)
            case.activation(owner, future, 1, fixture.T1, status="SCHEDULED")
            future_v3 = add_rule(future, 3, "later_quote_requirement")
            case.activation(owner, future_v3, 2, fixture.T1 + timedelta(minutes=10), status="SCHEDULED")
            draft_v4 = add_rule(future_v3, 4, "draft_quote_requirement")
            self.assertEqual(draft_v4.version, 4)
            prior = case.success(self.resolve(owner, case.purchase, "purchase_order"))
            self.assertEqual((prior["status"], prior["pack_version"]), ("RESOLVED", 1))
            self.assertNotIn("new_quote_requirement",
                             {r["rule_id"] for r in prior["applicable_rule_versions"]})
            case.time = fixture.T1
            current = case.success(self.resolve(owner, case.purchase, "purchase_order"))
            self.assertEqual((current["status"], current["pack_version"]), ("RESOLVED", 2))
            self.assertIn({"rule_id": "new_quote_requirement", "version": 1},
                          current["applicable_rule_versions"])
            self.assertTrue({"later_quote_requirement", "draft_quote_requirement"}.isdisjoint(
                rule["rule_id"] for rule in current["applicable_rule_versions"]
            ))
            historical = case.success(self.resolve(owner, case.purchase, "purchase_order",
                                                   knowledge_cutoff_sequence=first["recorded_sequence"]))
            self.assertEqual((historical["pack_version"], historical["applicable_rule_versions"]),
                             (1, prior["applicable_rule_versions"]))
        counts = fixture.observe_catalog(case.info.store_path)["counts"]
        self.assertEqual((counts["Action"], counts["Decision"], counts["SimulatedExecution"]), (0, 0, 0))

    def test_selector_rejection_and_missing_environment_are_distinct(self):
        case = self.case
        with case.worker() as owner:
            missing = case.success(self.resolve(owner, case.deploy, "deploy_application"))
            self.assertEqual((missing["status"], missing["reasons"]), ("UNKNOWN", ("CATALOG_NOT_ACTIVE",)))
            case.activation(owner, case.deploy, None, fixture.T0)
            unknown = case.success(self.resolve(owner, case.deploy, "deploy_application"))
            self.assertEqual((unknown["status"], unknown["reasons"]), ("UNKNOWN", ("SELECTOR_INPUT_UNAVAILABLE",)))
            prod = case.success(self.resolve(owner, case.deploy, "deploy_application", environment="production"))
            stage = case.success(self.resolve(owner, case.deploy, "deploy_application", environment="staging"))
            self.assertEqual((prod["status"], stage["status"]), ("RESOLVED", "RESOLVED"))
            self.assertIn({"rule_id": "coverage_min", "version": 1}, prod["applicable_rule_versions"])
            self.assertNotIn({"rule_id": "coverage_min", "version": 1}, stage["applicable_rule_versions"])
            self.assertIn({"rule_id": "coverage_min", "version": 1, "reason": "ENVIRONMENT_MISMATCH"},
                          stage["rejected_selectors"])
            denied = case.submit(owner, ResolveCatalog(case.deploy.pack_id, fixture.SCOPE, "deploy_application"),
                                 scopes=frozenset({"SERVICIOS"}), operation="RESOLVE_CATALOG")
            self.assertEqual(denied.status, ResultStatus.REJECTED)
