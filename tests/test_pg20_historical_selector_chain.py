"""Compare inert archived VERIFY bytes against an already-authorized projection double."""

from dataclasses import asdict, replace
import json
import unittest

from proofgate_evidence import v2_dossier
from proofgate_evidence.integrity import sha256
from proofgate_evidence.v2_manifest import prepare_historical_manifest
from proofgate_graph.history import Ref
from proofgate_provenance.pack_contract import SelectorDependency

import test_pg20_historical_routes as routes


def _json_bytes(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


class HistoricalSelectorChainTests(unittest.TestCase):
    def setUp(self):
        self.base = routes.HistoricalRoutesComparisonTest()
        self.base.setUp()
        self.decision = self.base.row | {"evaluator_version": "proofgate.declarative.v2"}
        self.runtime = replace(self.base.runtime, evaluator_version=self.decision["evaluator_version"],
                               core_contract_version=1, operator_registry_version=1)
        self.expected = self._chain("observed", 2)

    def _chain(self, slot, length, *, start=0):
        check = Ref("CheckResult", self.base.check_id)
        refs = tuple(Ref("SourceVersion", f"document-evidence-{index}-v1")
                     for index in range(start, start + length + 1))
        return tuple(SelectorDependency(
            check, slot, depth, f"evidence_{start + depth}", f"evidence_{start + depth + 1}", "source_id",
            child, parent, sha256(child.id.encode()), sha256(parent.id.encode()),
        ) for depth, (child, parent) in enumerate(zip(refs[:-1], refs[1:], strict=True)))

    def _proof(self, dependencies, *, coverage_version, record_overrides):
        row = self.decision.copy()
        row.pop("evaluation_contract_sha256")
        row.update(evaluation_principal_id="fixture-reviewer", evaluated_at=row["effective_at"],
                   evaluation_authority_refs_json='["fixture-reviewer-grant"]')
        row.update(record_overrides or {})
        check = self.base.projection.checks[0]
        authority_edge = ["Decision", row["decision_id"], "DEPENDS_ON", "SourceVersion", "fixture-reviewer-grant"]
        sources = sorted({item.child.id for item in dependencies} | {item.parent.id for item in dependencies})
        paths = sorted([
            *json.loads(self.base.routes),
            [self.base.verify[0], authority_edge],
            *[[*self.base.verify, ["CheckResult", check.check_id, "DEPENDS_ON", "SourceVersion", source]]
              for source in sources],
        ])
        edges = sorted({tuple(edge) for path in paths for edge in path})
        proof = {
            "version": 1, "record": row, "checks": [[check.check_id, check.row_sha256]], "paths": paths,
            "expected": edges, "observed": edges, "expected_at_plan": [edge for edge in edges
                                                                      if list(edge) != authority_edge],
            "limitations": [], "plan_limitations": [], "obligations": [],
            "planned_inputs": [{
                "rule_id": check.rule_id, "rule_version": check.rule_revision, "rule_sha256": check.rule_sha256,
                "check": asdict(Ref("CheckResult", check.check_id)),
                "rule": asdict(Ref("RuleVersion", "document:catalog_rule@1")),
                "authority_refs": [], "event_refs": [],
            }],
        }
        if coverage_version is not None:
            proof["coverage_contract_version"] = coverage_version
            proof["selector_dependencies"] = [asdict(item) for item in dependencies]
        return proof

    def _materials(self, dependencies, *, coverage_version=2, record_overrides=None, archive_suffix=b""):
        proof = self._proof(dependencies, coverage_version=coverage_version, record_overrides=record_overrides)
        archived = _json_bytes(proof) + archive_suffix
        row = self.decision | {"evaluation_contract_sha256": sha256(archived)}
        header = prepare_historical_manifest(row, self.runtime)
        pins = replace(self.base.pins, header_sha256=header.sha256, runtime=self.runtime)
        # This typed double represents the owner output after EXPORT admission and a checked native read.
        # The test drives only the detached consumer, and supplies no grant, store or source bytes.
        projection = replace(self.base.projection, header=header, validated_paths_sha256=sha256(_json_bytes(proof["paths"])),
                             selector_dependencies=dependencies)
        dossier = v2_dossier.prepare_historical_dossier(projection, pins=pins)
        return archived, projection, dossier, pins

    def _compare(self, archived, projection, dossier, pins, *, check_id=None, manifest_sha256=None):
        return v2_dossier.compare_historical_dossier_selector_chain(
            dict(dossier.files), archived, projection, check_id=check_id or self.base.check_id,
            manifest_sha256=manifest_sha256 or dossier.manifest_sha256, pins=pins,
        )

    def _assert_withheld(self, outcome, status):
        self.assertEqual(outcome.status, status)
        self.assertTrue(outcome.reason)
        self.assertIn(outcome.dependency_count, (None, 0))

    def test_exact_original_selector_chain_matches_without_changing_dossier(self):
        archived, projection, dossier, pins = self._materials(self.expected)
        self.assertEqual(set(dict(dossier.files)), {"manifest.json", "verification.json", "verify-header.json"})
        self.assertEqual(v2_dossier.prepare_historical_dossier(
            replace(projection, selector_dependencies=None), pins=pins,
        ), dossier)
        observed = self._compare(archived, projection, dossier, pins)
        self.assertEqual((observed.status, observed.reason, observed.dependency_count), ("MATCHED", None, 2))
        self.assertEqual(set(vars(observed)), {"status", "reason", "dependency_count"})

    def test_missing_owner_or_check_and_absent_legacy_or_unsupported_chain_stay_incomplete(self):
        archived, projection, dossier, pins = self._materials(self.expected)
        for label, args in (
            ("absent archive", (None, projection)),
            ("empty archive", (b"", projection)),
            ("absent owner", (archived, None)),
            ("owner never observed chain", (archived, replace(projection, selector_dependencies=None))),
        ):
            with self.subTest(label=label):
                self._assert_withheld(self._compare(*args, dossier, pins), "INCOMPLETE")
        self._assert_withheld(self._compare(archived, projection, dossier, pins, check_id="1" * 64), "INCOMPLETE")

        for label, dependencies, version in (
            ("v1 original has no selector contract", self.expected, None),
            ("unknown coverage version", self.expected, 3),
            ("v2 with no selected chain", (), 2),
        ):
            with self.subTest(label=label):
                self._assert_withheld(self._compare(*self._materials(dependencies, coverage_version=version)),
                                      "INCOMPLETE")

    def test_changed_exact_archive_bytes_and_checked_native_chain_differ(self):
        archived, projection, dossier, pins = self._materials(self.expected)
        self._assert_withheld(self._compare(archived + b"\n", projection, dossier, pins), "DIFFERENT")
        first, second = self.expected
        changed = replace(second, parent_sha256=sha256(b"different observed source"))
        self._assert_withheld(self._compare(
            archived, replace(projection, selector_dependencies=(first, changed)), dossier, pins,
        ), "DIFFERENT")

    def test_independently_pinned_archive_must_agree_with_original_decision_cut(self):
        for cut in ({"knowledge_cutoff_sequence": self.base.row["knowledge_cutoff_sequence"] + 1},
                    {"effective_at": "2026-11-22T12:00:02Z", "evaluated_at": "2026-11-22T12:00:02Z"}):
            with self.subTest(cut=cut):
                self._assert_withheld(self._compare(*self._materials(self.expected, record_overrides=cut)),
                                      "DIFFERENT")

    def test_unverified_dossier_manifest_or_foreign_session_cannot_establish_chain(self):
        archived, projection, dossier, pins = self._materials(self.expected)
        self._assert_withheld(
            self._compare(archived, projection, dossier, pins, manifest_sha256="1" * 64), "INCOMPLETE",
        )
        self._assert_withheld(
            self._compare(archived, projection, dossier, replace(pins, session_id="foreign-fixture-session")),
            "INCOMPLETE",
        )

    def test_bounds_dependency_records_and_distinct_source_references_separately(self):
        exact_limit = self._chain("left", 64) + self._chain("right", 64)
        matched = self._compare(*self._materials(exact_limit))
        self.assertEqual((matched.status, matched.dependency_count), ("MATCHED", 128))
        for dependencies, unique_sources in (
            (self._chain("left", 65) + self._chain("right", 64), 66),
            (self._chain("left", 64) + self._chain("right", 64, start=65), 130),
        ):
            with self.subTest(records=len(dependencies), unique_sources=unique_sources):
                self._assert_withheld(self._compare(*self._materials(dependencies)), "INCOMPLETE")

    def test_independently_pinned_noncanonical_contract_stays_incomplete(self):
        archived, projection, dossier, pins = self._materials(self.expected, archive_suffix=b"\n")
        self.assertEqual(json.loads(projection.header.canonical_bytes)["decision"]["evaluation_contract_sha256"],
                         sha256(archived))
        self._assert_withheld(self._compare(archived, projection, dossier, pins), "INCOMPLETE")

    def test_archive_source_limit_applies_even_if_the_owner_chain_is_bounded(self):
        excessive = self._chain("left", 64) + self._chain("right", 64, start=65)
        refs = {ref for item in excessive for ref in (item.child, item.parent)}
        self.assertEqual((len(excessive), len(refs)), (128, 130))
        archived, original, dossier, pins = self._materials(excessive)
        bounded = replace(original, selector_dependencies=self.expected)
        self._assert_withheld(self._compare(archived, bounded, dossier, pins), "INCOMPLETE")
