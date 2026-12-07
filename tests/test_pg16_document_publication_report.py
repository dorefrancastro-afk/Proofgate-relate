"""Observe the private publication report with the packaged neutral fixture."""

from dataclasses import replace
from datetime import timedelta
from hashlib import sha256
import json
import os
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
import unittest

import relate

from proofgate.api_protocol import TrustedContext
from proofgate.catalog import SessionCatalog
from proofgate.coordinator import CoordinatorConfig, _SessionRuntime
from proofgate.demo_v2 import companion_document, prepare_document_scenario
from proofgate.demo_v2_publication import _report_document_publication
from proofgate import demo_v2_run as stages
from proofgate_evaluation.coordinator import _grant
from proofgate_evidence.integrity import write_json
from proofgate_graph.history import Ref
from proofgate_graph.validation import utc_time
from proofgate_graph.versioned import VersionedStore
from proofgate_impact.pack_impact import PackImpactLimits, PackImpactRequest
from proofgate_packs import validate_pack
from proofgate_packs.catalog import ActivatePack, CatalogCoordinator, CatalogSettings
from proofgate_revalidation.pack_shadow import prepare_pack_revalidation_shadow
from proofgate_resolution import AuthorityAnchor
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import WorkCut
from test_pg33_catalog import pack_version, seal_manifest


def _record(name, value):
    destination = os.environ.get("PROOFGATE_PG16_REPORT_EVIDENCE")
    if destination is not None:
        write_json(Path(destination) / name, value)


_VALIDITY_RULE = "document_review_validity"


def _with_validity_rule(pack):
    manifest, files = pack.manifest, dict(pack.files)
    schema_path = manifest["evidence_types"]["document_review"]["schema"]
    schema = json.loads(files[schema_path])
    fields = ("valid_from", "valid_to")
    for name in fields:
        schema["payload"]["properties"][name] = {"type": "string", "format": "utc_datetime"}
    files[schema_path] = stages._canonical(schema)
    rule_path = "rules/validity.json"
    files[rule_path] = stages._canonical({
        "rule_id": _VALIDITY_RULE, "version": 1, "requires": [],
        "selector": {"action_type": "verify_publication", "scopes": [stages._SCOPE]},
        "operator": {"id": "valid_at", "version": 1}, "params": {},
        "inputs": {field: {"source": "evidence", "type": "document_review", "field": field} for field in fields},
    })
    manifest["rules"] = sorted((*manifest["rules"], rule_path))
    manifest["files"] = {name: sha256(data).hexdigest() for name, data in files.items()}
    return validate_pack(seal_manifest(manifest), files)


class DocumentaryPublicationReportTests(unittest.TestCase):
    def setUp(self):
        self._setup_fixture()

    def _setup_fixture(self, *, input_end=None):
        root = stages._new_root(Path(self.enterContext(TemporaryDirectory(prefix="pg16-document-report-"))) / "workspace")
        self.scenario = prepare_document_scenario()
        if input_end is not None:
            self.scenario = replace(self.scenario, pack=_with_validity_rule(self.scenario.pack))
        other = companion_document(self.scenario.pack)
        bootstrap = stages._authority(stages._BOOTSTRAP_ACTOR, stages._BOOTSTRAP_ACTOR, None, "PUBLISH_SOURCE")
        anchor = AuthorityAnchor(bootstrap.source_version_id, bootstrap.content_hash)
        issuer = stages._grant(stages._PUBLISHER, ["PUBLISH_PACK", "PUBLISH_SOURCE"], ["publisher"])
        author = stages._grant(stages._AUTHOR, ["PROPOSE", "REPLACE", "VERIFY", "ASSESS_IMPACT"], ["operator"])
        sources = {(stages._PUBLISHER, stages._SCOPE): issuer.source_id,
                   (stages._AUTHOR, stages._SCOPE): author.source_id}
        self.anchor, self.sources = anchor, sources
        expiry = stages._CHANGED_TIME.isoformat().replace("+00:00", "Z")
        other_review = other.review(1)
        if input_end is None:
            other_review = replace(other_review, valid_to=expiry)
        else:
            raw = stages._canonical(json.loads(other_review.raw_content) | {
                "valid_from": stages._BASE_TIME.isoformat().replace("+00:00", "Z"),
                "valid_to": input_end.isoformat().replace("+00:00", "Z"),
            })
            other_review = replace(other_review, raw_content=raw.decode(), content_hash=sha256(raw).hexdigest())
        initial = self.scenario.review(1), other_review
        self.session = stages._stage(root, initial,
                                     grants=(bootstrap, issuer, author), anchor=anchor)
        self.root = root
        config = CoordinatorConfig(root)
        journal = {"changes": []}
        stages._publish(config, self.session, (anchor,), issuer, stages._BASE_TIME, initial, journal)
        settings = CatalogSettings(config, lambda: stages._BASE_TIME, sources, (anchor,))
        with stages._ready(CatalogCoordinator.start(settings), self.session) as owner:
            self._submit(owner, "activate", self.scenario.activation(), "PUBLISH_PACK", actor=stages._PUBLISHER)
            scheduled = ActivatePack(pack_version(self.scenario.pack, 2), stages._SCOPE, 1,
                                     stages._CHANGED_TIME + timedelta(seconds=1))
            self._submit(owner, "schedule", scheduled, "PUBLISH_PACK", actor=stages._PUBLISHER)
            first = self._submit(owner, "propose-a", self.scenario.proposal(), "PROPOSE")
            self.other = self._submit(owner, "propose-b", other.proposal(), "PROPOSE")
            self.baseline = self._submit(owner, "verify-b", other.verify(self.other), "VERIFY")
            self.changed = self._submit(owner, "replace-a", self.scenario.replacement(first), "REPLACE")
            self.prior = self._submit(owner, "verify-a-before-publication", self.scenario.verify(self.changed), "VERIFY")
        self.assertEqual((self.baseline.status, self.prior.status), ("BLOCKED", "BLOCKED"))
        review = self.scenario.review(2)
        stages._stage(root, (review,), expected=self.session)
        stages._publish(config, self.session, (anchor,), issuer, stages._CHANGED_TIME, (review,), journal)
        self.publication = journal["changes"][-1]
        event = self.publication["observed"]
        self.cut = WorkCut(utc_time(event["effective_at"]), event["recorded_sequence"])
        self.request = PackImpactRequest(event["event_id"], stages._SCOPE, self.scenario.pack.pack_id,
                                         self.cut, change_kind="SOURCE_PUBLICATION")

    @staticmethod
    def _submit(owner, phase, command, operation, actor=stages._AUTHOR):
        return stages._value(stages._catalog(owner, phase, command, operation, actor))

    def _observe(self, *, verify=True, limits=PackImpactLimits(), project=None, root=None):
        with SessionCatalog(self.root if root is None else root) as lease:
            runtime = _SessionRuntime(lease, VersionedStore)
            info = runtime.open()
            try:
                catalog = runtime.store.versioned_catalog(info.workspace_id)
                with runtime.store._read_transaction():
                    reader = EvidenceReader(runtime.store)
                    # Test-only admission is supported by a real native fixture
                    # grant. The projector creates neither a grant nor a reader.
                    _grant(reader, self.sources[(stages._AUTHOR, stages._SCOPE)], stages._AUTHOR, "ASSESS_IMPACT",
                           stages._SCOPE, self.cut.effective_at, self.cut.recorded_sequence, (self.anchor,))
                    context = TrustedContext(info.workspace_id, info.session_id, stages._AUTHOR,
                                             frozenset({stages._SCOPE}), "ASSESS_IMPACT")
                    value = prepare_pack_revalidation_shadow(
                        catalog, self.request, context, anchors=(self.anchor,), clock=lambda: self.cut.effective_at,
                        verify_sources=self.sources if verify else {}, limits=limits,
                    )
                    if project is not None:
                        return project(value, self.request, context)
                    return _report_document_publication(self.scenario, self.publication, value, self.request, context)
            finally:
                runtime.close()

    def _inventory(self):
        with relate.connect(str(self.session.store_path), read_only=True) as native:
            counts = {label: native.execute(f"MATCH (n:{label}) RETURN count(n) AS n").data()[0]["n"]
                      for label in ("Action", "Decision", "CheckResult", "ChangeEvent", "Approval", "ExecutionKey",
                                    "ExecutionReceipt", "SimulatedExecution")}
            pointers = native.execute(
                "MATCH (a:Action) RETURN a.action_id AS action, a.current_decision_id AS decision ORDER BY a.action_id",
            ).data()
            decisions = native.execute(
                "MATCH (d:Decision) RETURN d.decision_id AS id, d.evaluation_contract_sha256 AS sha256 "
                "ORDER BY d.decision_id",
            ).data()
            publications = native.execute(
                "MATCH (e:ChangeEvent {event_id:$change})-[:TARGETS]->(s:SourceVersion) "
                "RETURN e.event_id AS id, e.recorded_sequence AS sequence, e.effective_at AS effective_at, "
                "s.source_version_id AS target, s.content_hash AS sha256",
                {"change": self.request.change_id},
            ).data()
        return {"counts": counts, "pointers": pointers, "decisions": decisions, "publications": publications}

    def test_observes_native_reference_at_exact_cut_without_writing(self):
        before = self._inventory()
        report = self._observe()
        self.assertEqual(self._inventory(), before)
        self.assertEqual(report["status"], "REFERENCE_OBSERVED")
        cut = report["cut"]
        self.assertEqual(cut["knowledge_cutoff_sequence"], str(self.cut.recorded_sequence))
        self.assertEqual(cut["effective_at"], self.publication["observed"]["effective_at"])
        self.assertEqual((cut["workspace_id"], cut["session_id"]), (self.session.workspace_id, self.session.session_id))
        self.assertEqual(report["publication"]["source_version_id"], self.scenario.review(2).source_version_id)
        self.assertEqual(report["publication"]["source_sha256"], self.scenario.review(2).content_hash)
        path = report["publication"]["native_target"]
        self.assertEqual((path["source"]["id"], path["relation"], path["target"]["id"]),
                         (self.request.change_id, "TARGETS", self.scenario.review(2).source_version_id))
        self.assertEqual(before["publications"], [{
            "id": path["source"]["id"], "sequence": self.cut.recorded_sequence, "effective_at": cut["effective_at"],
            "target": path["target"]["id"], "sha256": report["publication"]["source_sha256"],
        }])
        self.assertEqual(report["reference"]["reference_action_count"], 2)
        self.assertEqual(report["reference"]["reference_check_count"], 4)
        self.assertEqual(report["reference"]["impact_coverage"], "INCOMPLETE")
        observed = {item["action_id"]: item for item in report["actions"]}
        self.assertEqual(set(observed), {self.other.action_id, self.changed.action_id})
        changed = observed[self.changed.action_id]
        outcomes = {check["rule_id"]: check["outcome"] for check in changed["checks"]}
        self.assertEqual(outcomes, {"exact_document_review": "PASS", "reviewer_intent": "FAIL"})
        self.assertEqual(changed["prior_verify"]["status"], "ANCHOR_UNPROVEN")
        other = observed[self.other.action_id]["prior_verify"]
        self.assertEqual(other["decision_id"], self.baseline.decision_id)
        self.assertEqual(other["cut"]["knowledge_cutoff_sequence"], str(self.baseline.knowledge_cutoff_sequence))
        rechecks = {item["rule_id"]: item for item in other["rechecks"]}
        self.assertEqual((rechecks["exact_document_review"]["status"], rechecks["exact_document_review"]["recheck_at"]),
                         ("RECHECK_DUE", cut["effective_at"]))
        self.assertEqual(rechecks["reviewer_intent"]["status"], "INCOMPLETE")
        self.assertIn("SOURCE_PUBLICATION_INDEPENDENCE_UNPROVEN", report["abstentions"])
        self.assertEqual(report["execution"], "NOT_EVALUATED")
        self.assertTrue(all(before["counts"][label] == 0
                            for label in ("Approval", "ExecutionKey", "ExecutionReceipt", "SimulatedExecution")))
        _record("document-publication-reference.json", report)
        _record("native-ledger-before-and-after.json", {"before": before, "after": self._inventory()})

    def test_denied_reference_keeps_native_publication_and_no_projected_checks(self):
        before = self._inventory()
        report = self._observe(verify=False)
        self.assertEqual(report["status"], "REVIEW_REQUIRED")
        self.assertEqual(report["reference"]["status"], "REVIEW_REQUIRED")
        self.assertIsNotNone(report["publication"])
        self.assertEqual(report["actions"], [])
        self.assertIn("VERIFY_AUTHORITY_MISSING", report["abstentions"])
        self.assertEqual(self._inventory(), before)
        _record("document-publication-abstention.json", report)

    def test_wrong_cut_path_or_payload_digest_withholds_correlated_report(self):
        def mismatches(shadow, request, context):
            wrong_digest = replace(shadow, impact=replace(shadow.impact, publication_digest="0" * 64))
            wrong_cut = replace(request, expected_cut=replace(request.expected_cut, recorded_sequence=0))
            missing_target = replace(shadow, impact=replace(shadow.impact, publication_target_path=()))
            item = shadow.reference[0]
            wrong_revision = replace(item, expected_coverage=replace(item.expected_coverage,
                                     revision=Ref("ActionRevision", "different-revision")))
            wrong_reference = replace(shadow, reference=(wrong_revision, *shadow.reference[1:]))
            return [
                _report_document_publication(self.scenario, self.publication, value, query, context)
                for value, query in ((wrong_digest, request), (shadow, wrong_cut), (missing_target, request),
                                     (wrong_reference, request))
            ]

        for report in self._observe(project=mismatches):
            self.assertEqual((report["status"], report["cut"], report["publication"], report["reference"]),
                             ("REVIEW_REQUIRED", None, None, None))
            self.assertEqual(report["actions"], [])

    def test_truncated_universe_never_expands_reference(self):
        report = self._observe(limits=replace(PackImpactLimits(), max_actions=1))
        self.assertEqual((report["status"], report["actions"]), ("REVIEW_REQUIRED", []))
        self.assertIn("ACTION_SCAN_TRUNCATED", report["abstentions"])


class HistoricalValidityPublicationTests(unittest.TestCase):
    def _case(self, *, input_end=stages._CHANGED_TIME):
        fixture = DocumentaryPublicationReportTests()
        self.addCleanup(fixture.doCleanups)
        fixture._setup_fixture(input_end=input_end)
        return fixture

    def _observe(self, fixture, *, project=None, record=None):
        source = fixture.session.store_path
        digest = sha256(source.read_bytes()).hexdigest()
        before = fixture._inventory()
        with TemporaryDirectory(dir=fixture.root.parent, prefix="expiry-report-") as temporary:
            root = Path(temporary) / "workspace"
            copytree(fixture.root, root)
            self.assertEqual(sha256((root / source.relative_to(fixture.root)).read_bytes()).hexdigest(), digest)
            report = fixture._observe(root=root, project=project)
        after = fixture._inventory()
        self.assertEqual(after, before)
        final_digest = sha256(source.read_bytes()).hexdigest()
        self.assertEqual(final_digest, digest)
        self.assertTrue(all(after["counts"][name] == 0 for name in ("ExecutionKey", "ExecutionReceipt", "SimulatedExecution")))
        if record is not None:
            _record(record, {"store_before": digest, "store_after": final_digest, "native_before": before,
                             "native_after": after})
        return report

    def _rule(self, report, action_id):
        self.assertEqual(report["status"], "REFERENCE_OBSERVED", report["abstentions"])
        self.assertEqual(report["execution"], "NOT_EVALUATED")
        (action,) = (item for item in report["actions"] if item["action_id"] == action_id)
        (check,) = (item for item in action["checks"] if item["rule_id"] == _VALIDITY_RULE)
        self.assertEqual(check["schedule"], "RECOMPUTE")
        return action, check

    def test_reports_the_original_exclusive_end_separately_from_fresh_failure(self):
        fixture = self._case()
        report = self._observe(fixture, record="native-expiry-preservation.json")
        action, check = self._rule(report, fixture.other.action_id)
        reviewed = check["historical_validity"]
        self.assertEqual((check["outcome"], check["reasons"], check["recompute_reason"]),
                         ("FAIL", ["OUTSIDE_VALIDITY"], "ORIGINAL_VALID_AT_EXPIRED"))
        self.assertEqual(reviewed["status"], "RECHECK_DUE")
        original = reviewed["original_verify"]
        self.assertEqual((original["decision_id"], original["cut"], original["valid_until_exclusive"]),
                         (fixture.baseline.decision_id, action["prior_verify"]["cut"], report["cut"]["effective_at"]))
        self.assertNotEqual(original["cut"]["knowledge_cutoff_sequence"], report["cut"]["knowledge_cutoff_sequence"])
        self.assertEqual(len(original["check_row_sha256"]), 64)
        unknown = self._rule(report, fixture.changed.action_id)[1]
        self.assertEqual(unknown["historical_validity"], {"status": "INCOMPLETE", "original_verify": None})
        self.assertEqual(unknown["outcome"], "UNKNOWN")
        _record("document-expiry-report.json", report)

    def test_before_the_end_keeps_the_fresh_result_and_original_bound_separate(self):
        fixture = self._case(input_end=stages._CHANGED_TIME + timedelta(microseconds=1))
        report = self._observe(fixture)
        _, check = self._rule(report, fixture.other.action_id)
        self.assertEqual((check["outcome"], check["recompute_reason"], check["historical_validity"]["status"]),
                         ("PASS", "PROOF_MISSING", "BEFORE_OBSERVED_BOUND"))
        self.assertGreater(utc_time(check["historical_validity"]["original_verify"]["valid_until_exclusive"]),
                           fixture.cut.effective_at)
        _record("document-before-expiry-report.json", report)

    def test_incoherent_history_cannot_certify_the_bound_or_expiry_reason(self):
        fixture = self._case()

        def project(shadow, request, context):
            item = next(row for row in shadow.reference if row.prepared.action.action_id == fixture.other.action_id)
            (review,) = item.validity_reviews
            anchor = review.original.anchor
            foreign = replace(anchor.cut, session_id="different-fixture-session")
            for reviews in ((), (review, review),
                            (replace(review, status="BEFORE_OBSERVED_BOUND"),),
                            (replace(review, original=replace(review.original, anchor=replace(anchor, cut=foreign))),)):
                changed = replace(item, validity_reviews=reviews)
                reference = tuple(changed if row is item else row for row in shadow.reference)
                yield _report_document_publication(fixture.scenario, fixture.publication,
                                                  replace(shadow, reference=reference), request, context)

        for report in self._observe(fixture, project=lambda *args: tuple(project(*args))):
            _, check = self._rule(report, fixture.other.action_id)
            self.assertEqual(check["historical_validity"], {"status": "INCOMPLETE", "original_verify": None})
            self.assertIsNone(check["recompute_reason"])
            self.assertEqual((check["outcome"], check["reasons"]), ("FAIL", ["OUTSIDE_VALIDITY"]))

    def test_history_from_another_action_of_the_same_pack_is_withheld(self):
        fixture = self._case()

        def project(shadow, request, context):
            other = next(row for row in shadow.reference if row.prepared.action.action_id == fixture.other.action_id)
            reference = tuple(
                replace(row, prior_verify=other.prior_verify, validity_reviews=other.validity_reviews)
                if row.prepared.action.action_id == fixture.changed.action_id else row
                for row in shadow.reference
            )
            return _report_document_publication(fixture.scenario, fixture.publication,
                                                replace(shadow, reference=reference), request, context)

        report = self._observe(fixture, project=project)
        action, check = self._rule(report, fixture.changed.action_id)
        self.assertIsNone(action["prior_verify"]["decision_id"])
        self.assertEqual(check["historical_validity"], {"status": "INCOMPLETE", "original_verify": None})
        self.assertEqual(check["outcome"], "UNKNOWN")
        _, valid = self._rule(report, fixture.other.action_id)
        self.assertEqual(valid["historical_validity"]["status"], "RECHECK_DUE")
