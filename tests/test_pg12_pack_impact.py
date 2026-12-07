"""Native Relate acceptance for an Operations rule with no historical edge."""

from dataclasses import asdict, replace
from hashlib import sha256
import json
from shutil import copytree
import unittest
from uuid import uuid4

from proofgate.api_protocol import TrustedContext
from proofgate.commands import CommandContext, CommandEnvelope, CommandRejected, ResultStatus
from proofgate.catalog import SessionCatalog
from proofgate.coordinator import _SessionRuntime
from proofgate_execution.changes import PublishChange
from proofgate_execution.coordinator import ExecutionCoordinator
from proofgate_graph.versioned import VersionedStore
from proofgate_impact.pack_impact import PackImpactLimits, PackImpactRequest, assess_pack_impact
from proofgate_packs.catalog import ActivatePack, CatalogCoordinator
from proofgate_proposals.pack_intake import ProposePackAction
from proofgate_resolution.work_unit import WorkCut
from proofgate_packs.manifest import validate_pack
import test_pg11_canonical_purchases as fixture
import test_pg11_document_core as document


RULE = "native_order_minimum"
VERSION = 4
THRESHOLD = 100_000
PACK = "compras"


def added_rule(original):
    path = "rules/native-order-minimum.json"
    rule = {
        "rule_id": RULE, "version": 1,
        "operator": {"id": "gte_int", "version": 1},
        "inputs": {"observed": {"source": "action", "field": "amount_cents"}},
        "params": {"minimum": THRESHOLD, "unit": "usd_cents"},
        "requires": [],
        "selector": {"action_type": "purchase_order", "scopes": [fixture.OPERATIONS]},
    }
    manifest = original.manifest
    manifest["version"] = VERSION
    manifest["rules"].append(path)
    files = dict(original.files) | {path: fixture.canonical(rule)}
    manifest["files"][path] = sha256(files[path]).hexdigest()
    manifest.pop("manifest_sha256")
    manifest["manifest_sha256"] = sha256(fixture.canonical(manifest)).hexdigest()
    return validate_pack(fixture.canonical(manifest), files)


class NativeCatalogDeltaTests(unittest.TestCase):

    def setUp(self):
        case = fixture.NativePurchaseOracleTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        self.case = case
        # Frozen OC-new-rule oracle, distinct from the artifact under test.
        self.expected = {"coverage": "COMPLETE", "expected_affected": ["OC101", "OC102", "OC104"],
                         "expected_independent": ["OC103"]}
        scenario = case.seed("policy-change")
        self.actions, self.payloads = case.baseline(scenario)
        with case.worker() as owner:
            self.before = case.verify_all(owner, self.actions, "pg12-new-rule-baseline")
        case.assert_statuses(self.before, case.bundle.oracle["observations"]["baseline"]["statuses"])

        case.set_clock("t1")
        self.pack = added_rule(case.packs[2])
        with case.worker() as owner:
            self.change = case.send(owner, ActivatePack(self.pack, fixture.OPERATIONS, 2),
                                    "pg12-new-rule", "PUBLISH_PACK", fixture.PUBLISHER)
        self.assertEqual(self.change["status"], "ACTIVE")

    def aliases(self, identities):
        by_id = {action.action_id: alias for alias, action in self.actions.items()}
        return sorted(by_id[item] for item in identities)

    def assess(self, *, expected_sequence=None, limits=PackImpactLimits(), workspace_id=None,
               scopes=frozenset((fixture.OPERATIONS, fixture.SERVICES)), expected_watermark=None):
        case = self.case
        sequence = self.change["recorded_sequence"] if expected_sequence is None else expected_sequence
        with fixture.fixture_store(case.directory) as (store, info):
            catalog = store.versioned_catalog(info.workspace_id)
            request = PackImpactRequest(self.change["event_id"], fixture.OPERATIONS, PACK,
                                        WorkCut(case.now, sequence), expected_watermark)
            context = TrustedContext(workspace_id or info.workspace_id, info.session_id, fixture.OPERATOR,
                                     scopes, "ASSESS_IMPACT")
            with store._read_transaction():
                return assess_pack_impact(catalog, request, context, anchors=case.anchors, clock=lambda: case.now,
                                          limits=limits)

    def test_real_new_rule_matches_shadow_before_native_reverification(self):
        case = self.case
        origin = case.info.store_path
        seal = sha256(origin.read_bytes()).hexdigest()
        snapshot = case.directory.parent / "new-rule-shadow"
        copytree(case.directory, snapshot)
        self.assertEqual(sha256((snapshot / origin.name).read_bytes()).hexdigest(), seal)
        directory = case.directory
        try:
            case.directory = snapshot
            result = self.assess()
        finally:
            case.directory = directory
        self.assertEqual(sha256(origin.read_bytes()).hexdigest(), seal)
        self.assertTrue(result.complete, result.limitations)
        self.assertEqual(result.coverage_status, self.expected["coverage"])
        self.assertEqual(result.cutoff, self.change["recorded_sequence"])
        self.assertEqual(result.action_count, 4)
        self.assertEqual(self.aliases(result.catalog_candidates), self.expected["expected_affected"])
        self.assertEqual(self.aliases(result.full_candidates), self.expected["expected_affected"])
        self.assertEqual(self.aliases(result.independent_ids), self.expected["expected_independent"])
        self.assertEqual(result.historical_edge_count, 0)
        self.assertEqual(result.uncertain_ids, ())
        self.assertEqual(result.terminal_ids, ())
        self.assertEqual(result.authority_ids, (fixture.PUBLISHER_VERSION,))
        self.assertEqual([edge.relation for edge in result.native_catalog_path], ["TARGETS", "USES_RULE"])
        self.assertEqual(result.native_catalog_path[-1].target.id, f"{PACK}:{RULE}@1")
        self.assertGreater(result.native_queries, 0)
        prior = case.reopened()
        self.assertEqual(prior["counts"]["Decision"], len(self.before))
        self.assertEqual({row["current"] for row in prior["decisions"]},
                         {decision.decision_id for decision in self.before.values()})

        self.compare_new_verification(result, prior)

    def compare_new_verification(self, result, prior):
        case = self.case
        with case.worker() as owner:
            current = case.verify_all(owner, self.actions, "pg12-new-rule-after")
        after = case.reopened()
        state = {name: item.status for name, item in current.items()}
        self.assertEqual(state, {"OC101": "BLOCKED", "OC102": "BLOCKED",
                                 "OC103": "VALIDATED", "OC104": "BLOCKED"})
        for name in self.expected["expected_affected"]:
            decision = current[name]
            (rule,) = [row for row in after["checks"] if row["decision"] == decision.decision_id and row["rule"] == RULE]
            check = json.loads(rule["result"])
            self.assertEqual((check["outcome"], check["reason_codes"]), ("FAIL", ["THRESHOLD_UNMET"]))
            self.assertEqual(check["required_value"], THRESHOLD)
            self.assertEqual(check["observed_value"], self.payloads[name]["amount_cents"])
        self.assertNotIn(RULE, {row["rule"] for row in after["checks"]
                               if row["decision"] == current["OC103"].decision_id})
        fixture.record("new-rule-positive", {
            "oracle": self.expected, "publication": self.change, "catalog_shadow": asdict(result),
            "order_ids": {alias: action.action_id for alias, action in self.actions.items()},
            "before": prior, "after": after, "final_verify_statuses": state,
        })

    def test_truncated_or_stale_input_certifies_no_independence(self):
        truncated = self.assess(limits=PackImpactLimits(max_actions=2))
        stale = self.assess(expected_sequence=self.change["recorded_sequence"] - 1)
        for result, diagnostic in ((truncated, "ACTION_SCAN_TRUNCATED"), (stale, "STALE_CATALOG_CUT")):
            self.assertFalse(result.complete)
            self.assertEqual(result.independent_ids, ())
            self.assertIn(diagnostic, result.limitations)
        fixture.record("new-rule-budget-and-cut", {"truncated": asdict(truncated), "stale": asdict(stale)})

    def test_query_budget_and_changed_pointer_cannot_reuse_coverage(self):
        complete = self.assess()
        self.assertTrue(complete.complete)
        clipped = self.assess(limits=PackImpactLimits(max_queries=5))
        self.assertFalse(clipped.complete)
        self.assertEqual(clipped.independent_ids, ())
        self.assertIn("QUERY_BUDGET_EXHAUSTED", clipped.limitations)
        self.assertEqual(clipped.native_queries, 5)
        self.assertGreater(clipped.denied_queries, 0)

        case = self.case
        with case.worker() as owner:
            fresh = case.verify(owner, self.actions["OC103"], "pg12-new-routine-verify")
        self.assertNotEqual(fresh.decision_id, self.before["OC103"].decision_id)
        self.assertEqual(fresh.knowledge_cutoff_sequence, complete.cutoff)
        stale = self.assess(expected_watermark=complete.universe_digest)
        self.assertEqual(stale.cutoff, complete.cutoff)
        self.assertNotEqual(stale.universe_digest, complete.universe_digest)
        self.assertEqual(stale.limitations, ("STALE_UNIVERSE_WATERMARK",))
        self.assertFalse(stale.complete)
        self.assertEqual(stale.independent_ids, ())
        fixture.record("new-rule-budget-and-watermark", {"before": asdict(complete), "clipped": asdict(clipped),
                                                        "stale": asdict(stale)})

    def test_requires_exact_workspace_and_limits_universe_to_admitted_scopes(self):
        with self.assertRaisesRegex(CommandRejected, "SESSION_MISMATCH"):
            self.assess(workspace_id="2" * 32)
        with self.assertRaisesRegex(CommandRejected, "UNAUTHORIZED"):
            self.assess(scopes=frozenset((fixture.SERVICES,)))
        result = self.assess(scopes=frozenset((fixture.OPERATIONS,)))
        self.assertTrue(result.complete, result.limitations)
        self.assertEqual(result.scopes, (fixture.OPERATIONS,))
        self.assertEqual(result.action_count, 3)
        self.assertEqual(result.independent_ids, ())

    def test_missing_previous_dependency_withholds_independence(self):
        case = self.case
        unrelated = self.before["OC103"].decision_id
        with fixture.fixture_store(case.directory) as (store, info):
            with store._transaction():
                rows = store._execute(
                "MATCH (d:Decision {workspace_id:$workspace,session_id:$session,decision_id:$decision}) "
                "-[:DEPENDS_ON]->(c:CheckResult {rule_id:'policy_scope'})-[r:DEPENDS_ON]->"
                "(src:SourceVersion {source_version_id:$version}) DELETE r RETURN 1 AS removed",
                    {"decision": unrelated, "version": fixture.V1[fixture.SERVICES],
                     "workspace": info.workspace_id, "session": info.session_id}).data()
                self.assertEqual(rows, [{"removed": 1}])
        result = self.assess()
        self.assertFalse(result.complete)
        self.assertEqual(result.independent_ids, ())
        self.assertIn("MISSING_DEPENDENCY", result.limitations)
        self.assertIn(self.actions["OC103"].action_id, result.uncertain_ids)
        case.reopened()
        fixture.record("new-rule-missing-dependency", asdict(result))


class NativeDocumentImpactTests(unittest.TestCase):
    def setUp(self):
        case = document.DocumentCoreTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        self.case = case
        self.pack = document.document_pack()
        self.typed_rule = "approved_publication_digest"

        author = document.authority(document.AUTHOR_GRANT, document.AUTHOR_GRANT + "-v1", document.AUTHOR,
                                    document.SCOPE, ["PROPOSE", "VERIFY"])
        reviewer = document.authority(document.REVIEW_GRANT, document.REVIEW_GRANT + "-v1", document.REVIEWER,
                                      document.SCOPE, ["APPROVE"])
        facts = json.loads(reviewer.raw_content) | {"principal_type": "human", "roles": ["approver"]}
        raw = document.canonical(facts)
        reviewer = replace(reviewer, origin="fictional_fixture",
                           raw_content=raw.decode(), content_hash=sha256(raw).hexdigest())
        case._write_inputs(author, reviewer, case.evidence(0), stamp=document.START)

    def _added_rule(self):
        path = "rules/approved-publication-digest.json"
        rule = {"rule_id": self.typed_rule, "version": 1, "requires": [],
                "operator": {"id": "state_in", "version": 1},
                "params": {"allowed": [document.DIGESTS[1]]},
                "inputs": {"observed": {"source": "action", "field": "document_digest"}},
                "selector": {"action_type": document.ACTION, "scopes": [document.SCOPE]}}
        manifest = self.pack.manifest
        manifest["version"] = 2
        manifest["rules"].append(path)
        files = dict(self.pack.files) | {path: document.canonical(rule)}
        manifest["files"][path] = sha256(files[path]).hexdigest()
        return validate_pack(document.seal_manifest(manifest), files)

    def _setup_subjects(self, *, mixed=False):
        case = self.case
        owner = CatalogCoordinator.start(case.settings)
        self.addCleanup(owner.shutdown)
        case.submit(owner, ActivatePack(self.pack, document.SCOPE, None), "PUBLISH_PACK", document.PUBLISHER)
        work = ProposePackAction(document.PACK, document.SCOPE, document.ACTION, document._draft(0))
        action = case.submit(owner, work, "PROPOSE")
        case._approve(owner, action)
        prior = case._verify(owner, action)
        self.assertEqual(prior.status, "VALIDATED")
        other = None
        if mixed:
            manifest = self.pack.manifest | {"pack_id": "fixture_other"}
            unrelated = validate_pack(document.seal_manifest(manifest), dict(self.pack.files))
            case.submit(owner, ActivatePack(unrelated, document.SCOPE, None), "PUBLISH_PACK", document.PUBLISHER)
            other = case.submit(owner, replace(work, pack_id=unrelated.pack_id), "PROPOSE")
        case.instant = document.T1
        publication = case.submit(owner, ActivatePack(self._added_rule(), document.SCOPE, 1),
                                  "PUBLISH_PACK", document.PUBLISHER)
        owner.shutdown()
        return action, other, publication

    def _assess(self, publication, *, change_kind='CATALOG_PUBLICATION', limits=PackImpactLimits()):
        case = self.case
        with SessionCatalog(case.root) as lease:
            runtime = _SessionRuntime(lease, VersionedStore)
            info = runtime.open()
            try:
                store = runtime.store
                catalog = store.versioned_catalog(info.workspace_id)
                context = TrustedContext(info.workspace_id, info.session_id, document.AUTHOR,
                                         frozenset({document.SCOPE}), "ASSESS_IMPACT")
                request = PackImpactRequest(publication["event_id"], document.SCOPE, document.PACK,
                                            WorkCut(case.instant, publication["recorded_sequence"]),
                                            change_kind=change_kind)
                with store._read_transaction():
                    return assess_pack_impact(catalog, request, context, anchors=case.settings.anchors,
                                              clock=lambda: case.instant, limits=limits)
            finally:
                runtime.close()

    def test_neutral_document_rule_uses_actual_selector_and_requires_review(self):
        action, _, publication = self._setup_subjects()
        result = self._assess(publication)
        self.assertTrue(result.complete, result.limitations)
        self.assertEqual(result.action_type, document.ACTION)
        self.assertEqual(result.catalog_candidates, (action.action_id,))
        self.assertEqual(result.catalog_candidates, result.full_candidates)
        self.assertEqual(result.independent_ids, ())
        self.assertEqual(result.historical_edge_count, 0)
        self.assertEqual(result.native_catalog_path[-1].target.id, f"{document.PACK}:{self.typed_rule}@1")
        case = self.case
        owner = CatalogCoordinator.start(case.settings)
        try:
            fresh = case._verify(owner, action)
        finally:
            owner.shutdown()
        self.assertEqual(fresh.status, "BLOCKED")
        native = fixture.native_audit(case.info.store_path)
        (saved,) = [row for row in native["checks"] if row["rule"] == self.typed_rule]
        check = json.loads(saved["result"])
        self.assertEqual((check["outcome"], check["reason_codes"]), ("FAIL", ["STATE_NOT_ALLOWED"]))
        self.assertTrue(all(native["counts"][label] == 0 for label in fixture.LEDGER_LABELS))

    def _publish_document_revision(self, *, extra_draft=None):
        case = self.case
        actor = "publisher"
        authority_id = "fixture-document-source-publisher"
        case._write_inputs(document.authority(
            authority_id, authority_id + "-v1", actor, document.SCOPE, ["PUBLISH_SOURCE"],
        ), stamp=document.START)
        owner = CatalogCoordinator.start(case.settings)
        try:
            case.submit(owner, ActivatePack(self.pack, document.SCOPE, None), "PUBLISH_PACK", document.PUBLISHER)
            old = case.submit(owner, ProposePackAction(
                document.PACK, document.SCOPE, document.ACTION, document._draft(0),
            ), "PROPOSE")
            new = case.submit(owner, ProposePackAction(
                document.PACK, document.SCOPE, document.ACTION, document._draft(1),
            ), "PROPOSE")
            extra = None if extra_draft is None else case.submit(owner, ProposePackAction(
                document.PACK, document.SCOPE, document.ACTION, extra_draft,
            ), "PROPOSE")
        finally:
            owner.shutdown()

        case.instant = document.T1
        with SessionCatalog(case.root) as lease:
            runtime = _SessionRuntime(lease, VersionedStore)
            runtime.open()
            try:
                runtime.store.publish_source_version(case.evidence(1))
            finally:
                runtime.close()
        owner = ExecutionCoordinator.start_fixture(
            case.settings.config, clock=lambda: case.instant, anchors=case.settings.anchors,
            authority_sources=((actor, authority_id),), store_factory=VersionedStore,
        )
        try:
            reply = owner.submit(CommandEnvelope(
                uuid4().hex, owner.session.session_id, PublishChange(document.VERSIONS[1]),
            ), CommandContext(actor)).result(timeout=15)
            self.assertEqual(reply.status, ResultStatus.SUCCEEDED, reply.code)
        finally:
            owner.shutdown()
        return old, new, extra, reply.value

    def test_native_source_publication_reports_hints_without_independence(self):
        old, new, _, publication = self._publish_document_revision()
        result = self._assess(publication, change_kind="SOURCE_PUBLICATION")
        self.assertEqual((result.complete, result.coverage_status), (False, "INCOMPLETE"), result.limitations)
        self.assertEqual(result.independent_ids, ())
        self.assertEqual(set(result.publication_candidate_hints), {old.action_id, new.action_id})
        self.assertEqual(set(result.uncertain_ids), {old.action_id, new.action_id})
        self.assertEqual(result.source_version_id, document.VERSIONS[1])
        (path,) = result.publication_target_path
        self.assertEqual((path.source.id, path.relation, path.target.id),
                         (publication["event_id"], "TARGETS", document.VERSIONS[1]))
        clipped = self._assess(publication, change_kind="SOURCE_PUBLICATION", limits=PackImpactLimits(max_actions=1))
        self.assertEqual(clipped.independent_ids, ())
        self.assertIn("ACTION_SCAN_TRUNCATED", clipped.limitations)
        self.assertEqual(clipped.universe_digest, "")

    def test_mixed_native_pack_cohort_stays_uncertain(self):
        action, other, publication = self._setup_subjects(mixed=True)
        result = self._assess(publication)
        self.assertFalse(result.complete)
        self.assertEqual(result.catalog_candidates, (action.action_id,))
        self.assertEqual(result.independent_ids, ())
        self.assertIn("ACTION_TYPE_UNSUPPORTED", result.limitations)
        self.assertIn(other.action_id, result.uncertain_ids)


if __name__ == "__main__":
    unittest.main()
