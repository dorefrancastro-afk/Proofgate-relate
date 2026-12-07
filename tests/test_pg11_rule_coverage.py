"""Verify the rule coverage digest against a neutral native fixture."""

from dataclasses import replace
from datetime import timedelta
from hashlib import sha256
import json
import unittest
from unittest.mock import patch
from uuid import uuid4

import relate

from proofgate.api_protocol import TrustedContext
from proofgate.commands import CommandEnvelope, ResultStatus
from proofgate_approvals.pack_ledger import ApprovePackAction, RevokePackApproval
from proofgate_graph.history import Ref
from proofgate_packs.catalog import ActivatePack, CatalogCoordinator, VerifyPackAction
from proofgate_packs.catalog_timing import _observe_catalog_timing
from proofgate_packs.manifest import validate_pack
from proofgate_proposals.pack_intake import ProposePackAction

import test_pg11_document_core as document
from test_pg33_catalog import pack_version


EXACT = "exact_document_review"
APPROVAL = "reviewer_intent"
DEPENDENT = "review_with_approval_prerequisite"


def _pack_with_dependency(parent=APPROVAL):
    pack = document.document_pack()
    path = "rules/review-with-approval.json"
    rule = pack.documents["rules/exact.json"] | {
        "rule_id": DEPENDENT, "requires": [{"id": parent, "version": 1}],
    }
    raw = document.canonical(rule)
    manifest = pack.manifest
    manifest["rules"].append(path)
    manifest["files"][path] = sha256(raw).hexdigest()
    return validate_pack(document.seal_manifest(manifest), dict(pack.files) | {path: raw})


def _with_independent_parent_source(pack, source_id):
    manifest, files = pack.manifest, dict(pack.files)
    evidence_path = "evidence/clearance.schema.json"
    clearance = pack.documents["evidence/review.schema.json"] | {
        "schema_id": "fixture.document-clearance.v1",
        "selection": {"mode": "SCOPE_SOURCE", "sources": {document.SCOPE: source_id}},
    }
    manifest["evidence_types"]["document_clearance"] = {"schema": evidence_path, "scopes": [document.SCOPE]}
    parent = pack.documents["rules/exact.json"]
    parent["inputs"]["observed"]["type"] = "document_clearance"
    for path, value in ((evidence_path, clearance), ("rules/exact.json", parent)):
        files[path] = document.canonical(value)
        manifest["files"][path] = sha256(files[path]).hexdigest()
    return validate_pack(document.seal_manifest(manifest), files)


class RuleCoverageDigestsTests(unittest.TestCase):
    def setUp(self):
        case = document.DocumentCoreTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        self.case = case
        self.pack = _pack_with_dependency()
        author = document.authority(document.AUTHOR_GRANT, document.AUTHOR_GRANT + "-v1", document.AUTHOR,
                                    document.SCOPE, ["PROPOSE", "VERIFY"])
        reviewer = document.authority(document.REVIEW_GRANT, document.REVIEW_GRANT + "-v1", document.REVIEWER,
                                      document.SCOPE, ["APPROVE", "REVOKE_APPROVAL"])
        facts = json.loads(reviewer.raw_content) | {"principal_type": "human", "roles": ["approver"]}
        raw = document.canonical(facts)
        reviewer = replace(reviewer, origin="fictional_fixture",
                           raw_content=raw.decode(), content_hash=sha256(raw).hexdigest())
        expiry = _stamp(document.T1 + timedelta(hours=1))
        case._write_inputs(replace(author, valid_to=_stamp(document.T1 + timedelta(hours=2))),
                           reviewer, replace(case.evidence(0), valid_to=expiry), stamp=document.START)

    def _activate(self, owner, pack):
        return self.case.submit(owner, ActivatePack(pack, document.SCOPE, None), "PUBLISH_PACK", document.PUBLISHER)

    def _schedule(self, owner, when, version=2, previous=1):
        return self.case.submit(owner, ActivatePack(pack_version(self.pack, version), document.SCOPE, previous, when),
                                "PUBLISH_PACK", document.PUBLISHER)

    def _propose(self, owner, draft):
        return self.case.submit(owner, ProposePackAction(document.PACK, document.SCOPE, document.ACTION, draft),
                                "PROPOSE")

    @staticmethod
    def _proof_bytes(native, decision):
        (found,) = native.execute(
            "MATCH (d:Decision {decision_id:$decision}) RETURN d.evaluation_contract_json AS proof",
            {"decision": decision.decision_id},
        ).data()
        return found["proof"]

    def _proof(self, native, decision):
        return json.loads(self._proof_bytes(native, decision))

    def _digests(self, proof, decision):
        section = proof["verify_rule_coverage"]
        self.assertEqual((section["version"], section["reuse_evidence"]), (1, "INCOMPLETE"))
        self.assertEqual(section["cut"]["effective_at"], decision.effective_at)
        self.assertEqual(section["cut"]["knowledge_cutoff_sequence"], decision.knowledge_cutoff_sequence)
        self.assertIsNone(section["reason"])
        anchors = {item["anchor"]["check"]["id"] for item in proof["verify_check_observation"]["checks"]}
        self.assertEqual({rule["check_id"] for rule in section["rules"]}, anchors)
        self.assertTrue(all(item["fingerprint"] is None for item in proof["verify_check_observation"]["checks"]))
        result = {}
        for rule in section["rules"]:
            self.assertEqual(rule["rule_version"], 1)
            self.assertIsNone(rule["reason"], rule)
            self.assertRegex(rule["coverage_sha256"], r"^[0-9a-f]{64}$")
            result[rule["rule_id"]] = rule["coverage_sha256"]
        self.assertEqual(set(result), {EXACT, APPROVAL, DEPENDENT})
        return result

    def test_same_facts_at_new_cut_and_approval_change_with_same_route_count(self):
        case = self.case
        owner = CatalogCoordinator.start(case.settings)
        try:
            self._activate(owner, self.pack)
            action = self._propose(owner, document._draft(0))
            approval = case._approve(owner, action)
            original = case._verify(owner, action)
            case.instant = document.T1
            unrelated = validate_pack(document.seal_manifest(self.pack.manifest | {"pack_id": "fixture_other"}),
                                      dict(self.pack.files))
            self._activate(owner, unrelated)
            later = case._verify(owner, action)
            case.submit(owner, RevokePackApproval(approval["approval_id"], document.SCOPE),
                        "REVOKE_APPROVAL", document.REVIEWER)
            successor = case._approve(owner, action)
            self.assertNotEqual(approval["approval_id"], successor["approval_id"])
            changed = case._verify(owner, action)
        finally:
            owner.shutdown()

        self.assertEqual((original.status, later.status, changed.status), ("VALIDATED",) * 3)
        self.assertNotEqual(original.decision_id, later.decision_id)
        self.assertGreater(later.knowledge_cutoff_sequence, original.knowledge_cutoff_sequence)
        self.assertNotEqual(later.effective_at, original.effective_at)
        with relate.connect(str(case.info.store_path), read_only=True) as native:
            first, second, third = (self._proof(native, decision) for decision in (original, later, changed))
            self.assertNotEqual(first["checks"], second["checks"])
            first_hashes = self._digests(first, original)
            second_hashes = self._digests(second, later)
            third_hashes = self._digests(third, changed)
            self.assertEqual(first_hashes, second_hashes)
            self.assertEqual(len(second["expected"]), len(third["expected"]))
            self.assertEqual(second_hashes[EXACT], third_hashes[EXACT])
            self.assertNotEqual(second_hashes[APPROVAL], third_hashes[APPROVAL])
            self.assertNotEqual(second_hashes[DEPENDENT], third_hashes[DEPENDENT])
            for label in ("ExecutionKey", "ExecutionReceipt", "SimulatedExecution"):
                self.assertEqual(native.execute(f"MATCH (n:{label}) RETURN count(n) AS n").data(), [{"n": 0}])

    def test_missing_review_evidence_has_no_coverage_digest(self):
        case = self.case
        owner = CatalogCoordinator.start(case.settings)
        try:
            self._activate(owner, self.pack)
            draft = document._draft(0).replace(document.VERSIONS[0].encode(), b"absent-review")
            action = self._propose(owner, draft)
            case._approve(owner, action)
            incomplete = case._verify(owner, action)
        finally:
            owner.shutdown()
        self.assertFalse(incomplete.coverage.complete)
        with relate.connect(str(case.info.store_path), read_only=True) as native:
            proof = self._proof(native, incomplete)
        section = proof["verify_rule_coverage"]
        self.assertEqual((section["rules"], section["reuse_evidence"], section["reason"]),
                         ([], "INCOMPLETE", "ORIGINAL_VERIFY_UNPROVEN"))
        temporal = proof["verify_temporal_evidence"]
        self.assertEqual((temporal["rules"], temporal["sources"], temporal["reuse_evidence"], temporal["reason"]),
                         ([], [], "INCOMPLETE", "ORIGINAL_VERIFY_UNPROVEN"))

    def test_verify_binds_partial_temporal_evidence_and_replay_to_original_cut(self):
        case = self.case
        owner = CatalogCoordinator.start(case.settings)
        try:
            active = self._activate(owner, self.pack)
            transition = document.T1 + timedelta(minutes=30)
            scheduled = self._schedule(owner, transition)
            action = self._propose(owner, document._draft(0))
            command = ApprovePackAction(action.action_id, action.action_revision, action.payload_hash,
                                        document.SCOPE, _stamp(document.T1))
            approved = case.submit(owner, command, "APPROVE", document.REVIEWER)
            verify = VerifyPackAction(action.action_id, action.action_revision, action.payload_hash, document.SCOPE)
            envelope = CommandEnvelope(uuid4().hex, action.session_id, verify)
            context = TrustedContext(action.workspace_id, action.session_id, document.AUTHOR,
                                     frozenset({document.SCOPE}), "VERIFY")
            first = owner.submit(envelope, context).result(timeout=15)
            self.assertEqual(first.status, ResultStatus.SUCCEEDED, first.code)
        finally:
            owner.shutdown()

        original = first.value
        with relate.connect(str(case.info.store_path), read_only=True) as native:
            saved = self._proof_bytes(native, original)
        case.instant = document.T1
        owner = CatalogCoordinator.start(case.settings)
        try:
            next_catalog = self._schedule(owner, transition + timedelta(minutes=15), 3, 2)
            expired = case._verify(owner, action)
            case._approve(owner, action)
            case.instant = transition
            replay = owner.submit(envelope, context).result(timeout=15)
            switched = case._verify(owner, action)
        finally:
            owner.shutdown()

        self.assertEqual(replay.status, ResultStatus.SUCCEEDED, replay.code)
        self.assertTrue(replay.value.replayed)
        self.assertEqual((replay.value.decision_id, replay.value.effective_at, replay.value.knowledge_cutoff_sequence),
                         (original.decision_id, original.effective_at, original.knowledge_cutoff_sequence))
        self.assertEqual((original.status, expired.status), ("VALIDATED", "BLOCKED"))
        with relate.connect(str(case.info.store_path), read_only=True) as native:
            self.assertEqual(self._proof_bytes(native, original), saved)
            proof = json.loads(saved)
            temporal = proof["verify_temporal_evidence"]
            self.assertEqual(temporal["cut"], proof["verify_rule_coverage"]["cut"])
            self.assertEqual(temporal["decision"], {"id": original.decision_id, "label": "Decision"})
            self.assertEqual(temporal["verify_authority_version_id"], document.AUTHOR_GRANT + "-v1")
            self.assertEqual(temporal["reuse_evidence"], "INCOMPLETE")
            catalogue = temporal["catalog"]
            self.assertEqual(catalogue["current"]["event_ref"]["id"], proof["record"]["scope_revision"])
            self.assertEqual((catalogue["current"]["event_ref"]["id"], catalogue["current"]["digest"]),
                             (active["event_id"], active["digest"]))
            self.assertEqual(catalogue["cut"], {"effective_at": original.effective_at,
                                                "recorded_sequence": original.knowledge_cutoff_sequence})
            self.assertEqual((catalogue["next_activation"]["event_ref"]["id"],
                              catalogue["next_activation"]["effective_at"]),
                             (scheduled["event_id"], _stamp(transition)))
            by_rule = {item["rule_id"]: item for item in temporal["rules"]}
            anchors = {item["anchor"]["check"]["id"]: item["anchor"]["row_sha256"]
                       for item in proof["verify_check_observation"]["checks"]}
            for rule in proof["verify_rule_coverage"]["rules"]:
                observation = by_rule[rule["rule_id"]]
                self.assertEqual(observation["coverage_sha256"], rule["coverage_sha256"])
                self.assertEqual(observation["check_row_sha256"], anchors[rule["check_id"]])
                self.assertEqual(observation["reuse_evidence"], "INCOMPLETE")
            self.assertEqual(by_rule[EXACT]["evidence_types"], ["document_review"])
            self.assertEqual((by_rule[EXACT]["temporal_status"], by_rule[EXACT]["recheck_at"]),
                             ("BOUNDED_AT_CUT", _stamp(transition)))
            self.assertTrue(by_rule[APPROVAL]["uses_approvals"])
            (parent,) = by_rule[DEPENDENT]["prerequisites"]
            self.assertEqual((parent["rule_id"], parent["rule_version"], parent["check_id"]),
                             (APPROVAL, 1, by_rule[APPROVAL]["check_id"]))
            self.assertEqual((by_rule[DEPENDENT]["temporal_status"], by_rule[DEPENDENT]["recheck_at"]),
                             ("INCOMPLETE", None))
            self.assertIn("PREREQUISITE_HORIZON_UNPROVEN", by_rule[DEPENDENT]["reasons"])
            (source,) = temporal["sources"]
            self.assertEqual((source["request"]["source_id"], source["request"]["pinned_version_id"]),
                             (document.SOURCE, document.VERSIONS[0]))
            bounds = source["bounds"]
            self.assertEqual((bounds["status"], bounds["source_version_id"], bounds["recheck_at"]),
                             ("BOUNDED_AT_CUT", document.VERSIONS[0], _stamp(document.T1 + timedelta(hours=1))))
            (expiry,) = bounds["boundaries"]
            self.assertEqual((expiry["kind"], expiry["reference"]["id"]), ("VERSION_EXPIRY", document.VERSIONS[0]))
            (intent,) = temporal["approvals"]["approvals"]
            self.assertEqual((intent["approval_ref"]["id"], intent["state"], intent["recheck_at"]),
                             (approved["approval_id"], "ACTIVE_AT_CUT", _stamp(document.T1)))
            fresh = self._proof(native, expired)
            self.assertEqual(fresh["verify_temporal_evidence"]["reuse_evidence"], "INCOMPLETE")
            self.assertEqual(expired.effective_at, _stamp(document.T1))
            new_catalogue = self._proof(native, switched)["verify_temporal_evidence"]["catalog"]
            self.assertEqual(new_catalogue["current"]["event_ref"]["id"], scheduled["event_id"])
            self.assertEqual(new_catalogue["next_activation"]["event_ref"]["id"], next_catalog["event_id"])
            for label in ("ExecutionKey", "ExecutionReceipt", "SimulatedExecution"):
                self.assertEqual(native.execute(f"MATCH (n:{label}) RETURN count(n) AS n").data(), [{"n": 0}])

    def test_open_approval_stays_incomplete_with_a_finite_source_limit(self):
        case = self.case
        owner = CatalogCoordinator.start(case.settings)
        try:
            self._activate(owner, self.pack)
            action = self._propose(owner, document._draft(0))
            case._approve(owner, action)
            decision = case._verify(owner, action)
        finally:
            owner.shutdown()
        self.assertEqual(decision.status, "VALIDATED")
        with relate.connect(str(case.info.store_path), read_only=True) as native:
            proof = self._proof(native, decision)
        temporal = proof["verify_temporal_evidence"]
        by_rule = {item["rule_id"]: item for item in temporal["rules"]}
        self.assertEqual(temporal["sources"][0]["bounds"]["status"], "BOUNDED_AT_CUT")
        self.assertEqual(temporal["catalog"]["reason"], "CATALOG_END_UNPROVEN")
        self.assertEqual((by_rule[EXACT]["temporal_status"], by_rule[EXACT]["recheck_at"]), ("INCOMPLETE", None))
        self.assertIn("APPROVAL_END_UNPROVEN", by_rule[APPROVAL]["reasons"])
        self.assertIn("PREREQUISITE_HORIZON_UNPROVEN", by_rule[DEPENDENT]["reasons"])
        self.assertEqual(temporal["approvals"]["status"], "INCOMPLETE")
        self.assertIsNone(temporal["approvals"]["approvals"][0]["recheck_at"])
        self.assertTrue(all(item["fingerprint"] is None for item in proof["verify_check_observation"]["checks"]))

    def test_bounded_native_prerequisite_and_source_before_catalog(self):
        case = self.case
        source_id = "fixture-document-clearance"
        early = _stamp(document.T1 + timedelta(minutes=15))
        self.pack = _with_independent_parent_source(_pack_with_dependency(EXACT), source_id)
        case._write_inputs(replace(case.evidence(0), source_id=source_id, source_version_id=source_id + "-v1",
                                   kind="DOCUMENT_CLEARANCE", valid_to=early), stamp=document.START)
        owner = CatalogCoordinator.start(case.settings)
        try:
            self._activate(owner, self.pack)
            self._schedule(owner, document.T1 + timedelta(hours=2))
            action = self._propose(owner, document._draft(0))
            case._approve(owner, action)
            decision = case._verify(owner, action)
        finally:
            owner.shutdown()
        with relate.connect(str(case.info.store_path), read_only=True) as native:
            temporal = self._proof(native, decision)["verify_temporal_evidence"]
        by_rule = {item["rule_id"]: item for item in temporal["rules"]}
        root, child = by_rule[EXACT], by_rule[DEPENDENT]
        for record in (root, child):
            self.assertEqual((record["temporal_status"], record["recheck_at"], record["reuse_evidence"]),
                             ("BOUNDED_AT_CUT", early, "INCOMPLETE"))
        self.assertEqual(child["evidence_types"], ["document_review"])
        own = next(item for item in temporal["sources"] if item["evidence_type"] == "document_review")
        self.assertEqual(own["bounds"]["recheck_at"], _stamp(document.T1 + timedelta(hours=1)))
        (parent,) = child["prerequisites"]
        self.assertEqual((parent["check_id"], parent["check_row_sha256"], parent["coverage_sha256"], parent["recheck_at"]),
                         (root["check_id"], root["check_row_sha256"], root["coverage_sha256"], root["recheck_at"]))

    def test_nonmatching_catalogue_supplies_no_bound(self):
        case = self.case
        owner = CatalogCoordinator.start(case.settings)

        mismatches = {
            "scope": lambda native: replace(native, scope_id="foreign-scope"),
            "version": lambda native: replace(native, current=replace(native.current, version=9)),
            "digest": lambda native: replace(native, current=replace(native.current, digest="0" * 64)),
            "event": lambda native: replace(native, current=replace(native.current, event_ref=Ref("ChangeEvent", "other"))),
            "cut": lambda native: replace(native, cut=replace(native.cut, recorded_sequence=0)),
        }

        try:
            self._activate(owner, self.pack)
            self._schedule(owner, document.T1)
            action = self._propose(owner, document._draft(0))
            case._approve(owner, action)
            results = {}
            for name, mismatch in mismatches.items():
                def altered_observation(*args, **kwargs):
                    return mismatch(_observe_catalog_timing(*args, **kwargs))

                with patch("proofgate_evaluation.pack_temporal_evidence._observe_catalog_timing",
                           side_effect=altered_observation):
                    results[name] = case._verify(owner, action)
        finally:
            owner.shutdown()
        with relate.connect(str(case.info.store_path), read_only=True) as native:
            for name, result in results.items():
                with self.subTest(name=name):
                    self.assertEqual(result.status, "VALIDATED")
                    temporal = self._proof(native, result)["verify_temporal_evidence"]
                    self.assertIsNone(temporal["catalog"])
                    for rule in temporal["rules"]:
                        self.assertIn("CATALOG_VERIFY_BINDING_UNPROVEN", rule["reasons"])
                        self.assertEqual((rule["temporal_status"], rule["recheck_at"]), ("INCOMPLETE", None))


def _stamp(at):
    return at.isoformat().replace("+00:00", "Z")
