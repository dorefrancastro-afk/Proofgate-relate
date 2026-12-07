"""Observe documentary approval times inside a temporary owner snapshot."""

from contextlib import nullcontext
from datetime import timedelta
import json
import unittest

from proofgate.catalog import SessionCatalog
from proofgate.coordinator import _SessionRuntime
from proofgate_approvals.pack_approval_timing import _observe_approval_times
from proofgate_approvals.pack_ledger import ApprovePackAction, RevokePackApproval
from proofgate_graph.context import ChangeEvent, _record_event
from proofgate_graph.history import Ref
from proofgate_graph.validation import utc_time
from proofgate_graph.versioned import VersionedStore
from proofgate_proposals.pack_actions import read_action
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import WorkCut

import test_pg11_canonical_purchases as audit
import test_pg11_document_core as document
import test_pg11_rule_coverage as fixture


T0, T1 = document.T0, document.T1
T2, T3, T4 = (T1 + timedelta(hours=n) for n in (1, 2, 3))
REVIEW_VERSION = document.REVIEW_GRANT + "-v1"
REVOKER = "fixture-authority-revoker"
REVOKER_VERSION = "fixture-authority-revoker-v1"


def _stamp(at):
    return at.isoformat().replace("+00:00", "Z")


class ApprovalTimesTests(unittest.TestCase):
    def setUp(self):
        helper = fixture.RuleCoverageDigestsTests()
        self.addCleanup(helper.doCleanups)
        helper.setUp()
        self.helper, self.case = helper, helper.case

    def _baseline(self, end=T4, *, two_actions=False):
        owner = document.CatalogCoordinator.start(self.case.settings)
        try:
            self.helper._activate(owner, self.helper.pack)
            action = self.helper._propose(owner, document._draft(0))
            other = self.helper._propose(owner, document._draft(0)) if two_actions else None
            command = ApprovePackAction(action.action_id, action.action_revision, action.payload_hash,
                                        document.SCOPE, _stamp(end) if end is not None else None)
            approved = self.case.submit(owner, command, "APPROVE", document.REVIEWER)
            decision = self.case._verify(owner, action)
            self.assertEqual(decision.status, "VALIDATED", decision)
        finally:
            owner.shutdown()
        return action, approved, decision, other

    def _native(self, run, *, write=False, transaction=True):
        with SessionCatalog(self.case.root) as lease:
            runtime = _SessionRuntime(lease, VersionedStore)
            info = runtime.open()
            try:
                store = runtime.store
                catalog = store.versioned_catalog(info.workspace_id)
                begin = store._transaction if write else store._read_transaction
                with begin() if transaction else nullcontext():
                    return run(catalog, EvidenceReader(store))
            finally:
                runtime.close()

    def _observe(self, action, at, sequence=None):
        def read(catalog, reader):
            live = read_action(catalog, action.action_id, document.SCOPE)
            cut = WorkCut(at, sequence if sequence is not None else reader.cutoff())
            return _observe_approval_times(catalog, live, cut, anchors=self.case.settings.anchors)

        return self._native(read)

    def _revoke_direct(self, approved):
        self.case.instant = T3
        owner = document.CatalogCoordinator.start(self.case.settings)
        try:
            return self.case.submit(owner, RevokePackApproval(approved["approval_id"], document.SCOPE),
                                    "REVOKE_APPROVAL", document.REVIEWER)
        finally:
            owner.shutdown()

    def _revoke_authority(self, *, invalidate, known=True):
        self.case._write_inputs(document.authority(
            "fixture-authority-revoker", REVOKER_VERSION, REVOKER, document.SCOPE, ["REVOKE_AUTHORITY"],
        ), stamp=document.START)
        event_id = "fixture-retroactive-authority-revocation"
        witness = REVOKER_VERSION if known else "unknown-revocation-authority"

        def persist(catalog, reader):
            _record_event(reader.history, ChangeEvent(
                event_id, "REVOKE_AUTHORITY", Ref("SourceVersion", REVIEW_VERSION), REVOKER,
                _stamp(T1), _stamp(T3), reader.cutoff() + 1,
                json.dumps({"authority_version_id": witness, "invalidate_prior_approvals": invalidate}),
            ))

        self._native(persist, transaction=False)
        return event_id

    def test_expiry_uses_exact_verify_cut_and_preserves_intent(self):
        action, approved, decision, _ = self._baseline(end=T1)
        before = audit.native_audit(self.case.info.store_path)
        result = self._observe(action, utc_time(decision.effective_at), decision.knowledge_cutoff_sequence)
        self.assertEqual((result.status, result.reuse_evidence), ("OBSERVED_AT_CUT", "INCOMPLETE"))
        self.assertEqual((result.workspace_id, result.session_id, result.scope_id, result.action_id,
                          result.revision_id, result.action_revision, result.payload_hash),
                         (action.workspace_id, action.session_id, document.SCOPE, action.action_id,
                          action.revision_id, action.action_revision, action.payload_hash))
        (observation,) = result.approvals
        self.assertEqual((observation.state, observation.approval_ref.id, observation.actor_id,
                          observation.intent_ref.id, observation.authority_ref.id),
                         ("ACTIVE_AT_CUT", approved["approval_id"], document.REVIEWER,
                          approved["event_id"], REVIEW_VERSION))
        self.assertEqual(observation.recheck_at, T1)
        near = self._observe(action, T1 - timedelta(microseconds=1), decision.knowledge_cutoff_sequence)
        self.assertEqual(near.approvals[0].state, "ACTIVE_AT_CUT")
        expired = self._observe(action, T1, decision.knowledge_cutoff_sequence)
        self.assertEqual((expired.approvals[0].state, expired.approvals[0].valid_to,
                          expired.approvals[0].expired_at_cut, expired.approvals[0].recheck_at),
                         ("EXPIRED", T1, True, None))
        self.assertEqual(audit.native_audit(self.case.info.store_path), before)

    def test_direct_revocation_is_visible_only_in_new_prefix_and_effective_at_its_time(self):
        action, approved, decision, _ = self._baseline()
        event = self._revoke_direct(approved)
        old = self._observe(action, T3, decision.knowledge_cutoff_sequence)
        self.assertEqual((old.approvals[0].state, old.approvals[0].revocations), ("ACTIVE_AT_CUT", ()))
        future = self._observe(action, T3 - timedelta(microseconds=1))
        self.assertEqual((future.approvals[0].state, future.approvals[0].recheck_at), ("ACTIVE_AT_CUT", T3))
        self.assertFalse(future.approvals[0].revocations[0].effective_at_cut)
        current = self._observe(action, T3)
        row, = current.approvals
        revocation, = row.revocations
        self.assertEqual((row.state, revocation.kind, revocation.event_ref.id, revocation.recorded_sequence),
                         ("REVOKED", "DIRECT", event["event_id"], event["recorded_sequence"]))
        self.assertEqual((revocation.effective_at, revocation.recorded_at, revocation.effective_at_cut),
                         (T3, T3, True))
        self.assertEqual(self._observe(action, T3, decision.knowledge_cutoff_sequence), old)

    def test_late_authority_revocation_is_bitemporal_and_keeps_original_verify(self):
        action, _, decision, _ = self._baseline()
        event_id = self._revoke_authority(invalidate=True)
        before = audit.native_audit(self.case.info.store_path)
        decision_ref = Ref("Decision", decision.decision_id)
        saved_proof = self._native(lambda _, reader: reader.history.require(decision_ref))
        old = self._observe(action, T2, decision.knowledge_cutoff_sequence)
        self.assertEqual(old.approvals[0].state, "ACTIVE_AT_CUT")
        current = self._observe(action, T2)
        row, = current.approvals
        revocation, = row.revocations
        self.assertEqual((row.state, revocation.kind, revocation.event_ref.id, revocation.authority_ref.id),
                         ("REVOKED", "AUTHORITY", event_id, REVOKER_VERSION))
        self.assertEqual((revocation.effective_at, revocation.recorded_at), (T1, T3))
        self.assertEqual(self._native(lambda _, reader: reader.history.require(decision_ref)), saved_proof)
        self.assertEqual(audit.native_audit(self.case.info.store_path), before)

    def test_authority_revocation_without_invalidation_preserves_intent(self):
        action, _, _, _ = self._baseline()
        self._revoke_authority(invalidate=False)
        current = self._observe(action, T2)
        self.assertEqual((current.approvals[0].state, current.approvals[0].revocations),
                         ("ACTIVE_AT_CUT", ()))

    def test_open_intent_is_incomplete_and_equal_payload_does_not_move_it(self):
        action, _, decision, other = self._baseline(end=None, two_actions=True)
        self.assertEqual(action.payload_hash, other.payload_hash)
        self.assertNotEqual((action.action_id, action.revision_id), (other.action_id, other.revision_id))
        result = self._observe(action, T0, decision.knowledge_cutoff_sequence)
        self.assertEqual((result.status, result.reason, result.approvals[0].state, result.approvals[0].recheck_at),
                         ("INCOMPLETE", "APPROVAL_END_UNPROVEN", "ACTIVE_AT_CUT", None))
        separate = self._observe(other, T0, decision.knowledge_cutoff_sequence)
        self.assertEqual((separate.status, separate.approvals), ("OBSERVED_AT_CUT", ()))

    def test_unknown_authority_revocation_with_past_effect_stays_incomplete(self):
        action, _, decision, _ = self._baseline()
        self._revoke_authority(invalidate=True, known=False)
        old = self._observe(action, T2, decision.knowledge_cutoff_sequence)
        self.assertEqual(old.approvals[0].state, "ACTIVE_AT_CUT")
        unknown = self._observe(action, T2)
        self.assertEqual((unknown.status, unknown.approvals, unknown.reuse_evidence),
                         ("INCOMPLETE", (), "INCOMPLETE"))

    def test_ambiguous_direct_revocation_does_not_backdate_intent(self):
        action, approved, decision, _ = self._baseline()
        event = self._revoke_direct(approved)
        self._native(lambda catalog, _: catalog._execute(
            "MATCH (e:ChangeEvent {workspace_id:$workspace,session_id:$session,event_id:$id}) "
            "SET e.effective_at=$earlier RETURN e.event_id AS id",
            id=event["event_id"], earlier=_stamp(T1),
        ), write=True)
        self.assertEqual(self._observe(action, T2, decision.knowledge_cutoff_sequence).approvals[0].state,
                         "ACTIVE_AT_CUT")
        current = self._observe(action, T2)
        self.assertEqual((current.status, current.approvals, current.reason),
                         ("INCOMPLETE", (), "APPROVAL_LEDGER_INCOMPLETE"))

    def test_intent_admitted_later_is_absent_from_previous_verify(self):
        owner = document.CatalogCoordinator.start(self.case.settings)
        try:
            self.helper._activate(owner, self.helper.pack)
            action = self.helper._propose(owner, document._draft(0))
            previous = self.case._verify(owner, action)
            self.assertEqual(previous.status, "BLOCKED")
            self.case.instant = T1
            approval = self.case.submit(owner, ApprovePackAction(
                action.action_id, action.action_revision, action.payload_hash, document.SCOPE, _stamp(T2),
            ), "APPROVE", document.REVIEWER)
            current = self.case._verify(owner, action)
            self.assertEqual(current.status, "VALIDATED")
        finally:
            owner.shutdown()
        self.assertEqual(self._observe(action, T1, previous.knowledge_cutoff_sequence).approvals, ())
        visible_later = self._observe(action, T0, current.knowledge_cutoff_sequence)
        self.assertEqual((visible_later.approvals[0].state, visible_later.approvals[0].recheck_at),
                         ("NOT_YET_VALID", None))
        now = self._observe(action, T1, current.knowledge_cutoff_sequence)
        self.assertEqual((now.approvals[0].state, now.approvals[0].approval_ref.id),
                         ("ACTIVE_AT_CUT", approval["approval_id"]))

    def test_approval_timing_requires_an_owner_transaction_and_existing_cut(self):
        action, _, decision, _ = self._baseline()
        cut = WorkCut(T0, decision.knowledge_cutoff_sequence)
        outside_owner = self._native(
            lambda catalog, _: _observe_approval_times(catalog, action, cut, anchors=self.case.settings.anchors),
            transaction=False,
        )
        self.assertEqual((outside_owner.status, outside_owner.reason, outside_owner.approvals),
                         ("INCOMPLETE", "APPROVAL_CUT_UNPROVEN", ()))
        future_sequence = self._observe(action, T0, decision.knowledge_cutoff_sequence + 1)
        self.assertEqual((future_sequence.status, future_sequence.reason, future_sequence.approvals),
                         ("INCOMPLETE", "APPROVAL_CUT_UNPROVEN", ()))

    def test_action_admitted_after_the_cut_is_not_observed(self):
        action, _, decision, _ = self._baseline()
        for at, sequence in ((T0, 0), (T0 - timedelta(microseconds=1), decision.knowledge_cutoff_sequence)):
            with self.subTest(at=at, sequence=sequence):
                unseen = self._observe(action, at, sequence)
                self.assertEqual((unseen.status, unseen.reason, unseen.action_id, unseen.approvals),
                                 ("INCOMPLETE", "APPROVAL_REVISION_NOT_VISIBLE", None, ()))
