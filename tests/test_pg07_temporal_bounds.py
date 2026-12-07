"""Exercise temporal bounds on documentary evidence inside a temporary native snapshot."""

from datetime import timedelta
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from proofgate_graph.commands import PublishSourceVersion
from proofgate_graph.context import ChangeEvent, _record_event
from proofgate_graph.history import History, Ref
from proofgate_graph.validation import utc_time
from proofgate_resolution.horizon import _observe_temporal_bounds
from proofgate_resolution.model import ResolveAuthority, ResolveSource
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import WorkCut

import test_pg07_bound_sources as fixture


SCOPE = "DOCUMENT_REVIEW_SCOPE"
SOURCE = "fictional-document-review"
VERIFIER = "fixture-document-verifier"
GRANT = "fixture-verify-authority"
T0, T1, T2, T3 = fixture.T0, fixture.T1, fixture.T2, fixture.T3


class KnowledgeSequenceTests(unittest.TestCase):
    def test_valid_later_rows_stay_out_of_the_requested_prefix(self):
        reader = EvidenceReader(SimpleNamespace(_session_id="fixture"))
        with (
            patch.object(reader.history, "query", return_value=[]) as query,
            patch.object(reader, "_event") as decode,
        ):
            self.assertEqual(reader.events(3), ())
        statement, parameters = query.call_args.args
        self.assertIn("e.recorded_sequence <= $cutoff", statement)
        self.assertIn("OR (e.recorded_sequence IS NULL AND e.event_type IN $event_types)", statement)
        self.assertEqual(parameters, {"session": "fixture", "cutoff": 3, "event_types": [
            "PUBLISH_SOURCE", "REVOKE_AUTHORITY", "REVOKE_SOURCE",
        ]})
        decode.assert_not_called()

    def test_event_without_a_proven_sequence_cannot_resolve_a_target(self):
        reader = EvidenceReader(SimpleNamespace(_session_id="fixture"))
        for sequence in (None, 0, True, 1.0, 2**63):
            with self.subTest(sequence=sequence), patch.object(reader, "_target") as target:
                with self.assertRaisesRegex(ValueError, "Sequence or revision out of range"):
                    reader._event({"event_type": "REVOKE_SOURCE", "recorded_sequence": sequence,
                                   "event_id": "synthetic-observation"})
                target.assert_not_called()


class TemporalBoundsTests(unittest.TestCase):
    def setUp(self):
        case = fixture.BoundSourceTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        self.case = case

    def _put_grant(self, source, identity, actor, operation, valid_to):
        raw = json.dumps({"actor_id": actor, "operations": [operation]})
        grant = PublishSourceVersion(source, identity, raw, fixture.digest(raw), "AUTHORITY",
                                     SCOPE, T0, valid_to, "fictional_fixture")

        def persist(store):
            store.publish_source_version(grant)
            self.case.event(store, "PUBLISH_SOURCE", identity, "publish-" + identity, T0)

        self.case.open_store(persist)
        return grant

    def _verify_grant(self, valid_to):
        return self._put_grant(GRANT, "verify-v1", VERIFIER, "VERIFY", valid_to)

    def _document(self, version, *, valid_from=T0, valid_to=None, supersedes=None,
                  effective=T0, scope=SCOPE, published=True, publisher=None):
        data = json.dumps({"document_id": "fixture-notice", "reviewed_digest": "f" * 64})
        evidence = PublishSourceVersion(SOURCE, version, data, fixture.digest(data), "DOCUMENT_REVIEW",
                                        scope, valid_from, valid_to, "fictional_fixture", supersedes)

        def persist(store):
            store.publish_source_version(evidence)
            if published:
                if publisher is None:
                    self.case.event(store, "PUBLISH_SOURCE", version, "publish-" + version, effective, T0)
                else:
                    self._event(store, "PUBLISH_SOURCE", version, "publish-" + version, effective, T0,
                                publisher.source_version_id, "fixture-original-publisher")
            return EvidenceReader(store).cutoff()

        return self.case.open_store(persist)

    def _event(self, store, kind, target, identity, effective, recorded, witness, actor):
        _record_event(History(store), ChangeEvent(
            identity, kind, Ref("SourceVersion", target), actor, effective, recorded,
            next(self.case.sequence), json.dumps({"authority_version_id": witness}),
        ))

    def _observe(self, instant, *, recorded_sequence=None, scope=SCOPE, authority_scope=SCOPE,
                 mismatch=False, operation="VERIFY"):

        at = utc_time(instant) if isinstance(instant, str) else instant

        def read(store):
            with store._read_transaction():
                reader = EvidenceReader(store)
                cutoff = reader.cutoff() if recorded_sequence is None else recorded_sequence
                cut = WorkCut(at, cutoff + int(mismatch))
                return _observe_temporal_bounds(
                    reader, ResolveSource(SOURCE, scope, "DOCUMENT_REVIEW"),
                    ResolveAuthority(GRANT, VERIFIER, operation, authority_scope), cut,
                    anchors=(self.case.anchor,),
                )

        return self.case.open_store(read)

    def test_future_publication_uses_effective_and_valid_bounds_ignoring_drafts_and_other_scope(self):
        self._verify_grant(T3)
        self._document("review-v1", valid_to=T3)
        self._document("other-scope", valid_from=T0, valid_to=T2, effective=T0, scope="ELSEWHERE")
        self._document("draft", valid_from=T0, valid_to=T2, supersedes="review-v1", published=False)
        sequence = self._document("review-v2", valid_from=T1, valid_to=T2,
                                  supersedes="review-v1", effective=T0)
        before = self._observe(utc_time(T1) - timedelta(microseconds=1), recorded_sequence=sequence)
        self.assertEqual((before.status, before.source_version_id, before.recheck_at),
                         ("BOUNDED_AT_CUT", "review-v1", utc_time(T1)))
        self.assertEqual((before.workspace_id, before.session_id),
                         (self.case.info.workspace_id, self.case.info.session_id))
        (boundary,) = before.boundaries
        self.assertEqual((boundary.kind, boundary.reference.id, boundary.event_id),
                         ("PUBLICATION_ACTIVATION", "review-v2", "publish-review-v2"))
        self.assertEqual(boundary.recorded_at, utc_time(T0))
        self.assertEqual(boundary.event_effective_at, utc_time(T0))
        self.assertEqual((boundary.authority_version_id, boundary.authority_content_hash),
                         (self.case.anchor.version_id, self.case.anchor.content_hash))
        at = self._observe(T1, recorded_sequence=sequence)
        self.assertEqual((at.source_version_id, at.recheck_at), ("review-v2", utc_time(T2)))
        self.assertEqual((before.reuse_evidence, at.reuse_evidence), ("INCOMPLETE", "INCOMPLETE"))

    def test_source_expiration_is_exclusive_without_new_event(self):
        self._verify_grant(T3)
        sequence = self._document("review-v1", valid_to=T2)
        prior = self._observe(utc_time(T2) - timedelta(microseconds=1), recorded_sequence=sequence)
        self.assertEqual(prior.recheck_at, utc_time(T2))
        self.assertEqual(prior.boundaries[0].kind, "VERSION_EXPIRY")
        expired = self._observe(T2, recorded_sequence=sequence)
        self.assertEqual((expired.status, expired.source_status, expired.recheck_at), ("INCOMPLETE", "EXPIRED", None))

    def test_current_grant_expiry_caps_recheck_but_old_publisher_expiry_does_not_rewrite_publication(self):
        self._verify_grant(T3)
        publisher = self._put_grant("fixture-original-authority", "publisher-v1", "fixture-original-publisher",
                                    "PUBLISH_SOURCE", T1)
        sequence = self._document("review-v1", publisher=publisher)
        bounds = self._observe(T2, recorded_sequence=sequence)
        self.assertEqual((bounds.source_version_id, bounds.authority_version_id, bounds.recheck_at),
                         ("review-v1", "verify-v1", utc_time(T3)))
        self.assertEqual(bounds.boundaries[0].reference.id, "verify-v1")
        expired = self._observe(T3, recorded_sequence=sequence)
        self.assertEqual((expired.status, expired.source_status, expired.authority_status),
                         ("INCOMPLETE", "RESOLVED", "EXPIRED"))

    def test_late_revocation_changes_knowledge_without_rewriting_previous_cut(self):
        self._verify_grant(T3)
        prior_seq = self._document("review-v1", valid_to=T3)
        self.case.open_store(lambda store: self.case.event(
            store, "REVOKE_SOURCE", "review-v1", "later-revocation", T1, T3,
        ))
        old = self._observe(T2, recorded_sequence=prior_seq)
        self.assertEqual((old.source_version_id, old.recheck_at), ("review-v1", utc_time(T3)))
        known_before_effect = self._observe(utc_time(T1) - timedelta(microseconds=1))
        self.assertEqual(known_before_effect.recheck_at, utc_time(T1))
        (boundary,) = known_before_effect.boundaries
        self.assertEqual((boundary.kind, boundary.event_id, boundary.recorded_at),
                         ("REVOCATION_EFFECTIVE", "later-revocation", utc_time(T3)))
        latest = self._observe(T2)
        self.assertEqual((latest.status, latest.source_status, latest.recheck_at), ("INCOMPLETE", "REVOKED", None))
        self.assertEqual(self._observe(T2, recorded_sequence=prior_seq), old)

    def test_open_intervals_and_unverified_boundary_remain_incomplete(self):
        self._verify_grant(None)
        self._document("review-v1")
        open_ended = self._observe(T0)
        self.assertEqual((open_ended.status, open_ended.reason, open_ended.recheck_at, open_ended.boundaries),
                         ("INCOMPLETE", "TEMPORAL_END_UNPROVEN", None, ()))
        self._document("review-v2", valid_to=T3, valid_from=T1, supersedes="review-v1", effective=T1)
        self.case.open_store(lambda store: self._event(
            store, "REVOKE_SOURCE", "review-v1", "uncertain-revocation", T1, T0,
            "unknown-authority", "unknown-actor",
        ))
        # The authenticated publication provides an exclusive bound at T1.
        self.assertEqual(self._observe(T0).recheck_at, utc_time(T1))

    def test_unverified_transition_before_certified_end_abstains(self):
        self._verify_grant(T3)
        self._document("review-v1", valid_to=T3)
        self.case.open_store(lambda store: self._event(
            store, "REVOKE_SOURCE", "review-v1", "uncertain-earlier", T1, T0,
            "unknown-authority", "unknown-actor",
        ))
        result = self._observe(T0)
        self.assertEqual((result.status, result.reason, result.recheck_at),
                         ("INCOMPLETE", "TEMPORAL_CHANGE_UNPROVEN", None))

    def test_known_explicit_authority_revocation_caps_current_verify(self):
        self._verify_grant(T3)
        administrator = self._put_grant("fixture-revoke-authority", "revoker-v1", "fixture-revoker",
                                        "REVOKE_AUTHORITY", T3)
        self._document("review-v1", valid_to=T3)
        self.case.open_store(lambda store: _record_event(History(store), ChangeEvent(
            "revoke-verify-at-t1", "REVOKE_AUTHORITY", Ref("SourceVersion", "verify-v1"),
            "fixture-revoker", T1, T0, next(self.case.sequence),
            json.dumps({"authority_version_id": administrator.source_version_id,
                        "invalidate_prior_approvals": False}),
        )))
        prior = self._observe(T0)
        self.assertEqual(prior.recheck_at, utc_time(T1))
        (boundary,) = prior.boundaries
        self.assertEqual((boundary.reference.id, boundary.event_id, boundary.authority_version_id),
                         ("verify-v1", "revoke-verify-at-t1", administrator.source_version_id))
        at = self._observe(T1)
        self.assertEqual((at.status, at.source_status, at.authority_status), ("INCOMPLETE", "RESOLVED", "REVOKED"))

    def test_mismatched_cut_and_scope_abstain(self):
        self._verify_grant(T3)
        self._document("review-v1", valid_to=T2)
        self.assertEqual(self._observe(T0, mismatch=True).reason, "TEMPORAL_CUT_UNPROVEN")
        self.assertEqual(self._observe(T0, authority_scope="ELSEWHERE").reason, "TEMPORAL_SCOPE_MISMATCH")

    def test_read_outside_owner_transaction_and_approval_operation_abstain(self):
        self._verify_grant(T3)
        sequence = self._document("review-v1", valid_to=T2)
        without_owner = self.case.open_store(lambda store: _observe_temporal_bounds(
            EvidenceReader(store), ResolveSource(SOURCE, SCOPE, "DOCUMENT_REVIEW"),
            ResolveAuthority(GRANT, VERIFIER, "VERIFY", SCOPE), WorkCut(utc_time(T0), sequence),
            anchors=(self.case.anchor,),
        ))
        self.assertEqual((without_owner.status, without_owner.reason, without_owner.recheck_at),
                         ("INCOMPLETE", "TEMPORAL_CUT_UNPROVEN", None))
        approval = self._observe(T0, operation="APPROVE")
        self.assertEqual((approval.status, approval.reason, approval.reuse_evidence),
                         ("INCOMPLETE", "TEMPORAL_AUTHORITY_OPERATION_UNSUPPORTED", "INCOMPLETE"))
