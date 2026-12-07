"""Native PG07 cuts for fictional revision-bound evidence."""
from dataclasses import asdict, replace
from datetime import datetime
from hashlib import sha256
from itertools import count
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import get_ident
import unittest
from unittest.mock import Mock, patch

from proofgate.catalog import SessionCatalog
from proofgate.commands import CommandContext, CommandEnvelope, ResultStatus
from proofgate.coordinator import CoordinatorConfig, Lifecycle, _SessionRuntime
from proofgate_graph import EvidenceBinding, EvidenceOrigin, PublishBoundSourceVersion, PublishSourceVersion, RevisionBinding
from proofgate_graph.context import ChangeEvent, _record_event
from proofgate_graph.history import History, Ref
from proofgate_graph.versioned import VersionedStore
from proofgate_resolution import AuthorityAnchor, ResolveBoundSource, ResolveSource, ResolutionCoordinator
from proofgate_resolution.storage import EvidenceReader


SCOPE = "OPERACIONES"
ACTOR = "fixture-publisher"
SOURCE = "fixture-ci"
T0 = "2026-11-22T12:00:00Z"
T1 = "2026-11-22T12:01:00Z"
T2 = "2026-11-22T12:02:00Z"
T3 = "2026-11-22T12:03:00Z"
C0 = RevisionBinding(
    "fixture-repository", "fixture/proofgate", "fixture/release", "a" * 40, "b" * 40,
    "1" * 64, "2" * 64, "fixture-config", "production",
)
C1 = replace(C0, commit_sha="c" * 40, tree_sha="d" * 40, artifact_sha256="3" * 64)
C2 = replace(C1, commit_sha="e" * 40, tree_sha="f" * 40, artifact_sha256="4" * 64)


def digest(text):
    return sha256(text.encode()).hexdigest()


class BoundSourceTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="proofgate-pg07-bound-"))).resolve()
        self.sequence = count(1)
        self.config = CoordinatorConfig(self.root)
        raw = json.dumps({"actor_id": ACTOR, "operations": ["PUBLISH_SOURCE", "REVOKE_SOURCE"]})
        authority = PublishSourceVersion("fixture-publisher-grant", "fixture-grant-v1", raw, digest(raw),
                                         "AUTHORITY", None, T0, None, "fictional_fixture")
        self.anchor = AuthorityAnchor(authority.source_version_id, authority.content_hash)
        with SessionCatalog(self.root) as lease:
            runtime = _SessionRuntime(lease, VersionedStore)
            try:
                self.info = runtime.open()
                runtime.store.publish_source_version(authority)
                self.event(runtime.store, "PUBLISH_SOURCE", authority.source_version_id, "authority-published", T0)
            finally:
                runtime.close()

    def event(self, store, kind, target, identity, effective, recorded=None):
        return _record_event(History(store), ChangeEvent(
            identity, kind, Ref("SourceVersion", target), ACTOR, effective, recorded or effective,
            next(self.sequence), json.dumps({"authority_version_id": self.anchor.version_id}),
        ))

    def open_store(self, callback):
        with SessionCatalog(self.root) as lease:
            runtime = _SessionRuntime(lease, VersionedStore)
            try:
                runtime.open()
                return callback(runtime.store)
            finally:
                runtime.close()

    def source(self, identity, revision, at=T0, *, supersedes=None, valid_to=None, publish=True, origin=None):
        origin = origin or EvidenceOrigin("fictional_fixture", f"fixture/{identity}", T0, "5" * 64)
        raw = json.dumps({"revision": asdict(revision), "origin": asdict(origin), "fixture": True})
        binding = EvidenceBinding(
            self.info.workspace_id, self.info.session_id, SCOPE, revision, origin, digest(raw),
        )
        command = PublishBoundSourceVersion(
            SOURCE, identity, raw, digest(raw), "TEST_REPORT", SCOPE, at, valid_to, origin.method,
            supersedes, evidence_binding=binding,
        )

        def register(store):
            store.publish_source_version(command)
            if publish:
                self.event(store, "PUBLISH_SOURCE", identity, f"published-{identity}", at)
        self.open_store(register)
        return command

    def read_resolution(self, command, *, clock, cutoff=None, store_factory=VersionedStore):
        service = ResolutionCoordinator.start_replay(
            self.config, clock=clock, cutoff_sequence=cutoff,
            anchors=(self.anchor,), store_factory=store_factory,
        )
        try:
            self.assertEqual(service.state, Lifecycle.READY)
            result = service.submit(CommandEnvelope("resolve-fixture", self.info.session_id, command),
                                    CommandContext("fixture-reader")).result(timeout=10)
            self.assertEqual(result.status, ResultStatus.SUCCEEDED, result)
        finally:
            service.shutdown()
        return result.value

    def resolve(self, at, expected=C0, *, pinned=None, cutoff=None, scope=SCOPE, command=None):
        if command is None:
            command = ResolveBoundSource(SOURCE, scope, "TEST_REPORT", expected, pinned)
        bundle = self.read_resolution(command, clock=lambda: datetime.fromisoformat(at), cutoff=cutoff)
        self.assertEqual(bundle.effective_at, at)
        (requirement,) = bundle.requirements
        return bundle, requirement.resolution

    def test_resolution_observes_sequence_clock_and_events_in_one_owner_read(self):
        self.source("ci-v0", C0)
        observations = []
        store = None
        native_cutoff, native_events = EvidenceReader.cutoff, EvidenceReader.events

        def make_store(*args):
            nonlocal store
            store = VersionedStore(*args)
            return store

        def note(kind, sequence=None):
            observations.append((kind, store._in_transaction, get_ident() == store.owner_thread_id, sequence))

        def read_cutoff(reader):
            sequence = native_cutoff(reader)
            note("sequence", sequence)
            return sequence

        def clock():
            note("clock")
            return datetime.fromisoformat(T1)

        def read_events(reader, sequence):
            note("events", sequence)
            return native_events(reader, sequence)

        command = ResolveBoundSource(SOURCE, SCOPE, "TEST_REPORT", C0)
        with (patch.object(EvidenceReader, "cutoff", read_cutoff),
              patch.object(EvidenceReader, "events", read_events)):
            result = self.read_resolution(command, clock=clock, store_factory=make_store)
        self.assertEqual(observations, [
            ("sequence", True, True, 2), ("clock", True, True, None), ("events", True, True, 2),
        ])
        self.assertEqual((result.effective_at, result.knowledge_cutoff_sequence), (T1, 2))
        self.assertEqual(result.requirements[0].resolution.selected_version_id, "ci-v0")

    def test_failed_cutoff_read_does_not_sample_clock_or_claim_a_cut(self):
        clock = Mock(return_value=datetime.fromisoformat(T1))
        command = ResolveBoundSource(SOURCE, SCOPE, "TEST_REPORT", C0)
        with patch.object(EvidenceReader, "cutoff", side_effect=OSError("fixture sequence unavailable")):
            result = self.read_resolution(command, clock=clock)
        clock.assert_not_called()
        self.assertEqual(result.coverage_status, "UNKNOWN")
        self.assertEqual(result.reasons, ("EVIDENCE_UNAVAILABLE",))
        self.assertEqual((result.effective_at, result.knowledge_cutoff_sequence, result.requirements), (None, None, ()))

    def test_temporal_event_without_sequence_requires_review(self):
        self.source("ci-v0", C0)
        original_query = History.query

        def observed_query(history, statement, params):
            if "properties(e) AS record ORDER BY e.recorded_sequence" in statement:
                return [{"record": {"event_type": "REVOKE_SOURCE", "recorded_sequence": None}}]
            return original_query(history, statement, params)

        command = ResolveBoundSource(SOURCE, SCOPE, "TEST_REPORT", C0)
        with patch.object(History, "query", observed_query):
            result = self.read_resolution(command, clock=lambda: datetime.fromisoformat(T1))
        self.assertEqual((result.coverage_status, result.reasons, result.requirements),
                         ("UNKNOWN", ("EVIDENCE_UNAVAILABLE",), ()))
        self.assertEqual((result.effective_at, result.knowledge_cutoff_sequence), (T1, 2))

    def test_failed_clock_returns_unknown_without_partial_coordinates(self):
        clock = Mock(return_value=datetime(2026, 11, 22, 12))
        command = ResolveBoundSource(SOURCE, SCOPE, "TEST_REPORT", C0)
        result = self.read_resolution(command, clock=clock)
        clock.assert_called_once_with()
        self.assertEqual(result.coverage_status, "UNKNOWN")
        self.assertEqual(result.reasons, ("CLOCK_UNAVAILABLE",))
        self.assertEqual((result.effective_at, result.knowledge_cutoff_sequence, result.requirements), (None, None, ()))

    def test_replay_keeps_zero_prefix_and_does_not_clamp_a_future_prefix(self):
        self.source("ci-v0", C0)
        bundle, resolution = self.resolve(T1, cutoff=0)
        self.assertEqual(bundle.knowledge_cutoff_sequence, 0)
        self.assertIsNone(resolution.selected_version_id)

        command = ResolveBoundSource(SOURCE, SCOPE, "TEST_REPORT", C0)
        result = self.read_resolution(command, clock=lambda: datetime.fromisoformat(T1), cutoff=3)
        self.assertEqual(result.coverage_status, "UNKNOWN")
        self.assertEqual(result.reasons, ("EVIDENCE_UNAVAILABLE",))
        self.assertEqual((result.effective_at, result.knowledge_cutoff_sequence, result.requirements), (T1, None, ()))

    def test_current_c1_does_not_match_c0_but_an_explicit_c0_pin_remains_eligible(self):
        v0 = self.source("ci-v0", C0)
        self.source("ci-v1", C1, T1, supersedes="ci-v0")
        _, baseline = self.resolve(T0)
        self.assertEqual(baseline.selected_version_id, "ci-v0")
        _, unsupported_c1 = self.resolve(T0, C1)
        self.assertEqual(unsupported_c1.reasons, ("DRIFT_BINDING_MISMATCH",))
        self.assertEqual(unsupported_c1.observed_bindings[0].revision, C0)
        _, changed = self.resolve(T1)
        self.assertIsNone(changed.selected_version_id)
        self.assertEqual(changed.status, "MISSING")
        self.assertIn("DRIFT_BINDING_MISMATCH", changed.reasons)
        self.assertEqual(changed.required_binding, C0)
        self.assertEqual(changed.observed_bindings[0].revision, C1)
        _, pinned = self.resolve(T1, pinned="ci-v0")
        self.assertEqual(pinned.selected_version_id, "ci-v0")
        self.assertEqual(pinned.observed_bindings[0].content_hash, v0.content_hash)
        _, matches_current = self.resolve(T1, C1)
        self.assertEqual(matches_current.selected_version_id, "ci-v1")

    def test_correction_of_pinned_binding_applies_only_at_the_known_effective_cut(self):
        self.source("ci-v0", C0)
        self.source("ci-corrected", C0, T1, supersedes="ci-v0")
        for at, cutoff in ((T0, None), (T1, 2)):
            with self.subTest(at=at, cutoff=cutoff):
                _, prior = self.resolve(at, pinned="ci-v0", cutoff=cutoff)
                self.assertEqual(prior.selected_version_id, "ci-v0")
                self.assertNotIn("ci-v0", {item.version_id for item in prior.exclusions})
        _, stale = self.resolve(T1, pinned="ci-v0")
        self.assertEqual(stale.status, "MISSING")
        self.assertIsNone(stale.selected_version_id)
        self.assertEqual(stale.observed_bindings, ())
        reason = next(item for item in stale.exclusions if item.version_id == "ci-v0")
        self.assertEqual(reason.reason, "SUPERSEDED")
        self.assertIn("published-ci-corrected", reason.event_ids)
        _, corrected = self.resolve(T1, pinned="ci-corrected")
        self.assertEqual(corrected.selected_version_id, "ci-corrected")

    def test_confirmed_artifact_drift_with_same_commit_and_scope_is_specific(self):
        self.source("ci-v0", C0)
        required = replace(C0, artifact_sha256="6" * 64)
        _, result = self.resolve(T0, required)
        self.assertEqual(result.reasons, ("DRIFT_BINDING_MISMATCH",))
        self.assertIsNone(result.selected_version_id)
        self.assertEqual(result.observed_bindings[0].revision.commit_sha, required.commit_sha)
        self.assertNotEqual(result.observed_bindings[0].revision.artifact_sha256, required.artifact_sha256)
        _, unrelated = self.resolve(T0, required, scope="SERVICIOS")
        self.assertIsNone(unrelated.selected_version_id)
        self.assertEqual(unrelated.observed_bindings, ())
        self.assertNotIn("DRIFT_BINDING_MISMATCH", unrelated.reasons)

    def test_published_non_fixture_claims_are_unknown_for_both_positive_and_negative_binding(self):
        origin = EvidenceOrigin("github_actions", "fixture/claimed-ci", T0, "5" * 64,
                                workflow_id="1", run_id="2", job_id="3", head_sha=C0.commit_sha)
        self.source("claimed-ci", C0, origin=origin)
        for revision in (C0, C1):
            with self.subTest(revision=revision.commit_sha):
                bundle, result = self.resolve(T0, revision)
                self.assertEqual(bundle.coverage_status, "UNKNOWN")
                self.assertEqual(result.status, "UNKNOWN")
                self.assertEqual(result.reasons, ("EVIDENCE_ORIGIN_UNVERIFIED",))
                self.assertIsNone(result.selected_version_id)
        _, plain = self.resolve(T0, command=ResolveSource(SOURCE, SCOPE, "TEST_REPORT"))
        self.assertEqual(plain.status, "UNKNOWN")
        self.assertIn("EVIDENCE_BINDING_REQUIRED", plain.reasons)

    def test_future_and_draft_never_replace_prior_before_boundary_then_expiry_is_exact(self):
        self.source("ci-v0", C0)
        self.source("future", C1, T1, supersedes="ci-v0", valid_to=T2)
        self.source("draft", C2, T0, supersedes="future", publish=False)
        _, before = self.resolve(T0)
        self.assertEqual(before.selected_version_id, "ci-v0")
        _, begins = self.resolve(T1, C1)
        self.assertEqual(begins.selected_version_id, "future")
        self.assertEqual(begins.observed_bindings[0].valid_to, T2)
        _, ends = self.resolve(T2, C1)
        self.assertEqual(ends.status, "EXPIRED")
        self.assertEqual(ends.observed_bindings, ())
        self.assertIsNone(ends.selected_version_id)

    def test_late_revocation_changes_later_knowledge_even_for_a_pin(self):
        self.source("ci-v0", C0)
        self.open_store(lambda store: self.event(store, "REVOKE_SOURCE", "ci-v0", "received-late", T1, T3))
        prior_bundle, prior = self.resolve(T2, pinned="ci-v0", cutoff=2)
        self.assertEqual(prior_bundle.knowledge_cutoff_sequence, 2)
        self.assertEqual(prior.selected_version_id, "ci-v0")
        self.assertNotIn("received-late", prior.event_ids)
        later_bundle, later = self.resolve(T2, pinned="ci-v0", cutoff=3)
        self.assertEqual(later_bundle.knowledge_cutoff_sequence, 3)
        self.assertEqual(later.status, "REVOKED")
        self.assertIsNone(later.selected_version_id)
        self.assertIn("received-late", later.event_ids)

    def test_same_scope_without_precedence_keeps_conflict_no_selection(self):
        self.source("ci-v0", C0)
        self.source("ci-fork", C1)
        bundle, result = self.resolve(T0)
        self.assertEqual(result.status, "CONFLICT")
        self.assertEqual(result.reasons, ("SOURCE_CONFLICT",))
        self.assertIsNone(result.selected_version_id)
        self.assertEqual({item.version_id for item in result.observed_bindings}, {"ci-v0", "ci-fork"})
        self.assertEqual(set(result.candidate_ids), {"ci-v0", "ci-fork"})
        self.assertEqual(result.authority_version_ids, (self.anchor.version_id,))
        self.assertEqual(bundle.knowledge_cutoff_sequence, 3)
