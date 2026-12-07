"""Resolve an inert TEST_REPORT through the existing native read snapshot."""
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from proofgate.api_protocol import TrustedContext
from proofgate.catalog import SessionCatalog
from proofgate.commands import CommandContext, CommandEnvelope, ResultStatus
from proofgate.coordinator import CoordinatorConfig, Lifecycle, _SessionRuntime

from proofgate_graph.commands import BoundSourceVersionRecord, PublishBoundSourceVersion, PublishSourceVersion
from proofgate_graph.context import ChangeEvent, _record_event
from proofgate_graph.history import History, Ref
from proofgate_graph.pg35_authority import AdmissionPin
from proofgate_graph.versioned import VersionedStore
from proofgate_resolution.coordinator import ResolutionCoordinator
from proofgate_resolution.model import AuthorityAnchor, ResolveBoundSource
from proofgate_resolution.pg35_admissions import EvidenceClaim, OwnerEvidenceAdmissions
from proofgate_resolution.resolution import Resolution
from proofgate_resolution.storage import EvidenceReader
from test_pg35_manual_admission import NOW, PUBLISHED, REVISION, START, canonical, digest, fixture
import test_pg35_security_admission as security
from test_pg35_split_admission import split_fixture


class OwnerVersionedAdmissionsTests(unittest.TestCase):
    def test_owner_keeps_test_and_security_claims_separate(self):
        test_claim, test_inputs = split_fixture()
        sec = security.SecurityAdmissionTests()
        sec.prepare()
        cases = (
            (test_claim, test_inputs["record"], test_inputs["binding"], test_inputs["publication"],
             {"manual_policy": test_inputs["manual_policy"], "originals": test_inputs["originals"]},
             NOW, test_inputs["publication"].recorded_sequence, "coverage_pct", 66),
            (sec.claim, sec.record, sec.binding, sec.publication,
             {"security_policy": sec.policy, "security_originals": sec.originals},
             datetime.fromisoformat(security.PUBLISHED), sec.publication.recorded_sequence,
             "result", "APPROVED"),
        )
        for claim, record, binding, publication, inputs, at, cutoff, field, expected in cases:
            with self.subTest(kind=record["kind"]):
                version = BoundSourceVersionRecord(
                    **{key: val for key, val in record.items() if key not in ("workspace_id", "session_id")},
                    session_id=binding.session_id, evidence_binding=binding,
                )
                event = SimpleNamespace(event_id=publication.event_id, event_type="PUBLISH_SOURCE",
                                        target=Ref("SourceVersion", version.source_version_id),
                                        actor_id=publication.actor_id, target_scope=binding.scope_id,
                                        recorded_at=publication.recorded_at, effective_at=publication.effective_at,
                                        recorded_sequence=publication.recorded_sequence)
                publications = (SimpleNamespace(event=event, verdict="AUTHORIZED",
                                                authority_content_hash="a" * 64,
                                                authority_version_id=publication.authority_version_id),)
                raw = canonical(claim)
                entry = EvidenceClaim(version.source_version_id, raw, **inputs)
                owner = OwnerEvidenceAdmissions(binding.workspace_id, binding.session_id, binding.scope_id,
                                                (AdmissionPin(claim["authority_id"], claim["attestation_id"],
                                                              digest(raw)),), (entry,))
                self.assertEqual(getattr(owner.verify(version, publications, at=at, cutoff=cutoff), field), expected)
                self.assertIsNone(owner.verify(version, publications, at=at, cutoff=cutoff - 1))
                mixed = replace(entry, manual_policy=test_inputs["manual_policy"], security_policy=sec.policy)
                self.assertIsNone(replace(owner, claims=(mixed,)).verify(version, publications, at=at, cutoff=cutoff))


class OwnerAdmissionsTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="proofgate-pg35-owner-"))).resolve()
        self.config = CoordinatorConfig(self.root)
        with SessionCatalog(self.root) as lease:
            runtime = _SessionRuntime(lease, VersionedStore)
            try:
                self.info = runtime.open()
                self.path = self.info.store_path
                self._prepare_fixture(runtime.store)
            finally:
                runtime.close()
        self.request = ResolveBoundSource(self.record["source_id"], self.binding.scope_id, "TEST_REPORT", REVISION)

    def _prepare_fixture(self, store):
        claim, inputs = fixture(workspace_id=self.info.workspace_id, session_id=self.info.session_id)
        self.binding = inputs["binding"]
        self.record = inputs["record"]
        raw = canonical(claim)
        entry = EvidenceClaim(self.record["source_version_id"], raw, inputs["manual_policy"], inputs["originals"])
        self.admission = OwnerEvidenceAdmissions(
            self.binding.workspace_id, self.binding.session_id, self.binding.scope_id,
            (AdmissionPin("reviewer", "review-1", digest(raw)),), (entry,),
        )
        grant = canonical({"actor_id": "publisher", "operations": ["PUBLISH_SOURCE", "REVOKE_SOURCE"]})
        self.anchor = AuthorityAnchor("publication-grant", digest(grant))
        store.publish_source_version(PublishSourceVersion(
            "grant-source", self.anchor.version_id, grant, digest(grant), "AUTHORITY",
            self.binding.scope_id, START, None, "fictional_fixture",
        ))
        record = {key: val for key, val in self.record.items() if key not in ("session_id", "workspace_id")}
        store.publish_source_version(PublishBoundSourceVersion(**record, evidence_binding=self.binding))
        self.event(store, "event-1", "PUBLISH_SOURCE", 1)

    def event(self, store, identity, operation, sequence):
        return _record_event(History(store), ChangeEvent(
            identity, operation, Ref("SourceVersion", self.record["source_version_id"]),
            "publisher", PUBLISHED, PUBLISHED, sequence,
            canonical({"authority_version_id": self.anchor.version_id}),
        ))

    def resolve(self, admission, *, cutoff=None, request=None):
        store = VersionedStore(self.path, self.binding.session_id)
        try:
            reader = EvidenceReader(store)
            with reader.history.read():
                observed = reader.cutoff()
                resolution = Resolution(
                    reader, NOW, observed if cutoff is None else cutoff, (self.anchor,),
                    historical=cutoff is not None, owner_admissions=admission,
                ).run(request or self.request)
                self.assertEqual(reader.cutoff(), observed)
                self.assertEqual(reader.version(self.record["source_version_id"]).raw_content, self.record["raw_content"])
            return resolution.requirements[0].resolution
        finally:
            store.close()

    def test_trusted_owner_read_uses_only_its_configured_scope_and_native_cut(self):
        trusted = TrustedContext(self.info.workspace_id, self.info.session_id, "reader",
                                 frozenset({self.binding.scope_id}), "GET_EVIDENCE")
        with patch("proofgate_resolution.coordinator.utc_now", return_value=NOW):
            owner = ResolutionCoordinator.start(
                self.config, anchors=(self.anchor,), store_factory=VersionedStore, owner_admissions=self.admission,
            )
        try:
            self.assertIs(owner.state, Lifecycle.READY)
            cases = (
                (CommandContext("reader"), ResultStatus.REJECTED),
                (replace(trusted, scopes=frozenset({"other"})), ResultStatus.REJECTED),
                (replace(trusted, workspace_id="0" * 32), ResultStatus.REJECTED),
                (replace(trusted, session_id="other"), ResultStatus.REJECTED),
                (replace(trusted, operation="EXECUTE"), ResultStatus.REJECTED),
                (trusted, ResultStatus.SUCCEEDED),
            )
            for index, (context, status) in enumerate(cases):
                envelope = CommandEnvelope(f"fixture-bound-read-{index}", self.info.session_id, self.request)
                result = owner.submit(envelope, context).result(timeout=10)
                self.assertIs(result.status, status)
                if status is ResultStatus.REJECTED:
                    self.assertEqual((result.code, result.value), ("UNAUTHORIZED", None))
                else:
                    selection, = result.value.requirements
                    self.assertEqual((result.value.knowledge_cutoff_sequence, selection.resolution.status,
                                      selection.resolution.selected_version_id),
                                     (1, "RESOLVED", self.record["source_version_id"]))
        finally:
            owner.shutdown()
        self.assertEqual(self.resolve(None).status, "UNKNOWN")

    def test_verified_origin_resolves_on_reopened_native_snapshot(self):
        output = self.resolve(self.admission)
        self.assertEqual((output.status, output.selected_version_id), ("RESOLVED", self.record["source_version_id"]))
        self.assertEqual(output.event_ids, ("event-1",))

    def test_unprovisioned_mismatched_and_ambiguous_claims_abstain(self):
        for admission in (
            None, replace(self.admission, pins=()), replace(self.admission, workspace_id="0" * 32),
            replace(self.admission, claims=self.admission.claims * 2),
        ):
            with self.subTest(admission=admission is not None):
                result = self.resolve(admission)
                self.assertEqual((result.status, result.reasons), ("UNKNOWN", ("EVIDENCE_ORIGIN_UNVERIFIED",)))
                self.assertIsNone(result.selected_version_id)

    def test_approved_evidence_still_fails_on_drift_and_does_not_cross_knowledge_cut(self):
        changed = replace(self.request, required_binding=replace(REVISION, artifact_sha256="0" * 64))
        self.assertEqual(self.resolve(self.admission, request=changed).reasons, ("DRIFT_BINDING_MISMATCH",))
        self.assertIsNone(self.resolve(self.admission, cutoff=0).selected_version_id)

    def test_duplicate_publication_abstains_but_preserves_history(self):
        store = VersionedStore(self.path, self.binding.session_id)
        try:
            self.event(store, "duplicate-publication", "PUBLISH_SOURCE", 2)
        finally:
            store.close()
        self.assertEqual(self.resolve(self.admission).status, "UNKNOWN")
        self.assertEqual(self.resolve(self.admission, cutoff=1).status, "RESOLVED")
