"""Exercise typed evidence in an isolated native Relate source history."""
from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from proofgate.commands import CommandRejected
from proofgate_graph.commands import PublishBoundSourceVersion, PublishSourceVersion, SourceVersionRecord
from proofgate_graph.history import History, Ref
from proofgate_graph.repository import GraphStore
from proofgate_graph.source_binding import EvidenceBinding, EvidenceOrigin, RevisionBinding
from proofgate_graph.versioned import VersionedStore


WORKSPACE = "1" * 32
SESSION = "fixture-session"
AT = "2026-11-22T12:00:00Z"
SCOPE = "fixture-production"


def digest(value):
    return sha256(value.encode("utf-8")).hexdigest()


def report(version="ci-v1", *, supersedes=None):
    revision = RevisionBinding(
        repo_id="github:42", repository="fixture/proofgate", target="fixture/app",
        commit_sha="a" * 40, tree_sha="b" * 40, lock_sha256="1" * 64,
        artifact_sha256="2" * 64, config_revision="fixture-config", environment="production",
    )
    origin = EvidenceOrigin(
        method="fictional_fixture", reference="fixture/ci-report", observed_at=AT,
        manifest_sha256="3" * 64,
    )
    raw = report_document(revision, origin)
    binding = EvidenceBinding(
        workspace_id=WORKSPACE, session_id=SESSION, scope_id=SCOPE, revision=revision,
        origin=origin, evidence_sha256=digest(raw),
    )
    return PublishBoundSourceVersion(
        "test-report", version, raw, digest(raw), "TEST_REPORT",
        SCOPE, AT, None, origin.method, supersedes, evidence_binding=binding,
    )


def report_document(revision, origin):
    return json.dumps({"revision": asdict(revision), "origin": asdict(origin),
                       "fixture": True, "tests": 9}, ensure_ascii=False, sort_keys=True)


def from_observed_document(command, binding):
    raw = report_document(binding.revision, binding.origin)
    return replace(command, raw_content=raw, content_hash=digest(raw), origin=binding.origin.method,
                   evidence_binding=replace(binding, evidence_sha256=digest(raw)))


class BoundSourceVersionTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="proofgate-pg06-binding-")))
        self.path = self.root / "fixture.rl"
        store = VersionedStore(self.path, SESSION)
        try:
            store.bind_new_workspace(WORKSPACE)
        finally:
            store.close()

    def run_store(self, fn):
        store = VersionedStore(self.path, SESSION)
        try:
            return fn(store)
        finally:
            store.close()

    def test_native_reopen_exact_bytes_binding_and_old_history(self):
        original = report()
        first = self.run_store(lambda store: store.publish_source_version(original))
        newer_binding = replace(first.evidence_binding, revision=replace(first.evidence_binding.revision,
                                commit_sha="c" * 40, tree_sha="d" * 40, artifact_sha256="4" * 64))
        newer = from_observed_document(report("ci-v2", supersedes="ci-v1"), newer_binding)
        second = self.run_store(lambda store: store.publish_source_version(newer))
        records = self.run_store(lambda store: store.source_history("test-report"))
        self.assertEqual(records, (first, second))
        self.assertEqual(records[0].raw_content.encode(), original.raw_content.encode())
        self.assertEqual(records[0].evidence_binding, original.evidence_binding)
        self.assertEqual(records[1].evidence_binding.revision.commit_sha, "c" * 40)
        self.assertEqual(records[1].supersedes, "ci-v1")
        self.assertEqual(self.run_store(lambda store: store.publish_source_version(original)), first)

    def test_mismatched_context_bytes_or_origin_cannot_write(self):
        good = report()
        for bad in (
            replace(good, evidence_binding=replace(good.evidence_binding, workspace_id="2" * 32)),
            replace(good, evidence_binding=replace(good.evidence_binding, session_id="other-session")),
            replace(good, evidence_binding=replace(good.evidence_binding, scope_id="other-scope")),
            replace(good, raw_content="{}", content_hash=digest("{}")),
            replace(good, origin="github_actions"),
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.run_store(lambda store: store.publish_source_version(bad))
        self.assertEqual(self.run_store(lambda store: store.source_history("test-report")), ())

    def test_ci_coordinates_must_agree_with_binding_not_provider_truth(self):
        source = report()
        origin = EvidenceOrigin(
            method="github_actions", reference="fixture/declared-metadata", observed_at=AT,
            manifest_sha256="3" * 64, workflow_id="81", run_id="42", job_id="21", head_sha="a" * 40,
        )
        binding = replace(source.evidence_binding, origin=origin)
        declared = from_observed_document(source, binding)
        for bad_origin in (replace(origin, head_sha="c" * 40), replace(origin, job_id=None)):
            with self.subTest(bad_origin=bad_origin), self.assertRaises(ValueError):
                self.run_store(lambda store: store.publish_source_version(
                    replace(declared, evidence_binding=replace(binding, origin=bad_origin))))
        observed = self.run_store(lambda store: store.publish_source_version(declared))
        self.assertEqual(observed.evidence_binding.origin, origin)

    def test_same_report_cannot_be_rebound_to_another_commit_or_config(self):
        source = report()
        binding = source.evidence_binding
        for revision in (replace(binding.revision, commit_sha="c" * 40),
                         replace(binding.revision, config_revision="other-config"),
                         replace(binding.revision, artifact_sha256="4" * 64),
                         replace(binding.revision, environment="staging")):
            with self.subTest(revision=revision), self.assertRaises(ValueError):
                self.run_store(lambda store: store.publish_source_version(
                    replace(source, evidence_binding=replace(binding, revision=revision))))

    def test_v1_workspace_rejects_typed_writes(self):
        legacy = GraphStore(self.root / "legacy.rl", SESSION)
        try:
            legacy.bind_new_workspace(WORKSPACE)
            with self.assertRaisesRegex(CommandRejected, "INCOMPATIBLE_SOURCE_SCHEMA"):
                legacy.publish_source_version(report())
            self.assertIsNone(legacy.source_version("ci-v1"))
        finally:
            legacy.close()

    def test_old_arbitrary_kind_remains_readable_without_typed_authority(self):
        legacy = GraphStore(self.root / "legacy.rl", SESSION)
        plain = PublishSourceVersion(
            "unsigned", "unsigned-v1", "{}", digest("{}"), "TEST_REPORT", SCOPE, AT, None, "legacy",
        )
        try:
            written = legacy.publish_source_version(plain)
            self.assertIs(type(written), SourceVersionRecord)
            self.assertEqual(asdict(written), {**asdict(plain), "session_id": SESSION})
        finally:
            legacy.close()
        legacy = GraphStore(self.root / "legacy.rl", SESSION)
        try:
            observed = legacy.source_version("unsigned-v1")
            self.assertIs(type(observed), SourceVersionRecord)
            self.assertEqual(observed, written)
        finally:
            legacy.close()

    def test_malformed_git_and_digest_claims_rejected(self):
        source = report()
        binding = source.evidence_binding
        for revision in (replace(binding.revision, commit_sha="a" * 39),
                         replace(binding.revision, tree_sha="B" * 40),
                         replace(binding.revision, lock_sha256="0" * 63),
                         replace(binding.revision, artifact_sha256="g" * 64),
                         replace(binding.revision, environment=" ")):
            with self.subTest(revision=revision), self.assertRaises(ValueError):
                self.run_store(lambda store: store.publish_source_version(
                    replace(source, evidence_binding=replace(binding, revision=revision))))

    def test_legacy_shape_and_bound_version_conflict(self):
        legacy = PublishSourceVersion("legacy", "legacy-v1", "{}", digest("{}"), "AUTHORITY", SCOPE, AT, None, "fixture")
        old = self.run_store(lambda store: store.publish_source_version(legacy))
        self.assertEqual(asdict(old), {**asdict(legacy), "session_id": SESSION})
        with self.assertRaises(ValueError):
            self.run_store(lambda store: store.publish_source_version(replace(legacy, kind="TEST_REPORT")))
        source = report()
        self.run_store(lambda store: store.publish_source_version(source))
        different_origin = replace(source.evidence_binding.origin, reference="fixture/different-origin")
        edited = from_observed_document(source, replace(source.evidence_binding, origin=different_origin))
        with self.assertRaisesRegex(CommandRejected, "VERSION_CONFLICT"):
            self.run_store(lambda store: store.publish_source_version(edited))

    def test_both_native_read_paths_reject_corrupt_binding(self):
        source = report()
        self.run_store(lambda store: store.publish_source_version(source))

        def change_on_disposable_copy(store):
            with store._transaction():
                store._execute("MATCH (v:SourceVersion {source_version_id:$id}) "
                               "SET v.binding_sha256=$wrong", {"id": "ci-v1", "wrong": "d" * 64})

        self.run_store(change_on_disposable_copy)
        with self.assertRaisesRegex(CommandRejected, "INTEGRITY_ERROR"):
            self.run_store(lambda store: store.source_version("ci-v1"))

        def generic_read(store):
            history = History(store)
            with history.read():
                return history.get(Ref("SourceVersion", "ci-v1"))

        with self.assertRaisesRegex(CommandRejected, "INTEGRITY_ERROR"):
            self.run_store(generic_read)
