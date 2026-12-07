"""Exercise the v2 owner verification command and its inert decision record."""

from dataclasses import replace
import unittest

import relate

from proofgate.api_protocol import TrustedContext
from proofgate.catalog import SessionCatalog
from proofgate.commands import CommandEnvelope, ResultStatus
from proofgate.coordinator import _SessionRuntime
from proofgate_graph.context import ChangeEvent, _record_event
from proofgate_graph.history import History, Ref
from proofgate_graph.versioned import VersionedStore
from proofgate_packs.catalog import VerifyPackAction
from proofgate_resolution.storage import EvidenceReader

import test_pg09_pack_approvals as fixture


_ACTOR = "fixture-verifier-v2"
_GRANT = "fixture-verifier-v2"
_VERSION = "fixture-verifier-v2-v1"


class CatalogVerificationTests(unittest.TestCase):
    def setUp(self):
        case = fixture.NativePackApprovalTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        self.case = case
        with SessionCatalog(case.directory) as lease:
            runtime = _SessionRuntime(lease, VersionedStore)
            runtime.open()
            try:
                native = runtime.store
                grant = fixture.source(_GRANT, _VERSION, "AUTHORITY", {
                    "actor_id": _ACTOR, "operations": ["VERIFY"],
                })
                sequence = EvidenceReader(native).cutoff() + 1
                native.publish_source_version(grant)
                _record_event(History(native), ChangeEvent(
                    "pg11-fixture-verify-authority", "PUBLISH_SOURCE", Ref("SourceVersion", _VERSION),
                    fixture.ANCHOR_ACTOR, fixture.START, fixture.START, sequence,
                    fixture.canonical({"authority_version_id": fixture.ANCHOR_ID}).decode(),
                ))
            finally:
                runtime.close()
        case.settings = replace(case.settings, authority_sources=case.settings.authority_sources | {
            (_ACTOR, fixture.SCOPE): _GRANT,
        })

    def verify(self, owner, action, request, actor=_ACTOR, *, payload_hash=None):
        context = TrustedContext(owner.session.workspace_id, owner.session.session_id, actor,
                                 frozenset({fixture.SCOPE}), "VERIFY")
        command = VerifyPackAction(action.action_id, action.action_revision, payload_hash or action.payload_hash,
                                   fixture.SCOPE)
        return owner.submit(CommandEnvelope(request, owner.session.session_id, command), context).result(timeout=15)

    def test_missing_report_persists_review_required_without_runtime_effect(self):
        case = self.case
        with case.worker() as owner:
            case.activate(owner)
            action = case.propose(owner)
            rejected = self.verify(owner, action, "pg11-denied", actor=fixture.ACTOR)
            self.assertEqual((rejected.status, rejected.code), (ResultStatus.REJECTED, "UNAUTHORIZED"))
            mismatch = self.verify(owner, action, "pg11-hash-conflict", payload_hash="f" * 64)
            self.assertEqual((mismatch.status, mismatch.code), (ResultStatus.REJECTED, "PAYLOAD_CHANGED"))
            initial = case.success(self.verify(owner, action, "pg11-verify-missing-report"))
        with case.worker() as owner:
            retry = case.success(self.verify(owner, action, "pg11-verify-missing-report"))
            self.assertEqual(retry.status, initial.status)
        self.assertEqual(initial.status, "REVIEW_REQUIRED")
        missing = tuple(item for item in initial.obligations if item["code"] == "EVIDENCE_REQUIRED")
        self.assertTrue(missing, initial.obligations)
        for requirement in missing:
            self.assertEqual((requirement["action_id"], requirement["revision_id"], requirement["payload_hash"]),
                             (action.action_id, action.revision_id, action.payload_hash))
            self.assertEqual(requirement["next_action"], "PROVIDE_EXACT_BOUND_EVIDENCE")
        self.assertEqual(retry.obligations, initial.obligations)
        with relate.connect(str(case.info.store_path), read_only=True) as native:
            rows = native.execute(
                "MATCH (a:Action)-[:VERIFIED_BY]->(d:Decision) "
                "RETURN a.current_decision_id AS current, d.decision_id AS identity, "
                "d.revision_id AS revision, d.payload_hash AS hash, d.status AS status",
            ).data()
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["current"], row["identity"])
        self.assertEqual((row["revision"], row["hash"], row["status"]),
                         (action.revision_id, action.payload_hash, "REVIEW_REQUIRED"))
        case.no_effects(fixture.observe(case.info.store_path))

    def test_distinct_roles_change_only_the_new_verification_and_preserve_history(self):
        case = self.case
        with case.worker() as owner:
            case.activate(owner, fixture.approvals_pack(case.pack))
            action = case.propose(owner)
            case.approve(owner, action, fixture._DUAL)
            older = case.success(self.verify(owner, action, "pg11-one-human"))
            self.assertEqual(older.status, "BLOCKED")
            (obligation,) = (item for item in older.obligations if item["code"] == "APPROVAL_REQUIRED")
            self.assertEqual((obligation["code"], obligation["action_revision"], obligation["payload_hash"],
                              obligation["missing_count"], obligation["required_roles"]),
                             ("APPROVAL_REQUIRED", action.action_revision, action.payload_hash, 1,
                              ["engineering", "security"]))
            case.approve(owner, action, fixture._ENGINEER)
            newer = case.success(self.verify(owner, action, "pg11-two-humans"))
            self.assertEqual(newer.status, "REVIEW_REQUIRED")
        with case.worker() as owner:
            repeated = case.success(self.verify(owner, action, "pg11-one-human"))
            self.assertEqual((repeated.status, repeated.obligations), ("BLOCKED", older.obligations))
        with relate.connect(str(case.info.store_path), read_only=True) as native:
            current = native.execute(
                "MATCH (a:Action)-[:VERIFIED_BY]->(d:Decision) "
                "RETURN a.current_decision_id AS current, d.decision_id AS identity, d.status AS status",
            ).data()
        self.assertEqual({item["status"] for item in current}, {"BLOCKED", "REVIEW_REQUIRED"})
        self.assertEqual(len(current), 2)
        for item in current:
            self.assertEqual(item["current"] == item["identity"], item["status"] == "REVIEW_REQUIRED")
        case.no_effects(fixture.observe(case.info.store_path))
