"""Reject an approval when the proven revision arrives after its original cut."""
from contextlib import closing
from datetime import datetime, timedelta
from hashlib import sha256
import json
import os
from pathlib import Path
from unittest import TestCase, skipUnless
from unittest.mock import patch

from proofgate.catalog import SessionCatalog
from proofgate.catalog_cli import _BOOTSTRAP_ACTOR, _BOOTSTRAP_OPERATION, _authority
from proofgate.commands import CommandRejected
from proofgate_approvals import pack_ledger
from proofgate_approvals.pack_approval_timing import _observe_approval_times
from proofgate_graph.validation import utc_time
from proofgate_graph.versioned import VersionedStore
from proofgate_proposals.pack_actions import read_action
from proofgate_resolution import AuthorityAnchor
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import WorkCut


class ApprovalVisibilityTests(TestCase):
    def test_missing_revision_in_the_intents_own_prefix_stops_authority_resolution(self):
        recorded = "2026-11-22T12:00:00Z"
        at = datetime.fromisoformat(recorded)
        cases = {
            "recorded_after_prefix": WorkCut(at, 13),
            "effective_after_intent": WorkCut(at + timedelta(microseconds=1), 12),
        }
        for case, admission in cases.items():
            with (
                self.subTest(case=case),
                patch.object(pack_ledger, "_prove_intent", return_value={"recorded_at": recorded}),
                patch.object(pack_ledger, "_event_grant") as grant,
            ):
                # Inputs to the temporal check only. No synthetic records enter Relate.
                before_intent = {"knowledge_cutoff_sequence": 12}
                with self.assertRaises(CommandRejected) as error:
                    pack_ledger._prove_approval(
                        None, None, before_intent, [{"event": {"event_type": pack_ledger.APPROVE}}],
                        (), admission,
                    )
                self.assertEqual(error.exception.code, "APPROVAL_REVISION_NOT_VISIBLE")
                grant.assert_not_called()


_FIXTURE = os.environ.get("PROOFGATE_PG09_SEALED_FIXTURE")
_REPORT = "b2ebb885b9f2427cb6ae4944e7d7f56d.json"
_REPORT_SHA = "63a375f4e094196e601a003f62984444d132762c5914ed53dfcbc5c366b1bfe0"
_STORE_SHA = "eb09a7ddb3693ca506daab55e79f94c0111cd9bd1814da20ed4f45250ad814e1"


class _ReadOnlyStore(VersionedStore):
    @classmethod
    def _open(cls, path, *, read_only=True):
        return super()._open(path, read_only=True)


@skipUnless(_FIXTURE, "sealed documentary fixture not provisioned")
class AdmissionTargetTests(TestCase):
    def test_read_approvals_only_credits_a_unique_admission_target(self):
        root = Path(_FIXTURE).resolve(strict=True)
        report_bytes = (root / "reports" / _REPORT).read_bytes()
        self.assertEqual(sha256(report_bytes).hexdigest(), _REPORT_SHA)
        report = json.loads(report_bytes)
        final = report["targeted_verification"]["A2_with_support"]
        workspace, session, scope = (report[key] for key in ("workspace_id", "session_id", "scope_id"))
        cut = WorkCut(utc_time(final["effective_at"]), final["knowledge_cutoff_sequence"])
        anchor = _authority(_BOOTSTRAP_ACTOR, _BOOTSTRAP_ACTOR, None, _BOOTSTRAP_OPERATION)
        anchors = (AuthorityAnchor(anchor.source_version_id, anchor.content_hash),)
        cmd = pack_ledger.ReadPackApprovals(final["action_id"], final["action_revision"],
                                           final["payload_hash"], scope, cut.recorded_sequence)
        self.assertTrue((root / ".proofgate.lock").is_file())
        with SessionCatalog(root) as lease:
            self.assertEqual((lease.workspace_id(), lease.active_id()), (workspace, session))
            path = lease.store_path(session, existing=True)
            self.assertEqual(sha256(path.read_bytes()).hexdigest(), _STORE_SHA)
            self.addCleanup(lambda: self.assertEqual(sha256(path.read_bytes()).hexdigest(), _STORE_SHA))
            with closing(_ReadOnlyStore(path, session)) as store:
                catalog = store.versioned_catalog(workspace)
                reader = EvidenceReader(store)
                with store._read_transaction():
                    action = read_action(catalog, final["action_id"], scope)

                    def snapshot():
                        return pack_ledger.read_pack_approvals(catalog, reader, cmd, cut=cut, anchors=anchors)

                    baseline = snapshot()
                    self.assertTrue(baseline.complete)
                    approval, = baseline.witnesses
                    self.assertEqual(approval.approval_ref.id, report["approvals"]["approve-a2"]["approval_id"])
                    execute = catalog._execute
                    variants = (
                        ("missing admission", lambda rows: []),
                        ("multiple admissions", lambda rows: rows * 2),
                        ("duplicated target", lambda rows: rows * 2),
                        ("additional target", lambda rows: [*rows, rows[0] | {"target_action_id": "other"}]),
                        ("wrong action", lambda rows: [rows[0] | {"target_action_id": "other"}]),
                        ("wrong workspace", lambda rows: [rows[0] | {"target_workspace_id": "other"}]),
                        ("wrong label", lambda rows: [rows[0] | {"target_labels": ["Approval"]}]),
                    )
                    for name, alter in variants:
                        with self.subTest(name=name):
                            def observe(query, **params):
                                rows = execute(query, **params)
                                if "event_type:$kind" not in query or "AS event" not in query:
                                    return rows
                                # Cause missing/ambiguous admissions on both projections. Other
                                # variants affect only the destination columns actually fetched.
                                if name in ("missing admission", "multiple admissions") or "AS target_labels" in query:
                                    return alter(rows)
                                return rows

                            with patch.object(catalog, "_execute", side_effect=observe):
                                observed = snapshot()
                                timing = _observe_approval_times(catalog, action, cut, anchors=anchors)
                            self.assertFalse(observed.complete)
                            self.assertEqual(observed.reasons, ("APPROVAL_REVISION_NOT_VISIBLE",))
                            self.assertEqual(observed.witnesses, ())
                            self.assertIsNone(observed.material_binding_json)
                            self.assertEqual((timing.status, timing.reason, timing.approvals),
                                             ("INCOMPLETE", "APPROVAL_REVISION_NOT_VISIBLE", ()))
                    self.assertEqual(snapshot(), baseline)
