"""Reconcile the typed approval intent against the closed documentary fixture."""

from datetime import datetime
from hashlib import sha256
import json
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from proofgate.catalog import SessionCatalog
from proofgate.catalog_cli import _BOOTSTRAP_ACTOR, _BOOTSTRAP_OPERATION, _authority
from proofgate.commands import CommandRejected
from proofgate.coordinator import SessionInfo
from proofgate.session_read import _read_current_session
from proofgate_approvals import pack_ledger
from proofgate_approvals.pack_approval_timing import _observe_approval_times
from proofgate_evidence.historical import _HistoricalStore
from proofgate_graph.versioned import VersionedCatalog
from proofgate_proposals.pack_actions import read_action
from proofgate_resolution import AuthorityAnchor
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import WorkCut


_FIXTURE = os.environ.get("PROOFGATE_PG09_SEALED_INTENT")
_REPORT = "b2ebb885b9f2427cb6ae4944e7d7f56d.json"
_REPORT_SHA = "63a375f4e094196e601a003f62984444d132762c5914ed53dfcbc5c366b1bfe0"
_STORE_SHA = "eb09a7ddb3693ca506daab55e79f94c0111cd9bd1814da20ed4f45250ad814e1"


class _ApprovalReadStore(_HistoricalStore):
    @property
    def _in_transaction(self):
        return self.connection._transaction_open()


class RevocationFingerprintTests(unittest.TestCase):
    def test_revocation_must_correspond_to_the_exact_approval(self):
        fields = {"workspace_id": "fixture-workspace", "session_id": "fixture-session",
                  "scope_id": "DOCUMENTS", "action_id": "fixture-action", "revision_id": "fixture-revision"}
        subject = SimpleNamespace(fields=lambda: fields)
        approval = fields | {"approval_id": "fixture-approval", "actor_id": "fixture-reviewer"}

        def digest(data):
            return sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

        details = {"approval_sha256": digest(approval),
                   "request_fingerprint": digest([pack_ledger.REVOKE, fields, approval["approval_id"]])}
        stamp = "2026-11-22T12:00:01Z"
        event = fields | {
            "approval_id": approval["approval_id"], "actor_id": approval["actor_id"],
            "event_type": pack_ledger.REVOKE, "journal_schema": pack_ledger.PACK_APPROVAL_JOURNAL_SCHEMA,
            "recorded_at": stamp, "effective_at": stamp, "details": json.dumps(details),
        }
        observed = {"event": event, "target": approval, "target_labels": ["Approval"]}
        self.assertEqual(pack_ledger._prove_event(subject, observed, approval), (event, details))

        wrong = details | {"request_fingerprint": digest([pack_ledger.REVOKE, fields, "other-approval"])}
        with self.assertRaisesRegex(CommandRejected, "INTEGRITY_ERROR"):
            pack_ledger._prove_event(subject, observed | {"event": event | {"details": json.dumps(wrong)}}, approval)


@unittest.skipUnless(_FIXTURE, "sealed approval fixture not provisioned")
class IntentFingerprintTests(unittest.TestCase):
    def test_exact_native_approval_fingerprint_before_crediting_a_witness(self):
        root = Path(_FIXTURE)
        report_path = root / "reports" / _REPORT
        raw = report_path.read_bytes()
        self.assertEqual(sha256(raw).hexdigest(), _REPORT_SHA)
        report = json.loads(raw)
        self.assertEqual(report["evidence_origin"], "fictional_fixture")
        path = root / report["store_ref"]["path"]
        self.assertEqual(sha256(path.read_bytes()).hexdigest(), _STORE_SHA)
        self.addCleanup(lambda: self.assertEqual(sha256(path.read_bytes()).hexdigest(), _STORE_SHA))
        self.addCleanup(lambda: self.assertEqual(sha256(report_path.read_bytes()).hexdigest(), _REPORT_SHA))
        session = SessionInfo(report["session_id"], path, "full", 1, report["workspace_id"])
        final = report["targeted_verification"]["A2_with_support"]
        cut = WorkCut(datetime.fromisoformat(final["effective_at"]), final["knowledge_cutoff_sequence"])
        bootstrap = _authority(_BOOTSTRAP_ACTOR, _BOOTSTRAP_ACTOR, None, _BOOTSTRAP_OPERATION)
        anchors = (AuthorityAnchor(bootstrap.source_version_id, bootstrap.content_hash),)
        command = pack_ledger.ReadPackApprovals(final["action_id"], final["action_revision"],
                                                final["payload_hash"], report["scope_id"], cut.recorded_sequence)

        with SessionCatalog(root)._read_existing_lease() as lease:
            with _read_current_session(lease, session) as (native, _):
                store = _ApprovalReadStore(session.session_id, native)
                catalog = VersionedCatalog(store, session.workspace_id)
                reader = EvidenceReader(store)
                action = read_action(catalog, command.action_id, command.scope_id)

                def snapshot():
                    return pack_ledger.read_pack_approvals(catalog, reader, command, cut=cut, anchors=anchors)

                baseline = snapshot()
                self.assertTrue(baseline.complete)
                self.assertEqual(tuple(row.approval_ref.id for row in baseline.witnesses),
                                 (report["approvals"]["approve-a2"]["approval_id"],))
                self.assertEqual(len(_observe_approval_times(catalog, action, cut, anchors=anchors).approvals), 1)
                execute = catalog._execute
                for fingerprint in (None, "invalid", "0" * 64):
                    with self.subTest(fingerprint=fingerprint):
                        def alter(row):
                            details = json.loads(row["details"])
                            if fingerprint is None:
                                details.pop("request_fingerprint")
                            else:
                                details["request_fingerprint"] = fingerprint
                            return row | {"details": json.dumps(details, sort_keys=True, separators=(",", ":"))}

                        def observe(query, **parameters):
                            rows = execute(query, **parameters)
                            if "WHERE e.event_type IN $types" in query:
                                field = "event"
                            elif "RETURN labels(e) AS labels, properties(e) AS record" in query:
                                field = "record"
                            else:
                                return rows
                            return [row | {field: alter(row[field])} if row[field]["event_type"] == pack_ledger.APPROVE
                                    else row for row in rows]

                        with patch.object(catalog, "_execute", side_effect=observe):
                            result = snapshot()
                            timing = _observe_approval_times(catalog, action, cut, anchors=anchors)
                        self.assertEqual((result.complete, result.reasons, result.witnesses),
                                         (False, ("APPROVAL_LEDGER_INCOMPLETE",), ()))
                        self.assertEqual((timing.status, timing.reason, timing.approvals),
                                         ("INCOMPLETE", "APPROVAL_LEDGER_INCOMPLETE", ()))
                self.assertEqual(snapshot(), baseline)
