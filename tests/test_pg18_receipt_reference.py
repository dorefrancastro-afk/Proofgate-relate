"""Private receipt contract controls. The receipt-shaped values are inert doubles."""

from dataclasses import replace
from hashlib import sha256
from unittest import TestCase

from proofgate.api_protocol import ApiRequest, TrustedContext
from proofgate.api_v2_contract import PreparedV2Request, project_v2_response
from proofgate.api_v2_receipt_reference import (
    ReceiptReadObservation, project_v2_receipt_reference, _receipt_body,
)
from proofgate.commands import CommandRejected
from proofgate_execution.pack_ledger import pack_effect_ids
from proofgate_execution.pack_recovery import PackRecoveryOutcome
from proofgate_graph.validation import utc_time
from proofgate_proposals.pack_actions import PackAction, _action_identity
from proofgate_resolution.work_unit import WorkCut


_TIME = "2026-11-24T10:00:00Z"


class ReceiptReferenceTests(TestCase):
    def setUp(self):
        scope = frozenset({"DOCUMENTS"})
        self.context = TrustedContext("fixture-workspace", "fixture-session", "reviewer", scope, "READ_RECEIPT")
        canonical = '{"action_type":"document","payload":{},"schema_id":"document","schema_version":1}'
        action = PackAction(
            "documentation", 1, "a" * 64, "DOCUMENTS", "document", "document", 1, canonical,
            sha256(canonical.encode()).hexdigest(), self.context.workspace_id, self.context.session_id,
            "", "b" * 32, "", 1, "EXECUTED", None,
        )
        revision, identity = _action_identity(
            action.workspace_id, action.session_id, action.logical_proposal_id, action.action_revision, action,
        )
        self.action = replace(action, action_id=identity, revision_id=revision)
        receipt, effect, event = pack_effect_ids(self.action)
        self.outcome = PackRecoveryOutcome(
            "EXISTING", receipt_id=receipt, decision_id="c" * 64, effect_id=effect, event_id=event,
            effective_at=_TIME, knowledge_cutoff_sequence=12, recorded_sequence=13,
            adapter_id="fixture-adapter", adapter_version=1,
        )
        self.cut = WorkCut(utc_time(_TIME), 13)
        work = ApiRequest(
            self.context.operation, self.context.principal_id, scope, identity, None, self.context.session_id,
            "fixture-read", workspace_id=self.context.workspace_id,
        )
        self.prepared = PreparedV2Request(work, "DOCUMENTS", None)
        self.observation = ReceiptReadObservation(
            self.context, work.request_id, self.action, self.cut, self.outcome,
        )

    def test_inert_wire_projection_preserves_exact_bindings_without_actor_or_key(self):
        projected = _receipt_body(self.observation)
        self.assertEqual(projected.model_dump(mode="json"), {
            "request_id": "fixture-read", "session_id": "fixture-session", "scope_id": "DOCUMENTS",
            "action_id": self.action.action_id, "revision_id": self.action.revision_id,
            "action_revision": 1, "payload_hash": self.action.payload_hash, "decision_id": "c" * 64,
            "receipt_id": self.outcome.receipt_id, "effect_id": self.outcome.effect_id,
            "event_id": self.outcome.event_id, "adapter_id": "fixture-adapter", "adapter_version": 1,
            "effective_at": _TIME, "knowledge_cutoff_sequence": 12, "recorded_sequence": 13,
            "commit_observed_at": None, "effect_outcome": "EXISTING",
        })
        self.assertEqual(projected, type(projected).model_validate_json(projected.model_dump_json()))

    def test_inert_wire_projection_rejects_malformed_stale_and_crossed_observations(self):
        for row in (
            replace(self.observation, action=replace(self.action, action_revision=True)),
            replace(self.observation, action=replace(self.action, payload_hash="d" * 64)),
            replace(self.observation, action=replace(self.action, revision_id="d" * 32)),
            replace(self.observation, action=replace(self.action, state="VALIDATED")),
            replace(self.observation, outcome=replace(self.outcome, decision_id=None)),
            replace(self.observation, outcome=replace(self.outcome, effect_id="d" * 64)),
            replace(self.observation, outcome=replace(self.outcome, receipt_id="d" * 64)),
            replace(self.observation, outcome=replace(self.outcome, event_id="d" * 64)),
            replace(self.observation, outcome=replace(self.outcome, adapter_version=True)),
            replace(self.observation, outcome=replace(self.outcome, adapter_id=None)),
            replace(self.observation, outcome=replace(self.outcome, recorded_sequence=12)),
            replace(self.observation, outcome=replace(self.outcome, knowledge_cutoff_sequence=False)),
            replace(self.observation, outcome=replace(self.outcome, commit_observed_at=_TIME)),
            replace(self.observation, outcome=replace(self.outcome, error="NONPUBLIC")),
            replace(self.observation, cut=replace(self.cut, recorded_sequence=12)),
            replace(self.observation, cut=replace(self.cut, effective_at=utc_time("2026-11-24T09:59:59Z"))),
        ):
            with self.subTest(row=row), self.assertRaises((CommandRejected, ValueError)):
                _receipt_body(row)

    def check_status(self, status, code, authorized, observation, prepared=None):
        result = project_v2_receipt_reference(prepared or self.prepared, authorized, observation)
        self.assertEqual((result.status_code, result.body.error.code), (status, code))
        self.assertNotIn("receipt_id", result.body.model_dump())
        self.assertIsNone(result.body.recovery)

    def test_independently_admitted_read_scope_is_required(self):
        for auth in (None, replace(self.context, operation="EXECUTE"), replace(self.context, principal_id="operator")):
            self.check_status(403, "UNAUTHORIZED", auth, self.observation)
        for auth in (
            replace(self.context, session_id="another-session"),
            replace(self.context, workspace_id="another-workspace"),
            replace(self.context, scopes=frozenset({"OTHER"})),
            replace(self.context, scopes=frozenset({"DOCUMENTS", "OTHER"})),
        ):
            self.check_status(404, "REFERENCE_MISSING", auth, self.observation)
        for observation in (
            replace(self.observation, request_id="another-request"),
            replace(self.observation, context=replace(self.context, principal_id="operator")),
            replace(self.observation, action=replace(self.action, workspace_id="another-workspace")),
            replace(self.observation, action=replace(self.action, action_id="d" * 32)),
        ):
            self.check_status(404, "REFERENCE_MISSING", self.context, observation)

    def test_missing_unknown_and_read_without_admission_never_expose_a_receipt(self):
        for outcome in (None, PackRecoveryOutcome("UNKNOWN", "NONPUBLIC"), self.outcome):
            reply = None if outcome is None else replace(self.observation, outcome=outcome)
            self.check_status(503, "OWNER_UNAVAILABLE", self.context, reply)
        request = replace(self.prepared.request, key="inert")
        self.check_status(422, "INVALID_COMMAND", self.context, self.observation,
                          replace(self.prepared, request=request))
        closed = project_v2_response(self.prepared)
        self.assertEqual((closed.status_code, closed.body.error.code), (503, "V2_OPERATION_UNAVAILABLE"))
