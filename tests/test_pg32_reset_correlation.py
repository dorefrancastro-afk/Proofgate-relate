"""Exercise PG-32 value correlation with fictional document observations."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
import unittest

from proofgate.api_protocol import TrustedContext
from proofgate.commands import CommandEnvelope, CommandRejected, ResetScenario
from proofgate.coordinator import SessionInfo
from proofgate.demo_v2 import _SCOPE, prepare_document_scenario
from proofgate.session_read import _ActiveSessionRead
from proofgate.session_reset_contract import (
    _HistoricalReviewObservation,
    _OwnerAuthorityObservation,
    _ResetIntentObservation,
    _ScopedAuthorityObservation,
    _project_historical_verify,
    _validate_reset_intent,
)
from proofgate_evidence.integrity import decode_json
from proofgate_evidence.v2_dossier import HistoricalDossierPins
from proofgate_evidence.v2_history import HistoricalVerifySelection
from proofgate_evidence.v2_manifest import HistoricalRuntimePins, prepare_historical_manifest
from proofgate_proposals.pack_payload import canonicalize_pack_payload
from proofgate_resolution.model import ResolveAuthority, SourceResolution
from proofgate_resolution.work_unit import WorkCut


_WORKSPACE = "a" * 32
_ACTIVE = "b" * 32
_OLD = "c" * 32
_SCOPES = frozenset({_SCOPE, "OTHER-FIXTURE"})
_NOW = datetime(2026, 11, 23, tzinfo=timezone.utc)


def _grant_observation(context, scope):
    # Test values only. No store or real authority fixture is created.
    source = f"fixture-authority-{scope}"
    command = ResolveAuthority(source, context.principal_id, context.operation, scope)
    selected = f"{source}-v1"
    result = SourceResolution(source, "RESOLVED", selected, (selected,),
                              authority_version_ids=("fixture-root-v1",))
    return _ScopedAuthorityObservation(command, result)


class ResetCorrelationTests(unittest.TestCase):
    def setUp(self):
        self.active = SessionInfo(_ACTIVE, Path("/fixture/current.rl"), "full", 6, _WORKSPACE)
        self.cut = WorkCut(_NOW, 0)
        self.context = TrustedContext(_WORKSPACE, _ACTIVE, "fixture-operator", _SCOPES, "RESET_SCENARIO")
        self.envelope = CommandEnvelope("fixture-reset", _ACTIVE, ResetScenario())
        self.observation = _OwnerAuthorityObservation(
            self.context, self.cut, "operator", tuple(_grant_observation(self.context, scope) for scope in sorted(_SCOPES)),
        )
        self.intent = _ResetIntentObservation(self.envelope.request_id, self.observation)
        self.sources = {(self.context.principal_id, grant.command.scope_id): grant.command.source_id
                        for grant in self.observation.grants}

    def validate(self, intent=None, **overrides):
        options = dict(context=self.context, active=self.active, cut=self.cut,
                       scope_universe=_SCOPES, authority_sources=self.sources, witness=self.intent)
        options.update(overrides)
        return _validate_reset_intent(self.envelope if intent is None else intent, **options)

    def denied(self, **options):
        with self.assertRaises(CommandRejected) as error:
            self.validate(**options)
        self.assertEqual(error.exception.code, "UNAUTHORIZED")

    def test_exact_owner_intent_is_correlated_without_returning_a_capability(self):
        self.assertIsNone(self.validate())

    def test_absent_scope_duplicate_and_unresolved_authority_are_rejected(self):
        first, second = self.observation.grants
        for grants in (
            (first,), (first, first), (first, replace(second, result=replace(second.result, status="UNKNOWN"))),
            (first, replace(second, result=replace(second.result, selected_version_id=None))),
            (first, replace(second, command=replace(second.command, operation="VERIFY"))),
        ):
            with self.subTest(grants=grants):
                self.denied(witness=replace(self.intent, authority=replace(self.observation, grants=grants)))
        self.denied(authority_sources={})
        self.denied(scope_universe=frozenset())
        self.denied(witness=None)
        self.denied(witness=replace(self.intent, authority=replace(self.observation, role="reviewer")))

    def test_intent_cannot_move_across_session_workspace_actor_request_or_cut(self):
        self.denied(intent=replace(self.envelope, session_id=_OLD))
        self.denied(intent=replace(self.envelope, request_id="other-intent"))
        self.denied(active=replace(self.active, workspace_id="d" * 32))
        self.denied(context=replace(self.context, principal_id="other-operator"))
        self.denied(context=replace(self.context, operation="VERIFY"))
        self.denied(cut=replace(self.cut, recorded_sequence=1))
        self.denied(cut=replace(self.cut, effective_at=_NOW + timedelta(seconds=1)))


class HistoricalResetCorrelationTests(unittest.TestCase):
    def setUp(self):
        neutral = prepare_document_scenario()
        self.active = SessionInfo(_ACTIVE, Path("/fixture/current.rl"), "full", 6, _WORKSPACE)
        self.context = TrustedContext(_WORKSPACE, _ACTIVE, "fixture-reviewer", frozenset({_SCOPE}), "EXPORT")
        self.cut = WorkCut(_NOW, 1)
        authority = _grant_observation(self.context, _SCOPE)
        authority = replace(authority, result=replace(authority.result, event_ids=("fixture-publish-review",)))
        self.active_read = _ActiveSessionRead(_WORKSPACE, _ACTIVE, self.active.store_path, (1, 2), (1, 3))
        owner = _OwnerAuthorityObservation(self.context, self.cut, "reviewer", (authority,), self.active_read)
        self.sources = {(self.context.principal_id, _SCOPE): authority.command.source_id}
        proposal = neutral.proposal()
        canonical = canonicalize_pack_payload(neutral.pack, action_type=proposal.action_type,
                                              scope_id=proposal.scope_id, payload=proposal.payload)
        self.selection = HistoricalVerifySelection(
            _SCOPE, "0" * 32, "1" * 32, 1, canonical.payload_hash, "2" * 32,
        )
        self.runtime_pins = HistoricalRuntimePins("proofgate.declarative.v2", 1, 1, "3.12.14", "1.2.0", "3" * 64)
        record = vars(self.selection) | {
            "workspace_id": _WORKSPACE, "session_id": _OLD, "scope_revision": "fixture-scope-1",
            "pack_id": neutral.pack.pack_id, "pack_version": neutral.pack.version, "pack_digest": neutral.pack.digest,
            "evaluator_version": self.runtime_pins.evaluator_version, "evaluation_contract_sha256": "4" * 64,
            "decision_sequence": 1, "effective_at": "2026-11-22T12:00:01Z", "knowledge_cutoff_sequence": 11,
            "evaluation_operation": "VERIFY", "status": "VALIDATED", "coverage_status": "COMPLETE",
        }
        self.header = prepare_historical_manifest(record, self.runtime_pins)
        pins = HistoricalDossierPins(_WORKSPACE, _OLD, _SCOPE, self.header.sha256, self.runtime_pins)
        self.observation = _HistoricalReviewObservation(owner, self.selection, pins)

    def project(self, **overrides):
        options = dict(header=self.header, context=self.context, active=self.active, active_read=self.active_read,
                       cut=self.cut, authority_sources=self.sources, witness=self.observation)
        options.update(overrides)
        return _project_historical_verify(**options)

    def deny(self, **options):
        with self.assertRaises(CommandRejected) as error:
            self.project(**options)
        self.assertEqual(error.exception.code, "UNAUTHORIZED")

    def test_restricted_historical_projection_keeps_its_original_cut(self):
        projection = self.project()
        self.assertEqual(vars(projection), {
            "historical_session_id": _OLD, "scope_id": _SCOPE, "decision_id": self.selection.decision_id,
            "status": "VALIDATED", "effective_at": "2026-11-22T12:00:01Z", "knowledge_cutoff_sequence": 11,
            "header_sha256": self.header.sha256,
        })

    def test_old_access_cannot_be_used_as_current_reviewer_authority(self):
        self.deny(context=replace(self.context, session_id=_OLD))
        self.deny(context=replace(self.context, operation="VERIFY"))
        self.deny(cut=replace(self.cut, recorded_sequence=2))
        self.deny(authority_sources={})
        self.deny(witness=None)
        wrong_role = replace(self.observation.authority, role="operator")
        self.deny(witness=replace(self.observation, authority=wrong_role))

    def test_reviewer_observation_cannot_move_between_physical_instances(self):
        # Logical workspace, session, grant, actor, scope and exact cut stay equal.
        for other in (
            None,
            replace(self.active_read, instance_identity=(1, 4)),
            replace(self.active_read, store_identity=(1, 5)),
            replace(self.active_read, store_path=Path("/other/current.rl")),
        ):
            with self.subTest(read=other):
                foreign = replace(self.observation.authority, active_read=other)
                self.deny(witness=replace(self.observation, authority=foreign))
        self.deny(active=replace(self.active, store_path=Path("/other/current.rl")))
        self.deny(active_read=None)

    def test_review_requires_corroborating_current_authority_references(self):
        observation = self.observation.authority
        (grant,) = observation.grants
        for change in (
            {"event_ids": ()},
            {"event_ids": ("fixture-publish-review", "fixture-publish-review")},
            {"authority_version_ids": ()},
            {"reasons": ("CHANGE_UNVERIFIED",)},
        ):
            with self.subTest(fields=tuple(change)):
                result = replace(grant.result, **change)
                current = replace(observation, grants=(replace(grant, result=result),))
                self.deny(witness=replace(self.observation, authority=current))

        no_events_cut = replace(self.cut, recorded_sequence=0)
        self.deny(cut=no_events_cut, witness=replace(
            self.observation, authority=replace(observation, cut=no_events_cut),
        ))

    def test_wrong_snapshot_scope_subject_and_bytes_share_the_denial(self):
        pins = self.observation.pins
        for wrong in (replace(pins, workspace_id="d" * 32), replace(pins, session_id=_ACTIVE),
                      replace(pins, scope_id="OTHER-FIXTURE"), replace(pins, header_sha256="5" * 64)):
            with self.subTest(pins=wrong):
                self.deny(witness=replace(self.observation, pins=wrong))
        self.deny(witness=replace(self.observation, selection=replace(self.selection, revision_id="6" * 32)))
        self.deny(header=replace(self.header, canonical_bytes=self.header.canonical_bytes + b" "))

    def test_even_rebuilt_metadata_cannot_move_outside_the_admitted_subject(self):
        record = decode_json(self.header.canonical_bytes)["decision"]
        record["decision_id"] = "7" * 32
        other = prepare_historical_manifest(record, self.runtime_pins)
        pins = replace(self.observation.pins, header_sha256=other.sha256)
        self.deny(header=other, witness=replace(self.observation, pins=pins))

    def test_future_or_incomplete_metadata_is_withheld_even_with_matching_pins(self):
        record = decode_json(self.header.canonical_bytes)["decision"]
        for fields in ({"effective_at": "2026-11-24T00:00:00Z"},
                       {"status": "REVIEW_REQUIRED", "coverage_status": "INCOMPLETE"}):
            with self.subTest(fields=fields):
                header = prepare_historical_manifest(record | fields, self.runtime_pins)
                pins = replace(self.observation.pins, header_sha256=header.sha256)
                self.deny(header=header, witness=replace(self.observation, pins=pins))
