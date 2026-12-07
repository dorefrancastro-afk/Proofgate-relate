"""Exercise recovery bindings with inert documents, without admitting a command."""

from dataclasses import replace
from datetime import datetime, timezone
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from proofgate.commands import CommandRejected
from proofgate_evaluation.pack_decisions import _digest, _json, pack_check_id
from proofgate_evaluation.persistence import _encode_edges
from proofgate_execution import pack_recovery
from proofgate_execution.pack_commit_contract import _SUBJECT, _key_fields
from proofgate_execution.pack_ledger import pack_effect_ids, pack_key_binding
from proofgate_execution.pack_recovery import (
    _KEY_BY_ACTION, _KEY_BY_HASH, _check_receipt_check, _historical_attempt, _key_row, _recover,
)
from proofgate_graph.history import Ref
from proofgate_packs.manifest import validate_pack
from proofgate_provenance.pack_coverage import PackRouteComparison
from proofgate_provenance.routes import RouteEdge
from proofgate_resolution.work_unit import WorkCut
from test_pg11_document_core import ACTION, SCOPE, canonical, document_pack, seal_manifest


_CANONICAL_ACTION = _json({
    "action_type": ACTION, "schema_id": "fixture.document-action.v1", "schema_version": 1,
    "payload": {"document_id": "fixture", "document_digest": "5" * 64, "review_version_id": "fixture-review"},
})
_ACTION = SimpleNamespace(workspace_id="1" * 32, session_id="2" * 32, scope_id=SCOPE,
                          action_id="3" * 32, revision_id="4" * 32, action_revision=2,
                          action_type=ACTION, canonical_payload=_CANONICAL_ACTION,
                          schema_id="fixture.document-action.v1", schema_version=1,
                          payload_hash=_digest(_CANONICAL_ACTION), pack_id="fixture_document", state="PROPOSED")
_BINDING = pack_key_binding(_ACTION, "fixture-reviewer", ("record_purchase_simulated", 1), "fixture-key-original")
_RETRY = pack_key_binding(_ACTION, "fixture-reviewer", _BINDING.adapter, "fixture-key-retry")
_AT = "2026-11-22T12:00:00Z"


def _stored(binding):
    return {"labels": ["ExecutionKey"], "record": _key_fields(binding)}


class KeyObservations:
    """Declarative rows for the two reads, with no runnable ledger operations."""

    def __init__(self, *, by_hash=(), by_action=()):
        self.rows = {_KEY_BY_HASH: list(by_hash), _KEY_BY_ACTION: list(by_action)}
        self.calls = []

    def _execute(self, query, **params):
        self.calls.append((query, params))
        return self.rows[query]


class RecoveryKeyTests(unittest.TestCase):
    def test_same_key_and_free_compatible_second_key_find_the_original_binding(self):
        original = _stored(_BINDING)
        same = KeyObservations(by_hash=(original,), by_action=(original,))
        retry = KeyObservations(by_action=(original,))
        self.assertEqual(_key_row(same, _BINDING), original["record"])
        self.assertEqual(_key_row(retry, _RETRY), original["record"])
        self.assertNotEqual(_RETRY.key_hash, _BINDING.key_hash)
        self.assertEqual(_BINDING.fingerprint, _RETRY.fingerprint)
        self.assertEqual(pack_effect_ids(_RETRY), pack_effect_ids(_BINDING))
        self.assertEqual(retry.calls, [(_KEY_BY_HASH, {"key": _RETRY.key_hash}),
                                       (_KEY_BY_ACTION, {"action": _BINDING.action_id})])
        self.assertIsNone(_key_row(KeyObservations(), _RETRY))

    def test_requested_collision_is_checked_before_the_historical_action_binding(self):
        historical = _stored(_BINDING)
        for binding in (
            replace(_RETRY, action_id="7" * 32),
            replace(_RETRY, principal_id="different-fixture-reviewer"),
            replace(_RETRY, payload_hash="8" * 64),
        ):
            with self.subTest(binding=binding):
                evidence = KeyObservations(by_hash=(_stored(binding),), by_action=(historical,))
                with self.assertRaisesRegex(CommandRejected, "DUPLICATE_KEY_CONFLICT"):
                    _key_row(evidence, _RETRY)
                self.assertEqual(evidence.calls, [(_KEY_BY_HASH, {"key": _RETRY.key_hash})])

    def test_incompatible_or_ambiguous_historical_keys_never_choose_a_binding(self):
        for binding in (
            replace(_BINDING, workspace_id="a" * 32), replace(_BINDING, session_id="b" * 32),
            replace(_BINDING, scope_id="OTHER"), replace(_BINDING, revision_id="c" * 32),
            replace(_BINDING, action_revision=3), replace(_BINDING, adapter=("other-adapter", 1)),
        ):
            with self.subTest(binding=binding), self.assertRaisesRegex(CommandRejected, "EXECUTION_LEDGER_INTEGRITY"):
                _key_row(KeyObservations(by_action=(_stored(binding),)), _RETRY)

        original = _stored(_BINDING)
        for evidence in (
            KeyObservations(by_action=(original, original)),
            KeyObservations(by_hash=(original,), by_action=()),
            KeyObservations(by_hash=(original,), by_action=(_stored(_RETRY),)),
            KeyObservations(by_action=(_stored(replace(_BINDING, key_hash=_RETRY.key_hash)),)),
        ):
            with self.subTest(evidence=evidence), self.assertRaisesRegex(CommandRejected, "EXECUTION_LEDGER_INTEGRITY"):
                _key_row(evidence, _BINDING if evidence.rows[_KEY_BY_HASH] else _RETRY)

    def test_empty_snapshot_of_an_open_action_remains_unknown(self):
        class EmptySnapshot:
            def _execute(self, query, **parameters):
                if not query.startswith("MATCH "):
                    raise AssertionError("Expected a read in the simulated owner snapshot")
                return []

        result = _recover(EmptySnapshot(), _RETRY, _ACTION, WorkCut(datetime.fromisoformat(_AT), 15))
        self.assertEqual((result.effect_outcome, result.error), ("UNKNOWN", "RECOVERY_FENCE_UNVERIFIED"))
        self.assertIsNone(result.receipt_id)


class ReceiptEvidenceTests(unittest.TestCase):
    def setUp(self):
        base = document_pack()
        files = dict(base.files)
        path = "rules/approval.json"
        files[path] = canonical(base.documents[path] | {"requires": [{"id": "exact_document_review", "version": 1}]})
        manifest = base.manifest
        manifest["files"][path] = _digest(files[path].decode())
        self.pack = validate_pack(seal_manifest(manifest), files)
        self.rules = (
            ("exact_document_review", 1, self.pack.manifest["files"]["rules/exact.json"]),
            ("reviewer_intent", 1, self.pack.manifest["files"][path]),
        )

    def decision(self):
        return {field: getattr(_BINDING, field) for field in _SUBJECT} | {
            "decision_id": "d" * 64, "evaluation_operation": "EXECUTE", "status": "VALIDATED",
            "coverage_status": "COMPLETE", "evaluation_principal_id": _BINDING.principal_id,
            "evaluator_version": "proofgate.declarative.v2", "evaluated_at": _AT, "effective_at": _AT,
            "knowledge_cutoff_sequence": 14, "decision_sequence": 1, "pack_id": _ACTION.pack_id,
            "pack_version": self.pack.version, "pack_digest": self.pack.digest, "scope_revision": "fixture-scope",
        }

    @staticmethod
    def rule_coordinates(rule):
        return dict(zip(("rule_id", "rule_revision", "rule_sha256"), rule, strict=True))

    def check(self, decision, rule):
        fields = (*_SUBJECT, "decision_id", "effective_at", "evaluated_at", "knowledge_cutoff_sequence",
                  "evaluator_version")
        body = _json({"outcome": "PASS"})
        identity = pack_check_id(decision["workspace_id"], decision["session_id"], decision["decision_id"], *rule)
        return {field: decision[field] for field in fields} | self.rule_coordinates(rule) | {
            "check_id": identity, "outcome": "PASS", "check_result_json": body, "check_result_sha256": _digest(body),
        }

    def test_check_must_match_exact_receipt_decision_and_both_cut_coordinates(self):
        decision = self.decision()
        rule = self.rules[0]
        check = self.check(decision, rule)
        coordinates = self.rule_coordinates(rule)
        _check_receipt_check(decision, check, check["check_id"], _digest(_json(check)), coordinates)
        for difference in (
            {"decision_id": "f" * 64}, {"action_id": "7" * 32}, {"revision_id": "7" * 32},
            {"payload_hash": "a" * 64}, {"action_revision": 2.0}, {"knowledge_cutoff_sequence": 13},
            {"effective_at": "2026-11-22T12:00:01Z"}, {"evaluated_at": "2026-11-22T12:00:01Z"},
            {"evaluator_version": "different-evaluator"}, {"check_id": "0" * 64},
            {"rule_id": "other-rule"}, {"rule_revision": True}, {"rule_sha256": "7" * 64},
            {"check_result_sha256": "8" * 64},
            {"check_result_json": '{"outcome":"UNRELATED"}',
             "check_result_sha256": _digest('{"outcome":"UNRELATED"}')},
        ):
            invalid = check | difference
            with self.subTest(difference=difference), self.assertRaisesRegex(CommandRejected, "EXECUTION_LEDGER_INTEGRITY"):
                _check_receipt_check(decision, invalid, check["check_id"], _digest(_json(invalid)), coordinates)
        with self.assertRaisesRegex(CommandRejected, "EXECUTION_LEDGER_INTEGRITY"):
            _check_receipt_check(decision, check, check["check_id"], "9" * 64, coordinates)

    def historical_proof(self, rules):
        grant = Ref("SourceVersion", "fixture-execution-authority")
        record = self.decision() | {"evaluation_authority_refs_json": _json([grant.id])}
        root = Ref("Action", record["action_id"])
        decision = Ref("Decision", record["decision_id"])
        checks = [self.check(record, rule) for rule in rules]
        revision = Ref("ActionRevision", record["revision_id"])
        edge_to_decision = RouteEdge(root, "VERIFIED_BY", decision)
        paths = [(RouteEdge(root, "EXECUTES", revision),),
                 (edge_to_decision, RouteEdge(decision, "DEPENDS_ON", grant))]
        for rule, check in zip(rules, checks, strict=True):
            check_ref = Ref("CheckResult", check["check_id"])
            version = Ref("RuleVersion", f"{self.pack.pack_id}:{rule[0]}@{rule[1]}")
            prefix = (edge_to_decision, RouteEdge(decision, "DEPENDS_ON", check_ref))
            for target in (revision, version):
                paths.append((*prefix, RouteEdge(check_ref, "DEPENDS_ON", target)))
            if rule[0] == "reviewer_intent":
                required = Ref("CheckResult", checks[0]["check_id"])
                exact_rule = Ref("RuleVersion", f"{self.pack.pack_id}:exact_document_review@1")
                paths.append((*prefix, RouteEdge(check_ref, "DEPENDS_ON", required),
                              RouteEdge(required, "DEPENDS_ON", exact_rule)))
        return record, grant, checks, tuple(paths)

    def read_proof(self, record, grant, checks, paths, *, archived_paths=None):
        # The rows are inert. A self-consistent proof still needs to agree with the validated pack.
        edges = tuple(sorted({edge for path in paths for edge in path}))
        observed = PackRouteComparison(expected_edges=edges, observed_edges=edges, validated_paths=paths)
        proof = {
            "version": 1, "record": record, "limitations": [], "obligations": [],
            "expected": _encode_edges(edges), "observed": _encode_edges(edges),
            "checks": sorted([check["check_id"], _digest(_json(check))] for check in checks),
            "paths": [_encode_edges(path) for path in (paths if archived_paths is None else archived_paths)],
        }
        raw = _json(proof)
        row = record | {"evaluation_contract_json": raw, "evaluation_contract_sha256": _digest(raw)}
        rows = {check["check_id"]: check for check in checks}
        with (patch.object(pack_recovery, "_authority", return_value=(grant,)),
              patch.object(pack_recovery, "read_pack_route_ref", side_effect=lambda _, ref, **kw: rows.get(ref.id)),
              patch.object(pack_recovery, "compare_pack_routes", return_value=observed)):
            pack_recovery._check_historical_proof(
                object(), _ACTION, Ref("Decision", record["decision_id"]), row, self.pack,
            )

    def test_archived_paths_must_correspond_to_the_same_native_execution_proof(self):
        record, grant, checks, paths = self.historical_proof(self.rules)
        self.read_proof(record, grant, checks, paths)
        for archived in ((), paths[:-1], paths + paths[:1]):
            with self.subTest(path_count=len(archived)), self.assertRaisesRegex(
                CommandRejected, "EXECUTION_LEDGER_INTEGRITY",
            ):
                self.read_proof(record, grant, checks, paths, archived_paths=archived)

    def test_proof_and_rows_cannot_omit_or_substitute_a_rule_from_the_saved_pack(self):
        exact, review = self.rules
        for rules in ((exact,), (exact, (review[0], review[1], "a" * 64)),
                      (exact, ("other_rule", review[1], review[2]))):
            with self.subTest(rules=rules), self.assertRaisesRegex(CommandRejected, "EXECUTION_LEDGER_INTEGRITY"):
                self.read_proof(*self.historical_proof(rules))

    def test_receipt_proof_must_have_exact_rule_revision_and_prerequisite_edges(self):
        record, grant, checks, paths = self.historical_proof(self.rules)
        for absent in ("RuleVersion", "ActionRevision", "CheckResult"):
            smaller = tuple(path for path in paths if not any(
                edge.source == Ref("CheckResult", checks[1]["check_id"]) and edge.target.label == absent for edge in path
            ))
            with self.subTest(absent=absent), self.assertRaisesRegex(
                CommandRejected, "EXECUTION_LEDGER_INTEGRITY",
            ):
                self.read_proof(record, grant, checks, smaller)

    def test_future_receipt_or_wrong_decision_clock_abstains_before_any_ledger_read(self):
        cut = WorkCut(datetime(2026, 11, 22, 11, 59, 59, tzinfo=timezone.utc), 15)
        refs = tuple(Ref(label, identity) for label, identity in zip(
            ("ExecutionReceipt", "SimulatedExecution", "ChangeEvent"), pack_effect_ids(_BINDING), strict=True,
        ))
        for decision, observed in (
            (self.decision(), cut),
            (self.decision() | {"evaluated_at": "2026-11-22T11:59:59Z"},
             replace(cut, effective_at=datetime.fromisoformat(_AT))),
            (self.decision(), WorkCut(datetime.fromisoformat(_AT), 14)),
        ):
            with self.subTest(decision=decision), self.assertRaisesRegex(CommandRejected, "EXECUTION_LEDGER_INTEGRITY"):
                _historical_attempt(None, _RETRY, _ACTION, decision, refs, observed)
