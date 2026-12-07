"""Exercise the offline VERIFY response using a documentary owner result."""

from dataclasses import replace
import unittest

from proofgate.api_protocol import ApiRequest
from proofgate.api_v2_contract import PreparedV2Request, V2ActionTarget, project_v2_response
from proofgate.api_v2_responses import V2OwnerReply
from proofgate.commands import CommandResult, ResultStatus
from proofgate_evaluation.pack_decisions import _digest, _json, _result
from proofgate_graph.history import Ref
from proofgate_packs.catalog import VerifyPackAction
from proofgate_proposals.operations import _identity
from proofgate_provenance.pack_coverage import PackRouteComparison
from proofgate_provenance.routes import RouteEdge


class VerifyProjectionTests(unittest.TestCase):
    def setUp(self):
        action = Ref("Action", "a" * 32)
        revision = Ref("ActionRevision", "b" * 32)
        workspace, session, scope = "c" * 32, "document-session", "DOCUMENTS"
        request_id, payload_hash = "verify-document", _digest("document")
        request = ApiRequest(
            "VERIFY", "operator", frozenset({scope}), action.id,
            V2ActionTarget(request_id=request_id, scope_id=scope, expected_revision=1,
                           expected_payload_hash=payload_hash),
            session, request_id, workspace_id=workspace,
        )
        command = VerifyPackAction(action.id, 1, payload_hash, scope)
        self.prepared = PreparedV2Request(request, scope, command)
        self.decision = Ref("Decision", _identity("pack-decision", session, workspace, request_id))
        self.row = {
            "decision_id": self.decision.id, "action_id": action.id, "revision_id": revision.id,
            "action_revision": 1, "payload_hash": payload_hash, "effective_at": "2026-11-22T12:00:00Z",
            "knowledge_cutoff_sequence": 3, "status": "VALIDATED", "evaluation_operation": "VERIFY",
        }
        self.checks = tuple(Ref("CheckResult", _digest(name)) for name in ("review", "policy"))
        self.executes = RouteEdge(action, "EXECUTES", revision)
        self.verifies = RouteEdge(action, "VERIFIED_BY", self.decision)
        self.coverage = self.routes(self.checks)
        body = _json({"outcome": "PASS", "reason_codes": ["FIXTURE_REVIEW"],
                      "observed_value": None, "required_value": None, "input_refs": []})
        self.check_rows = tuple({
            "check_id": check.id, "decision_id": self.decision.id,
            "check_result_json": body, "check_result_sha256": _digest(body),
        } for check in self.checks)

    def routes(self, checks, *, direct=True):
        first, second = checks
        begin = RouteEdge(self.decision, "DEPENDS_ON", first)
        follows = RouteEdge(first, "DEPENDS_ON", second)
        edges = (self.executes, self.verifies, begin, follows)
        paths = ((self.executes,), (self.verifies, begin, follows))
        if direct:
            also = RouteEdge(self.decision, "DEPENDS_ON", second)
            edges += (also,)
            paths += ((self.verifies, also),)
        return PackRouteComparison(expected_edges=edges, observed_edges=edges, validated_paths=paths)

    def owner_result(self, coverage=None, rows=None, *, replayed=False):
        return _result(self.row, self.coverage if coverage is None else coverage,
                       self.check_rows if rows is None else rows, (), replayed=replayed)

    def project(self, result):
        request = self.prepared.request
        reply = V2OwnerReply(self.prepared.owner_context(), self.prepared.catalog_command,
                             CommandResult(request.request_id, ResultStatus.SUCCEEDED, value=result))
        return project_v2_response(self.prepared, reply)

    def assert_unknown(self, result):
        response = self.project(result)
        self.assertEqual(response.status_code, 503)
        body = response.body.model_dump(mode="json")
        self.assertEqual(body["error"]["code"], "OUTCOME_UNKNOWN")
        self.assertEqual((body["disposition"], body["recovery"]), ("UNKNOWN", "INSPECT_BEFORE_RETRY"))
        self.assertTrue({"checks", "coverage", "decision_id"}.isdisjoint(body))

    def test_complete_returns_every_bound_check_even_if_the_bodies_match(self):
        for reopened in (False, True):
            with self.subTest(replayed=reopened):
                owner_value = self.owner_result(replayed=reopened)
                self.assertNotIn("check_bindings", owner_value.as_report())
                response = self.project(owner_value)
                self.assertEqual(response.status_code, 200)
                data = response.body.model_dump(mode="json")
                self.assertEqual((data["status"], data["coverage"]["status"]), ("VALIDATED", "COMPLETE"))
                self.assertEqual(data["checks"], [{"outcome": "PASS", "reason_codes": ["FIXTURE_REVIEW"]}] * 2)
                self.assertTrue({"check_id", "decision_id", "check_result_sha256"}.isdisjoint(data["checks"][0]))

    def test_complete_rejects_missing_repeated_and_foreign_check_rows(self):
        first, second = self.check_rows
        foreign = _digest("check for another verify")
        for case, rows in (
            ("missing", (first,)),
            ("duplicate", (first, first)),
            ("extra", (first, second, first)),
            ("foreign_reference", (first, second | {"check_id": foreign})),
            ("foreign_decision", (first, second | {"decision_id": "f" * 32})),
        ):
            with self.subTest(case=case):
                self.assert_unknown(self.owner_result(rows=rows))

    def test_complete_rejects_checks_outside_the_exact_direct_links(self):
        foreign = Ref("CheckResult", _digest("foreign check"))
        for coverage in (self.routes(self.checks, direct=False), self.routes((self.checks[0], foreign))):
            with self.subTest(coverage=coverage):
                self.assert_unknown(self.owner_result(coverage=coverage))

    def test_complete_rejects_a_body_changed_after_leaving_the_owner(self):
        result = self.owner_result()
        first, second = result.checks
        self.assert_unknown(replace(result, checks=(first, second | {"reason_codes": ["OTHER_REVIEW"]})))
        self.assert_unknown(replace(result, check_bindings=()))

    def test_incomplete_retains_the_existing_uncertain_business_response(self):
        coverage = replace(self.coverage, limitations=("EVIDENCE_MISSING",))
        response = self.project(self.owner_result(coverage=coverage, rows=self.check_rows[:1]))
        self.assertEqual(response.status_code, 200)
        data = response.body.model_dump(mode="json")
        self.assertEqual((data["status"], data["coverage"]["status"]), ("REVIEW_REQUIRED", "INCOMPLETE"))
        self.assertEqual(data["coverage"]["limitations"], ["EVIDENCE_MISSING"])

    def test_incomplete_counts_only_corroborated_paths(self):
        coverage = replace(self.coverage, limitations=("EVIDENCE_MISSING",),
                           observed_edges=(self.executes,), validated_paths=((self.executes,),))
        result = self.owner_result(coverage=coverage)
        self.assertEqual(self.project(result).body.coverage.validated_path_count, 1)

        missing_path = self.coverage.validated_paths[1]
        unrelated = RouteEdge(Ref("Action", "f" * 32), "EXECUTES", self.executes.target)
        for changed in (
            replace(coverage, validated_paths=((self.executes,), (self.executes,))),
            replace(coverage, validated_paths=(missing_path,)),
            replace(coverage, observed_edges=(unrelated,), validated_paths=((unrelated,),)),
            replace(coverage, mismatched_refs=(self.executes.target,)),
        ):
            with self.subTest(paths=changed.validated_paths, invalid=changed.mismatched_refs):
                self.assert_unknown(replace(result, coverage=changed))

    def test_incomplete_does_not_project_checks_for_another_decision(self):
        coverage = replace(self.coverage, limitations=("EVIDENCE_MISSING",))
        first, second = self.check_rows
        result = self.owner_result(coverage=coverage, rows=(first, second | {"decision_id": "f" * 32}))
        self.assert_unknown(result)

    def test_incomplete_preserves_codes_of_obligations_for_the_exact_revision(self):
        result = self.owner_result(coverage=replace(self.coverage, limitations=("EVIDENCE_MISSING",)))
        subject = {field: self.row[field] for field in ("action_id", "revision_id", "action_revision", "payload_hash")}
        obligations = (
            subject | {"code": "APPROVAL_REQUIRED", "rule_id": "review", "rule_version": 1},
            subject | {"code": "EVIDENCE_REQUIRED", "rule_id": "policy", "rule_version": 1},
            subject | {"code": "EVIDENCE_REQUIRED", "rule_id": "publication", "rule_version": 1},
        )
        response = self.project(replace(result, obligations=obligations))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.body.obligation_codes, ["APPROVAL_REQUIRED", "EVIDENCE_REQUIRED", "EVIDENCE_REQUIRED"])
        self.assertEqual(response.body.status, "REVIEW_REQUIRED")

    def test_uncorrelated_obligations_do_not_appear_in_a_verify_response(self):
        result = self.owner_result(coverage=replace(self.coverage, limitations=("EVIDENCE_MISSING",)))
        obligation = {
            field: self.row[field] for field in ("action_id", "revision_id", "action_revision", "payload_hash")
        } | {"code": "EVIDENCE_REQUIRED"}
        for field, value in (
            ("action_id", "f" * 32), ("revision_id", "f" * 32),
            ("action_revision", 2), ("action_revision", True), ("payload_hash", "0" * 64),
        ):
            with self.subTest(field=field, value=value):
                self.assert_unknown(replace(result, obligations=(obligation | {field: value},)))
        self.assert_unknown(replace(result, obligations=({"code": "EVIDENCE_REQUIRED"},)))

    def test_incomplete_rejects_unbound_duplicated_or_changed_bodies(self):
        coverage = replace(self.coverage, limitations=("EVIDENCE_MISSING",))
        result = self.owner_result(coverage=coverage, replayed=True)
        first, second = result.checks
        first_binding, second_binding = result.check_bindings
        for invalid in (
            replace(result, check_bindings=()),
            replace(result, check_bindings=(first_binding, first_binding)),
            replace(result, check_bindings=(first_binding, replace(second_binding, body_sha256="0" * 64))),
            replace(result, checks=(first, second | {"reason_codes": ["OTHER_REVIEW"]})),
        ):
            with self.subTest(invalid=invalid.check_bindings):
                self.assert_unknown(invalid)
