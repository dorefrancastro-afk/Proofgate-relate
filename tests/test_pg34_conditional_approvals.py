"""Independent exact integer vectors for a conditional approval minimum."""

from dataclasses import replace
import unittest

from proofgate_evaluation.declarative import ApprovalTarget, SelectedEvidence, compile_plan, evaluate_plan
from proofgate_graph.commands import SourceVersionRecord
from proofgate_graph.history import Ref
from proofgate_graph.validation import utc_time
from proofgate_packs import PackValidationError, load_pack
from proofgate_resolution.model import EvidenceEvent, ReviewedEvent, SourceResolution
from proofgate_resolution.sources import select_source

import test_pg34_approvals as approvals
import test_pg34_declarative as fixture


TARGET = ApprovalTarget(approvals.ACTION, approvals.REVISION, 2, approvals.HASH)
CONDITION = {"field": "amount_cents", "threshold": 40000, "unit": "usd_cents", "additional": 1}
MAX_INT64 = 2**63 - 1


class ConditionalApprovalMinimumTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pack = load_pack(fixture.PACKS / "compras" / "1")

    def compiled(self, *, minimum=1, condition=CONDITION):
        pack = fixture.compare_purchase(
            self.pack, "distinct_approvals", {"approvals": {"source": "native_approvals"}},
            {"minimum": minimum, "roles": ["approver"], "additional_above": condition},
        )
        refs = (*fixture.BUY[:2], ("quote_total", 2))
        return compile_plan(pack, fixture.selection(pack, refs), action_type="purchase_order")

    def evaluate(self, fields, actors, *, plan=None):
        witnesses = tuple(approvals.witness(actor, ("approver",), actor) for actor in actors)
        snapshot = replace(approvals.snapshot(*witnesses), material_binding_json=None)
        action = {"supplier_id": "fixture-supplier", "approvals": ["untrusted-claim"]} | fields
        cents = action.get("amount_cents")
        quote = fixture.quote(amount_cents=cents if type(cents) is int and 0 <= cents <= MAX_INT64 else 40000)
        return evaluate_plan(self.compiled() if plan is None else plan, action, {"quote": quote},
                             session_id=fixture.SESSION, approval_snapshot=snapshot, approval_target=TARGET)

    def test_rule_carries_exact_typed_conditional_field(self):
        rule = self.compiled().rules[-1]
        field = rule.approval_condition
        self.assertEqual((field.name, field.evidence_type), ("amount_cents", None))
        self.assertIn(b'"unit":"usd_cents"', field.schema)
        self.assertIn(b'"type":"integer"', field.schema)
        self.assertEqual(tuple(item.slot for item in rule.inputs), ("approvals",))

    def test_strict_boundary_changes_approval_count_without_failing_small_total(self):
        plan = self.compiled()
        cases = (
            (39999, ("buyer-a",), 1, "PASS"),
            (40000, ("buyer-a",), 1, "PASS"),
            (40001, ("buyer-a",), 2, "FAIL"),
            (40001, ("buyer-a", "buyer-b"), 2, "PASS"),
            (40000, (), 1, "FAIL"),
        )
        for cents, actors, minimum, outcome in cases:
            with self.subTest(cents=cents, actors=actors):
                result = self.evaluate({"amount_cents": cents}, actors, plan=plan)
                check = result.checks[-1].check
                self.assertEqual((result.outcome, check.outcome, dict(check.required_value)["minimum"]),
                                 (outcome, outcome, minimum))
                if outcome == "FAIL":
                    self.assertIn("APPROVAL_COUNT_INSUFFICIENT", check.reason_codes)
                    self.assertEqual(result.obligations[0].missing_count, 1)
                else:
                    self.assertEqual(result.obligations, ())

    def test_missing_untyped_and_out_of_range_observations_are_unknown(self):
        plan = self.compiled()
        cases = ({}, *({"amount_cents": amount} for amount in (True, "40001", 40001.0, -1, MAX_INT64 + 1)))
        for fields in cases:
            with self.subTest(fields=fields):
                result = self.evaluate(fields, ("buyer-a", "buyer-b"), plan=plan)
                self.assertEqual((result.outcome, result.checks[-1].check.reason_codes),
                                 ("UNKNOWN", ("APPROVAL_CONDITION_UNPROVEN",)))
                self.assertEqual(result.obligations, ())

    def test_threshold_from_exact_policy_version_changes_minimum_and_keeps_provenance(self):
        policy_field = {"source": "evidence", "type": "policy", "field": "second_approval_above_cents"}
        plan = self.compiled(condition=CONDITION | {"threshold": policy_field})
        field = plan.rules[-1].approval_threshold
        self.assertEqual((field.evidence_type, field.name), ("policy", "second_approval_above_cents"))
        witness = approvals.witness("buyer-a", ("approver",), "native-buy")
        snapshot = replace(approvals.snapshot(witness), material_binding_json=None)
        action = {"supplier_id": "fixture-supplier", "amount_cents": 45000}
        quote = fixture.quote(amount_cents=45000)
        for name, threshold, expected, minimum in (
            ("v1", 50000, "PASS", 1), ("v2", 40000, "FAIL", 2),
            ("invalid", True, "UNKNOWN", None), ("missing", None, "UNKNOWN", None),
        ):
            with self.subTest(policy=name):
                evidence = {"quote": quote}
                if threshold is not None:
                    body = fixture.raw({"scope_id": fixture.SCOPE, "second_approval_above_cents": threshold})
                    version = SourceVersionRecord(
                        "policy", name, body.decode(), fixture.digest(body), "POLICY", fixture.SCOPE,
                        fixture.START, fixture.END, "fictional_fixture", session_id=fixture.SESSION,
                    )
                    selection = SourceResolution("policy", "RESOLVED", name, (name,),
                                                 event_ids=("policy-publication",), authority_version_ids=("grant",))
                    evidence["policy"] = SelectedEvidence(selection, version)
                result = evaluate_plan(plan, action, evidence, session_id=fixture.SESSION,
                                       approval_snapshot=snapshot, approval_target=TARGET)
                check = result.checks[-1].check
                self.assertEqual(result.outcome, expected)
                if minimum is None:
                    self.assertEqual(check.reason_codes, ("APPROVAL_CONDITION_UNPROVEN",))
                else:
                    self.assertEqual(dict(check.required_value)["minimum"], minimum)
                    self.assertIn(Ref("SourceVersion", name), check.input_refs)
                    self.assertIn(witness.approval_ref, check.input_refs)

    def test_valid_signed64_limits_and_invalid_dynamic_sum(self):
        upper = self.compiled(minimum=MAX_INT64 - 1)
        result = self.evaluate({"amount_cents": MAX_INT64}, ("buyer-a",), plan=upper)
        self.assertEqual(result.outcome, "FAIL")
        self.assertEqual(dict(result.checks[-1].check.required_value)["minimum"], MAX_INT64)
        largest_threshold = self.compiled(condition=CONDITION | {"threshold": MAX_INT64})
        result = self.evaluate({"amount_cents": MAX_INT64}, ("buyer-a",), plan=largest_threshold)
        self.assertEqual(result.outcome, "PASS")
        self.assertEqual(dict(result.checks[-1].check.required_value)["minimum"], 1)
        with self.assertRaises(PackValidationError):
            self.compiled(minimum=MAX_INT64)
        with self.assertRaises(PackValidationError):
            self.compiled(condition=CONDITION | {"threshold": MAX_INT64 + 1})


class ReviewedRevocationAndStateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pack = load_pack(fixture.PACKS / "compras" / "1")

    def test_a_typed_state_rule_rejects_integer_lookalikes(self):
        pack = fixture.compare_purchase(
            self.pack, "state_in", {"observed": {"source": "action", "field": "enabled"}},
            {"allowed": [True]}, {"enabled": {"type": "boolean"}},
        )
        refs = (*fixture.BUY[:2], ("quote_total", 2))
        plan = compile_plan(pack, fixture.selection(pack, refs), action_type="purchase_order")
        for value, expected, reasons in ((True, "PASS", ()), (False, "FAIL", ("STATE_NOT_ALLOWED",)),
                                         (0, "UNKNOWN", ("INPUT_INVALID",))):
            with self.subTest(value=value):
                action = {"supplier_id": "fixture-supplier", "enabled": value}
                result = evaluate_plan(plan, action, {"quote": fixture.quote()}, session_id=fixture.SESSION)
                self.assertEqual((result.outcome, result.checks[-1].check.reason_codes), (expected, reasons))

    def test_only_exact_authorized_visible_revocation_proves_failure(self):
        version = fixture.quote().version
        ref = Ref("SourceVersion", version.source_version_id)
        start, now, end = map(utc_time, (fixture.START, fixture.NOW, fixture.END))
        publish = ReviewedEvent(
            EvidenceEvent("publish", "PUBLISH_SOURCE", ref, "publisher", start, start, 1, {}, fixture.SCOPE),
            "AUTHORIZED", "AUTHORITY_VERIFIED", "grant-v1",
        )
        revoke = ReviewedEvent(
            EvidenceEvent("revoke", "REVOKE_SOURCE", ref, "publisher", now, now, 2, {}, fixture.SCOPE),
            "AUTHORIZED", "AUTHORITY_VERIFIED", "grant-v1",
        )
        resolution = select_source(version.source_id, fixture.SCOPE, "QUOTE", (version,), (publish, revoke), now)
        self.assertEqual(resolution.status, "REVOKED")
        logical_event = replace(revoke.event, event_id="revoke-logical", target=Ref("Source", version.source_id),
                                target_scope=None, recorded_at=end)
        logical = replace(revoke, event=logical_event)
        logical_resolution = select_source(version.source_id, fixture.SCOPE, "QUOTE", (version,), (publish, logical), now)
        self.assertEqual(logical_resolution.status, "REVOKED")
        chosen = fixture.selection(self.pack, fixture.BUY)
        plan = compile_plan(self.pack, chosen, action_type="purchase_order")
        cases = (
            (version, revoke, "FAIL", "QUOTE_REVOKED"),
            (version, logical, "FAIL", "QUOTE_REVOKED"),
            (None, revoke, "UNKNOWN", "REVOCATION_WITNESS_UNVERIFIED"),
            (version, None, "UNKNOWN", "REVOCATION_WITNESS_UNVERIFIED"),
            (version, replace(revoke, verdict="DENIED"), "UNKNOWN", "REVOCATION_WITNESS_UNVERIFIED"),
            (version, replace(revoke, authority_version_id="foreign"), "UNKNOWN", "REVOCATION_WITNESS_UNVERIFIED"),
            (version, replace(revoke, event=replace(revoke.event, actor_id="")),
             "UNKNOWN", "REVOCATION_WITNESS_UNVERIFIED"),
            (version, replace(revoke, event=replace(revoke.event, target_scope="SERVICIOS")),
             "UNKNOWN", "REVOCATION_WITNESS_UNVERIFIED"),
            (version, replace(revoke, event=replace(revoke.event, recorded_sequence=8)),
             "UNKNOWN", "REVOCATION_WITNESS_UNVERIFIED"),
            (version, replace(revoke, event=replace(revoke.event, effective_at=end)),
             "UNKNOWN", "REVOCATION_WITNESS_UNVERIFIED"),
            (replace(version, raw_content="{}"), revoke, "UNKNOWN", "REVOCATION_WITNESS_UNVERIFIED"),
        )
        for witness, reviewed, expected, reason in cases:
            with self.subTest(expected=expected, event=reviewed):
                native = logical_resolution if reviewed is logical else resolution
                selected = SelectedEvidence(native, witness, reviewed)
                result = evaluate_plan(plan, {"supplier_id": "fixture-supplier", "amount_cents": 40000},
                                       {"quote": selected}, session_id=fixture.SESSION)
                check = result.checks[0].check
                self.assertEqual((result.outcome, check.reason_codes), (expected, (reason,)))
                if expected == "FAIL":
                    self.assertEqual(check.input_refs, (ref,))
                else:
                    self.assertEqual(check.input_refs, ())


if __name__ == "__main__":
    unittest.main()
