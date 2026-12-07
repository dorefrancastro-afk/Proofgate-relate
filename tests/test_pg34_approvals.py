"""Independent PG34 vectors for native review obligations and role matching."""

from dataclasses import replace
import unittest

from proofgate_evaluation.declarative import ApprovalTarget, compile_plan, evaluate_plan
from proofgate_graph.history import Ref
from proofgate_packs import load_pack

import test_pg34_declarative as fixture


ACTION = "fixture-deploy-action"
REVISION = "fixture-deploy-action-v2"
HASH = "9" * 64
ROLES = ("engineering", "security")


def witness(actor, roles, identity):
    from proofgate_approvals.pack_ledger import ApprovalWitness

    return ApprovalWitness(actor_id=actor, roles=roles, approval_ref=Ref("Approval", identity),
                           authority_refs=(Ref("SourceVersion", "grant-" + identity),),
                           event_refs=(Ref("ChangeEvent", "event-" + identity),))


def snapshot(*witnesses, complete=True, reasons=()):
    from proofgate_approvals.pack_ledger import ApprovalSnapshot

    return ApprovalSnapshot(
        workspace_id=fixture.WORKSPACE, session_id=fixture.SESSION, scope_id=fixture.SCOPE,
        action_id=ACTION, revision_id=REVISION, action_revision=2, payload_hash=HASH,
        effective_at=fixture.NOW, knowledge_cutoff_sequence=7, complete=complete,
        witnesses=witnesses, reasons=reasons,
        material_binding_json=fixture.raw(fixture.deployment(fixture.FIRST_REV)).decode(),
    )


class NativeApprovalMatcherTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.devops = load_pack(fixture.PACKS / "devops" / "1")

    def compile(self, *, minimum=2, roles=ROLES):
        pack = fixture.changed_pack(
            self.devops, "rules/coverage-min.json", version=2,
            operator={"id": "distinct_approvals", "version": 1},
            inputs={"approvals": {"source": "native_approvals"}},
            params={"minimum": minimum, "roles": list(roles)},
        )
        chosen = fixture.selection(pack, (*fixture.DEPLOY[:2], ("coverage_min", 2)))
        return compile_plan(pack, chosen, action_type="deploy_application", environment="production")

    def evaluate(self, native, *, minimum=2, roles=ROLES, target=None, on_predicate_call=None):
        if target is None:
            target = ApprovalTarget(ACTION, REVISION, 2, HASH)
        report = fixture.report(91, fixture.FIRST_REV)
        action = fixture.deployment(fixture.FIRST_REV) | {"approvals": ["fake-engineer", "fake-security"]}
        return evaluate_plan(self.compile(minimum=minimum, roles=roles), action, {"test_report": report},
                             session_id=fixture.SESSION, required_binding=fixture.FIRST_REV,
                             approval_snapshot=native, approval_target=target, on_predicate_call=on_predicate_call)

    def test_predicate_counter_requires_valid_approval_inputs_but_counts_a_shortfall(self):
        for native, expected, count in ((snapshot(), "FAIL", 3), (None, "UNKNOWN", 2)):
            with self.subTest(expected=expected):
                called = []
                measured = self.evaluate(native, on_predicate_call=lambda: called.append(True))
                self.assertEqual(measured.checks[-1].check.outcome, expected)
                self.assertEqual(len(called), count)
                self.assertEqual(measured, self.evaluate(native))

    def test_maximum_matching_reassigns_flexible_actor_and_is_stable(self):
        first = witness("a-multi", ROLES, "multi")
        third = witness("z-engineer", ("engineering",), "engineering")
        expected = (("engineering", "z-engineer"), ("security", "a-multi"))
        for batch in ((first, third), (third, first)):
            with self.subTest(batch=batch):
                result = self.evaluate(snapshot(*batch))
                check = result.checks[2].check
                self.assertEqual((result.outcome, check.outcome), ("PASS", "PASS"))
                self.assertEqual(dict(check.observed_value)["role_assignments"], expected)
                self.assertEqual(dict(check.observed_value)["distinct_eligible_actors"], 2)
                refs = (*first.authority_refs, *first.event_refs, first.approval_ref,
                        *third.authority_refs, *third.event_refs, third.approval_ref)
                self.assertEqual(check.input_refs, tuple(sorted(refs)))

    def test_role_coverage_and_eligible_minimum_are_independent(self):
        eng = witness("one", ("engineering",), "one")
        dual = witness("one", ("security",), "second-for-one")
        sec = witness("two", ("security",), "two")
        spare = witness("three", ("engineering",), "three")
        wrong = witness("irrelevant", ("publisher",), "publisher")
        cases = (
            ((eng, dual, wrong), 1, "FAIL", 1, ("APPROVAL_ROLES_UNSATISFIED",)),
            ((eng, sec, wrong), 3, "FAIL", 2, ("APPROVAL_COUNT_INSUFFICIENT",)),
            ((eng, sec, spare), 3, "PASS", 3, ()),
            ((), 2, "FAIL", 0, ("APPROVAL_COUNT_INSUFFICIENT", "APPROVAL_ROLES_UNSATISFIED")),
        )
        for witnesses, minimum, outcome, count, reasons in cases:
            with self.subTest(witnesses=witnesses, minimum=minimum):
                result = self.evaluate(snapshot(*witnesses), minimum=minimum)
                check = result.checks[2].check
                self.assertEqual((result.outcome, check.reason_codes), (outcome, reasons))
                self.assertEqual(dict(check.observed_value)["distinct_eligible_actors"], count)
                self.assertEqual(dict(check.required_value), {"minimum": minimum, "roles": ROLES})
                self.assertNotIn(wrong.approval_ref, check.input_refs)

    def test_shortfall_describes_the_exact_action_revision_and_required_roles(self):
        single = witness("one", ROLES, "one")
        result = self.evaluate(snapshot(single))
        (obligation,) = result.obligations
        self.assertEqual((obligation.code, obligation.action_id, obligation.revision_id,
                          obligation.action_revision, obligation.payload_hash),
                         ("APPROVAL_REQUIRED", ACTION, REVISION, 2, HASH))
        self.assertEqual((obligation.rule_id, obligation.rule_version), (result.checks[2].rule_id, 2))
        self.assertEqual((obligation.required_roles, obligation.missing_count), (ROLES, 1))
        self.assertEqual(obligation.reasons, ("APPROVAL_COUNT_INSUFFICIENT", "APPROVAL_ROLES_UNSATISFIED"))
        self.assertEqual(obligation.next_action, "RECORD_APPROVAL_FOR_REVISION")
        self.assertEqual(self.evaluate(snapshot(single, complete=False, reasons=("READ_TIMEOUT",))).obligations, ())
        other = witness("two", ("engineering",), "two")
        self.assertEqual(self.evaluate(snapshot(single, other)).obligations, ())

    def test_raw_approval_claims_and_incomplete_native_view_are_unknown(self):
        eng = witness("one", ("engineering",), "one")
        sec = witness("two", ("security",), "two")
        cases = (
            (None, "APPROVAL_SNAPSHOT_UNAVAILABLE"),
            ({"complete": True, "witnesses": ["one", "two"]}, "APPROVAL_SNAPSHOT_UNAVAILABLE"),
            (snapshot(eng, sec, complete=False, reasons=("READ_TIMEOUT",)), "APPROVAL_SNAPSHOT_INCOMPLETE"),
        )
        for native, reason in cases:
            with self.subTest(reason=reason):
                result = self.evaluate(native)
                self.assertEqual((result.outcome, result.checks[2].check.reason_codes), ("UNKNOWN", (reason,)))
                self.assertEqual(result.checks[2].check.input_refs, ())

    def test_native_view_must_match_exact_owner_cut_and_action(self):
        view = snapshot(witness("one", ("engineering",), "one"), witness("two", ("security",), "two"))
        cases = (
            {"workspace_id": "0" * 32}, {"session_id": "other"}, {"scope_id": "SERVICIOS"},
            {"effective_at": fixture.START}, {"knowledge_cutoff_sequence": 8}, {"action_id": "other"},
            {"revision_id": "different-revision"}, {"action_revision": 3}, {"payload_hash": "0" * 64},
        )
        for changes in cases:
            with self.subTest(changes=changes):
                result = self.evaluate(replace(view, **changes))
                check = result.checks[2].check
                self.assertEqual((result.outcome, check.reason_codes), ("UNKNOWN", ("APPROVAL_SNAPSHOT_MISMATCH",)))
                self.assertEqual(check.input_refs, ())

    def test_native_approval_needs_exact_devops_material_binding(self):
        view = snapshot(witness("one", ("engineering",), "one"), witness("two", ("security",), "two"))
        material = fixture.deployment(fixture.FIRST_REV)
        cases = (None, '{"artifact_digest":"wrong"}', " " + view.material_binding_json,
                 fixture.raw(material | {"artifact_digest": "0" * 64}).decode())
        for binding in cases:
            with self.subTest(binding=binding):
                result = self.evaluate(replace(view, material_binding_json=binding))
                check = result.checks[2].check
                self.assertEqual((result.outcome, check.reason_codes), ("UNKNOWN", ("APPROVAL_SNAPSHOT_MISMATCH",)))
                self.assertEqual(check.input_refs, ())

    def test_malformed_approval_provenance_cannot_produce_pass_or_fail(self):
        eng = witness("one", ("engineering",), "one")
        sec = witness("two", ("security",), "two")
        cases = (
            replace(sec, approval_ref=eng.approval_ref),
            replace(sec, authority_refs=()),
            replace(sec, event_refs=(Ref("Approval", "not-event"),)),
            replace(sec, roles=("security", "security")),
        )
        for bad in cases:
            with self.subTest(bad=bad):
                result = self.evaluate(snapshot(eng, bad))
                check = result.checks[2].check
                self.assertEqual((result.outcome, check.reason_codes), ("UNKNOWN", ("APPROVAL_SNAPSHOT_INVALID",)))
                self.assertEqual(check.input_refs, ())


if __name__ == "__main__":
    unittest.main()
