"""Native PG09/11 legacy-fixture regression for an approval-only revocation."""

import unittest

from proofgate_approvals.pack_ledger import ApprovePackAction, ReadPackApprovals, RevokePackApproval
from proofgate_proposals.pack_intake import ProposePackAction

import test_pg11_canonical_purchases as fixture


class NativeApprovalRevocationDecisionTests(unittest.TestCase):
    def test_revoked_approval_changes_current_verify_and_preserves_previous_cut(self):
        case = fixture.NativePurchaseOracleTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        scenario = case.seed("policy-change")
        (payload,) = [item["payload"] for item in scenario["proposals"] if item["payload"]["order_id"] == "OC101"]
        scope = payload["scope_id"]

        with case.worker() as owner:
            case.activate(owner, 2, scope)
            proposal = ProposePackAction("compras", scope, "purchase_order",
                                         fixture.canonical(fixture.without_derived(payload)))
            action = case.send(owner, proposal, "approval-cut-propose", "PROPOSE")
            target = (action.action_id, action.action_revision, action.payload_hash, scope)
            approved = case.send(owner, ApprovePackAction(*target), "approval-cut-grant",
                                 "APPROVE", fixture.APPROVER)
            before = case.verify(owner, action, "approval-cut-before")
            self.assertEqual(before.status, "VALIDATED")
            revoked = case.send(owner, RevokePackApproval(approved["approval_id"], scope),
                                "approval-cut-revoke", "REVOKE_APPROVAL", fixture.APPROVER)
            previous = case.send(owner, ReadPackApprovals(*target, before.knowledge_cutoff_sequence),
                                 "approval-cut-read-before", "READ_PACK_APPROVALS")
            current = case.send(owner, ReadPackApprovals(*target), "approval-cut-read-now", "READ_PACK_APPROVALS")
            after = case.verify(owner, action, "approval-cut-after")

        self.assertEqual((revoked["event_type"], revoked["approval_id"]),
                         ("REVOKE_APPROVAL", approved["approval_id"]))
        self.assertTrue(previous.complete and current.complete)
        self.assertEqual([witness.approval_ref.id for witness in previous.witnesses], [approved["approval_id"]])
        self.assertEqual(current.witnesses, ())
        self.assertEqual(before.effective_at, after.effective_at)
        self.assertLess(before.knowledge_cutoff_sequence, revoked["recorded_sequence"])
        self.assertLessEqual(revoked["recorded_sequence"], after.knowledge_cutoff_sequence)
        self.assertTrue(after.coverage.complete)
        self.assertEqual(after.status, "BLOCKED")
        self.assertEqual(after.revision_id, before.revision_id)
        self.assertEqual(after.payload_hash, before.payload_hash)
        (obligation,) = after.obligations
        self.assertEqual((obligation["code"], obligation["action_id"], obligation["revision_id"]),
                         ("APPROVAL_REQUIRED", action.action_id, action.revision_id))

        reopened = case.reopened()
        self.assertEqual(reopened["counts"]["Decision"], 2)
        old_row = case.native_row(reopened, before, action, 2)
        current_row = case.native_row(reopened, after, action, 2)
        self.assertEqual((old_row["status"], current_row["status"], current_row["current"]),
                         ("VALIDATED", "BLOCKED", after.decision_id))
        old_checks = case.native_checks(reopened, before, 2)
        current_checks = case.native_checks(reopened, after, 2)
        old_approval = old_checks.pop("distinct_approvals")
        current_approval = current_checks.pop("distinct_approvals")
        self.assertEqual(old_checks, current_checks)
        self.assertEqual((old_approval["outcome"], current_approval["outcome"]), ("PASS", "FAIL"))
        self.assertIn("APPROVAL_COUNT_INSUFFICIENT", current_approval["reason_codes"])
