"""Verify exact approval intent and distinct actors in the packaged native evaluator."""

from hashlib import file_digest
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

import relate

from proofgate.commands import CommandContext, CommandEnvelope, ResultStatus
from proofgate.replay_inspect import scenario_snapshot
from proofgate.storage import RelateStore
from proofgate.replay_runtime import ReplayRuntime, create_session
from proofgate.replay_seed import _import_proposal, _replay_id, _seed_sources, load_fixture, seed_replay, stage_change
from proofgate_approvals import ApprovalCoordinator, Approve
from proofgate_evaluation import EvaluationCoordinator, VerifyAction
from proofgate_execution import ExecuteActionCommand, ExecutionCoordinator
from proofgate_graph import GraphCoordinator
from proofgate_graph.context import AgentRun


CHECKOUT = Path(__file__).resolve().parents[1]
SESSION = "policy-change"
V2 = "policy-operations-v2"
_FIRST = "approver_a"
_SECOND = "approver_b"


def digest(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def check_of(evaluation, rule):
    return next(row for row in evaluation.checks if row.rule_id == rule)


def exact_approval(row):
    return Approve(row["action_id"], row["proposal_id"], row["action_revision"], row["payload_hash"])


def approvals_in_store(path, session, action):
    query = (
        "MATCH (a:Approval {session_id:$session,action_id:$action})-[:APPROVES]->"
        "(p:PurchaseProposal {session_id:$session}) "
        "RETURN a.approval_id AS approval_id, a.actor_id AS actor_id, "
        "a.authority_version_id AS authority_version_id, a.action_revision AS action_revision, "
        "a.payload_hash AS payload_hash, a.recorded_sequence AS recorded_sequence, "
        "p.proposal_id AS proposal_id, p.action_revision AS proposal_revision, "
        "p.payload_hash AS proposal_hash ORDER BY recorded_sequence"
    )
    with relate.connect(str(path), read_only=True) as connection:
        return connection.execute(query, {"session": session, "action": action}).fetchall()


def verify(runtime, row, request):
    with runtime.worker(EvaluationCoordinator) as owner:
        return runtime.send(owner, VerifyAction(row["action_id"], row["action_revision"], row["payload_hash"]),
                            request_id=request)


def record_approval(runtime, owner, row, principal, request):
    command = CommandEnvelope(request, runtime.session_id, exact_approval(row))
    return owner.submit(command, CommandContext(principal)).result(timeout=30)


class ApprovalDistinctActorNativeTest(unittest.TestCase):
    def session(self, *, full_fixture=False):
        import proofgate.replay_seed
        self.assertTrue(Path(proofgate.replay_seed.__file__).resolve().is_relative_to(CHECKOUT / "app/src"))
        fixture = load_fixture()
        root = Path(self.enterContext(TemporaryDirectory(prefix="proofgate-approval-"))).resolve()
        store = root / "store"
        store.mkdir()
        previous, installed = create_session(store)
        self.assertIsNone(previous)
        runtime = ReplayRuntime(store, installed.session_id, fixture)
        scenario = fixture.scenario(SESSION)
        (original,) = [item for item in scenario["proposals"] if item["payload"]["order_id"] == "OC101"]
        if full_fixture:
            seeded = seed_replay(runtime, fixture, SESSION)
            self.assertEqual(set(seeded), {"OC101", "OC102", "OC103", "OC104"})
            row = seeded["OC101"]
            baseline = verify(runtime, row, "verify-v1-before-publication")
            self.assertEqual((baseline.status, baseline.policy_versions),
                             ("VALIDATED", ("policy-operations-v1",)))
            self.assertEqual(check_of(baseline, "distinct_approvals").observed_value["actor_ids"], [_FIRST])
        else:
            with runtime.worker(GraphCoordinator) as owner:
                _seed_sources(runtime, owner, fixture, scenario)
                agent_run = _replay_id(runtime.session_id, SESSION)
                runtime.send(owner, AgentRun(agent_run, "replay"), setup=True)
                row = _import_proposal(runtime, owner, original, agent_run)
        self.assertEqual(row["payload_hash"], original["payload_hash"])
        self.assertEqual(row["scope_id"], "OPERACIONES")
        publication, effective_at, publisher = stage_change(runtime, fixture, SESSION)
        self.assertEqual(effective_at, fixture.base["clock"]["t1"])
        runtime.set_time(effective_at)
        with runtime.worker(ExecutionCoordinator) as owner:
            event = runtime.send(owner, publication, actor=publisher, request_id="publish-operations-v2")
        self.assertEqual(publication.source_version_id, V2)
        self.assertEqual(event["event_type"], "PUBLISH_SOURCE")
        return installed, runtime, row, event

    def test_pack_approval_journal_preserves_legacy_review_and_sequence(self):
        installed, runtime, action, publication = self.session(full_fixture=True)
        sequence = publication["recorded_sequence"] + 1
        event = {
            "event_id": "fixture-unrelated-pack-intent", "event_type": "APPROVE",
            "journal_schema": "proofgate.pack.approval.v1", "session_id": runtime.session_id,
            "actor_id": "fixture-pack-approver", "action_id": "fictional-other-pack-action",
            "recorded_sequence": sequence, "effective_at": publication["effective_at"],
            "recorded_at": publication["recorded_at"], "details": "{}",
        }
        # Isolate the legacy reader's interpretation of a new-format event.
        # The PG09 suite separately exercises complete native event topology.
        with RelateStore._open(installed.store_path) as graph:
            rows = graph.execute(
                "CREATE (e:ChangeEvent) SET e += $event RETURN e.recorded_sequence AS sequence",
                {"event": event},
            ).data()
        self.assertEqual(rows, [{"sequence": sequence}])
        with runtime.worker(ApprovalCoordinator) as owner:
            second = record_approval(runtime, owner, action, _SECOND, "second-after-pack-approval")
        self.assertEqual(second.status, ResultStatus.SUCCEEDED, second.code)
        self.assertEqual(second.value["knowledge_cutoff_sequence"], sequence)
        result = verify(runtime, action, "verify-after-pack-approval")
        self.assertEqual(result.status, "VALIDATED")
        approvals = check_of(result, "distinct_approvals")
        self.assertEqual(approvals.observed_value["actor_ids"], [_FIRST, _SECOND])
        self.assertEqual(approvals.observed_value["record_coverage"], "COMPLETE")

    def apply_same_actor(self, runtime, row, event):
        with runtime.worker(ApprovalCoordinator) as owner:
            first = record_approval(runtime, owner, row, _FIRST, "first-oc101-approval")
            duplicate = record_approval(runtime, owner, row, _FIRST, "second-oc101-approval")
        self.assertEqual(first.status, ResultStatus.SUCCEEDED)
        self.assertIn(duplicate.status, (ResultStatus.SUCCEEDED, ResultStatus.REJECTED))
        self.assertEqual(first.value["actor_id"], _FIRST)
        self.assertGreater(first.value["recorded_sequence"], event["recorded_sequence"])
        if duplicate.status is ResultStatus.SUCCEEDED:
            self.assertEqual(duplicate.value["actor_id"], _FIRST)
            self.assertGreater(duplicate.value["recorded_sequence"], first.value["recorded_sequence"])
            self.assertNotEqual(duplicate.value["approval_id"], first.value["approval_id"])
        return first, duplicate

    def assert_verdict(self, evaluation, row, need_actors, expect_state, expect_operation):
        check = check_of(evaluation, "distinct_approvals")
        self.assertEqual(evaluation.policy_versions, (V2,))
        self.assertEqual(evaluation.decision.scope_revision_ids, ("scope-operations-r2",))
        self.assertEqual(check_of(evaluation, "policy").observed_value,
                         {"amount_cents": 45000, "second_approval_above_cents": 40000})
        self.assertEqual(check.required_value, 2)
        self.assertEqual(check.observed_value, {"count": len(need_actors), "actor_ids": need_actors,
                                                 "record_coverage": "COMPLETE"})
        self.assertEqual((evaluation.status, evaluation.decision.evaluation_operation),
                         (expect_state, expect_operation))
        self.assertTrue(evaluation.coverage.complete)
        self.assertEqual((evaluation.decision.action_revision, evaluation.decision.payload_hash),
                         (row["action_revision"], row["payload_hash"]))
        return check

    def read_closed(self, runtime, installed, row):
        before = digest(installed.store_path)
        reopen = subprocess.run(
            [sys.executable, "-B", "-m", "proofgate", "inspect", "--data-dir", str(runtime.config.data_dir),
             "--session-id", installed.session_id, "--action-id", row["action_id"]],
            cwd=CHECKOUT, check=True, capture_output=True, text=True, timeout=30,
        )
        inspected = json.loads(reopen.stdout)
        self.assertEqual(inspected["status"], "passed")
        self.assertNotEqual(inspected["process_id"], os.getpid())
        self.assertEqual(inspected["store_sha256"], before)
        graph = scenario_snapshot(runtime.config.data_dir, installed.session_id)
        approved = approvals_in_store(installed.store_path, installed.session_id, row["action_id"])
        self.assertEqual((graph["receipt_count"], graph["simulated_effect_count"], graph["receipts"]), (0, 0, []))
        self.assertEqual((inspected["receipt_count"], inspected["receipt_id"]), (0, None))
        for entry in approved:
            self.assertEqual((entry["action_revision"], entry["proposal_revision"], entry["proposal_id"],
                              entry["payload_hash"], entry["proposal_hash"]),
                             (row["action_revision"], row["action_revision"], row["proposal_id"],
                              row["payload_hash"], row["payload_hash"]))
        self.assertEqual(before, digest(installed.store_path))
        self.assertEqual(before, graph["store_sha256"])
        return {"inspection": inspected, "snapshot": graph, "approval_rows": approved,
                "sha256_before_after_read": before}

    def test_at16_oc101_same_actor_twice_remains_blocked_at_final_v2_control(self):
        installed, runtime, row, event = self.session()
        _, repeated = self.apply_same_actor(runtime, row, event)
        preview = verify(runtime, row, "v2-duplicate-verify")
        check = self.assert_verdict(preview, row, [_FIRST], "BLOCKED", "VERIFY")
        self.assertEqual(check.outcome, "FAIL")
        self.assertIn("APPROVAL_REQUIRED", check.reason_codes)
        with runtime.worker(ExecutionCoordinator) as owner:
            result = runtime.send(
                owner, ExecuteActionCommand(row["action_id"], row["action_revision"], row["payload_hash"],
                                            "focal-at16-final-attempt"),
                request_id="v2-duplicate-final",
            )
        self.assertEqual((result.effect_outcome, result.action_state, result.receipt), ("NONE", "BLOCKED", None))
        self.assert_verdict(result.decision, row, [_FIRST], "BLOCKED", "EXECUTE")
        native = self.read_closed(runtime, installed, row)
        self.assertEqual(native["inspection"]["current_decision_id"], result.decision.decision.decision_id)
        self.assertEqual(native["snapshot"]["actions"]["OC101"]["state"], "BLOCKED")
        approvals = native["approval_rows"]
        self.assertEqual(len(approvals), 2 if repeated.status is ResultStatus.SUCCEEDED else 1)
        self.assertEqual({item["actor_id"] for item in approvals}, {_FIRST})
        if repeated.status is ResultStatus.SUCCEEDED:
            self.assertIn("APPROVAL_DUPLICATE_ACTOR", check.reason_codes)

    def test_pg26_second_distinct_actor_corrects_v2_without_execution(self):
        installed, runtime, row, event = self.session(full_fixture=True)
        before = verify(runtime, row, "verify-before-approval-correction")
        self.assert_verdict(before, row, [_FIRST], "BLOCKED", "VERIFY")
        prior = self.read_closed(runtime, installed, row)
        (initial,) = prior["approval_rows"]
        self.assertEqual(initial["actor_id"], _FIRST)
        self.assertLess(initial["recorded_sequence"], event["recorded_sequence"])
        self.assertEqual(set(prior["snapshot"]["actions"]), {"OC101", "OC102", "OC103", "OC104"})
        with runtime.worker(ApprovalCoordinator) as owner:
            correction = record_approval(runtime, owner, row, _SECOND, "second-actor-approval-correction")
        self.assertEqual(correction.status, ResultStatus.SUCCEEDED)
        self.assertEqual(correction.value["authority_version_id"], "authority-approver_b-v1")
        self.assertGreater(correction.value["recorded_sequence"], before.decision.knowledge_cutoff_sequence)
        after = verify(runtime, row, "verify-after-approval-correction")
        check = self.assert_verdict(after, row, [_FIRST, _SECOND], "VALIDATED", "VERIFY")
        self.assertEqual(check.outcome, "PASS")
        self.assertTrue(all(item.outcome == "PASS" for item in after.checks))
        current = self.read_closed(runtime, installed, row)
        self.assertEqual({item["actor_id"] for item in current["approval_rows"]}, {_FIRST, _SECOND})
        states = [(item["decision"]["status"], item["decision"]["evaluation_operation"])
                  for item in current["inspection"]["decisions"]]
        self.assertEqual(states, [("VALIDATED", "VERIFY"), ("BLOCKED", "VERIFY"), ("VALIDATED", "VERIFY")])
        baseline = current["inspection"]["decisions"][0]
        self.assertEqual(baseline["policy_versions"], ["policy-operations-v1"])
        self.assertEqual(current["inspection"]["current_decision_id"], after.decision.decision_id)


if __name__ == "__main__":
    unittest.main()
