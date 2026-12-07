"""Check native approval intent on isolated fixtures for the PG09 role contract."""

from contextlib import contextmanager
from dataclasses import asdict, replace
from datetime import timedelta
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4

import relate

from proofgate.api_protocol import TrustedContext
from proofgate.catalog import SessionCatalog
from proofgate.commands import CommandEnvelope, ResultStatus
from proofgate.coordinator import CoordinatorConfig, Lifecycle, _SessionRuntime
from proofgate.storage import RelateStore
from proofgate_approvals.pack_ledger import ApprovePackAction, ReadPackApprovals, RevokePackApproval
from proofgate_evaluation.declarative import ApprovalTarget, evaluate_plan
from proofgate_graph.context import ChangeEvent, _record_event
from proofgate_graph.history import History, Ref
from proofgate_graph.source_binding import RevisionBinding
from proofgate_graph.versioned import VersionedStore
from proofgate_packs import load_pack, validate_pack
from proofgate_packs.catalog import ActivatePack, CatalogCoordinator, CatalogSettings, CompileCatalogPlan
from proofgate_proposals.pack_intake import ProposePackAction, ReplacePackAction
from proofgate_resolution.storage import EvidenceReader

from test_pg08_intake import ACTOR, ACTOR_GRANT, purchase, seed_intake, source
from test_pg33_catalog import ANCHOR_ACTOR, ANCHOR_ID, CHECKOUT, PUBLISHER, PUBLISH_GRANT, SCOPE, START, T0
from test_pg33_catalog import canonical, seal_manifest


_ENGINEER = "fixture-engineer"
_SECURITY = "fixture-security"
_DUAL = "fictional-dual-role-human"
_AGENT = "fictional-unprivileged-agent"
_BUYER = "fictional-purchase-approver"
_GRANTS = {
    _ENGINEER: ("human", ("engineering",)),
    _SECURITY: ("human", ("security",)),
    _DUAL: ("human", ("engineering", "security")),
    _AGENT: ("agent", ("engineering", "security")),
    _BUYER: ("human", ("approver",)),
}
_ROLES = frozenset({"engineering", "security"})
_LEDGER = ("ExecutionKey", "ExecutionReceipt", "SimulatedExecution")
_ACTION = "deploy_application"
_BOUNDARY = T0 + timedelta(minutes=1)
_DEP102 = {
    "target": "fixture/A2/production",
    "commit": "0000000000000000000000000000000000000002",
    "artifact_digest": "2fa15a034eadc36038b3c3e616a804313447f092402a04e569153dbd47a9cf3e",
    "config_revision": "fixture-config-a2-production-v1",
    "environment": "production",
}

_DEP102_BINDING = RevisionBinding(
    "fixture-repo", "fixture/ProofGate", _DEP102["target"], _DEP102["commit"], "2" * 40, "3" * 64,
    _DEP102["artifact_digest"], _DEP102["config_revision"], _DEP102["environment"],
)


def grant_id(actor):
    return f"pg09-{actor}"


def grant_version(actor):
    return f"{grant_id(actor)}-v1"


def approval_grant(actor, principal_type, roles):
    grant = source(grant_id(actor), grant_version(actor), "AUTHORITY", {
        "actor_id": actor, "operations": ["APPROVE", "REVOKE_APPROVAL"],
        "principal_type": principal_type, "roles": list(roles),
    })
    return replace(grant, origin="fictional_fixture")


def seed_approvals(directory):
    info, anchors = seed_intake(directory)
    with SessionCatalog(directory) as lease:
        runtime = _SessionRuntime(lease, VersionedStore)
        runtime.open()
        try:
            history = History(runtime.store)
            next_sequence = EvidenceReader(runtime.store).cutoff() + 1
            for sequence, (actor, (principal_type, roles)) in enumerate(_GRANTS.items(), next_sequence):
                grant = approval_grant(actor, principal_type, roles)
                runtime.store.publish_source_version(grant)
                _record_event(history, ChangeEvent(
                    f"pg09-publish-grant-{actor}", "PUBLISH_SOURCE", Ref("SourceVersion", grant.source_version_id),
                    ANCHOR_ACTOR, START, START, sequence, canonical({"authority_version_id": ANCHOR_ID}).decode(),
                ))
        finally:
            runtime.close()
    return info, anchors


def approval_rule(environment, roles):
    return {
        "rule_id": f"{environment}_approvals", "version": 1,
        "operator": {"id": "distinct_approvals", "version": 1},
        "selector": {"action_type": _ACTION, "environment": environment, "scopes": [SCOPE]},
        "inputs": {"approvals": {"source": "native_approvals"}},
        "params": {"minimum": len(roles), "roles": sorted(roles)},
        "requires": [],
    }


def approvals_pack(pack):
    files, manifest = dict(pack.files), pack.manifest
    for environment, roles in (("production", _ROLES), ("staging", {"engineering"})):
        path = f"rules/{environment}-approvals.json"
        files[path] = canonical(approval_rule(environment, roles))
        manifest["rules"].append(path)
        manifest["files"][path] = sha256(files[path]).hexdigest()
    return validate_pack(seal_manifest(manifest), files)


def observe(path):
    with relate.connect(str(path), read_only=True) as connection:
        approvals = connection.execute(
            "MATCH (a:Approval)-[:APPROVES]->(r:ActionRevision) "
            "RETURN properties(a) AS approval, r.revision_id AS revision ORDER BY a.recorded_sequence",
        ).data()
        authorities = connection.execute(
            "MATCH (a:Approval)-[:AUTHORIZED_BY]->(v:SourceVersion) "
            "RETURN a.approval_id AS approval, v.source_version_id AS version ORDER BY v.source_version_id",
        ).data()
        events = connection.execute(
            "MATCH (e:ChangeEvent)-[:TARGETS]->(a:Approval) "
            "RETURN properties(e) AS event, a.approval_id AS approval ORDER BY e.recorded_sequence",
        ).data()
        counts = {label: connection.execute(f"MATCH (n:{label}) RETURN count(n) AS n").data()[0]["n"]
                  for label in (*_LEDGER, "Approval")}
    return {"approvals": approvals, "authorities": authorities, "events": events, "counts": counts}


def record(name, findings):
    requested = os.environ.get("PROOFGATE_PG09_ARTIFACT_DIR")
    if requested is None:
        return
    directory = Path(requested)
    directory.mkdir(mode=0o700, exist_ok=True)
    with (directory / f"{name}.json").open("x", encoding="utf-8") as output:
        json.dump(findings, output, ensure_ascii=False, sort_keys=True, indent=2)
        output.write("\n")


class NativePackApprovalTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory(prefix="proofgate-pg09-"))).resolve()
        self.directory = root / "workspace"
        self.info, anchors = seed_approvals(self.directory)
        self.time = T0
        self.pack = load_pack(CHECKOUT / "app/fixtures/packs/devops/1")
        sources = {(actor, SCOPE): grant_id(actor) for actor in _GRANTS}
        sources.update({(PUBLISHER, SCOPE): PUBLISH_GRANT, (ACTOR, SCOPE): ACTOR_GRANT})
        self.settings = CatalogSettings(CoordinatorConfig(self.directory), lambda: self.time, sources, anchors)

    @contextmanager
    def worker(self, directory=None):
        settings = self.settings if directory is None else replace(self.settings, config=CoordinatorConfig(directory))
        owner = CatalogCoordinator.start(settings, store_factory=VersionedStore)
        try:
            self.assertEqual(owner.state, Lifecycle.READY, owner.startup_error)
            yield owner
        finally:
            owner.shutdown()

    def send(self, owner, command, operation, actor=ACTOR, *, scopes=frozenset({SCOPE})):
        active = owner.session
        context = TrustedContext(active.workspace_id, active.session_id, actor, scopes, operation)
        envelope = CommandEnvelope(uuid4().hex, active.session_id, command)
        return owner.submit(envelope, context).result(timeout=15)

    def success(self, result):
        self.assertEqual(result.status, ResultStatus.SUCCEEDED, result.code)
        return result.value

    def rejected(self, result, code):
        self.assertEqual((result.status, result.code), (ResultStatus.REJECTED, code))
        self.assertIsNone(result.value)

    def activate(self, owner, pack=None):
        chosen = self.pack if pack is None else pack
        result = self.success(self.send(owner, ActivatePack(chosen, SCOPE, None), "PUBLISH_PACK", PUBLISHER))
        self.assertEqual((result["status"], result["digest"]), ("ACTIVE", chosen.digest))

    def propose(self, owner, body=_DEP102):
        command = ProposePackAction(self.pack.pack_id, SCOPE, _ACTION, canonical(body))
        return self.success(self.send(owner, command, "PROPOSE"))

    def approve(self, owner, action, actor, *, valid_to=None):
        command = ApprovePackAction(action.action_id, action.action_revision, action.payload_hash, SCOPE, valid_to)
        return self.success(self.send(owner, command, "APPROVE", actor))

    def snapshot(self, owner, action, cutoff=None):
        command = ReadPackApprovals(action.action_id, action.action_revision, action.payload_hash, SCOPE, cutoff)
        return self.success(self.send(owner, command, "READ_PACK_APPROVALS"))

    def revoke(self, owner, approval, actor):
        command = RevokePackApproval(approval["approval_id"], SCOPE)
        return self.success(self.send(owner, command, "REVOKE_APPROVAL", actor))

    def no_effects(self, observed):
        self.assertEqual({label: observed["counts"][label] for label in _LEDGER}, dict.fromkeys(_LEDGER, 0))

    def witnesses(self, snapshot):
        self.assertTrue(snapshot.complete)
        return {witness.actor_id: frozenset(witness.roles) for witness in snapshot.witnesses}

    def approval_check(self, owner, action, snapshot, binding=_DEP102_BINDING):
        environment = binding.environment
        compile_command = CompileCatalogPlan(self.pack.pack_id, SCOPE, _ACTION, environment)
        plan = self.success(self.send(owner, compile_command, "COMPILE_POLICY"))
        target = ApprovalTarget(action.action_id, action.revision_id, action.action_revision, action.payload_hash)
        evaluation = evaluate_plan(
            plan, json.loads(action.canonical_payload)["payload"], {}, session_id=owner.session.session_id,
            required_binding=binding, approval_target=target, approval_snapshot=snapshot,
        )
        (result,) = [row for row in evaluation.checks if row.rule_id.endswith("_approvals")]
        self.assertEqual(result.rule_id, f"{environment}_approvals")
        return result.check, evaluation.obligations

    def test_native_production_rule_requires_assignment_to_two_distinct_people(self):
        with self.worker() as owner:
            self.activate(owner, approvals_pack(self.pack))
            action = self.propose(owner)
            first = self.approve(owner, action, _DUAL)
            repeat = self.approve(owner, action, _DUAL)
            self.assertNotEqual(first["approval_id"], repeat["approval_id"])
            single = self.snapshot(owner, action)
            missing, obligations = self.approval_check(owner, action, single)
            second = self.approve(owner, action, _ENGINEER)
            dual = self.snapshot(owner, action)
            passed, satisfied = self.approval_check(owner, action, dual)
            stale, unproven = self.approval_check(owner, action, single)
        self.assertEqual(self.witnesses(single), {_DUAL: _ROLES})
        self.assertEqual(len(single.witnesses), 2)
        self.assertEqual(self.witnesses(dual), {_DUAL: _ROLES, _ENGINEER: frozenset({"engineering"})})
        self.assertEqual((missing.outcome, passed.outcome, stale.outcome), ("FAIL", "PASS", "UNKNOWN"))
        self.assertEqual(missing.reason_codes, ("APPROVAL_COUNT_INSUFFICIENT", "APPROVAL_ROLES_UNSATISFIED"))
        self.assertEqual(dict(missing.required_value), {"minimum": 2, "roles": ("engineering", "security")})
        self.assertEqual(dict(missing.observed_value)["distinct_eligible_actors"], 1)
        self.assertEqual(dict(passed.observed_value)["role_assignments"], (("engineering", _ENGINEER), ("security", _DUAL)))
        self.assertEqual(stale.reason_codes, ("APPROVAL_SNAPSHOT_MISMATCH",))
        (obligation,) = obligations
        self.assertEqual(asdict(obligation), {
            "code": "APPROVAL_REQUIRED", "rule_id": "production_approvals", "rule_version": 1,
            "action_id": action.action_id, "revision_id": action.revision_id,
            "action_revision": action.action_revision, "payload_hash": action.payload_hash,
            "required_roles": ("engineering", "security"), "missing_count": 1,
            "reasons": missing.reason_codes, "next_action": "RECORD_APPROVAL_FOR_REVISION",
        })
        self.assertEqual((satisfied, unproven), ((), ()))
        intents = (first, repeat, second)
        self.assertEqual({ref.id for ref in passed.input_refs if ref.label == "Approval"},
                         {intent["approval_id"] for intent in intents})
        change_refs = {ref.id for ref in passed.input_refs if ref.label == "ChangeEvent"}
        self.assertTrue({intent["event_id"] for intent in intents} <= change_refs)
        observed = observe(self.info.store_path)
        self.assertEqual([row["approval"]["approval_id"] for row in observed["approvals"]],
                         [intent["approval_id"] for intent in intents])
        self.no_effects(observed)
        record("role-assignment-native", {
            **observed, "one_actor": asdict(missing), "two_people": asdict(passed),
            "stale": asdict(stale), "obligation": asdict(obligation),
        })

    def test_staging_selects_engineering_only(self):
        body = _DEP102 | {"target": "fixture/A2/staging", "environment": "staging"}
        binding = replace(_DEP102_BINDING, target=body["target"], environment="staging")
        with self.worker() as owner:
            self.activate(owner, approvals_pack(self.pack))
            action = self.propose(owner, body)
            self.approve(owner, action, _SECURITY)
            security_only, _ = self.approval_check(owner, action, self.snapshot(owner, action), binding)
            self.approve(owner, action, _ENGINEER)
            with_engineer, _ = self.approval_check(owner, action, self.snapshot(owner, action), binding)
        self.assertEqual((security_only.outcome, with_engineer.outcome), ("FAIL", "PASS"))
        self.assertEqual(dict(with_engineer.required_value), {"minimum": 1, "roles": ("engineering",)})
        self.assertEqual(dict(with_engineer.observed_value)["role_assignments"], (("engineering", _ENGINEER),))
        self.no_effects(observe(self.info.store_path))

    def test_purchase_intent_uses_reconciled_quote_and_its_own_role(self):
        pack = load_pack(CHECKOUT / "app/fixtures/packs/compras/1")
        body = purchase()
        with self.worker() as owner:
            self.activate(owner, pack)
            command = ProposePackAction(pack.pack_id, SCOPE, "purchase_order", canonical(body))
            action = self.success(self.send(owner, command, "PROPOSE"))
            wrong = ApprovePackAction(action.action_id, action.action_revision, action.payload_hash, SCOPE)
            self.rejected(self.send(owner, wrong, "APPROVE", _ENGINEER), "UNAUTHORIZED")
            intent = self.approve(owner, action, _BUYER)
            snapshot = self.snapshot(owner, action)
        self.assertEqual(self.witnesses(snapshot), {_BUYER: frozenset({"approver"})})
        self.assertEqual((snapshot.action_id, snapshot.revision_id, snapshot.payload_hash),
                         (action.action_id, action.revision_id, action.payload_hash))
        canonical_purchase = json.loads(action.canonical_payload)["payload"]
        self.assertEqual((canonical_purchase["amount_cents"], canonical_purchase["quote_version_id"]),
                         (25000, body["quote_version_id"]))
        observed = observe(self.info.store_path)
        approval, = observed["approvals"]
        self.assertEqual((approval["revision"], approval["approval"]["approval_id"]),
                         (action.revision_id, intent["approval_id"]))
        self.no_effects(observed)
        record("purchase-intent-native", observed)

    def test_distinct_human_roles_are_proven_at_native_cut(self):
        with self.worker() as owner:
            self.activate(owner)
            action = self.propose(owner)
            first = self.approve(owner, action, _ENGINEER)
            cutoff = self.snapshot(owner, action)
            second = self.approve(owner, action, _SECURITY)
        with self.worker() as owner:
            before_second = self.snapshot(owner, action, cutoff.knowledge_cutoff_sequence)
            current = self.snapshot(owner, action)
        self.assertEqual(self.witnesses(before_second), {_ENGINEER: frozenset({"engineering"})})
        self.assertEqual(self.witnesses(current), {
            _ENGINEER: frozenset({"engineering"}), _SECURITY: frozenset({"security"}),
        })
        self.assertGreater(current.knowledge_cutoff_sequence, before_second.knowledge_cutoff_sequence)
        observed = observe(self.info.store_path)
        self.assertEqual([(row["approval"]["approval_id"], row["revision"]) for row in observed["approvals"]],
                         [(first["approval_id"], action.revision_id), (second["approval_id"], action.revision_id)])
        for intent, actor, role in ((first, _ENGINEER, "engineering"), (second, _SECURITY, "security")):
            self.assertEqual((intent["action_id"], intent["action_revision"], intent["payload_hash"]),
                             (action.action_id, action.action_revision, action.payload_hash))
            self.assertEqual(intent["actor_id"], actor)
            self.assertEqual(json.loads(intent["role_ids"]), [role])
            self.assertEqual(json.loads(intent["revision_binding"]), _DEP102)
            self.assertIn({"approval": intent["approval_id"], "version": grant_version(actor)},
                          observed["authorities"])
        self.no_effects(observed)
        record("distinct-role-native", observed)

    def test_agent_and_unscoped_context_cannot_approve(self):
        with self.worker() as owner:
            self.activate(owner)
            action = self.propose(owner)
            command = ApprovePackAction(action.action_id, action.action_revision, action.payload_hash, SCOPE)
            self.rejected(self.send(owner, command, "APPROVE", _AGENT), "UNAUTHORIZED")
            self.rejected(self.send(owner, command, "APPROVE", _BUYER), "UNAUTHORIZED")
            self.rejected(self.send(owner, command, "APPROVE", _ENGINEER, scopes=frozenset({"SERVICIOS"})),
                          "UNAUTHORIZED")
            self.rejected(self.send(owner, command, "PROPOSE", _ENGINEER), "UNAUTHORIZED")
            self.assertEqual(self.witnesses(self.snapshot(owner, action)), {})
        observed = observe(self.info.store_path)
        self.assertEqual(observed["approvals"], [])
        self.assertEqual(observed["events"], [])
        self.no_effects(observed)

    def test_stale_or_foreign_binding_cannot_move_old_approval(self):
        with self.worker() as owner:
            self.activate(owner)
            old = self.propose(owner)
            approved = self.approve(owner, old, _ENGINEER)
            other = self.propose(owner, _DEP102 | {"target": "fixture/A1/production", "commit": "1" * 40})
            changed = _DEP102 | {"commit": "3" * 40, "artifact_digest": "4" * 64}
            change = ReplacePackAction(old.action_id, SCOPE, old.action_revision, old.payload_hash, canonical(changed))
            current = self.success(self.send(owner, change, "REPLACE"))
            requests = (
                (current, old.action_revision, current.payload_hash, "PAYLOAD_CHANGED"),
                (current, current.action_revision, old.payload_hash, "PAYLOAD_CHANGED"),
                (current, current.action_revision, other.payload_hash, "PAYLOAD_CHANGED"),
                (old, old.action_revision, old.payload_hash, "ACTION_TERMINAL"),
            )
            for target, revision, digest, code in requests:
                with self.subTest(action=target.action_id, revision=revision, digest=digest):
                    command = ApprovePackAction(target.action_id, revision, digest, SCOPE)
                    self.rejected(self.send(owner, command, "APPROVE", _SECURITY), code)
            self.assertEqual(self.witnesses(self.snapshot(owner, current)), {})
        observed = observe(self.info.store_path)
        only, = observed["approvals"]
        self.assertEqual((only["approval"]["approval_id"], only["revision"]),
                         (approved["approval_id"], old.revision_id))
        self.assertNotEqual(only["revision"], current.revision_id)
        self.no_effects(observed)
        record("old-revision-native", observed)

    def test_revocation_changes_current_cut_but_retains_historical_intent(self):
        with self.worker() as owner:
            self.activate(owner)
            action = self.propose(owner)
            intent = self.approve(owner, action, _ENGINEER)
        before = observe(self.info.store_path)
        self.time = _BOUNDARY
        with self.worker() as owner:
            current_before = self.snapshot(owner, action)
            request = RevokePackApproval(intent["approval_id"], SCOPE)
            self.rejected(self.send(owner, request, "REVOKE_APPROVAL", _AGENT), "UNAUTHORIZED")
            self.revoke(owner, intent, _ENGINEER)
            current = self.snapshot(owner, action)
            historical = self.snapshot(owner, action, current_before.knowledge_cutoff_sequence)
        self.assertEqual(self.witnesses(current_before), {_ENGINEER: frozenset({"engineering"})})
        self.assertEqual(self.witnesses(historical), self.witnesses(current_before))
        self.assertEqual(self.witnesses(current), {})
        self.assertGreater(current.knowledge_cutoff_sequence, historical.knowledge_cutoff_sequence)
        after = observe(self.info.store_path)
        self.assertEqual(after["approvals"], before["approvals"])
        self.assertEqual([item["event"]["event_type"] for item in after["events"]], ["APPROVE", "REVOKE_APPROVAL"])
        self.assertTrue(all(item["approval"] == intent["approval_id"] for item in after["events"]))
        self.no_effects(after)
        record("revocation-native", after)

    def test_missing_admission_link_is_incomplete_and_never_passes(self):
        with self.worker() as owner:
            self.activate(owner, approvals_pack(self.pack))
            action = self.propose(owner)
            self.approve(owner, action, _ENGINEER)
            intent = self.approve(owner, action, _SECURITY)
            snapshot = self.snapshot(owner, action)
            proven, _ = self.approval_check(owner, action, snapshot)
            self.assertEqual(proven.outcome, "PASS")
        before = observe(self.info.store_path)
        with RelateStore._open(self.info.store_path) as native:
            removed = native.execute(
                "MATCH (e:ChangeEvent {event_id:$event})-[r:TARGETS]->(a:Approval {approval_id:$approval}) "
                "DELETE r RETURN e.event_id AS event",
                {"event": intent["event_id"], "approval": intent["approval_id"]},
            ).data()
        self.assertEqual(removed, [{"event": intent["event_id"]}])
        with self.worker() as owner:
            incomplete = self.snapshot(owner, action)
            check, obligations = self.approval_check(owner, action, incomplete)
        self.assertFalse(incomplete.complete)
        self.assertEqual(incomplete.reasons, ("APPROVAL_LEDGER_INCOMPLETE",))
        self.assertEqual(incomplete.witnesses, ())
        self.assertEqual((check.outcome, check.reason_codes, obligations),
                         ("UNKNOWN", ("APPROVAL_SNAPSHOT_INCOMPLETE",), ()))
        after = observe(self.info.store_path)
        self.assertEqual(after["approvals"], before["approvals"])
        self.assertEqual(after["authorities"], before["authorities"])
        self.assertEqual(len(after["events"]), len(before["events"]) - 1)
        self.no_effects(after)
        record("missing-admission-native", {
            **after, "deleted_link": removed[0], "snapshot_reasons": incomplete.reasons,
            "rule_outcome": check.outcome, "rule_reasons": check.reason_codes,
        })

    def test_attached_revocation_with_foreign_action_is_incomplete(self):
        self.assert_attached_revocation_incomplete("action_id")

    def test_attached_revocation_with_foreign_session_is_incomplete(self):
        self.assert_attached_revocation_incomplete("session_id")

    def assert_attached_revocation_incomplete(self, field):
        with self.worker() as owner:
            self.activate(owner, approvals_pack(self.pack))
            action = self.propose(owner)
            foreign = self.propose(owner, _DEP102 | {"target": "fixture/A1/production"})
            self.approve(owner, action, _ENGINEER)
            security = self.approve(owner, action, _SECURITY)
            revocation = self.revoke(owner, security, _SECURITY)
            original_snapshot = self.snapshot(owner, action)
            intact, _ = self.approval_check(owner, action, original_snapshot)
            self.assertEqual(intact.outcome, "FAIL")

        original = sha256(self.info.store_path.read_bytes()).hexdigest()
        directory = self.directory.parent / "detached-diagnostic"
        shutil.copytree(self.directory, directory)
        store = directory / self.info.store_path.name
        self.assertEqual(sha256(store.read_bytes()).hexdigest(), original)
        wrong = {"action_id": foreign.action_id, "session_id": "9" * 32}[field]
        with RelateStore._open(store) as native:
            linked = native.execute(
                "MATCH (e:ChangeEvent {event_id:$event})-[:TARGETS]->(a:Approval {approval_id:$approval}) "
                "SET e += $change RETURN e.event_id AS event, a.approval_id AS target",
                {"event": revocation["event_id"], "approval": security["approval_id"], "change": {field: wrong}},
            ).data()
        self.assertEqual(linked, [{"event": revocation["event_id"], "target": security["approval_id"]}])
        with self.worker(directory) as owner:
            suspect = self.snapshot(owner, action)
            check, obligations = self.approval_check(owner, action, suspect)
        self.assertEqual(sha256(self.info.store_path.read_bytes()).hexdigest(), original)
        observed = observe(store)
        self.no_effects(observed)
        event, = [row["event"] for row in observed["events"] if row["event"]["event_id"] == revocation["event_id"]]
        self.assertEqual(event[field], wrong)
        record(f"attached-revocation-{field}-native", {
            **observed, "original_store_sha256": original, "link": linked[0],
            "original_cutoff": original_snapshot.knowledge_cutoff_sequence,
            "observed_cutoff": suspect.knowledge_cutoff_sequence,
            "snapshot_complete": suspect.complete, "snapshot_reasons": suspect.reasons,
            "witnesses": [asdict(witness) for witness in suspect.witnesses], "rule": asdict(check),
        })
        self.assertEqual((check.outcome, check.reason_codes, obligations),
                         ("UNKNOWN", ("APPROVAL_SNAPSHOT_INCOMPLETE",), ()))
        self.assertEqual((suspect.complete, suspect.reasons, suspect.witnesses),
                         (False, ("APPROVAL_LEDGER_INCOMPLETE",), ()))

    def test_approval_expires_at_exact_half_open_boundary(self):
        expiry = _BOUNDARY.isoformat().replace("+00:00", "Z")
        with self.worker() as owner:
            self.activate(owner)
            action = self.propose(owner)
            self.approve(owner, action, _ENGINEER, valid_to=expiry)
            before = self.snapshot(owner, action)
        self.time = _BOUNDARY
        with self.worker() as owner:
            at_boundary = self.snapshot(owner, action)
        self.assertEqual(at_boundary.effective_at, expiry)
        self.assertEqual(self.witnesses(before), {_ENGINEER: frozenset({"engineering"})})
        self.assertEqual(self.witnesses(at_boundary), {})
        self.assertEqual(at_boundary.knowledge_cutoff_sequence, before.knowledge_cutoff_sequence)
        observed = observe(self.info.store_path)
        approval, = observed["approvals"]
        self.assertEqual(approval["approval"]["valid_to"], expiry)
        self.no_effects(observed)
        record("expiry-native", observed)
