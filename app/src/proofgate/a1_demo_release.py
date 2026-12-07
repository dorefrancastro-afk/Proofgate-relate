"""Seed and run the owner-authorized purchasing demo through the catalog owner."""

from dataclasses import asdict, replace
from datetime import datetime
from hashlib import file_digest
import json
from pathlib import Path

import relate

from proofgate_evaluation.pack_decisions import _read_proof
from proofgate_execution.demo_release import (
    OPERATOR, PACK, READ_SCOPES, SCOPE, _reserve, _sandbox_facts, _seal, release_record,
)
from proofgate_execution.pack_writer import ExecutePackAction, RecoverPackExecution
from proofgate_graph.history import Ref
from proofgate_packs import load_pack
from proofgate_packs.catalog import ActivatePack, CatalogSettings
from proofgate_proposals.pack_intake import ProposePackAction
from proofgate_resolution import AuthorityAnchor

from .a1_inspection import (
    _APPROVER, _ISSUER, _authority, _canonical, _change, _native, _owner, _publish, _send, _source,
)
from .commands import CommandRejected
from .coordinator import CoordinatorConfig
from .replay_seed import load_fixture


_LEDGER = ("ExecutionKey", "SimulatedExecution", "ExecutionReceipt")
_KEY = "a1-demo-purchase-OC102"
_ALFA = "certificate-supplier-a-v1"
_REVOCATION = "demo-revoke-alfa"
_AFTER_ALFA = {"OC101": "BLOCKED", "OC102": "VALIDATED", "OC103": "VALIDATED", "OC104": "BLOCKED"}
_IMPACT_QUERY = (
    "MATCH (a:Action)-[:VERIFIED_BY]->(d:Decision)-[:DEPENDS_ON]->(c:CheckResult)"
    "-[:DEPENDS_ON]->(v:SourceVersion {source_version_id:$version}) "
    "WHERE d.decision_id IN $baseline "
    "RETURN DISTINCT a.action_id AS action_id, d.decision_id AS decision_id, "
    "c.rule_id AS rule_id, v.source_version_id AS version ORDER BY action_id, rule_id"
)


def _expect(condition):
    if not condition:
        raise CommandRejected("DEMO_INVARIANT_FAILED")


class _PurchaseFixture:
    """Seed the pinned fictional rows through the non-executing catalog owner."""

    def __init__(self, root):
        bundle = load_fixture()
        scenario = bundle.scenario("certificate-revocation")
        sources = {row["source_version_id"]: row for row in bundle.base["sources"]}
        self.instant = bundle.base["clock"]["t0"]
        self.after = bundle.base["clock"]["t2"]
        self.issuer = _authority(_ISSUER, None, ("PUBLISH_SOURCE", "REVOKE_SOURCE"))
        grants = {}
        for scope in READ_SCOPES:
            operations = ("READ", "PUBLISH_PACK", "PROPOSE", "VERIFY")
            if scope == SCOPE:
                operations += ("EXECUTE",)
            grants[OPERATOR, scope] = _authority(OPERATOR, scope, operations, ("operator",))
            grants[_APPROVER, scope] = _authority(_APPROVER, scope, ("APPROVE",), ("approver",))
        self.settings = CatalogSettings(
            CoordinatorConfig(root), lambda: datetime.fromisoformat(self.instant),
            {key: grant.source_id for key, grant in grants.items()},
            (AuthorityAnchor(self.issuer.source_version_id, self.issuer.content_hash),),
        )
        with _native(root) as (info, store):
            self.info = info
            for grant in (self.issuer, *grants.values()):
                _publish(store, self.issuer, grant)
            for identity in scenario["initial_source_version_ids"]:
                row = sources[identity]
                if row["kind"] != "AUTHORITY":
                    data = row["data"]
                    draft = _source(row["source_id"], identity, row["kind"], data, data.get("scope_id"),
                                    start=row["valid_from"])
                    _publish(store, self.issuer, replace(draft, valid_to=row["valid_to"]),
                             stamp=self.instant)
        self.actions = {}
        self.activations = {}
        pack = load_pack(Path(__file__).resolve().parents[2] / "fixtures/packs/compras" / str(PACK[1]))
        _expect((pack.pack_id, pack.version, pack.digest) == PACK)
        with _owner(self.settings) as owner:
            for scope in READ_SCOPES:
                activation = _send(owner, f"demo-activate-compras-{scope}", ActivatePack(pack, scope, None),
                                   "PUBLISH_PACK", OPERATOR)
                self.activations[scope] = activation["event_id"]
            for item in scenario["proposals"]:
                body = {k: v for k, v in item["payload"].items() if k not in ("schema_version", "amount_cents")}
                name = body["order_id"]
                proposal = ProposePackAction(PACK[0], body["scope_id"], "purchase_order", _canonical(body))
                self.actions[name] = _proposal_for_actor(owner, name, proposal)
            self.initial = self.verify(owner, "before-alfa", self.actions)
        _expect({name: row.status for name, row in self.initial.items()} == dict.fromkeys(_AFTER_ALFA, "VALIDATED"))

    def verify(self, owner, phase, names):
        return {name: _verify_for_actor(owner, f"{phase}-{name}", self.actions[name]) for name in names}

    def revoke(self, root):
        self.instant = self.after
        with _native(root) as (_, store):
            sequence = _change(store, self.issuer, _REVOCATION, "REVOKE_SOURCE", Ref("SourceVersion", _ALFA),
                               self.instant)
        return {"event_id": _REVOCATION, "target": _ALFA, "recorded_sequence": sequence, "effective_at": self.instant}

    def impact(self):
        parameters = {"version": _ALFA, "baseline": sorted(row.decision_id for row in self.initial.values())}
        with relate.connect(str(self.info.store_path), read_only=True) as connection:
            paths = connection.execute(_IMPACT_QUERY, parameters).data()
        orders = {action.action_id: name for name, action in self.actions.items()}
        return {"cypher": _IMPACT_QUERY, "parameters": parameters, "rows": paths,
                "orders": sorted({orders[row["action_id"]] for row in paths})}


class _FictionalPurchases(_PurchaseFixture):
    def __init__(self, root):
        reserved = _reserve(root)
        super().__init__(root)
        self.revocation = self.revoke(root)
        with _native(root) as (info, store):
            catalog = store.versioned_catalog(info.workspace_id)
            with store._read_transaction():
                demo = _seal(reserved, info, catalog, self.activations[SCOPE])
        self.settings = replace(self.settings, demo_release=demo)

    def ledger(self):
        with relate.connect(str(self.info.store_path), read_only=True) as connection:
            counts = {label: connection.execute(f"MATCH (n:{label}) RETURN count(n) AS count").data()[0]["count"]
                      for label in _LEDGER}
            receipts = connection.execute(
                "MATCH (r:ExecutionReceipt) RETURN r.receipt_id AS receipt_id, r.effect_id AS effect_id,"
                "r.decision_id AS decision_id, r.action_id AS action_id, r.adapter_id AS adapter_id"
            ).data()
            rows = connection.execute(
                "MATCH (d:Decision {evaluation_operation:'EXECUTE'}) RETURN properties(d) AS record"
            ).data()
            checks_by_decision = {}
            for row in connection.execute(
                "MATCH (d:Decision {evaluation_operation:'EXECUTE'})-[:DEPENDS_ON]->(c:CheckResult) "
                "RETURN d.decision_id AS decision, c.check_result_json AS result"
            ).data():
                check = json.loads(row["result"])
                checks_by_decision.setdefault(row["decision"], set()).update(check["reason_codes"])
            decisions = []
            for row in rows:
                record = row["record"]
                proof = _read_proof(record)
                decisions.append({name: record[name] for name in ("action_id", "status", "decision_id")}
                                 | {"proof_sha256": record["evaluation_contract_sha256"],
                                    "release": proof["execution_evidence"]["demo_release"],
                                    "reason_codes": sorted(checks_by_decision.get(record["decision_id"], ()))})
            decisions.sort(key=lambda item: item["action_id"])
            events = connection.execute(
                "MATCH (e:ChangeEvent {event_type:'SIMULATED_EXECUTION'})-[:TARGETS]->(a:Action) "
                "RETURN e.event_id AS event_id, a.action_id AS action_id, e.recorded_sequence AS sequence ORDER BY sequence"
            ).data()
            pointers = connection.execute(
                "MATCH (a:Action) RETURN a.action_id AS action_id, a.state AS state, "
                "a.current_decision_id AS current_decision_id ORDER BY action_id"
            ).data()
            checks = connection.execute("MATCH (c:CheckResult) RETURN count(c) AS n").data()[0]["n"]
        return {"counts": counts, "receipts": receipts, "execute_decisions": decisions,
                "simulated_events": events, "action_pointers": pointers, "check_count": checks}


def _proposal_for_actor(owner, name, command):
    from proofgate_approvals.pack_ledger import ApprovePackAction

    action = _send(owner, f"demo-propose-{name}", command, "PROPOSE", OPERATOR)
    approval = ApprovePackAction(action.action_id, action.action_revision, action.payload_hash, action.scope_id)
    _send(owner, f"demo-approve-{name}", approval, "APPROVE", _APPROVER)
    return action


def _verify_for_actor(owner, name, action):
    from proofgate_packs.catalog import VerifyPackAction

    request = VerifyPackAction(action.action_id, action.action_revision, action.payload_hash, action.scope_id)
    return _send(owner, f"demo-verify-{name}", request, "VERIFY", OPERATOR)


def _command(kind, action, key):
    return kind(action.action_id, action.action_revision, action.payload_hash, action.scope_id, key)


def _submit(owner, kind, action, key, request_id):
    return _send(owner, request_id, _command(kind, action, key), "EXECUTE", OPERATOR)


def run_demo(data_dir, installation):
    """Hold Alfa orders and recover a single effect via the reopened owner."""
    release = release_record()
    fixture = _FictionalPurchases(data_dir)
    first, second = fixture.actions["OC101"], fixture.actions["OC102"]
    empty = fixture.ledger()["counts"]
    _expect(not any(empty.values()))
    impact = fixture.impact()
    _expect(impact["orders"] == ["OC101", "OC104"])
    with _owner(fixture.settings) as owner:
        # Both other suppliers retain the verified baseline decision.
        checked = fixture.verify(owner, "after-alfa", impact["orders"])
        current = fixture.initial | checked
        _expect({name: row.status for name, row in current.items()} == _AFTER_ALFA)
        _expect(all(any("CERTIFICATE_REVOKED" in check["reason_codes"] for check in row.checks)
                    for row in checked.values()))
        blocked = _submit(owner, ExecutePackAction, first, "a1-demo-purchase-OC101", "demo-execute-OC101")
        _expect((blocked.status, blocked.effect_outcome, blocked.receipt_id, blocked.effect_id)
                == ("BLOCKED", "NONE", None, None))
    no_effect = fixture.ledger()
    _expect(no_effect["counts"] == empty and no_effect["receipts"] == [] and no_effect["simulated_events"] == [])
    (blocked_decision,) = no_effect["execute_decisions"]
    _expect(blocked_decision["decision_id"] == blocked.decision_id
            and "CERTIFICATE_REVOKED" in blocked_decision["reason_codes"]
            and blocked.knowledge_cutoff_sequence >= fixture.revocation["recorded_sequence"])
    with _owner(fixture.settings) as owner:
        created = _submit(owner, ExecutePackAction, second, _KEY, "demo-execute-OC102")
        _expect((created.status, created.effect_outcome) == ("EXECUTED", "CREATED"))
        same_key = _submit(owner, ExecutePackAction, second, _KEY, "demo-repeat-OC102")
    observed = fixture.ledger()
    _expect(observed["counts"] == dict.fromkeys(_LEDGER, 1))
    _expect(len(observed["simulated_events"]) == 1
            and observed["simulated_events"][0]["action_id"] == second.action_id
            and observed["simulated_events"][0]["sequence"] == created.knowledge_cutoff_sequence + 1)
    _expect(observed["receipts"] == [{"receipt_id": created.receipt_id, "effect_id": created.effect_id,
                                     "decision_id": created.decision_id, "action_id": second.action_id,
                                     "adapter_id": "simulated_purchase"}])
    _expect({(row["action_id"], row["status"]) for row in observed["execute_decisions"]} == {
        (first.action_id, "BLOCKED"), (second.action_id, "VALIDATED"),
    } and len(observed["execute_decisions"]) == 2)
    _expect(all(row["release"] == fixture.settings.demo_release.proof()
                for row in observed["execute_decisions"]))
    with _owner(fixture.settings) as reopened:
        recovered = _submit(reopened, RecoverPackExecution, second, _KEY, "demo-recover-OC102")
    for receipt in (same_key, recovered):
        _expect((receipt.effect_outcome, receipt.receipt_id, receipt.effect_id, receipt.decision_id)
                == ("EXISTING", created.receipt_id, created.effect_id, created.decision_id))
    _expect(fixture.ledger() == observed)
    pointers = {row["action_id"]: row["current_decision_id"] for row in observed["action_pointers"]}
    _expect(pointers == {
        action.action_id: {"OC101": blocked.decision_id, "OC102": created.decision_id}.get(name, current[name].decision_id)
        for name, action in fixture.actions.items()
    })
    _expect(fixture.impact() == impact)
    with fixture.info.store_path.open("rb") as stream:
        store_sha256 = file_digest(stream, "sha256").hexdigest()
    return {"status": "A1_DEMO_ONLY_VERIFIED", "installation": installation, "release": release,
            "isolation": _sandbox_facts(), "workspace_id": fixture.info.workspace_id,
            "session_id": fixture.info.session_id, "store_sha256": store_sha256, "revocation": fixture.revocation,
            "impact": impact, "orders": release["read_verify_orders"],
            "baseline": {name: {"status": row.status, "decision_id": row.decision_id}
                         for name, row in fixture.initial.items()},
            "after_revocation": {name: {"status": row.status, "decision_id": row.decision_id}
                                 for name, row in current.items()},
            "OC101": asdict(blocked) | {"reason_codes": blocked_decision["reason_codes"]},
            "OC102": asdict(created), "same_key": asdict(same_key), "reopened": asdict(recovered),
            "after_oc101_counts": no_effect["counts"], "native_ledger": observed}
