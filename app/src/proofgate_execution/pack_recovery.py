"""Inspect historical v2 execution in an existing owner read transaction.

Internal only. The coordinator and clients have no registration for this
reader. It cannot bind a key, replay a write or resume an uncertain attempt.
"""

from collections import defaultdict
from dataclasses import asdict, dataclass, replace
import json
from typing import Literal

import relate

from proofgate.commands import CommandRejected
from proofgate.storage import StoreUnavailable
from proofgate_approvals.pack_authority import bound_action
from proofgate_evaluation.pack_decisions import (
    _EVALUATOR, _EXECUTION_BLOCKERS, _authority, _digest, _json, _read_proof, pack_check_id,
)
from proofgate_evaluation.pack_preparation import _action_contract
from proofgate_evaluation.persistence import _decode_edges, _encode_edges
from proofgate_graph.history import Ref
from proofgate_graph.procurement import _int64
from proofgate_graph.source_binding import _hex, _text
from proofgate_graph.validation import utc_time
from proofgate_graph.versioned import VersionedCatalog
from proofgate_packs.catalog import _rule_reference
from proofgate_packs.manifest import _rule_members
from proofgate_packs.registry import SIMULATION_ADAPTERS
from proofgate_packs.selection import select_rules
from proofgate_proposals.pack_actions import _canonical_body, _check_acknowledgement, read_action
from proofgate_provenance.pack_coverage import compare_pack_routes
from proofgate_provenance.pack_routes import _same_check_cut, read_pack_route_ref
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import owner_cut

from .demo_release import _release_proof
from .ledger import _identity
from .pack_admission import _verify_historical_admission
from .pack_commit_contract import _SUBJECT, _key_fields
from .pack_inspection import _operator_authority, _operator_source
from .pack_ledger import pack_effect_ids, pack_key_binding


@dataclass(frozen=True)
class PackRecoveryOutcome:
    effect_outcome: Literal["EXISTING", "NONE", "UNKNOWN"]
    error: str | None = None
    receipt_id: str | None = None
    decision_id: str | None = None
    effect_id: str | None = None
    event_id: str | None = None
    effective_at: str | None = None
    knowledge_cutoff_sequence: int | None = None
    recorded_sequence: int | None = None
    commit_observed_at: None = None
    adapter_id: str | None = None
    adapter_version: int | None = None


def _require(condition):
    if not condition:
        raise CommandRejected("EXECUTION_LEDGER_INTEGRITY")


def _same_fields(record, expected):
    _require(type(record) is dict and all(
        type(record.get(field)) is type(value) and record[field] == value for field, value in expected.items()
    ))


_KEY_BY_HASH = (
    "MATCH (n:ExecutionKey {session_id:$session,key_hash:$key}) "
    "RETURN labels(n) AS labels, properties(n) AS record LIMIT 2"
)
_KEY_BY_ACTION = (
    "MATCH (n:ExecutionKey {session_id:$session,action_id:$action}) "
    "RETURN labels(n) AS labels, properties(n) AS record LIMIT 2"
)
_POSITIVE_EXECUTES = (
    "MATCH (d:Decision {session_id:$session,action_id:$action,evaluation_operation:'EXECUTE',status:'VALIDATED'}) "
    "RETURN labels(d) AS labels, properties(d) AS record LIMIT 2"
)
_LEDGER_NODES = {
    "ExecutionReceipt": ("receipt_id", "OR (n.session_id=$session AND n.action_id=$action)"),
    "SimulatedExecution": ("effect_id", "OR (n.session_id=$session AND n.action_id=$action)"),
    "ChangeEvent": ("event_id", ""),
}
_NODE_IDS = {"Action": "action_id", "Decision": "decision_id"} | {
    label: field for label, (field, _) in _LEDGER_NODES.items()
}
_LEDGER_RELATIONS = ["HAS_RECEIPT", "AUTHORIZED_BY", "FOR_ACTION", "PRODUCED_RECEIPT"]


def _one(rows, label):
    if not rows:
        return None
    _require(len(rows) == 1 and rows[0]["labels"] == [label] and type(rows[0]["record"]) is dict)
    return rows[0]["record"]


def _ledger_row(catalog, label, identity, legacy_identity, action_id):
    field, action_clause = _LEDGER_NODES[label]
    rows = catalog._execute(
        f"MATCH (n:{label}) WHERE n.{field} IN [$identity,$legacy] {action_clause} "
        "RETURN labels(n) AS labels, properties(n) AS record LIMIT 2",
        identity=identity, legacy=legacy_identity, action=action_id,
    )
    return _one(rows, label)


def _require_key_binding(record, binding):
    expected = _key_fields(binding)
    if any(type(record.get(field)) is not type(value) or record[field] != value
           for field, value in expected.items()):
        raise CommandRejected("DUPLICATE_KEY_CONFLICT")


def _key_row(catalog, binding):
    requested = _one(catalog._execute(_KEY_BY_HASH, key=binding.key_hash), "ExecutionKey")
    if requested is not None:
        _require_key_binding(requested, binding)
    original = _one(catalog._execute(_KEY_BY_ACTION, action=binding.action_id), "ExecutionKey")
    if requested is not None:
        _require(original is not None and original == requested)
        _same_fields(original, _key_fields(binding))
        return requested
    if original is None:
        return None
    # A free retry key may refer to the one existing attempt for this action.
    # Verify that attempt's saved key and fingerprint without binding the retry.
    _hex(original.get("key_hash"), 64)
    _require(original["key_hash"] != binding.key_hash)
    _same_fields(original, _key_fields(replace(binding, key_hash=original["key_hash"])))
    return original


def _incident(catalog, node, incoming, *, action_only=False):
    field = _NODE_IDS[node.label]
    anchor = f"(n:{node.label} {{workspace_id:$workspace,session_id:$session,{field}:$identity}})"
    path = f"{anchor}<-[r]-(p)" if incoming else f"{anchor}-[r]->(p)"
    restrict = (
        " WHERE type(r) IN $relations OR 'ExecutionReceipt' IN labels(p) "
        "OR 'SimulatedExecution' IN labels(p) OR p.event_type='SIMULATED_EXECUTION'"
        if action_only else ""
    )
    filters = {"relations": _LEDGER_RELATIONS} if action_only else {}
    rows = catalog._execute(
        f"MATCH {path}{restrict} RETURN type(r) AS relation, labels(p) AS labels, "
        "properties(p) AS record LIMIT 4",
        identity=node.id, **filters,
    )
    neighbors = []
    for row in rows:
        labels, record = row["labels"], row["record"]
        _require(len(labels) == 1 and labels[0] in _NODE_IDS)
        label = labels[0]
        _same_fields(record, {"workspace_id": catalog._context["workspace"], "session_id": catalog._context["session"]})
        neighbor = Ref(label, record[_NODE_IDS[label]])
        _hex(neighbor.id, 32 if label == "Action" else 64)
        neighbors.append((row["relation"], neighbor))
    return sorted(neighbors)


def _receipt_links(catalog, action, receipt, effect, event, decision, action_links):
    _require(action_links == ([("FOR_ACTION", effect), ("TARGETS", event)], [("HAS_RECEIPT", receipt)]))
    for node, inbound, outbound in (
        (receipt, [("HAS_RECEIPT", action), ("PRODUCED_RECEIPT", effect)], [("AUTHORIZED_BY", decision)]),
        (effect, [], [("FOR_ACTION", action), ("PRODUCED_RECEIPT", receipt)]),
        (event, [], [("TARGETS", action)]),
    ):
        _require(_incident(catalog, node, True) == inbound and _incident(catalog, node, False) == outbound)


def _historical_checks(action, record, pack):
    """Derive receipt coordinates from the saved pack, independently of the proof."""
    _require(record.get("evaluator_version") == _EVALUATOR)
    body = _canonical_body(action)
    selected, _, problems = select_rules(
        pack, action_type=action.action_type, scope_id=action.scope_id, environment=body.get("environment"),
    )
    _require(not problems and 0 < len(selected) <= 2000)
    members = _rule_members(pack.manifest, pack.documents)
    rules = {(item["rule_id"], item["version"]): members[item["rule_id"], item["version"]] for item in selected}
    checks = {
        key: Ref("CheckResult", pack_check_id(
            action.workspace_id, action.session_id, record["decision_id"], *key, digest,
        ))
        for key, (_, digest) in rules.items()
    }
    revision = Ref("ActionRevision", action.revision_id)
    result = {}
    for (rule_id, version), (rule, digest) in rules.items():
        dependencies = {(entry["id"], entry["version"]) for entry in rule["requires"]}
        _require(dependencies <= checks.keys())
        rule_ref = Ref("RuleVersion", _rule_reference(pack.pack_id, rule_id, version).identity)
        coordinates = {"rule_id": rule_id, "rule_revision": version, "rule_sha256": digest}
        targets = {revision, rule_ref, *(checks[dependency] for dependency in dependencies)}
        result[checks[rule_id, version].id] = coordinates, targets
    return result


def _check_receipt_check(record, check, identity, fingerprint, coordinates):
    _require(type(check) is dict and _same_check_cut(record, check))
    _same_fields(check, coordinates | {"check_id": identity, "outcome": "PASS"})
    raw = check.get("check_result_json")
    _require(type(raw) is str and _digest(raw) == check.get("check_result_sha256"))
    body = json.loads(raw)
    _require(type(body) is dict and body.get("outcome") == "PASS" and _json(body) == raw)
    _require(_digest(_json(check)) == fingerprint)


def _check_historical_proof(catalog, action, decision, record, pack):
    scope = action.scope_id
    proof = _read_proof(record)
    _require(_json(proof) == record["evaluation_contract_json"])
    _same_fields(proof["record"], {field: value for field, value in record.items()
                                  if field not in {"evaluation_contract_json", "evaluation_contract_sha256"}})
    expected = _decode_edges(proof["expected"])
    _require(not proof["limitations"] and not proof["obligations"]
             and _decode_edges(proof["observed"]) == expected)
    authority_json = record["evaluation_authority_refs_json"]
    ids = json.loads(authority_json)
    _require(type(ids) is list and _json(ids) == authority_json)
    authority_ids = tuple(ids)
    authorities = _authority(catalog, authority_ids, scope)
    _require(authority_ids == tuple(ref.id for ref in authorities))
    checks = dict(proof["checks"])
    _require(0 < len(checks) == len(proof["checks"]) <= 2000)
    historical = _historical_checks(action, record, pack)
    direct = {edge.target for edge in expected if edge.source == decision and edge.relation == "DEPENDS_ON"}
    _require(set(authorities) <= direct
             and checks.keys() == historical.keys() == {ref.id for ref in direct if ref.label == "CheckResult"})
    check_targets = defaultdict(set)
    for edge in expected:
        if (edge.source.label == "CheckResult" and edge.relation == "DEPENDS_ON"
                and edge.target.label in ("ActionRevision", "RuleVersion", "CheckResult")):
            check_targets[edge.source.id].add(edge.target)
    for identity, fingerprint in checks.items():
        coordinates, targets = historical[identity]
        _require(check_targets[identity] == targets)
        check = read_pack_route_ref(catalog, Ref("CheckResult", identity), expected_scope=scope)
        _check_receipt_check(record, check, identity, fingerprint, coordinates)

    comparison = compare_pack_routes(catalog, Ref("Action", action.action_id), expected,
                                     expected_scope=scope, decision_id=decision.id)
    _require(comparison.complete
             and proof.get("paths") == [_encode_edges(path) for path in comparison.validated_paths])


def _historical_attempt(catalog, binding, action, decision, references, cut):
    receipt, effect, event = references
    decision_id = decision["decision_id"]
    _hex(decision_id, 64)
    decision_ref = Ref("Decision", decision_id)
    subject = {field: getattr(binding, field) for field in _SUBJECT}
    _same_fields(decision, subject | {
        "evaluation_principal_id": binding.principal_id, "evaluation_operation": "EXECUTE",
        "status": "VALIDATED", "coverage_status": "COMPLETE", "pack_id": action.pack_id,
    })
    _int64(decision["decision_sequence"])
    _int64(decision["pack_version"])
    _hex(decision["pack_digest"], 64)
    _text(decision["scope_revision"])
    historical_sequence = _int64(decision["knowledge_cutoff_sequence"], minimum=0)
    effective_at = decision["effective_at"]
    _require(type(effective_at) is str and decision.get("evaluated_at") == effective_at
             and utc_time(effective_at) <= cut.effective_at and historical_sequence < cut.recorded_sequence)
    pack, (_, adapter) = _action_contract(catalog, action, decision["pack_version"], decision["pack_digest"])
    _require(binding.adapter == (adapter["id"], adapter["version"]))
    current = read_pack_route_ref(catalog, Ref("Action", action.action_id), expected_scope=action.scope_id)
    _same_fields(current, subject | {"state": "EXECUTED", "current_decision_id": decision_id})
    _check_historical_proof(catalog, action, decision_ref, decision, pack)
    attempt = subject | {
        "adapter_id": binding.adapter[0], "adapter_version": binding.adapter[1], "decision_id": decision_id,
        "receipt_id": receipt.id, "effect_id": effect.id, "recorded_sequence": historical_sequence + 1,
        "effective_at": effective_at, "knowledge_cutoff_sequence": historical_sequence,
    }
    event_fields = {
        "workspace_id": action.workspace_id, "session_id": action.session_id, "event_id": event.id,
        "event_type": "SIMULATED_EXECUTION", "actor_id": binding.principal_id, "effective_at": effective_at,
        "recorded_at": effective_at, "recorded_sequence": historical_sequence + 1,
        "details": _json({key: attempt[key] for key in ("decision_id", "receipt_id", "effect_id")}),
    }
    return decision_ref, attempt, event_fields


def _verify_event_position(catalog, event, cut):
    sequence = _int64(event["recorded_sequence"])
    _require(sequence <= cut.recorded_sequence)
    rows = catalog._execute(
        "MATCH (e:ChangeEvent {session_id:$session,recorded_sequence:$sequence}) RETURN e.event_id AS id LIMIT 2",
        sequence=sequence,
    )
    _require(rows == [{"id": event["event_id"]}])


def _terminal_without_effect(catalog, action, cut):
    # A verified replacement is a durable terminal fence for this exact
    # revision. An idle snapshot of an open action is not a fence.
    if action.state != "CANCELLED":
        return False
    rows = catalog._execute(
        "MATCH (n:ActionRevision {workspace_id:$workspace,session_id:$session,scope_id:$scope})"
        "-[:SUPERSEDES]->(:ActionRevision {workspace_id:$workspace,session_id:$session,revision_id:$revision}), "
        "(a:Action)-[:EXECUTES]->(n), "
        "(e:ChangeEvent {workspace_id:$workspace,session_id:$session,scope_id:$scope,event_type:'PACK_ACTION_REPLACED'})"
        "-[:TARGETS]->(a) RETURN a.action_id AS successor, labels(a) AS labels, properties(e) AS event LIMIT 2",
        scope=action.scope_id, revision=action.revision_id,
    )
    if not rows:
        return False
    _require(len(rows) == 1)
    successor = read_action(catalog, rows[0]["successor"], action.scope_id)
    event = rows[0]["event"]
    _text(event["actor_id"])
    _require(utc_time(event["effective_at"]) <= cut.effective_at
             and event["effective_at"] == event["recorded_at"])
    _hex(event["event_id"], 32)
    details = json.loads(event["details"])
    current = asdict(successor)
    _check_acknowledgement(rows[0]["labels"], event, current, details)
    _require(successor.previous_action_id == action.action_id
             and _json(details["result"]) == _json(asdict(replace(successor, state="PROPOSED"))))
    _verify_event_position(catalog, event, cut)
    ref = Ref("ChangeEvent", event["event_id"])
    _require(not _incident(catalog, ref, True)
             and _incident(catalog, ref, False) == [("TARGETS", Ref("Action", successor.action_id))])
    rows = catalog._execute(
        "MATCH (:Action {workspace_id:$workspace,session_id:$session,action_id:$action})-[:VERIFIED_BY]->(d) "
        "WHERE d.evaluation_operation='EXECUTE' AND d.status='VALIDATED' RETURN 1 AS found LIMIT 1",
        action=action.action_id,
    )
    _require(not rows)
    return True


def _recover(catalog, binding, action, cut, reviewed_rule_sha256=None, *, demo_proof=None, demo=None):
    action_ref = Ref("Action", action.action_id)
    refs = tuple(Ref(label, identity) for label, identity in zip(_LEDGER_NODES, pack_effect_ids(binding), strict=True))
    rows = tuple(_ledger_row(catalog, ref.label, ref.id, _identity(kind, action.session_id, action.action_id),
                             action.action_id)
                 for ref, kind in zip(refs, ("receipt", "effect", "event"), strict=True))
    key = _key_row(catalog, binding)
    decision = _one(catalog._execute(_POSITIVE_EXECUTES, action=action.action_id), "Decision")
    action_links = tuple(_incident(catalog, action_ref, incoming, action_only=True) for incoming in (True, False))
    if key is None and decision is None and not any(rows) and not any(action_links):
        if _terminal_without_effect(catalog, action, cut):
            return PackRecoveryOutcome("NONE")
        return PackRecoveryOutcome("UNKNOWN", "RECOVERY_FENCE_UNVERIFIED")
    _require(key is not None and decision is not None and all(rows))
    decision_ref, attempt, event = _historical_attempt(catalog, binding, action, decision, refs, cut)
    _same_fields(rows[0], attempt)
    _same_fields(rows[1], attempt | {"event_id": refs[2].id})
    _same_fields(rows[2], event)
    _verify_event_position(catalog, event, cut)
    _receipt_links(catalog, action_ref, *refs, decision_ref, action_links)
    if _EXECUTION_BLOCKERS and demo_proof is None:
        return PackRecoveryOutcome("UNKNOWN", _EXECUTION_BLOCKERS[0])
    if demo is not None:
        rule = demo.rule()
        _same_fields(decision, {"pack_id": rule.pack_id, "pack_version": rule.pack_version,
                                "pack_digest": rule.pack_sha256, "scope_revision": rule.scope_revision})
    _verify_historical_admission(catalog, decision, _read_proof(decision), reviewed_rule_sha256, demo_proof=demo_proof)
    return PackRecoveryOutcome("EXISTING", receipt_id=refs[0].id, decision_id=decision_ref.id,
                               effect_id=refs[1].id, event_id=refs[2].id, effective_at=attempt["effective_at"],
                               knowledge_cutoff_sequence=attempt["knowledge_cutoff_sequence"],
                               recorded_sequence=event["recorded_sequence"],
                               adapter_id=attempt["adapter_id"], adapter_version=attempt["adapter_version"])


def recover_pack_execution(catalog, request, context, idempotency_key, *, operator_sources, anchors, clock,
                           reviewed_rule_sha256=None, demo=None):
    """Authorize current access and correlate the original attempt in the owner snapshot."""
    if (not isinstance(catalog, VersionedCatalog) or not catalog._store._in_transaction
            or catalog._store._catalog_writable or catalog._store.durability != "full"):
        raise CommandRejected("READ_TRANSACTION_REQUIRED")
    try:
        reader = EvidenceReader(catalog._store)
        source = _operator_source(catalog, request, context, operator_sources)
        cut = owner_cut(reader, clock)
        _operator_authority(reader, request.scope_id, context.principal_id, source, cut, anchors)
        action = bound_action(catalog, request)
        _, (_, adapter) = _action_contract(catalog, action, action.pack_version, action.pack_digest)
        adapter_ref = (adapter["id"], adapter["version"])
        if adapter_ref not in SIMULATION_ADAPTERS:
            raise CommandRejected("ADAPTER_NOT_EXECUTABLE")
        demo_proof = _release_proof(demo, catalog, action, context.principal_id, adapter=adapter_ref)
        if demo_proof is not None:
            if reviewed_rule_sha256 is not None:
                raise CommandRejected("EXECUTION_APPLICABILITY_CONFLICT")
            reviewed_rule_sha256 = demo.rule().digest()
        binding = pack_key_binding(action, context.principal_id, adapter_ref, idempotency_key)
        return _recover(catalog, binding, action, cut, reviewed_rule_sha256, demo_proof=demo_proof, demo=demo)
    except CommandRejected as error:
        if error.code in {"UNAUTHORIZED", "SESSION_MISMATCH", "INVALID_COMMAND", "INVALID_IDEMPOTENCY_KEY",
                          "PAYLOAD_CHANGED"}:
            raise
        if error.code in {"DUPLICATE_KEY_CONFLICT", "CLOCK_UNAVAILABLE", "EXECUTION_APPLICABILITY_UNREVIEWED"}:
            return PackRecoveryOutcome("UNKNOWN", error.code)
        return PackRecoveryOutcome("UNKNOWN", "EXECUTION_LEDGER_INTEGRITY")
    except (StoreUnavailable, relate.RelateError, TimeoutError):
        return PackRecoveryOutcome("UNKNOWN", "RECOVERY_READ_UNAVAILABLE")
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
        return PackRecoveryOutcome("UNKNOWN", "EXECUTION_LEDGER_INTEGRITY")
