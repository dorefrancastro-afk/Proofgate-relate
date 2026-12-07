"""Re-evaluate exact decision context on a read-only native Relate snapshot."""

from contextlib import contextmanager
from dataclasses import asdict, dataclass, replace
import json

import relate

from proofgate.commands import CommandRejected
from proofgate.replay_inspect import _ReadOnlyStore, _SnapshotHistory, _ledger_counts
from proofgate.replay_seed import load_fixture
from proofgate.storage import StoreUnavailable, _READ_SESSION
from proofgate_evaluation.model import EVALUATOR_VERSION, EvaluationResult, decision_status
from proofgate_evaluation.persistence import _decode_edges, _full_contract, _load_proof, _reasons, read_evaluation
from proofgate_evaluation.planning import plan_evaluation
from proofgate_execution.ledger import _inspect_layout, find_effect
from proofgate_graph.history import Ref
from proofgate_graph.outcomes import CheckResultRecord, _check_index, _decision_inputs, _history_rows
from proofgate_graph.procurement import _action_target
from proofgate_graph.repository import GraphStore
from proofgate_graph.validation import utc_time
from proofgate_provenance.coverage import compare
from proofgate_provenance.routes import RouteEdge
from proofgate_resolution.authority import read_authority_data
from proofgate_resolution.model import ResolveAuthority
from proofgate_resolution.resolution import Resolution
from proofgate_resolution.storage import EvidenceReader
from proofgate_revalidation.comparison import _fields as comparison_fields

from .archive_records import archived_inputs
from .integrity import DOCUMENTS, EvidenceError, sha256


_BUDGETS = {"max_nodes": 2000, "max_edges": 6000}
_HISTORICAL_FIELDS = ("session_id", "decision_id", "effective_at", "knowledge_cutoff_sequence", "evaluator_version")


class _HistoricalStore(_ReadOnlyStore):
    _version_params = GraphStore._version_params
    _find_version = GraphStore._find_version


@dataclass(frozen=True)
class _Snapshot:
    reader: EvidenceReader
    evaluation: EvaluationResult
    proposal: dict
    proposal_ref: Ref
    receipt: object
    at: object
    anchors: tuple


@contextmanager
def _sanitize_errors():
    try:
        yield
    except CommandRejected as error:
        raise EvidenceError(error.code) from None
    except (KeyError, TypeError, ValueError, AttributeError, StoreUnavailable, relate.Error, TimeoutError):
        raise EvidenceError("HISTORICAL_EVIDENCE_UNAVAILABLE") from None


def _reader(connection, session_id):
    _inspect_layout(connection.execute)
    if connection.execute(_READ_SESSION).data() != [{"id": session_id}]:
        raise EvidenceError("SESSION_MISMATCH", status=404)
    store = _HistoricalStore(session_id, connection)
    reader = EvidenceReader(store)
    reader.history = _SnapshotHistory(store)
    return reader


def _read_original(history, row):
    if row.get("evaluator_version") != EVALUATOR_VERSION:
        raise EvidenceError("INCOMPATIBLE_EVALUATOR")
    observed = read_evaluation(history, row, _BUDGETS)
    visibility = observed.coverage
    recorded = _load_proof(row)
    if not visibility.durable or set(visibility.observed_edges) != set(_decode_edges(recorded["observed_at_record"])):
        raise EvidenceError("HISTORICAL_ROUTE_INTEGRITY")
    if visibility.coverage_status != observed.decision.coverage_status:
        raise EvidenceError("HISTORICAL_ROUTE_INTEGRITY")
    return observed


def _time(reader, record):
    cutoff = record.knowledge_cutoff_sequence
    if type(cutoff) is not int or not 0 <= cutoff <= reader.cutoff():
        raise EvidenceError("HISTORICAL_CUTOFF_UNAVAILABLE")
    if cutoff and not reader.history.find("ChangeEvent", {"recorded_sequence": cutoff}):
        raise EvidenceError("HISTORICAL_CUTOFF_UNAVAILABLE")
    return utc_time(record.effective_at)


def _authorize_historical(reader, record, scope, at, anchors):
    sources = _recorded_authority_sources(reader, record)
    resolution = Resolution(reader, at, record.knowledge_cutoff_sequence, anchors, historical=True)
    accepted = [source for source in sources if _exact_grant(resolution, source, record, scope)]
    if len(accepted) != 1:
        raise EvidenceError("HISTORICAL_AUTHORITY_UNPROVEN")


def _recorded_authority_sources(reader, record):
    if not record.evaluation_authority_refs or record.evaluation_operation not in {"VERIFY", "EXECUTE"}:
        raise EvidenceError("HISTORICAL_AUTHORITY_UNPROVEN")
    sources = set()
    for identity in record.evaluation_authority_refs:
        witness = reader.version(identity)
        if witness is None or witness.kind != "AUTHORITY":
            raise EvidenceError("HISTORICAL_AUTHORITY_UNPROVEN")
        data = read_authority_data(witness.raw_content)
        if data.actor_id == record.evaluation_principal_id and record.evaluation_operation in data.operations:
            sources.add(witness.source_id)
    return sources


def _exact_grant(resolution, source, record, scope):
    grant = resolution.authority(ResolveAuthority(source, record.evaluation_principal_id, record.evaluation_operation, scope))
    if grant.status != "RESOLVED" or not grant.selected_version_id:
        return False
    observed = {grant.selected_version_id, *grant.authority_version_ids}
    return observed == set(record.evaluation_authority_refs)


def _snapshot(connection, session_id, decision_id):
    reader = _reader(connection, session_id)
    history = reader.history
    row = history.get(Ref("Decision", decision_id))
    if row is None:
        raise EvidenceError("REFERENCE_MISSING", status=404)
    evaluation = _read_original(history, row)
    original = evaluation.decision
    action, proposal_ref = _action_target(history, Ref("Action", original.action_id))
    rows = _history_rows(history, action)
    _check_index(action, rows)
    if row not in rows:
        raise EvidenceError("HISTORICAL_DECISION_INTEGRITY")
    proposal = history.require(proposal_ref)
    at = _time(reader, original)
    anchors = load_fixture().anchors
    _authorize_historical(reader, original, proposal["scope_id"], at, anchors)
    receipt = find_effect(history, action)
    if receipt is not None and receipt.decision_id != decision_id:
        receipt = None
    return _Snapshot(reader, evaluation, proposal, proposal_ref, receipt, at, anchors)


def _json_safe(value):
    return json.loads(json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False))


def _semantic(evaluation):
    return _json_safe(comparison_fields(evaluation, {}, None, None, include_evaluated_at=False))


def _documents(snapshot):
    evaluation = snapshot.evaluation
    documents = archived_inputs(snapshot.reader, evaluation, snapshot.proposal, snapshot.proposal_ref,
                                snapshot.anchors, snapshot.at)
    documents.update({
        "decision.json": {"record": asdict(evaluation.decision), "checks": [asdict(check) for check in evaluation.checks],
                          "semantic": _semantic(evaluation)},
        "paths.json": asdict(evaluation.coverage),
        "receipt.json": asdict(snapshot.receipt) if snapshot.receipt else None,
    })
    origin = documents["agent_run.json"]["mode"]
    core = {field: getattr(evaluation.decision, field) for field in _HISTORICAL_FIELDS}
    metadata = {**core, "origin_mode": origin, "limitations": list(evaluation.coverage.limitations)}
    return _json_safe({"metadata": metadata, "documents": documents})


def project(connection, session_id, decision_id):
    """Produce JSON-safe archival documents from the owner's closed store copy."""
    with _sanitize_errors():
        return _documents(_snapshot(connection, session_id, decision_id))


def _mapped_refs(plan, original):
    prior = {item.rule_id: Ref("CheckResult", item.check_id) for item in original.checks}
    return {Ref("CheckResult", item.check_id): prior[item.rule_id] for item in plan.checks if item.rule_id in prior}


def _rebuild_checks(plan, aliases, session):
    checks = []
    for check in plan.checks:
        identity = Ref("CheckResult", check.check_id)
        fields = vars(check) | {"check_id": aliases.get(identity, identity).id,
                                "dependencies": tuple(sorted(aliases.get(ref, ref) for ref in check.dependencies))}
        checks.append(CheckResultRecord(**fields, session_id=session))
    return tuple(checks)


def _mapped_contract(plan, aliases, record, checks):
    edges = tuple(RouteEdge(aliases.get(edge.source, edge.source), edge.relation, aliases.get(edge.target, edge.target))
                  for edge in plan.coverage_plan.expected_edges)
    mapped = replace(plan.coverage_plan, expected_edges=tuple(sorted(edges)))
    staged = replace(record, dependencies=tuple(Ref("CheckResult", check.check_id) for check in checks),
                     scope_revision_ids=plan.scope_revisions)
    _, links = _decision_inputs(staged, Ref("Decision", record.decision_id))
    with_authority = replace(staged, dependencies=tuple(link.target for link in links if link.relation == "DEPENDS_ON"))
    return _full_contract(mapped, with_authority), with_authority


def _recompute(snapshot):
    original = snapshot.evaluation
    record = original.decision
    plan = plan_evaluation(snapshot.reader, record.action_id, record.action_revision, record.payload_hash,
                           snapshot.at, record.knowledge_cutoff_sequence, snapshot.anchors,
                           record.evaluation_authority_refs, record.decision_id, historical=True)
    aliases = _mapped_refs(plan, original)
    checks = _rebuild_checks(plan, aliases, record.session_id)
    contract, staged = _mapped_contract(plan, aliases, record, checks)
    coverage = replace(compare(snapshot.reader.history, contract, **_BUDGETS), durable=True)
    decision = replace(staged, status=decision_status(checks, coverage.complete),
                       reason_codes=_reasons(checks, coverage), coverage_status=coverage.coverage_status)
    return EvaluationResult(decision, checks, coverage, plan.policy_versions, plan.evidence_version_ids)


def _diff(expected, observed):
    return [{"field": name, "expected": expected.get(name), "observed": observed.get(name)}
            for name in sorted(expected.keys() | observed.keys())
            if name not in expected or name not in observed or expected[name] != observed[name]]


def _document_digest(value):
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return sha256(raw)


def _compare_documents(expected, archived):
    original = expected["documents"]
    native = archived["documents"]
    if original.keys() != native.keys():
        raise EvidenceError("INCOMPLETE_HISTORICAL_PROJECTION")
    differences = []
    for name in ("metadata", *DOCUMENTS):
        left, right = (expected, archived) if name == "metadata" else (original, native)
        before, after = _document_digest(left[name]), _document_digest(right[name])
        if before != after:
            differences.append({"field": f"archive.{name}", "expected_sha256": before, "observed_sha256": after})
    return differences


def _ledger(history):
    receipts, effects = _ledger_counts(history)
    return {"receipts": receipts, "effects": effects}


def replay(connection, session_id, decision_id, expected):
    """Recompute the archived semantics and prove the native ledger was unchanged."""
    with _sanitize_errors():
        snapshot = _snapshot(connection, session_id, decision_id)
        before = _ledger(snapshot.reader.history)
        archived = _documents(snapshot)
        observed = _semantic(_recompute(snapshot))
        target = expected["documents"]["decision.json"]["semantic"]
        after = _ledger(snapshot.reader.history)
        differences = _compare_documents(expected, archived) + _diff(target, observed)
        if before != after:
            differences.append({"field": "ledger", "expected": before, "observed": after})
        return {"status": "error" if differences else "passed", "expected": target, "observed": observed,
                "differences": differences, "ledger_before": before, "ledger_after": after,
                "receipt": archived["documents"]["receipt.json"]}
