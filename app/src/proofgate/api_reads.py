"""Authorize and read native resources inside the API coordinator's snapshot."""

from dataclasses import asdict, dataclass
from hashlib import sha256
import json

from proofgate.commands import CommandRejected
from proofgate_approvals.validation import _approval_binding
from proofgate_evaluation.persistence import read_evaluation
from proofgate_execution.ledger import find_effect
from proofgate_graph.history import Link, Ref
from proofgate_graph.outcomes import _check_index, _history_rows
from proofgate_graph.procurement import _action_target, _int64, _verified_proposal
from proofgate_graph.validation import utc_time
from proofgate_impact.changes import _TARGETS, _read_event
from proofgate_impact.persistence import latest_report
from proofgate_resolution.model import ResolveAuthority
from proofgate_resolution.resolution import Resolution

from .api_present import decision_envelope
from .api_protocol import ApiError, TrustedContext
from .api_responses import DECISION_HISTORY_LIMIT, DecisionHistory, ImpactReadCut, PriorDecision
from .api_v2_responses import CatalogPageRequest, catalog_page_position, page_cursor


_ROLE_WITNESS = {
    "agent": "READ", "reviewer": "READ", "operator": "VERIFY", "publisher": "PUBLISH_SOURCE",
    "approver_a": "APPROVE", "approver_b": "APPROVE",
}
_ACTION_ROWS = (
    "MATCH (a:Action {session_id:$session})-[:EXECUTES]->(p:PurchaseProposal {session_id:$session}) "
    "WHERE p.scope_id IN $scopes AND ($resource IS NULL OR a.action_id=$resource) "
    "RETURN DISTINCT a.action_id AS identity ORDER BY identity SKIP $offset LIMIT $probe"
)
_CHANGE_ROWS = (
    "MATCH (e:ChangeEvent {session_id:$session})-[:TARGETS]->(t) "
    "WHERE e.event_type IN $types AND e.recorded_sequence <= $cutoff AND t.session_id=$session "
    "AND ($resource IS NULL OR e.event_id=$resource) "
    "OPTIONAL MATCH (t)-[:APPROVES]->(p:PurchaseProposal {session_id:$session}) "
    "WITH e, t, CASE WHEN labels(t)=['Approval'] THEN p.scope_id ELSE t.scope_id END AS scope "
    "WHERE scope IN $scopes OR ($global_read AND scope IS NULL AND labels(t)<>['Approval']) "
    "RETURN DISTINCT e.event_id AS identity, e.recorded_sequence AS sequence "
    "ORDER BY sequence DESC, identity SKIP $offset LIMIT $probe"
)


def require_scope(request, scope: str) -> None:
    """Make an out-of-scope resource indistinguishable from a missing resource."""
    if not isinstance(scope, str) or scope not in request.scopes:
        raise CommandRejected("REFERENCE_MISSING")


def action_scope(history, action_id: str) -> str:
    """Find the scope of the exact proposal bound by the stored Action."""
    _, target = _action_target(history, Ref("Action", action_id))
    return history.require(target)["scope_id"]


def _fixture_scopes(settings):
    scopes = getattr(settings, "scope_universe", None)
    if scopes is not None:
        return frozenset(scopes)
    return frozenset(row["scope_id"] for row in settings.fixture.base["scope_registries"])


@dataclass(frozen=True)
class _Access:
    scopes: frozenset[str]
    universe: frozenset[str]


def _authorize(reader, request, settings, now, cutoff):
    witness = _ROLE_WITNESS.get(request.alias)
    source = settings.authority_sources.get(request.alias)
    universe = _fixture_scopes(settings)
    candidates = universe.intersection(request.scopes)
    if not witness or not source or not candidates:
        raise CommandRejected("UNAUTHORIZED")
    resolution = Resolution(reader, now, cutoff, settings.anchors, historical=False)
    scopes = frozenset(scope for scope in candidates if resolution.authority(
        ResolveAuthority(source, request.alias, witness, scope)
    ).status == "RESOLVED")
    if not scopes:
        raise CommandRejected("UNAUTHORIZED")
    return _Access(scopes, universe)


def _page(payload):
    page = getattr(payload, "page", 1)
    page_size = getattr(payload, "page_size", 50)
    if type(page) is not int or not 1 <= page < 2**63:
        raise CommandRejected("INVALID_COMMAND")
    if type(page_size) is not int or not 1 <= page_size <= 100:
        raise CommandRejected("INVALID_COMMAND")
    offset = (page - 1) * page_size
    if offset >= 2**63:
        raise CommandRejected("INVALID_COMMAND")
    return page, page_size, offset


def _native_rows(history, access, statement, resource, offset, probe, **params):
    return history.query(statement, {
        "session": history.session_id, "scopes": sorted(access.scopes),
        "resource": resource, "offset": offset, "probe": probe, **params,
    })


def _with_page(history, page, size, rows, load):
    return {"session_id": history.session_id, "page": page, "page_size": size,
            "has_more": len(rows) > size, "items": [load(row["identity"]) for row in rows[:size]]}


def _one_identity(rows):
    if not rows:
        raise CommandRejected("REFERENCE_MISSING")
    if len(rows) != 1:
        raise CommandRejected("INTEGRITY_ERROR")
    return rows[0]["identity"]


def _resource_id(request):
    identity = request.resource
    if not isinstance(identity, str) or not identity.strip():
        raise CommandRejected("INVALID_COMMAND")
    return identity


def _approval_scope(history, ref, row):
    action, proposal = _action_target(history, Ref("Action", row["action_id"]))
    if not _approval_binding(row, action, history.session_id, action["action_id"]):
        raise CommandRejected("INTEGRITY_ERROR")
    if history.links(ref, "APPROVES") != (Link("APPROVES", proposal),):
        raise CommandRejected("INTEGRITY_ERROR")
    return history.require(proposal)["scope_id"]


def _scoped_ref(history, ref):
    row = history.require(ref)
    match ref.label:
        case "Action":
            return action_scope(history, ref.id)
        case "Decision":
            return action_scope(history, row["action_id"])
        case "Approval":
            return _approval_scope(history, ref, row)
        case "PurchaseProposal":
            return _verified_proposal(history, ref, row)["scope_id"]
        case "ScopeRegistry":
            scope = row.get("scope_id")
            if not isinstance(scope, str) or not scope:
                raise CommandRejected("INTEGRITY_ERROR")
            return scope
        case "SourceVersion":
            return row.get("scope_id")
    return None


def _guard_refs(history, access, refs):
    for reference in sorted(set(refs)):
        scope = _scoped_ref(history, reference)
        if scope is not None:
            require_scope(access, scope)


def _path_refs(paths):
    return {ref for path in paths for edge in path for ref in (edge.source, edge.target)}


def _evaluation_refs(evaluation):
    record = evaluation.decision
    versions = (*evaluation.policy_versions, *evaluation.evidence_version_ids, *record.evaluation_authority_refs)
    return set(record.dependencies).union(
        (dep for check in evaluation.checks for dep in check.dependencies),
        (Ref("SourceVersion", identity) for identity in versions),
        (Ref("ScopeRegistry", identity) for identity in record.scope_revision_ids),
        _path_refs(evaluation.coverage.validated_paths),
    )


def _coverage_payload(report):
    return {
        "coverage_status": report.coverage_status, "complete": report.complete, "durable": report.durable,
        "checker_version": report.checker_version, "rule_versions": report.rule_versions,
        "limitations": report.limitations,
        "validated_paths": [[asdict(edge) for edge in path] for path in report.validated_paths],
    }


def _decision_data(history, access, row, budgets, *, evidence):
    evaluation = read_evaluation(history, row, budgets)
    _guard_refs(history, access, _evaluation_refs(evaluation))
    result = decision_envelope(evaluation)
    if evidence:
        result.update(checks=[asdict(check) for check in evaluation.checks],
                      coverage=_coverage_payload(evaluation.coverage))
    return result


def _prior_decisions(history, access, rows, budgets, scope_id):
    selected = rows[max(0, len(rows) - DECISION_HISTORY_LIMIT - 1):-1]
    entries = []
    for row in selected:
        try:
            if row["session_id"] != history.session_id:
                continue
            evaluation = read_evaluation(history, row, budgets)
            if not evaluation.coverage.durable:
                continue
            _guard_refs(history, access, _evaluation_refs(evaluation))
            original = evaluation.decision
            entries.append(PriorDecision(
                session_id=original.session_id, scope_id=scope_id, action_id=original.action_id,
                action_revision=original.action_revision, payload_hash=original.payload_hash,
                decision_id=original.decision_id, decision_sequence=original.decision_sequence,
                effective_at=original.effective_at,
                knowledge_cutoff_sequence=str(_int64(original.knowledge_cutoff_sequence, minimum=0)),
                status=original.status,
            ))
        except (CommandRejected, KeyError, TypeError, ValueError):
            continue
    entries.sort(key=lambda entry: (
        utc_time(entry.effective_at), int(entry.knowledge_cutoff_sequence), entry.decision_sequence,
    ))
    status = "UNAVAILABLE"
    if entries:
        partial = len(entries) != len(rows) - 1
        status = "PARTIAL" if partial else "RECORDED"
    return DecisionHistory(status=status, entries=entries).model_dump()


def _action_data(history, access, identity, budgets, *, evidence=False):
    action, target = _action_target(history, Ref("Action", identity))
    proposal = history.require(target)
    require_scope(access, proposal["scope_id"])
    rows = _history_rows(history, action)
    _check_index(action, rows)
    receipt = find_effect(history, action)
    decision = _decision_data(history, access, rows[-1], budgets, evidence=evidence) if rows else None
    result = {
        "session_id": history.session_id,
        **{field: action[field] for field in ("action_id", "proposal_id", "action_revision", "payload_hash")},
        **{field: proposal[field] for field in ("order_id", "scope_id", "amount_cents")},
        "action_state": action["state"], "current_decision_id": action.get("current_decision_id"),
        "decision": decision, "receipt_id": receipt.receipt_id if receipt else None,
        "receipt": asdict(receipt) if receipt else None,
    }
    if evidence:
        result["history"] = _prior_decisions(history, access, rows, budgets, proposal["scope_id"])
    return result


def _list_actions(history, access, request, settings):
    page, size, offset = _page(request.payload)
    rows = _native_rows(history, access, _ACTION_ROWS, None, offset, size + 1)
    return _with_page(history, page, size, rows,
                      lambda identity: _action_data(history, access, identity, settings.budgets))


def _detail_action(history, access, request, settings):
    identity = _one_identity(_native_rows(history, access, _ACTION_ROWS, _resource_id(request), 0, 2))
    return _action_data(history, access, identity, settings.budgets,
                        evidence=request.operation == "GET_EVIDENCE")


def _global_access(history, access):
    scopes = history.query(
        "MATCH (s:ScopeRegistry {session_id:$session}) RETURN DISTINCT s.scope_id AS scope",
        {"session": history.session_id},
    )
    return access.universe.union(row["scope"] for row in scopes).issubset(access.scopes)


def _change_rows(history, access, cutoff, resource, offset, probe):
    return _native_rows(history, access, _CHANGE_ROWS, resource, offset, probe,
                        types=sorted(_TARGETS), cutoff=cutoff, global_read=_global_access(history, access))


def _change_data(history, access, identity):
    change, _ = _read_event(history, identity)
    scope = _scoped_ref(history, change.target)
    if scope is None:
        if not _global_access(history, access):
            raise CommandRejected("REFERENCE_MISSING")
    else:
        require_scope(access, scope)
    row = history.require(Ref("ChangeEvent", change.id))
    return {
        "event_id": change.id, "event_type": change.type, "target": asdict(change.target),
        "scope_id": scope, "actor_id": row["actor_id"], "effective_at": row["effective_at"],
        "recorded_at": row["recorded_at"], "recorded_sequence": change.recorded_sequence,
    }


def _list_changes(history, access, request, cutoff):
    if type(request.payload) is CatalogPageRequest:
        return _change_cursor_page(history, access, request, cutoff)
    page, size, offset = _page(request.payload)
    rows = _change_rows(history, access, cutoff, None, offset, size + 1)
    return _with_page(history, page, size, rows, lambda identity: _change_data(history, access, identity))


def _change_cursor_page(history, access, request, cutoff):
    workspace = history._native_workspace()
    if not workspace or request.workspace_id not in (None, workspace):
        raise CommandRejected("REFERENCE_MISSING")
    context = TrustedContext(workspace, history.session_id, request.alias, request.scopes, request.operation)
    try:
        binding, expected, offset = catalog_page_position(request.payload, context)
        _int64(offset, minimum=0)
    except ApiError as error:
        raise CommandRejected(error.code) from error
    except ValueError as error:
        raise CommandRejected("INVALID_COMMAND") from error
    # Change rows are journaled and immutable. Bind the continuation to the
    # sequence predicate on this read and the permissions resolved again by the owner.
    position = [cutoff, sorted(access.scopes), _global_access(history, access)]
    digest = sha256(json.dumps(position, separators=(",", ":")).encode()).hexdigest()
    if expected is not None and expected != digest:
        raise CommandRejected("VERSION_CONFLICT")
    size = request.payload.page_size
    rows = _change_rows(history, access, cutoff, None, offset, size + 1)
    if expected is not None and not rows:
        raise CommandRejected("VERSION_CONFLICT")
    result = _with_page(history, offset // size + 1, size, rows, lambda identity: _change_data(history, access, identity))
    return result | {"knowledge_cutoff_sequence": str(cutoff),
                     "next_cursor": page_cursor(binding, digest, offset + size, result["has_more"])}


def _report_refs(report):
    actions = (
        *report.candidate_action_ids, *report.uncertain_action_ids, *report.independent_action_ids,
        *report.terminal_observation_ids, *report.analyzed_action_ids,
        *(path.action_id for path in report.path_records),
    )
    return _path_refs(path.edges for path in report.path_records).union(
        (Ref("Action", identity) for identity in actions),
        (Ref("ScopeRegistry", identity) for identity in report.affected_scope_revisions),
        (path.origin for path in report.path_records),
    )


def _impact(history, access, request, now, cutoff):
    identity = _one_identity(_change_rows(history, access, cutoff, _resource_id(request), 0, 2))
    change = _change_data(history, access, identity)
    try:
        report = latest_report(history, identity)
    except CommandRejected as error:
        if error.code == "REFERENCE_MISSING":
            raise CommandRejected("IMPACT_UNAVAILABLE") from error
        raise
    except (KeyError, TypeError, ValueError) as error:
        raise CommandRejected("IMPACT_REPORT_INTEGRITY") from error
    cut = _impact_read_cut(report, change, history.session_id, now, cutoff)
    _guard_refs(history, access, _report_refs(report))
    return asdict(report) | {"read_cut": cut.model_dump()}


def _impact_read_cut(report, change, session_id, now, cutoff):
    try:
        sequence = _int64(report.report_recorded_sequence)
        origin = _int64(report.recorded_sequence)
        evaluated = utc_time(report.evaluated_at)
        same_change = (report.change_id, report.session_id, origin) == (
            change["event_id"], session_id, change["recorded_sequence"],
        )
        if (not same_change or origin >= sequence or report.durable is not True
                or report.coverage_status not in ("COMPLETE", "INCOMPLETE")
                or evaluated < max(utc_time(change["effective_at"]), utc_time(change["recorded_at"]))):
            raise ValueError("Report is not bound to the native change")
    except (KeyError, TypeError, ValueError) as error:
        raise CommandRejected("IMPACT_REPORT_INTEGRITY") from error
    if sequence > cutoff or evaluated > now:
        raise CommandRejected("IMPACT_UNAVAILABLE")
    try:
        return ImpactReadCut(
            status="AT_READ_CUT" if (sequence, evaluated) == (cutoff, now) else "HISTORICAL",
            session_id=session_id, change_id=report.change_id, report_id=report.report_id,
            scope_id=change["scope_id"], effective_at=now.isoformat().replace("+00:00", "Z"),
            knowledge_cutoff_sequence=str(_int64(cutoff, minimum=0)),
        )
    except (KeyError, TypeError, ValueError) as error:
        raise CommandRejected("IMPACT_REPORT_INTEGRITY") from error


def read_operation(reader, request, settings, now, cutoff):
    """Dispatch the authorized operation in the existing Relate owner transaction."""
    history = reader.history
    if request.session_id != history.session_id:
        raise CommandRejected("REFERENCE_MISSING")
    access = _authorize(reader, request, settings, now, cutoff)
    match request.operation:
        case "LIST_ACTIONS":
            return _list_actions(history, access, request, settings)
        case "GET_ACTION" | "GET_EVIDENCE":
            return _detail_action(history, access, request, settings)
        case "LIST_CHANGES":
            return _list_changes(history, access, request, cutoff)
        case "GET_IMPACT":
            return _impact(history, access, request, now, cutoff)
    raise CommandRejected("INVALID_COMMAND")
