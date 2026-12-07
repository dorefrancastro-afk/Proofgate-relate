"""Read or recheck one authorized historical VERIFY in the existing Relate owner.

The recheck uses the recorded cut within the same read transaction. Export
custody and replay from a portable store have separate admission.
"""

from collections.abc import Mapping
from dataclasses import asdict, dataclass
from importlib.metadata import PackageNotFoundError, version
from platform import python_version

import relate

from proofgate.api_protocol import TrustedContext
from proofgate.commands import CommandRejected
from proofgate.storage import StoreUnavailable
from proofgate_evaluation.declarative import ApprovalTarget, evaluate_plan
from proofgate_evaluation.model import decision_status
from proofgate_evaluation.pack_decisions import (
    _EVALUATOR, _check_fields, _coverage_contract_version, _digest, _evidence_obligations, _json, _read_proof,
    pack_check_ids,
)
from proofgate_evaluation.pack_preparation import (
    PreparedPackEvaluation, _action_contract, _native_approvals, _select_evidence,
)
from proofgate_evaluation.persistence import _encode_edges
from proofgate_evaluation.rules import RuleCheck
from proofgate_graph.history import Ref
from proofgate_graph.source_binding import _hex
from proofgate_graph.validation import utc_time
from proofgate_graph.versioned import VersionedCatalog, VersionedStore
from proofgate_impact.pack_impact import PackImpactLimits, _ReadBudget
from proofgate_packs.catalog import CompileCatalogPlan, _resolve_catalog
from proofgate_packs.registry import CORE_CONTRACT_VERSION, OPERATOR_REGISTRY_VERSION
from proofgate_proposals.pack_actions import _canonical_body, read_action
from proofgate_provenance.pack_contract import EvidenceCut, build_pack_coverage_plan
from proofgate_provenance.pack_coverage import compare_pack_routes
from proofgate_provenance.pack_routes import read_pack_route_ref
from proofgate_provenance.routes import RouteEdge
from proofgate_resolution.authority import read_authority_data
from proofgate_resolution.model import ResolveAuthority
from proofgate_resolution.resolution import Resolution
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import WorkCut, owner_cut

from .integrity import EvidenceError, _MAX_JSON, decode_json, identifier, sha256
from .v2_dossier import HistoricalCheckObservation, HistoricalVerifyProjection
from .v2_manifest import (
    HistoricalMetadataManifest, HistoricalRuntimePins, _decision_fields, _validate_cut,
    _validate_decision, prepare_historical_manifest,
)


_LIMITS = PackImpactLimits()
_SUBJECT = ("workspace_id", "session_id", "scope_id", "action_id", "revision_id",
            "action_revision", "payload_hash")
_DECISION_MATCH = (
    "(d:Decision {workspace_id:$workspace,session_id:$session,scope_id:$scope,decision_id:$decision})"
)


@dataclass(frozen=True)
class HistoricalVerifySelection:
    scope_id: str
    action_id: str
    revision_id: str
    action_revision: int
    payload_hash: str
    decision_id: str


@dataclass(frozen=True)
class HistoricalVerifyRecheck:
    header: HistoricalMetadataManifest
    differing_check_ids: tuple[str, ...]
    status_matches: bool
    obligations_match: bool


def _same_fields(record, expected):
    return type(record) is dict and all(
        type(record.get(key)) is type(value) and record[key] == value for key, value in expected.items()
    )


def _require(condition, code="V2_HISTORICAL_UNPROVEN"):
    if not condition:
        raise EvidenceError(code)


def _authorized_source(catalog, selection, context, authority_sources):
    if (type(catalog) is not VersionedCatalog or not isinstance(catalog._store, VersionedStore)
            or not catalog._store._in_transaction or catalog._store._catalog_writable
            or catalog._store.durability != "full"):
        raise EvidenceError("V2_HISTORICAL_OWNER_READ_REQUIRED")
    if (type(selection) is not HistoricalVerifySelection or type(context) is not TrustedContext
            or (context.workspace_id, context.session_id) != (
                catalog._context["workspace"], catalog._context["session"],
            )
            or context.operation != "EXPORT" or type(context.scopes) is not frozenset
            or not identifier(selection.scope_id) or selection.scope_id not in context.scopes
            or not identifier(context.principal_id) or not isinstance(authority_sources, Mapping)):
        raise EvidenceError("UNAUTHORIZED", 403)
    source = authority_sources.get((context.principal_id, selection.scope_id))
    if not identifier(source):
        raise EvidenceError("UNAUTHORIZED", 403)
    return source


def _validate_selection(selection):
    try:
        for value in (selection.action_id, selection.revision_id, selection.decision_id):
            _hex(value, 32)
        _hex(selection.payload_hash, 64)
        if type(selection.action_revision) is not int or not 1 <= selection.action_revision < 2**63:
            raise ValueError
    except ValueError:
        raise EvidenceError("V2_HISTORICAL_SELECTION_INVALID") from None


def _current_access(catalog, reader, selection, actor, source, cut, anchors):
    if reader.history._native_workspace() != catalog._context["workspace"]:
        raise EvidenceError("UNAUTHORIZED", 403)
    rows = catalog._execute(
        "MATCH (e:ChangeEvent {session_id:$session}) WHERE e.recorded_sequence <= $cutoff "
        "RETURN 1 AS found LIMIT $probe",
        cutoff=cut.recorded_sequence, probe=_LIMITS.max_events + 1,
    )
    if len(rows) > _LIMITS.max_events:
        raise EvidenceError("V2_HISTORICAL_READ_LIMIT", 503)
    resolution = Resolution(reader, cut.effective_at, cut.recorded_sequence, anchors, historical=False)
    grant = resolution.authority(ResolveAuthority(source, actor, "EXPORT", selection.scope_id))
    if grant.status != "RESOLVED" or grant.selected_version_id is None:
        raise EvidenceError("UNAUTHORIZED", 403)
    version = reader.version(grant.selected_version_id)
    try:
        data = decode_json(version.raw_content) if version else {}
    except EvidenceError:
        raise EvidenceError("UNAUTHORIZED", 403) from None
    roles = data.get("roles") if type(data) is dict else None
    if (version is None or version.scope_id != selection.scope_id
            or type(roles) is not list or not all(identifier(role) for role in roles)
            or data.get("principal_type") != "human" or "agent" in roles
            or not any(role in roles for role in ("reviewer", "operator"))):
        raise EvidenceError("UNAUTHORIZED", 403)


def _read_decision(catalog, selection):
    params = {"scope": selection.scope_id, "decision": selection.decision_id}
    rows = catalog._execute(
        f"MATCH {_DECISION_MATCH} RETURN labels(d) AS labels, properties(d) AS record LIMIT 2", **params,
    )
    if not rows:
        raise EvidenceError("REFERENCE_MISSING", 404)
    _require(len(rows) == 1 and rows[0]["labels"] == ["Decision"])
    row = rows[0]["record"]
    if not _same_fields(row, {
        "workspace_id": catalog._context["workspace"], "session_id": catalog._context["session"],
        "scope_id": selection.scope_id, "action_id": selection.action_id, "decision_id": selection.decision_id,
        "revision_id": selection.revision_id, "action_revision": selection.action_revision,
        "payload_hash": selection.payload_hash, "evaluation_operation": "VERIFY",
    }):
        raise EvidenceError("REFERENCE_MISSING", 404)
    links = catalog._execute(
        f"MATCH (a)-[:VERIFIED_BY]->{_DECISION_MATCH} RETURN labels(a) AS labels, "
        "a.workspace_id AS workspace, a.session_id AS session, a.scope_id AS scope, a.action_id AS action LIMIT 2",
        **params,
    )
    _require(links == [{"labels": ["Action"], **catalog._context, "scope": selection.scope_id,
                        "action": selection.action_id}])
    sequence = row.get("decision_sequence")
    _require(type(sequence) is int and 1 <= sequence < 2**63)
    slot = catalog._execute(
        "MATCH (n:Decision {workspace_id:$workspace,session_id:$session,scope_id:$scope,"
        "action_id:$action,decision_sequence:$sequence}) RETURN n.decision_id AS id LIMIT 2",
        scope=selection.scope_id, action=selection.action_id, sequence=sequence,
    )
    _require(slot == [{"id": selection.decision_id}])
    return row


def _proof_at_cut(row, current):
    fields = _decision_fields(row)
    _validate_cut(fields)
    _validate_decision(fields)
    _require(fields["evaluator_version"] == _EVALUATOR, "V2_HISTORICAL_RUNTIME_INCOMPATIBLE")
    at = utc_time(fields["effective_at"])
    cutoff = fields["knowledge_cutoff_sequence"]
    _require(at <= current.effective_at and cutoff <= current.recorded_sequence
             and row.get("evaluated_at") == fields["effective_at"], "V2_HISTORICAL_CUT_INVALID")
    raw = row.get("evaluation_contract_json")
    _require(type(raw) is str and len(raw.encode("utf-8")) <= _MAX_JSON)
    proof = _read_proof(row)
    require_record = {key: value for key, value in row.items()
                      if key not in ("evaluation_contract_json", "evaluation_contract_sha256")}
    _require(_json(proof) == raw and _same_fields(proof.get("record"), require_record))
    _require(fields["coverage_status"] == "COMPLETE" and proof.get("limitations") == []
             and proof.get("plan_limitations") == [], "V2_HISTORICAL_COVERAGE_INCOMPLETE")
    return proof, WorkCut(at, cutoff)


def _historical_verify_grant(reader, row, cut, anchors):
    witnesses = decode_json(row["evaluation_authority_refs_json"])
    actor, scope = row["evaluation_principal_id"], row["scope_id"]
    _require(identifier(actor) and type(witnesses) is list and 0 < len(witnesses) <= _LIMITS.max_nodes
             and all(identifier(item) for item in witnesses) and witnesses == sorted(set(witnesses)))
    sources = set()
    for identity in witnesses:
        version = reader.version(identity)
        _require(version is not None and version.kind == "AUTHORITY")
        data = read_authority_data(version.raw_content)
        if data.actor_id == actor and "VERIFY" in data.operations:
            sources.add(version.source_id)
    resolution = Resolution(reader, cut.effective_at, cut.recorded_sequence, anchors, historical=True)
    matching = []
    for source in sorted(sources):
        command = ResolveAuthority(source, actor, "VERIFY", scope)
        grant = resolution.authority(command)
        if (grant.status == "RESOLVED" and grant.selected_version_id
                and {grant.selected_version_id, *grant.authority_version_ids} == set(witnesses)):
            matching.append(command)
    _require(len(matching) == 1, "V2_HISTORICAL_AUTHORITY_UNPROVEN")
    return tuple(Ref("SourceVersion", identity) for identity in witnesses), matching[0]


def _historical_authority(reader, row, cut, anchors):
    authority, _ = _historical_verify_grant(reader, row, cut, anchors)
    return authority


def _historical_plan(catalog, reader, row, cut, anchors):
    action = read_action(catalog, row["action_id"], row["scope_id"])
    _require(_same_fields(row, {field: getattr(action, field) for field in _SUBJECT}))
    _require(action.pack_id == row["pack_id"])
    environment = _canonical_body(action).get("environment")
    plan = _resolve_catalog(catalog, CompileCatalogPlan(action.pack_id, action.scope_id, action.action_type, environment),
                            cut, reader, anchors)
    keys = ("pack_id", "pack_version", "pack_digest", "scope_revision", "effective_at", "knowledge_cutoff_sequence")
    _require(_same_fields(row, {field: getattr(plan, field) for field in keys}), "V2_HISTORICAL_PACK_UNPROVEN")
    _require(action.pack_version <= plan.pack_version and (
        action.pack_version < plan.pack_version or action.pack_digest == plan.pack_digest
    ), "V2_HISTORICAL_PACK_UNPROVEN")
    return action, plan


def _historical_coverage(catalog, reader, action, row, plan, cut, anchors, *,
                         evidence_requests=None, selector_links=None, coverage_version=1):
    # Resolve the same inputs as the mounted VERIFY path at the recorded
    # cut. The selected facts can also be used for an explicit read-only recheck.
    pack, contract = _action_contract(catalog, action, plan.pack_version, plan.pack_digest)
    if (action.pack_version, action.pack_digest) != (plan.pack_version, plan.pack_digest):
        _, original = _action_contract(catalog, action, action.pack_version, action.pack_digest)
        _require(original == contract, "V2_HISTORICAL_PACK_UNPROVEN")
    resolution = Resolution(reader, cut.effective_at, cut.recorded_sequence, anchors, historical=True)
    fields = _canonical_body(action)
    if coverage_version == 2:
        if evidence_requests is None:
            evidence_requests = []
        if selector_links is None:
            selector_links = []
    evidence = _select_evidence(reader, resolution, fields, plan, pack, (), None,
                                requests=evidence_requests, selector_links=selector_links)
    approvals, grants = _native_approvals(catalog, reader, action, plan, cut, anchors)
    proof_cut = EvidenceCut(action.workspace_id, action.session_id, action.scope_id,
                            plan.effective_at, cut.recorded_sequence)
    coverage = build_pack_coverage_plan(
        action, plan, row["decision_id"], pack_check_ids(plan, row["decision_id"]),
        evidence=evidence, evidence_cut=proof_cut, approvals=approvals, approval_grants=dict(grants),
        selector_links=tuple(selector_links or ()) if coverage_version == 2 else (),
        evidence_requests=tuple(evidence_requests or ()) if coverage_version == 2 else (),
    )
    _require(coverage.complete, "V2_HISTORICAL_COVERAGE_INCOMPLETE")
    return coverage, fields, evidence, approvals, grants


@dataclass(frozen=True)
class _VerifiedHistoricalCheck:
    observation: HistoricalCheckObservation
    body: dict


def _verified_check_rows(catalog, row, plan, proof):
    """Yield original bodies and metadata only after checking each native row."""
    fingerprints = proof["checks"]
    identities = pack_check_ids(plan, row["decision_id"])
    _require(type(fingerprints) is list and len(fingerprints) == len(identities) > 0)
    by_id = dict(fingerprints)
    _require(set(by_id) == set(identities.values()))
    statuses = []
    binding = {field: row[field] for field in (*_SUBJECT, "decision_id", "evaluator_version",
                                               "evaluated_at", "effective_at", "knowledge_cutoff_sequence")}
    for rule in plan.rules:
        ref = Ref("CheckResult", identities[rule.rule_id, rule.version])
        check = read_pack_route_ref(catalog, ref, expected_scope=row["scope_id"])
        _require(_same_fields(check, binding | {"rule_id": rule.rule_id, "rule_revision": rule.version,
                                                "rule_sha256": rule.rule_sha256}))
        raw = check["check_result_json"]
        _require(type(raw) is str and len(raw.encode("utf-8")) <= _MAX_JSON
                 and _digest(raw) == check["check_result_sha256"] and _digest(_json(check)) == by_id[ref.id])
        outcome = check["outcome"]
        body = decode_json(raw)
        _require(type(body) is dict and outcome in ("PASS", "FAIL", "UNKNOWN") and body.get("outcome") == outcome)
        statuses.append(RuleCheck(outcome))
        yield _VerifiedHistoricalCheck(
            HistoricalCheckObservation(ref.id, rule.rule_id, rule.version, rule.rule_sha256, outcome, by_id[ref.id]),
            body,
        )
    _require(decision_status(statuses, coverage_complete=True) == row["status"])


def _verify_checks(catalog, row, plan, proof):
    return tuple(item.observation for item in _verified_check_rows(catalog, row, plan, proof))


def _verify_routes(catalog, row, proof, coverage, authority, *, limits=_LIMITS):
    _require(_coverage_contract_version(proof) == coverage.coverage_version)
    if coverage.coverage_version == 2:
        _require(_json(proof["selector_dependencies"]) == _json([asdict(item) for item in coverage.selector_dependencies]))
    _require(proof["expected_at_plan"] == _encode_edges(coverage.expected_edges)
             and _json(proof["planned_inputs"]) == _json([asdict(check) for check in coverage.checks]))
    authority_edges = (RouteEdge(coverage.decision, "DEPENDS_ON", ref) for ref in authority)
    expected = tuple(sorted((*coverage.expected_edges, *authority_edges)))
    _require(0 < len(expected) <= limits.max_edges and len(set(expected)) == len(expected))
    shape = _encode_edges(expected)
    _require(proof["expected"] == shape and proof["observed"] == shape)
    checked = compare_pack_routes(catalog, coverage.root, expected, expected_scope=row["scope_id"],
                                  decision_id=coverage.decision.id, max_nodes=limits.max_nodes,
                                  max_edges=limits.max_edges)
    _require(checked.complete and proof["paths"] == [_encode_edges(path) for path in checked.validated_paths],
             "V2_HISTORICAL_COVERAGE_INCOMPLETE")
    return _digest(_json(proof["paths"]))


def _runtime_pins(row, pins_by_contract):
    pins = pins_by_contract.get(row["evaluation_contract_sha256"]) if isinstance(pins_by_contract, Mapping) else None
    _require(type(pins) is HistoricalRuntimePins, "V2_HISTORICAL_RUNTIME_UNPROVEN")
    _require((pins.core_contract_version, pins.operator_registry_version)
             == (CORE_CONTRACT_VERSION, OPERATOR_REGISTRY_VERSION), "V2_HISTORICAL_RUNTIME_INCOMPATIBLE")
    return pins


def _recheck_runtime(pins, lock_bytes):
    try:
        relate_version = version("relate-db")
    except PackageNotFoundError:
        raise EvidenceError("V2_HISTORICAL_RUNTIME_INCOMPATIBLE") from None
    _require(pins.python_version == python_version() and pins.relate_version == relate_version
             and pins.software_lock_sha256 == sha256(lock_bytes), "V2_HISTORICAL_RUNTIME_INCOMPATIBLE")


def _reconstruct(action, plan, cut, inputs, row, proof, projection):
    coverage, fields, evidence, approvals, grants = inputs
    target = ApprovalTarget(action.action_id, action.revision_id, action.action_revision, action.payload_hash)
    evaluation = evaluate_plan(plan, fields, evidence, session_id=action.session_id,
                               approval_snapshot=approvals, approval_target=target)
    prepared = PreparedPackEvaluation(action, plan, cut, approvals, grants, tuple(sorted(evidence.items())), evaluation)
    differences = []
    for rule, check, archived in zip(plan.rules, evaluation.checks, projection.checks, strict=True):
        rebuilt = _check_fields(prepared, rule, check, archived.check_id, row["decision_id"])
        if _digest(_json(rebuilt)) != archived.row_sha256:
            differences.append(archived.check_id)
    obligations = [asdict(item) for item in evaluation.obligations]
    obligations.extend(_evidence_obligations(prepared, coverage))
    return HistoricalVerifyRecheck(
        projection.header, tuple(differences),
        decision_status((item.check for item in evaluation.checks), coverage.complete) == row["status"],
        _json(obligations) == _json(proof["obligations"]),
    )


def _inspect_historical_verify(catalog, selection, context, *, authority_sources, anchors, clock,
                               runtime_pins_by_contract, runtime_lock_bytes=None):
    """Return allowlisted native VERIFY witnesses without exporting a store.

    Authority sources, clock, anchors and independently obtained runtime pins
    are supplied by the owner. Runtime pins are keyed by the exact recorded
    decision contract hash. No header is generated from missing witnesses.
    """
    try:
        source = _authorized_source(catalog, selection, context, authority_sources)
        _validate_selection(selection)
        budget = _ReadBudget(catalog._store, _LIMITS)
        view = VersionedCatalog(budget, context.workspace_id)
        reader = EvidenceReader(budget)
        current = owner_cut(reader, clock)
        _require(type(current.recorded_sequence) is int and 0 <= current.recorded_sequence < 2**63,
                 "V2_HISTORICAL_CUT_INVALID")
        _current_access(view, reader, selection, context.principal_id, source, current, anchors)
        row = _read_decision(view, selection)
        proof, cut = _proof_at_cut(row, current)
        pins = _runtime_pins(row, runtime_pins_by_contract)
        if runtime_lock_bytes is not None:
            _recheck_runtime(pins, runtime_lock_bytes)
        action, plan = _historical_plan(view, reader, row, cut, anchors)
        authority = _historical_authority(reader, row, cut, anchors)
        inputs = _historical_coverage(view, reader, action, row, plan, cut, anchors,
                                      coverage_version=_coverage_contract_version(proof))
        checks = _verify_checks(view, row, plan, proof)
        coverage = inputs[0]
        paths_sha256 = _verify_routes(view, row, proof, coverage, authority)
        header = prepare_historical_manifest(row, pins)
        selectors = coverage.selector_dependencies if coverage.coverage_version == 2 else None
        result = HistoricalVerifyProjection(header, checks, paths_sha256, selector_dependencies=selectors)
        if runtime_lock_bytes is not None:
            budget._check_time()
            result = _reconstruct(action, plan, cut, inputs, row, proof, result)
        budget._check_time()
        return result
    except (StoreUnavailable, relate.RelateError, TimeoutError):
        raise EvidenceError("V2_HISTORICAL_READ_UNAVAILABLE", 503) from None
    except CommandRejected as error:
        if error.code == "QUERY_BUDGET_EXHAUSTED":
            raise EvidenceError("V2_HISTORICAL_READ_LIMIT", 503) from None
        raise EvidenceError("V2_HISTORICAL_UNPROVEN") from None
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
        raise EvidenceError("V2_HISTORICAL_UNPROVEN") from None


def read_historical_verify_projection(catalog, selection, context, *, authority_sources, anchors, clock,
                                      runtime_pins_by_contract) -> HistoricalVerifyProjection:
    """Project the linked documents from the owner's authorized historical read."""
    return _inspect_historical_verify(
        catalog, selection, context, authority_sources=authority_sources, anchors=anchors, clock=clock,
        runtime_pins_by_contract=runtime_pins_by_contract,
    )


def recheck_historical_verify(catalog, selection, context, *, authority_sources, anchors, clock,
                              runtime_pins_by_contract, runtime_lock_bytes: bytes) -> HistoricalVerifyRecheck:
    """Compare semantic VERIFY within the authorized read transaction at its recorded cut.

    Runtime lock bytes must come from the caller's trusted runtime. This
    operation has no snapshot, output path, writer or effect admission.
    """
    _require(type(runtime_lock_bytes) is bytes and 0 < len(runtime_lock_bytes) <= _MAX_JSON,
             "V2_HISTORICAL_RUNTIME_INCOMPATIBLE")
    return _inspect_historical_verify(
        catalog, selection, context, authority_sources=authority_sources, anchors=anchors, clock=clock,
        runtime_pins_by_contract=runtime_pins_by_contract, runtime_lock_bytes=runtime_lock_bytes,
    )


def read_historical_verify(catalog, selection, context, *, authority_sources, anchors, clock,
                           runtime_pins_by_contract) -> HistoricalMetadataManifest:
    """Return the metadata header using the same owner-bound read."""
    return read_historical_verify_projection(
        catalog, selection, context, authority_sources=authority_sources, anchors=anchors,
        clock=clock, runtime_pins_by_contract=runtime_pins_by_contract,
    ).header
