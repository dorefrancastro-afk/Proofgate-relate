"""Strict, allowlisted projections of replies from the native v2 catalog owner."""

from dataclasses import dataclass
from typing import Annotated, Literal

from pydantic import ConfigDict, Field, StringConstraints, TypeAdapter, ValidationError, model_validator

from proofgate_evaluation.model import decision_status
from proofgate_evaluation.pack_decisions import CheckReplyBinding, PackDecision, _digest, _json
from proofgate_evidence.integrity import EvidenceError, reject_sensitive, sha256
from proofgate_graph.history import Ref
from proofgate_graph.source_binding import _hex
from proofgate_proposals.operations import _identity
from proofgate_proposals.pack_actions import PackAction, _action_identity, _canonical_body
from proofgate_provenance.pack_coverage import (
    PackRouteComparison, validate_complete_verify_routes, validate_partial_verify_paths,
)

from .api_protocol import ApiError, TrustedContext
from .api_schemas import Digest, Identifier, NonnegativeInteger, PositiveInteger, StrictBody, UtcTimestamp
from .commands import CommandResult, ResultStatus


_MAX_ITEMS = 100
CATALOG_PAGE_LIMIT = _MAX_ITEMS
_REQUEST_ID = TypeAdapter(Identifier)
HexIdentity = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{32}$")]
Codes = Annotated[list[Identifier], Field(max_length=_MAX_ITEMS)]
CATALOG_CURSOR_PATTERN = r"^[0-9a-f]{64}\.[0-9a-f]{64}\.[1-9][0-9]{0,18}$"
CatalogCursor = Annotated[str, StringConstraints(max_length=149, pattern=CATALOG_CURSOR_PATTERN)]


class CatalogPageRequest(StrictBody):
    page_size: Annotated[int, Field(ge=1, le=CATALOG_PAGE_LIMIT)]
    cursor: CatalogCursor | None = None


class V2Error(StrictBody):
    code: Identifier
    message: Annotated[str, StringConstraints(min_length=1, max_length=160)]


class V2ErrorEnvelope(StrictBody):
    request_id: Identifier | None
    error: V2Error
    disposition: Literal["REJECTED", "UNAVAILABLE", "UNKNOWN"]
    recovery: Literal["INSPECT_BEFORE_RETRY"] | None = None


class V2Correlation(StrictBody):
    request_id: Identifier
    session_id: Identifier
    scope_id: Identifier


class V2PackEntry(StrictBody):
    model_config = ConfigDict(json_schema_extra={
        "if": {"required": ["status"], "properties": {"status": {"enum": ["SCHEDULED", "REVIEW_REQUIRED"]}}},
        "then": {"properties": {"action_types": {"maxItems": 0}}},
    })

    pack_id: Identifier
    version: PositiveInteger
    digest: Digest
    status: Literal["ACTIVE", "SCHEDULED", "REVIEW_REQUIRED"]
    publication_effective_at: UtcTimestamp
    publication_sequence: PositiveInteger
    action_types: Annotated[list[Identifier], Field(
        max_length=_MAX_ITEMS, description="Only ACTIVE packs may list action types.",
        json_schema_extra={"uniqueItems": True},
    )]

    @model_validator(mode="after")
    def check_action_types(self):
        if len(self.action_types) != len(set(self.action_types)):
            raise ValueError("A pack cannot list the same action type twice")
        if self.status != "ACTIVE" and self.action_types:
            raise ValueError("Only active packs may list action types")
        return self


class V2ActionTypes(V2Correlation):
    packs: Annotated[list[V2PackEntry], Field(
        max_length=_MAX_ITEMS, description="At most one version per pack_id for the requested scope.",
    )]

    @model_validator(mode="after")
    def check_pack_ids(self):
        if len(self.packs) != len({pack.pack_id for pack in self.packs}):
            raise ValueError("Discovery requires a single version per pack")
        return self


class V2ActionTypesPage(V2ActionTypes):
    next_cursor: CatalogCursor | None


class V2ProposalResult(V2Correlation):
    action_id: HexIdentity
    revision_id: HexIdentity
    action_revision: PositiveInteger
    payload_hash: Digest
    pack_id: Identifier
    pack_version: PositiveInteger
    pack_digest: Digest
    action_type: Identifier
    state: Literal["PROPOSED"]


class V2CheckResult(StrictBody):
    outcome: Literal["PASS", "FAIL", "UNKNOWN"]
    reason_codes: Codes


class V2Coverage(StrictBody):
    status: Literal["COMPLETE", "INCOMPLETE"]
    limitations: Codes
    validated_path_count: NonnegativeInteger


class V2VerifyResult(V2Correlation):
    action_id: HexIdentity
    revision_id: HexIdentity
    action_revision: PositiveInteger
    payload_hash: Digest
    decision_id: HexIdentity
    evaluation_operation: Literal["VERIFY"]
    status: Literal["VALIDATED", "BLOCKED", "REVIEW_REQUIRED"]
    effective_at: UtcTimestamp
    knowledge_cutoff_sequence: NonnegativeInteger
    coverage: V2Coverage
    checks: Annotated[list[V2CheckResult], Field(min_length=1, max_length=_MAX_ITEMS)]
    obligation_codes: Codes


class V2PublicationPath(StrictBody):
    change_id: Identifier
    relation: Literal["TARGETS"]
    source_version_id: Identifier


class V2PublicationDependency(StrictBody):
    source_label: Literal["Action", "Decision", "CheckResult"]
    source_id: Identifier
    relation: Literal["VERIFIED_BY", "DEPENDS_ON"]
    target_label: Literal["Decision", "CheckResult", "SourceVersion"]
    target_id: Identifier


class V2ReadDecision(V2VerifyResult):
    evidence_paths: Annotated[list[list[V2PublicationDependency]], Field(max_length=6000)]


class V2PublicationAffectedPath(StrictBody):
    action_id: Identifier
    edges: Annotated[list[V2PublicationDependency], Field(min_length=1, max_length=_MAX_ITEMS)]


class V2ImpactResult(V2Correlation):
    change_id: Identifier
    report_id: Digest
    report_sha256: Digest
    pack_id: Identifier
    target_path: V2PublicationPath
    effective_at: UtcTimestamp
    knowledge_cutoff_sequence: NonnegativeInteger
    recorded_sequence: PositiveInteger
    action_count: NonnegativeInteger
    universe_digest: Digest
    census_sha256: Digest
    index_manifest_sha256: Digest
    measured_queries: NonnegativeInteger
    coverage: Literal["INCOMPLETE", "COMPLETE"]
    candidate_hints: Codes
    affected_ids: Codes
    affected_paths: Annotated[list[V2PublicationAffectedPath], Field(max_length=6000)]
    independent_ids: Codes
    uncertain_ids: Codes
    terminal_ids: Codes
    limitations: Codes


class V2ReceiptResult(V2Correlation):
    """Allowlisted representation of a confirmed historical v2 simulation."""

    action_id: HexIdentity
    revision_id: HexIdentity
    action_revision: PositiveInteger
    payload_hash: Digest
    decision_id: Digest
    receipt_id: Digest
    effect_id: Digest
    event_id: Digest
    adapter_id: Identifier
    adapter_version: PositiveInteger
    effective_at: UtcTimestamp
    knowledge_cutoff_sequence: NonnegativeInteger
    recorded_sequence: PositiveInteger
    commit_observed_at: None
    effect_outcome: Literal["EXISTING"]

    @model_validator(mode="after")
    def _receipt_follows_its_cut(self):
        if self.recorded_sequence != self.knowledge_cutoff_sequence + 1:
            raise ValueError("Receipt sequence does not follow its execution cut")
        return self


@dataclass(frozen=True)
class V2OwnerReply:
    """Observation associated by the trusted owner adapter, never from request JSON."""

    context: TrustedContext
    command: object
    result: CommandResult


@dataclass(frozen=True)
class V2Projection:
    status_code: int
    body: V2Correlation | V2ErrorEnvelope


def _missing():
    raise ApiError(404, "REFERENCE_MISSING", "La sesión o el recurso solicitado no está disponible.")


def _require(condition):
    if not condition:
        raise ValueError("Unexpected native v2 result")


def _catalog_entries(value, scope):
    _require(type(value) is tuple)
    entries = []
    for pack in value:
        _require(type(pack) is dict)
        if pack.get("scope_id") != scope:
            _missing()
        types = pack["action_types"]
        _require(type(types) is tuple and len(types) <= _MAX_ITEMS)
        entries.append(V2PackEntry(
            pack_id=pack["pack_id"], version=pack["version"], digest=pack["digest"], status=pack["status"],
            publication_effective_at=pack["effective_at"], publication_sequence=pack["recorded_sequence"],
            action_types=list(types),
        ))
    return entries


def _catalog(value, command, correlation, context):
    _require(type(value) is tuple and len(value) <= CATALOG_PAGE_LIMIT)
    return V2ActionTypes(**correlation, packs=_catalog_entries(value, command.scope_id))


def _catalog_cursor_context(page, context):
    return _digest(_json([
        "proofgate.v2.catalog-page.1", context.workspace_id, context.session_id,
        context.principal_id, context.operation, sorted(context.scopes), page.page_size,
    ]))


def catalog_page_position(page, context):
    if type(page) is not CatalogPageRequest:
        raise ApiError(422, "INVALID_COMMAND", "La paginación no cumple el contrato.")
    page = CatalogPageRequest.model_validate(page.model_dump())
    binding = _catalog_cursor_context(page, context)
    if page.cursor is None:
        return binding, None, 0
    cursor_binding, digest, start = page.cursor.split(".")
    if cursor_binding != binding:
        _missing()
    offset = int(start)
    if offset % page.page_size:
        raise ApiError(422, "INVALID_COMMAND", "La posición no coincide con el tamaño de la página.")
    return binding, digest, offset


def page_cursor(binding, digest, end, has_more):
    return f"{binding}.{digest}.{end}" if has_more else None


def project_catalog_page(value, command, correlation, context, page):
    binding, expected_digest, start = catalog_page_position(page, context)
    entries = sorted(_catalog_entries(value, command.scope_id), key=lambda entry: entry.pack_id)
    _require(len({entry.pack_id for entry in entries}) == len(entries))

    # Commit to the complete public projection. Publication sequences belong
    # to each row and do not identify the owner's actual WorkCut.
    catalog_json = _json([entry.model_dump(mode="json") for entry in entries])
    reject_sensitive(catalog_json.encode("utf-8"))
    digest = _digest(catalog_json)
    if expected_digest is not None and (digest != expected_digest or start >= len(entries)):
        raise ApiError(409, "VERSION_CONFLICT", "El catálogo observado o su continuación cambió.")
    end = start + page.page_size
    next_cursor = page_cursor(binding, digest, end, end < len(entries))
    return V2ActionTypesPage(**correlation, packs=entries[start:end], next_cursor=next_cursor)


def _proposal(value, command, correlation, context):
    _require(type(value) is PackAction)
    if (value.workspace_id, value.session_id, value.scope_id) != (
        context.workspace_id, context.session_id, command.scope_id,
    ):
        _missing()
    _require((value.pack_id, value.action_type) == (command.pack_id, command.action_type)
             and type(value.action_revision) is int and value.action_revision == 1
             and value.previous_action_id is None)
    _canonical_body(value)
    origin = _identity("pack-proposal", context.session_id, context.workspace_id, correlation["request_id"])
    revision_id, action_id = _action_identity(context.workspace_id, context.session_id, origin, 1, value)
    _require((value.logical_proposal_id, value.revision_id, value.action_id) == (origin, revision_id, action_id))
    return V2ProposalResult(
        **correlation, action_id=value.action_id, revision_id=value.revision_id,
        action_revision=value.action_revision, payload_hash=value.payload_hash, pack_id=value.pack_id,
        pack_version=value.pack_version, pack_digest=value.pack_digest, action_type=value.action_type, state=value.state,
    )


def _bound_check_ids(value):
    bindings = value.check_bindings
    _require(type(bindings) is tuple and len(bindings) == len(value.checks))
    ids = set()
    for body, binding in zip(value.checks, bindings, strict=True):
        _require(type(binding) is CheckReplyBinding and binding.decision_id == value.decision_id
                 and binding.body_sha256 == _digest(_json(body)))
        _hex(binding.check_id, 64)
        ids.add(binding.check_id)
    _require(len(ids) == len(bindings))
    return ids


def _require_complete_coverage(value, check_ids):
    validate_complete_verify_routes(value.coverage, action_id=value.action_id, revision_id=value.revision_id,
                                    decision_id=value.decision_id)
    decision = Ref("Decision", value.decision_id)
    edges = value.coverage.observed_edges
    check_nodes = {ref.id for edge in edges for ref in (edge.source, edge.target) if ref.label == "CheckResult"}
    linked = {edge.target.id for edge in edges if edge.source == decision and edge.relation == "DEPENDS_ON"
              and edge.target.label == "CheckResult"}
    _require(check_nodes == linked == check_ids)


def _bound_obligation_codes(value):
    _require(type(value.obligations) is tuple)
    subject = {
        "action_id": value.action_id, "revision_id": value.revision_id,
        "action_revision": value.action_revision, "payload_hash": value.payload_hash,
    }
    codes = []
    for item in value.obligations:
        _require(type(item) is dict and all(
            type(item.get(field)) is type(expected) and item[field] == expected
            for field, expected in subject.items()
        ))
        codes.append(item["code"])
    return codes


def _verify(value, command, correlation, context):
    _require(type(value) is PackDecision and type(value.coverage) is PackRouteComparison)
    if (value.action_id, value.action_revision, value.payload_hash) != (
        command.action_id, command.action_revision, command.payload_hash,
    ):
        _missing()
    decision_id = _identity("pack-decision", context.session_id, context.workspace_id, correlation["request_id"])
    _require(value.decision_id == decision_id)
    return _verify_body(value, correlation)


def _read_decision(value, command, correlation, context):
    _require(type(value) is PackDecision and value.replayed is True)
    if value.action_id != command.action_id:
        _missing()
    verified = _verify_body(value, correlation)
    paths = [
        [V2PublicationDependency(source_label=edge.source.label, source_id=edge.source.id,
                                 relation=edge.relation, target_label=edge.target.label,
                                 target_id=edge.target.id) for edge in path]
        for path in value.coverage.validated_paths
        if len(path) >= 3 and path[-1].source.label == "CheckResult" and path[-1].target.label == "SourceVersion" and all(
            edge.source.label in ("Action", "Decision", "CheckResult")
            and edge.target.label in ("Decision", "CheckResult", "SourceVersion")
            and edge.relation in ("VERIFIED_BY", "DEPENDS_ON") for edge in path
        )
    ]
    return V2ReadDecision(**verified.model_dump(), evidence_paths=paths)


def _verify_body(value, correlation):
    coverage = value.coverage
    _require(type(coverage) is PackRouteComparison)
    _require(len(value.checks) <= _MAX_ITEMS and len(value.obligations) <= _MAX_ITEMS
             and len(coverage.limitations) <= _MAX_ITEMS)
    check_ids = _bound_check_ids(value)
    checks = [V2CheckResult(outcome=check["outcome"], reason_codes=check["reason_codes"])
              for check in value.checks]
    if coverage.complete:
        _require_complete_coverage(value, check_ids)
    else:
        validate_partial_verify_paths(coverage, action_id=value.action_id, revision_id=value.revision_id,
                                      decision_id=value.decision_id)
    _require(decision_status(checks, coverage_complete=coverage.complete) == value.status)
    return V2VerifyResult(
        **correlation, action_id=value.action_id, revision_id=value.revision_id,
        action_revision=value.action_revision, payload_hash=value.payload_hash, decision_id=value.decision_id,
        evaluation_operation="VERIFY", status=value.status, effective_at=value.effective_at,
        knowledge_cutoff_sequence=value.knowledge_cutoff_sequence,
        coverage=V2Coverage(status="COMPLETE" if coverage.complete else "INCOMPLETE",
                            limitations=list(coverage.limitations), validated_path_count=len(coverage.validated_paths)),
        checks=checks, obligation_codes=_bound_obligation_codes(value),
    )


def _read_impact(value, command, correlation, context):
    from proofgate_impact.publication_journal import JournaledPublicationImpact
    from proofgate_impact.publication_record import _census, publication_index_bytes

    _require(type(value) is JournaledPublicationImpact)
    report, position = value.observation.report, value.position
    if (report.workspace_id, report.session_id, report.scopes, report.change_id) != (
        context.workspace_id, context.session_id, (command.scope_id,), command.change_id,
    ):
        _missing()
    census_sha256 = _census(report)
    index = value.observation.reference.index
    _require(index.census_sha256 == census_sha256)
    (path,) = report.publication_target_path
    _require(position.recorded_sequence == report.cutoff + 1)
    return V2ImpactResult(
        **correlation, change_id=report.change_id, report_id=position.report_id,
        report_sha256=position.analyzed_report_sha256,
        pack_id=report.pack_id, target_path=V2PublicationPath(
            change_id=path.source.id, relation=path.relation, source_version_id=path.target.id,
        ), effective_at=report.effective_at,
        knowledge_cutoff_sequence=report.cutoff, recorded_sequence=position.recorded_sequence,
        action_count=report.action_count, universe_digest=report.universe_digest,
        census_sha256=census_sha256, index_manifest_sha256=sha256(publication_index_bytes(index)),
        measured_queries=report.native_queries, coverage=report.coverage_status,
        independent_ids=list(report.independent_ids), affected_ids=list(report.native_source_candidates),
        affected_paths=[V2PublicationAffectedPath(action_id=action_id, edges=[V2PublicationDependency(
            source_label=edge.source.label, source_id=edge.source.id, relation=edge.relation,
            target_label=edge.target.label, target_id=edge.target.id,
        ) for edge in edges]) for action_id, edges in report.native_source_paths],
        candidate_hints=list(report.publication_candidate_hints), uncertain_ids=list(report.uncertain_ids),
        terminal_ids=list(report.terminal_ids), limitations=list(report.limitations),
    )


# The same table defines the successful OpenAPI schemas and runtime projection.
SUCCESS = {
    "DISCOVER_PACKS": (200, V2ActionTypes, _catalog),
    "PROPOSE": (201, V2ProposalResult, _proposal),
    "VERIFY": (200, V2VerifyResult, _verify),
    "READ_DECISION": (200, V2ReadDecision, _read_decision),
    "READ_IMPACT": (200, V2ImpactResult, _read_impact),
}


_PUBLIC_ERRORS = {
    400: ("INVALID_REQUEST", "Solicitud no válida."),
    401: ("INVALID_CAPABILITY", "Se requiere una capacidad local válida."),
    403: ("UNAUTHORIZED", "No se admite esta operación con el contexto local."),
    404: ("REFERENCE_MISSING", "La sesión o el recurso solicitado no está disponible."),
    409: ("VERSION_CONFLICT", "La solicitud no coincide con el estado confirmado."),
    413: ("BODY_TOO_LARGE", "El cuerpo supera el límite admitido."),
    422: ("INVALID_COMMAND", "La solicitud no cumple el contrato de datos."),
    503: ("OWNER_UNAVAILABLE", "El dueño no confirmó un resultado disponible."),
}
_REJECTED_STATUS = {
    "UNAUTHORIZED": 403,
    "REFERENCE_MISSING": 404, "SESSION_MISMATCH": 404,
    "VERSION_CONFLICT": 409, "PAYLOAD_CHANGED": 409, "ACTION_TERMINAL": 409,
    "STALE_EVALUATION_CUT": 409, "DUPLICATE_REQUEST": 409, "DUPLICATE_KEY_CONFLICT": 409, "IMPACT_REPORT_STALE": 409,
    "INVALID_COMMAND": 422, "INVALID_ACTION_TYPE": 422, "INVALID_PAYLOAD": 422,
    "NOT_READY": 503, "QUEUE_FULL": 503, "CLOCK_UNAVAILABLE": 503, "INTEGRITY_ERROR": 503,
}
_UNKNOWN_CODES = frozenset({"WAIT_TIMEOUT", "COMMIT_UNKNOWN"})


def _public_request_id(value):
    try:
        identity = _REQUEST_ID.validate_python(value)
        reject_sensitive(identity.encode("utf-8"))
    except (EvidenceError, UnicodeError, ValidationError):
        return None
    return identity


def v2_error(request_id, status, *, unavailable_operation=False, unknown=False):
    """Use fixed public errors, without including raw owner codes or messages."""
    status = 503 if unavailable_operation or unknown else status
    code, message = _PUBLIC_ERRORS[status]
    disposition = "UNAVAILABLE" if status == 503 else "REJECTED"
    recovery = None
    if unavailable_operation:
        code, message = "V2_OPERATION_UNAVAILABLE", "La operación carece de integración con el dueño v2."
    if unknown:
        code, message = "OUTCOME_UNKNOWN", "El estado durable quedó sin confirmar."
        disposition, recovery = "UNKNOWN", "INSPECT_BEFORE_RETRY"
    return V2Projection(status, V2ErrorEnvelope(
        request_id=_public_request_id(request_id), error=V2Error(code=code, message=message),
        disposition=disposition, recovery=recovery,
    ))


def project_v2_transport_error(request_id, error: ApiError):
    """Normalize a transport rejection that occurred before owner admission."""
    return v2_error(request_id, error.status if error.status in _PUBLIC_ERRORS else 503)


def project_v2_owner_failure(request_id, result: CommandResult, *, may_commit: bool):
    if result.status is ResultStatus.REJECTED and result.code not in _UNKNOWN_CODES:
        return v2_error(request_id, _REJECTED_STATUS.get(result.code, 503))
    if result.status is ResultStatus.FAILED and result.code == "WORKER_UNAVAILABLE":
        return v2_error(request_id, 503)
    return v2_error(request_id, 503, unknown=may_commit)
