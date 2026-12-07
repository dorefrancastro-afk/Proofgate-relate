"""OpenAPI projections of the JSON emitted by the native API adapter."""

from dataclasses import dataclass
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, TypeAdapter

from proofgate_execution.model import SimulatedReceipt
from proofgate_graph.history import Ref
from proofgate_graph.outcomes import CheckResultRecord
from proofgate_impact.model import ImpactReport
from proofgate_provenance.routes import RouteEdge

from .api_schemas import Digest, Identifier, PositiveInteger, RouteSpec, Scenario, StrictBody, UtcTimestamp
from .api_v2_responses import CatalogCursor


ActionState = Literal["PROPOSED", "REVIEW_REQUIRED", "BLOCKED", "VALIDATED", "CANCELLED", "EXECUTED"]
DecisionState = Literal["VALIDATED", "BLOCKED", "REVIEW_REQUIRED"]
CoverageState = Literal["COMPLETE", "INCOMPLETE"]


class _Correlation(BaseModel):
    request_id: str | None = None


class DecisionSummary(_Correlation):
    decision_id: str
    session_id: str
    action_id: str
    action_revision: int
    payload_hash: Digest
    status: DecisionState
    evaluator_version: str
    evaluated_at: str
    effective_at: str
    knowledge_cutoff_sequence: int
    evaluation_principal_id: str
    evaluation_operation: Literal["VERIFY", "EXECUTE"]
    evaluation_authority_refs: list[str]
    dependencies: list[Ref]
    scope_revision_ids: list[str]
    reason_codes: list[str]
    coverage_status: CoverageState
    decision_sequence: int
    policy_versions: list[str]
    evidence_version_ids: list[str]


class DecisionEnvelope(DecisionSummary):
    scope_revisions: list[str]
    check_results: list[CheckResultRecord]
    dependency_path_ids: list[Digest]


class DependencyCoverage(BaseModel):
    coverage_status: CoverageState
    complete: bool
    durable: bool
    checker_version: str
    rule_versions: list[tuple[str, str, str]]
    limitations: list[str]
    validated_paths: list[list[RouteEdge]]


class EvidenceDecision(DecisionEnvelope):
    checks: list[CheckResultRecord]
    coverage: DependencyCoverage


class ActionSummary(_Correlation):
    session_id: str
    action_id: str
    proposal_id: str
    action_revision: int
    payload_hash: Digest
    order_id: str
    scope_id: str
    amount_cents: int
    action_state: ActionState
    current_decision_id: str | None
    decision: DecisionEnvelope | None
    receipt_id: str | None
    receipt: SimulatedReceipt | None


DECISION_HISTORY_LIMIT = 10


class PriorDecision(StrictBody):
    session_id: Identifier
    scope_id: Identifier
    action_id: Identifier
    action_revision: PositiveInteger
    payload_hash: Digest
    decision_id: Identifier
    decision_sequence: PositiveInteger
    effective_at: UtcTimestamp
    knowledge_cutoff_sequence: Annotated[str, StringConstraints(pattern=r"^(0|[1-9][0-9]{0,18})$")]
    status: DecisionState


class DecisionHistory(StrictBody):
    status: Literal["RECORDED", "PARTIAL", "UNAVAILABLE"]
    entries: Annotated[list[PriorDecision], Field(max_length=DECISION_HISTORY_LIMIT)]


class ActionEvidence(ActionSummary):
    decision: EvidenceDecision | None
    history: DecisionHistory | None = None


class _Paging(_Correlation):
    session_id: str
    page: int
    page_size: int
    has_more: bool


class ActionsPage(_Paging):
    items: list[ActionSummary]


class _Event(_Correlation):
    event_id: str
    event_type: str
    actor_id: str
    effective_at: str
    recorded_at: str
    recorded_sequence: int


class ChangeSummary(_Event):
    target: Ref
    scope_id: str | None


class ChangesPage(_Paging):
    items: list[ChangeSummary]
    next_cursor: CatalogCursor | None = None
    knowledge_cutoff_sequence: Annotated[str, StringConstraints(pattern=r"^(0|[1-9][0-9]{0,18})$")] | None = None


class ChangeRecord(_Event):
    session_id: str | None = None
    details: str | None = None


class ImpactReadCut(StrictBody):
    status: Literal["AT_READ_CUT", "HISTORICAL"]
    session_id: Identifier
    change_id: Identifier
    report_id: Identifier
    scope_id: Identifier | None
    effective_at: UtcTimestamp
    knowledge_cutoff_sequence: Annotated[str, StringConstraints(pattern=r"^(0|[1-9][0-9]{0,18})$")]


@dataclass(frozen=True, kw_only=True)
class ImpactReadResponse(ImpactReport):
    read_cut: ImpactReadCut


class ProposalResult(_Correlation):
    proposal_id: str
    action_id: str
    session_id: str
    action_revision: int
    payload_hash: Digest
    schema_version: Literal["proofgate.purchase.v1"]
    canonical_payload: str
    amount_cents: int
    state: ActionState
    previous_action_id: str | None = None


class CancelResult(ProposalResult):
    state: Literal["CANCELLED"]
    action_state: Literal["CANCELLED"]


class ApprovalResult(_Correlation):
    approval_id: str
    session_id: str
    proposal_id: str
    action_id: str
    action_revision: int
    payload_hash: Digest
    actor_id: str
    authority_version_id: str
    intent: Literal["APPROVE"]
    valid_from: str
    valid_to: str | None = None
    knowledge_cutoff_sequence: int
    recorded_at: str
    recorded_sequence: int


class _KnownExecution(_Correlation):
    action_state: ActionState
    decision: DecisionEnvelope
    receipt: SimulatedReceipt | None
    error: str | None
    recorded_sequence: int | None


class ExecutionResponse(_KnownExecution):
    effect_outcome: Literal["EXISTING", "NONE"]


class ExecutionCreated(_KnownExecution):
    effect_outcome: Literal["CREATED"]
    action_state: Literal["EXECUTED"]
    receipt: SimulatedReceipt
    recorded_sequence: int


class ErrorDetail(BaseModel):
    code: str
    message: str


class ApiFailure(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: str
    error: ErrorDetail


class UncertainExecution(ApiFailure):
    effect_outcome: Literal["UNKNOWN"]
    action_state: None
    decision: None
    receipt: None
    recorded_sequence: None
    recovery: str


class ResetResult(_Correlation):
    session_id: str
    previous_session_id: str
    scenario: Scenario


class ExperimentStatus(_Correlation):
    status: Literal["not_measured"]


# Primary successes. EXECUTE also has an existing/no-effect response at HTTP 200.
_SUCCESSES = {
    "LIST_ACTIONS": (200, ActionsPage, "Acciones de la sesión autorizada."),
    "GET_ACTION": (200, ActionSummary, "Acción y última decisión conocida."),
    "GET_EVIDENCE": (200, ActionEvidence, "Acción, comprobaciones, rutas e historial acotado."),
    "LIST_CHANGES": (200, ChangesPage, "Cambios de la sesión autorizada."),
    "GET_IMPACT": (200, ImpactReadResponse, "Informe registrado y corte de la lectura autorizada."),
    "PROPOSE": (201, ProposalResult, "Propuesta creada."),
    "REPLACE": (201, ProposalResult, "Nueva revisión registrada."),
    "VERIFY": (200, DecisionEnvelope, "Decisión persistida con la operación VERIFY."),
    "EXECUTE": (201, ExecutionCreated, "Nuevo efecto simulado confirmado."),
    "CANCEL": (200, CancelResult, "Acción cancelada."),
    "PUBLISH_SOURCE": (201, ChangeRecord, "Publicación de fuente registrada."),
    "REVOKE_SOURCE": (200, ChangeRecord, "Revocación de fuente o autoridad registrada."),
    "APPROVE": (201, ApprovalResult, "Aprobación registrada."),
    "REVOKE_APPROVAL": (200, ChangeRecord, "Revocación de aprobación registrada."),
    "RESET_SCENARIO": (201, ResetResult, "Nueva sesión de demostración."),
    "EXPERIMENTS": (200, ExperimentStatus, "Experimentos todavía sin medición."),
}

_UNAVAILABLE = frozenset({"AGENT_RUNS_UNAVAILABLE", "EXPORTS_UNAVAILABLE"})
_ERROR_DESCRIPTIONS = {
    401: "Capacidad ausente o inválida.",
    403: "Operación, origen o permiso no permitido.",
    404: "Recurso o sesión no disponible.",
    409: "Conflicto de revisión, estado o idempotencia.",
    413: "El cuerpo excede el límite admitido.",
    422: "Entrada inválida.",
    501: "La funcionalidad todavía no está disponible.",
    503: "Almacenamiento no disponible o resultado incierto.",
}
_REFERENCE = "#/components/schemas/{model}"


def _response(model, description: str) -> dict:
    reference = _REFERENCE.format(model=model.__name__)
    content = {"application/json": {"schema": {"$ref": reference}}}
    return {"description": description, "content": content}


def responses_for(spec: RouteSpec) -> dict:
    """Return response descriptors for a route registered with FastAPI."""
    errors = [401, 403, 404, 422, 503]
    if spec.operation in _UNAVAILABLE:
        errors.append(501)
    elif spec.operation == "LIST_CHANGES":
        errors.append(409)
    elif spec.method == "POST":
        errors.extend((409, 413))
    responses = {status: _response(ApiFailure, _ERROR_DESCRIPTIONS[status]) for status in errors}
    if spec.operation in _SUCCESSES:
        status, model, text = _SUCCESSES[spec.operation]
        responses[status] = _response(model, text)
    if spec.operation == "REPLACE":
        responses[200] = _response(ProposalResult, "Contenido idéntico. Se conserva la revisión.")
    if spec.operation == "EXECUTE":
        responses[200] = _response(ExecutionResponse, "Recibo existente o decisión sin efecto nuevo.")
        responses[503]["content"]["application/json"]["schema"] = {"oneOf": [
            {"$ref": _REFERENCE.format(model=model.__name__)} for model in (UncertainExecution, ApiFailure)
        ]}
    return responses


def response_schemas() -> dict:
    """Return Pydantic response schemas with references rooted in OpenAPI components."""
    models = {entry[1] for entry in _SUCCESSES.values()} | {ApiFailure, ExecutionResponse, UncertainExecution}
    inputs = [(model, "serialization", TypeAdapter(model)) for model in sorted(models, key=lambda item: item.__name__)]
    _, schema = TypeAdapter.json_schemas(inputs, ref_template=_REFERENCE)
    return schema["$defs"]
