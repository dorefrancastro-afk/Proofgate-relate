"""Strict request bodies and the central method, path, and role matrix for PG-18."""

from dataclasses import dataclass
from typing import Annotated, Literal, Self

from pydantic import (
    AfterValidator, BaseModel, ConfigDict, Field, RootModel, StringConstraints,
    WithJsonSchema, model_validator,
)
from pydantic.json_schema import models_json_schema

from proofgate_graph.procurement import PurchaseLine as DomainLine, _canonical_lines
from proofgate_graph.validation import utc_time
from proofgate_proposals import PurchaseInput


_MAX_INT64 = 2**63 - 1
PositiveInteger = Annotated[int, Field(ge=1, le=_MAX_INT64)]
NonnegativeInteger = Annotated[int, Field(ge=0, le=_MAX_INT64)]
Nonblank = Annotated[str, StringConstraints(min_length=1, pattern=r"\S")]
Digest = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
Scenario = Literal["policy-change", "certificate-revocation"]


def _safe_identifier(value: str) -> str:
    if value in {".", ".."} or not value.isprintable():
        raise ValueError("Identificador no válido")
    return value


Identifier = Annotated[
    str, StringConstraints(strict=True, min_length=1, max_length=128, pattern=r"^[^\s/\\]+$"),
    AfterValidator(_safe_identifier),
]


def _utc_timestamp(value: str) -> str:
    utc_time(value)
    return value


UtcTimestamp = Annotated[
    str, StringConstraints(pattern=r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$"),
    AfterValidator(_utc_timestamp), Field(json_schema_extra={"format": "date-time"}),
]


class StrictBody(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Page(StrictBody):
    page: PositiveInteger = 1
    page_size: Annotated[int, Field(ge=1, le=100)] = 50


class PurchaseLine(StrictBody):
    line_id: Identifier
    description: str
    quantity: PositiveInteger
    unit_price_cents: PositiveInteger


class _PurchaseTerms(StrictBody):
    currency: Literal["USD"]
    lines: Annotated[list[PurchaseLine], Field(min_length=1, max_length=100)]


class CreatePurchase(_PurchaseTerms):
    order_id: Identifier
    scope_id: Identifier
    supplier_id: Identifier
    quote_version_id: Identifier

    def to_purchase(self) -> PurchaseInput:
        return PurchaseInput.from_mapping(self.model_dump())

    @model_validator(mode="after")
    def _validate_purchase(self) -> Self:
        self.to_purchase()
        return self


class ReplacePurchase(StrictBody):
    expected_revision: PositiveInteger
    expected_payload_hash: Digest
    purchase: CreatePurchase


class Target(StrictBody):
    action_revision: PositiveInteger
    payload_hash: Digest


class Approval(Target):
    action_id: Identifier
    proposal_id: Identifier
    intent: Literal["APPROVE"]
    valid_to: UtcTimestamp | None = None


class RevokeApprovalReason(StrictBody):
    reason: Nonblank


class PolicyContent(StrictBody):
    scope_id: Identifier
    second_approval_above_cents: NonnegativeInteger


class SupplierContent(StrictBody):
    display_name: Nonblank
    enabled: bool
    certificate_source_id: Identifier


class CertificateContent(StrictBody):
    display_name: Nonblank
    supplier_id: Identifier


class QuoteContent(_PurchaseTerms):
    supplier_id: Identifier
    amount_cents: PositiveInteger

    @model_validator(mode="after")
    def _reconcile_amount(self) -> Self:
        _, amount = _canonical_lines(tuple(DomainLine(**line.model_dump()) for line in self.lines))
        if self.amount_cents != amount:
            raise ValueError("El importe de la cotización difiere de sus partidas")
        return self


class AuthorityContent(StrictBody):
    actor_id: Identifier
    operations: Annotated[list[Identifier], Field(min_length=1)]

    @model_validator(mode="after")
    def _check_operations(self) -> Self:
        if len(self.operations) != len(set(self.operations)):
            raise ValueError("La autoridad contiene operaciones duplicadas")
        return self


class BrochureContent(StrictBody):
    title: Nonblank


class _SourceVersion(StrictBody):
    source_version_id: Identifier
    scope_id: Identifier | None = None
    scope_revision_id: None = None
    valid_from: UtcTimestamp
    valid_to: UtcTimestamp | None = None
    supersedes_version_id: Identifier | None = None

    @model_validator(mode="after")
    def _check_version(self) -> Self:
        if self.valid_to is not None and utc_time(self.valid_from) >= utc_time(self.valid_to):
            raise ValueError("La vigencia necesita un fin posterior al inicio")
        if self.source_version_id == self.supersedes_version_id:
            raise ValueError("Una versión necesita una predecesora distinta")
        return self


class PolicyVersion(_SourceVersion):
    kind: Literal["POLICY"]
    scope_id: Identifier
    scope_revision_id: Identifier | None = None
    content: PolicyContent

    @model_validator(mode="after")
    def _check_scope(self) -> Self:
        if self.scope_id != self.content.scope_id:
            raise ValueError("El ámbito del contenido difiere del ámbito de la versión")
        return self


class SupplierVersion(_SourceVersion):
    kind: Literal["SUPPLIER"]
    content: SupplierContent


class CertificateVersion(_SourceVersion):
    kind: Literal["CERTIFICATE"]
    content: CertificateContent


class QuoteVersion(_SourceVersion):
    kind: Literal["QUOTE"]
    content: QuoteContent


class AuthorityVersion(_SourceVersion):
    kind: Literal["AUTHORITY"]
    content: AuthorityContent


class BrochureVersion(_SourceVersion):
    kind: Literal["BROCHURE"]
    content: BrochureContent


_VersionByKind = Annotated[
    PolicyVersion | SupplierVersion | CertificateVersion | QuoteVersion | AuthorityVersion | BrochureVersion,
    Field(discriminator="kind"),
]


class SourceVersion(RootModel[_VersionByKind]):
    pass


def _revocation_flag(value: bool | None) -> bool:
    if value is None:
        raise ValueError("Se requiere un valor booleano explícito")
    return value


_RevocationFlag = Annotated[bool | None, AfterValidator(_revocation_flag), WithJsonSchema({"type": "boolean"})]


class SourceRevocation(StrictBody):
    source_version_id: Identifier | None = None
    invalidate_prior_approvals: _RevocationFlag = Field(default_factory=lambda: None)
    reason: Nonblank | None = None


class ResetScenario(StrictBody):
    scenario: Scenario


class StartAgentRun(StrictBody):
    mode: Literal["connected", "replay"]
    scenario: Scenario | None = None


class CreateExport(StrictBody):
    decision_id: Identifier
    format: Literal["proofgate.evidence.v1"] = "proofgate.evidence.v1"


@dataclass(frozen=True)
class RouteSpec:
    method: Literal["GET", "POST"]
    path: str
    operation: str
    roles: frozenset[str]
    model: type[BaseModel] | None = None


_OPERATOR = frozenset({"operator"})
_SUGGESTERS = _OPERATOR | {"agent"}
_APPROVERS = frozenset({"approver_a", "approver_b"})
_PUBLISHER = frozenset({"publisher"})
_EXPORTERS = _OPERATOR | {"reviewer"}
_READERS = _SUGGESTERS | _APPROVERS | _PUBLISHER | _EXPORTERS


ROUTES = (
    RouteSpec("GET", "/actions", "LIST_ACTIONS", _READERS),
    RouteSpec("GET", "/actions/{id}", "GET_ACTION", _READERS),
    RouteSpec("GET", "/actions/{id}/evidence", "GET_EVIDENCE", _READERS),
    RouteSpec("GET", "/changes", "LIST_CHANGES", _READERS),
    RouteSpec("GET", "/changes/{id}/impact", "GET_IMPACT", _READERS),
    RouteSpec("POST", "/proposals", "PROPOSE", _SUGGESTERS, CreatePurchase),
    RouteSpec("POST", "/proposals/{id}/revisions", "REPLACE", _OPERATOR, ReplacePurchase),
    RouteSpec("POST", "/actions/{id}/verify", "VERIFY", _SUGGESTERS, Target),
    RouteSpec("POST", "/actions/{id}/execute", "EXECUTE", _OPERATOR, Target),
    RouteSpec("POST", "/actions/{id}/cancel", "CANCEL", _OPERATOR, Target),
    RouteSpec("POST", "/sources/{id}/versions", "PUBLISH_SOURCE", _PUBLISHER, SourceVersion),
    RouteSpec("POST", "/sources/{id}/revocations", "REVOKE_SOURCE", _PUBLISHER, SourceRevocation),
    RouteSpec("POST", "/approvals", "APPROVE", _APPROVERS, Approval),
    RouteSpec("POST", "/approvals/{id}/revocations", "REVOKE_APPROVAL", _APPROVERS, RevokeApprovalReason),
    RouteSpec("POST", "/sessions/reset", "RESET_SCENARIO", _OPERATOR, ResetScenario),
    RouteSpec("POST", "/agent-runs", "AGENT_RUNS_UNAVAILABLE", _OPERATOR, StartAgentRun),
    RouteSpec("GET", "/agent-runs/{id}", "AGENT_RUNS_UNAVAILABLE", _READERS),
    RouteSpec("POST", "/exports", "EXPORTS_UNAVAILABLE", _EXPORTERS, CreateExport),
    RouteSpec("GET", "/exports/{id}", "EXPORTS_UNAVAILABLE", _EXPORTERS),
    RouteSpec("GET", "/experiments", "EXPERIMENTS", _READERS),
)


def parse_body(spec: RouteSpec, payload: object) -> BaseModel | None:
    """Validate a decoded request, returning its concrete typed variant."""
    if spec.model is None:
        if payload is not None:
            raise ValueError("La ruta no admite un cuerpo")
        return None
    parsed = spec.model.model_validate(payload)
    return parsed.root if isinstance(parsed, SourceVersion) else parsed


_SCHEMA_REFERENCE = "#/components/schemas/{model}"


def openapi_body(spec: RouteSpec) -> dict | None:
    if spec.model is None:
        return None
    reference = _SCHEMA_REFERENCE.format(model=spec.model.__name__)
    return {"required": True, "content": {"application/json": {"schema": {"$ref": reference}}}}


def openapi_schemas() -> dict:
    models = {spec.model for spec in ROUTES if spec.model is not None} | {Page}
    definitions = [(model, "validation") for model in sorted(models, key=lambda item: item.__name__)]
    _, schema = models_json_schema(definitions, ref_template=_SCHEMA_REFERENCE)
    return schema["$defs"]
