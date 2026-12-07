"""Compare selectors against a source publication without evaluating the action."""

from dataclasses import dataclass
from typing import Literal

from proofgate.commands import CommandRejected
from proofgate_evaluation.declarative import CompiledPlan, PlanCompilationError, recompile_plan
from proofgate_evaluation.pack_preparation import _evidence_names, _selector_contracts
from proofgate_evidence.integrity import identifier
from proofgate_graph.context import _number
from proofgate_graph.validation import utc_time
from proofgate_packs import ValidatedPack
from proofgate_packs.manifest import _encode
from proofgate_proposals.operations import _NONTERMINAL, _TERMINAL
from proofgate_proposals.pack_actions import PackAction, _action_identity, _canonical_body, _payload_fields
from proofgate_proposals.pack_intake import require_action_contract
from proofgate_proposals.pack_payload import canonicalize_pack_payload
from proofgate_resolution.work_unit import WorkCut

from .source_publication import (
    DocumentarySourceVersion, PolicySourceVersion, SourcePublicationSnapshot, classify_source_publication,
)


_EVIDENCE_TYPE = "document_review"


@dataclass(frozen=True)
class PublicationSelectorObservation:
    change_id: str
    workspace_id: str
    session_id: str
    scope_id: str
    cut: WorkCut
    action_id: str
    revision_id: str
    action_revision: int
    payload_hash: str
    pack_digest: str
    selector_field: str
    pinned_version_id: str
    required_document_id: str
    required_document_sha256: str
    version_role: Literal["PUBLISHED", "PREDECESSOR"] | None = None
    observed_version: DocumentarySourceVersion | None = None

    @property
    def document_identity_matches(self) -> bool | None:
        if self.observed_version is None:
            return None
        return self.required_document_id == self.observed_version.document_id

    @property
    def document_digest_matches(self) -> bool | None:
        if self.observed_version is None:
            return None
        return self.required_document_sha256 == self.observed_version.reviewed_document_sha256


@dataclass(frozen=True)
class PublicationSelectorComparison:
    status: Literal["MATCH", "NO_MATCH", "UNKNOWN"]
    observation: PublicationSelectorObservation | None = None
    reason: str | None = None


def _require(condition, code):
    if not condition:
        raise CommandRejected(code)


def _bindings(facts, action, plan, pack):
    _require(type(action) is PackAction and type(plan) is CompiledPlan and type(pack) is ValidatedPack,
             "PUBLICATION_SELECTOR_INPUT_MISSING_OR_INVALID")
    context = (facts.workspace_id, facts.session_id, facts.scope_id)
    _require((action.workspace_id, action.session_id, action.scope_id) == context
             and (plan.workspace_id, plan.session_id, plan.scope_id) == context,
             "PUBLICATION_SELECTOR_CONTEXT_MISMATCH")
    _require(type(plan.knowledge_cutoff_sequence) is int
             and (utc_time(plan.effective_at), plan.knowledge_cutoff_sequence)
             == (facts.cut.effective_at, facts.cut.recorded_sequence), "PUBLICATION_SELECTOR_CUT_MISMATCH")
    pack_identity = (pack.pack_id, pack.version, pack.digest)
    _require(type(action.pack_version) is int and type(plan.pack_version) is int
             and (action.pack_id, action.pack_version, action.pack_digest) == pack_identity
             and (plan.pack_id, plan.pack_version, plan.pack_digest) == pack_identity
             and plan.action_type == action.action_type and identifier(plan.scope_revision),
             "PUBLICATION_SELECTOR_PACK_MISMATCH")
    try:
        return recompile_plan(pack, plan)
    except PlanCompilationError as error:
        code = ("PUBLICATION_SELECTOR_PACK_INVALID" if error.code == "CATALOG_PACK_INVALID"
                else "PUBLICATION_SELECTOR_PLAN_UNPROVEN")
        raise CommandRejected(code) from error


def _revision(action, plan, pack):
    _require(type(action.state) is str, "PUBLICATION_SELECTOR_ACTION_INVALID")
    _require(action.state not in _TERMINAL, "PUBLICATION_SELECTOR_ACTION_TERMINAL")
    _require(action.state in _NONTERMINAL and identifier(action.logical_proposal_id)
             and type(action.schema_version) is int, "PUBLICATION_SELECTOR_ACTION_INVALID")
    _number(action.action_revision)
    fields = _canonical_body(action)
    canonical = canonicalize_pack_payload(
        pack, action_type=action.action_type, scope_id=action.scope_id, payload=_encode(fields),
    )
    _require(_payload_fields(action) == _payload_fields(canonical)
             and plan.environment == fields.get("environment"), "PUBLICATION_SELECTOR_ACTION_INVALID")
    identities = _action_identity(action.workspace_id, action.session_id, action.logical_proposal_id,
                                  action.action_revision, canonical)
    _require((action.revision_id, action.action_id) == identities, "PUBLICATION_SELECTOR_REVISION_MISMATCH")
    return fields


def _document_selector(action, plan, pack, fields):
    selectors = _selector_contracts(pack, action.scope_id)
    selector = selectors.get(_EVIDENCE_TYPE)
    _require(type(selector) is dict and selector.get("mode") == "ACTION_VERSION"
             and _EVIDENCE_TYPE in _evidence_names(plan, selectors), "PUBLICATION_ACTION_VERSION_UNPROVEN")
    field = selector.get("field")
    _require(identifier(field) and field not in {"document_id", "document_digest"}
             and fields.keys() == {"document_id", "document_digest", field},
             "PUBLICATION_DOCUMENTARY_SELECTOR_UNSUPPORTED")
    native = pack.documents
    evidence = native[pack.manifest["evidence_types"][_EVIDENCE_TYPE]["schema"]]
    action_schema = native[pack.manifest["action_types"][action.action_type]["schema"]]
    _require(action_schema["resource_key"] == evidence["resource_key"] == ["document_id"]
             and action_schema["payload"]["properties"]["document_digest"].get("format") == "sha256"
             and evidence["bindings"] == ["reviewed_digest"]
             and evidence["origins"] == ["fictional_fixture"]
             and dict(plan.evidence_origins).get(_EVIDENCE_TYPE) == ("fictional_fixture",),
             "PUBLICATION_DOCUMENTARY_SELECTOR_UNSUPPORTED")
    pinned = fields[field]
    _require(identifier(pinned) and identifier(fields["document_id"]), "PUBLICATION_SELECTOR_VALUE_UNPROVEN")
    return field, pinned


def compare_source_publication_selector(
    snapshot: SourcePublicationSnapshot,
    action: PackAction | None,
    plan: CompiledPlan | None,
    pack: ValidatedPack | None,
) -> PublicationSelectorComparison:
    """Return a relation of exact IDs and documentary digests from one owner snapshot.

    The caller attests to same-snapshot provenance of the action and compiled
    plan. Recomputed hashes and IDs do not verify that provenance. A selector
    match remains a hint even with material drift. No match never establishes
    independence or completeness.
    """
    classified = classify_source_publication(snapshot)
    facts = classified.facts
    if facts is None:
        return PublicationSelectorComparison("UNKNOWN", reason=classified.reason)

    try:
        plan = _bindings(facts, action, plan, pack)
        if isinstance(facts.version, PolicySourceVersion):
            require_action_contract(pack, action)
            fields = _canonical_body(action)
            _require(plan.environment == fields.get("environment"), "PUBLICATION_SELECTOR_CONTEXT_MISMATCH")
            selectors = _selector_contracts(pack, action.scope_id)
            policy = selectors.get("policy")
            if (policy is not None and policy["mode"] == "SCOPE_SOURCE"
                    and policy["sources"].get(action.scope_id) == facts.version.source_id
                    and "policy" in _evidence_names(plan, selectors)):
                # A scope selector can give a hint, never a negative proof.
                return PublicationSelectorComparison("MATCH")
            return PublicationSelectorComparison("UNKNOWN", reason="PUBLICATION_ACTION_VERSION_UNPROVEN")
        fields = _revision(action, plan, pack)
        field, pinned = _document_selector(action, plan, pack, fields)
    except CommandRejected as error:
        return PublicationSelectorComparison("UNKNOWN", reason=error.code)
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
        return PublicationSelectorComparison("UNKNOWN", reason="PUBLICATION_SELECTOR_INPUT_INVALID")

    role, observed = None, None
    if pinned == facts.version.version_id:
        role, observed = "PUBLISHED", facts.version
    elif facts.predecessor is not None and pinned == facts.predecessor.version_id:
        role, observed = "PREDECESSOR", facts.predecessor
    observation = PublicationSelectorObservation(
        facts.change_id, facts.workspace_id, facts.session_id, facts.scope_id, facts.cut,
        action.action_id, action.revision_id, action.action_revision, action.payload_hash,
        plan.pack_digest, field, pinned, fields["document_id"], fields["document_digest"], role, observed,
    )
    return PublicationSelectorComparison("MATCH" if observed is not None else "NO_MATCH", observation)
