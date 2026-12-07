"""Project a compiled pack to typed tools without dispatching any operation."""

from dataclasses import dataclass
import json

from proofgate_evaluation.declarative import CompiledPlan, PlanCompilationError, recompile_plan
from proofgate_evaluation.pack_preparation import _evidence_names, _selector_contracts
from proofgate_packs import PackValidationError, ValidatedPack
from proofgate_packs.manifest import _encode
from proofgate_proposals.pack_payload import (
    CanonicalPackPayload, _action_schema, _purchase_input_shape, canonicalize_pack_payload,
)

from .contracts import ToolContractError, _decode


_READ = "read_evidence"
_PROPOSE = "propose_action"
_VERIFY = "verify_action"
_OPERATIONS = {_READ: "READ", _PROPOSE: "PROPOSE", _VERIFY: "VERIFY"}
_DESCRIPTIONS = {
    _READ: "Request the exact, configured evidence for this proposal.",
    _PROPOSE: "Prepare a pack action for the common intake service.",
    _VERIFY: "Ask the common verifier to assess the proposal returned by intake.",
}


@dataclass(frozen=True)
class ReadDeclaredEvidence:
    evidence_type: str


@dataclass(frozen=True)
class PackProposalDraft:
    canonical: CanonicalPackPayload
    supplied_payload: bytes


@dataclass(frozen=True)
class VerifyProposedAction:
    """The owner supplies the previous proposal binding. The model supplies none."""


def _object(properties):
    return {"type": "object", "properties": properties, "required": list(properties),
            "additionalProperties": False}


def _require(condition):
    if not condition:
        raise ToolContractError("AGENT_SCOPE_INVALID")


@dataclass(frozen=True)
class PackToolRegistry:
    _pack: ValidatedPack
    _plan: CompiledPlan
    _definitions: tuple[tuple[str, bytes], ...]
    _evidence: tuple[str, ...]

    def provider_schemas(self):
        return [{"name": name, "description": _DESCRIPTIONS[name], "strict": True, "input_schema": json.loads(raw)}
                for name, raw in self._definitions]

    def parse(self, name, arguments):
        if type(name) is not str or not any(name == known for known, _ in self._definitions):
            raise ToolContractError("TOOL_FORBIDDEN")
        try:
            body = _decode(arguments)
            if type(body) is not dict:
                raise ValueError()
            if name == _READ and body.keys() == {"evidence_type"} and body["evidence_type"] in self._evidence:
                return ReadDeclaredEvidence(body["evidence_type"])
            if name == _VERIFY and not body:
                return VerifyProposedAction()
            if name == _PROPOSE and body.keys() == {"payload"} and type(body["payload"]) is dict:
                return self._proposal(body["payload"])
            raise ValueError()
        except (ValueError, TypeError, RecursionError):
            raise ToolContractError("INVALID_TOOL_ARGUMENTS") from None

    def _proposal(self, fields):
        if fields.get("environment") != self._plan.environment:
            raise ValueError()
        encoded = _encode(fields)
        canonical = canonicalize_pack_payload(self._pack, action_type=self._plan.action_type,
                                              scope_id=self._plan.scope_id, payload=encoded)
        return PackProposalDraft(canonical, encoded)


def pack_tools(pack: ValidatedPack, plan: CompiledPlan, *, permitted: frozenset[str]) -> PackToolRegistry:
    """Intersect the pack agent role with operations admitted separately by the caller.

    Evidence types are opaque selectors. Later service dispatch must resolve and
    instrument the exact authorized read, and recheck pack, scope and authority.
    """
    _require(type(pack) is ValidatedPack and type(plan) is CompiledPlan
             and type(permitted) is frozenset and permitted <= set(_OPERATIONS.values()))
    try:
        plan = recompile_plan(pack, plan)
        adapter, action = _action_schema(pack, plan.action_type, plan.scope_id)
    except (PlanCompilationError, PackValidationError):
        raise ToolContractError("AGENT_SCOPE_INVALID") from None
    manifest, documents = pack.manifest, pack.documents
    role = documents[manifest["authority"]]["roles"].get("agent")
    _require(role is not None and plan.scope_id in role["scopes"])
    authorized = permitted.intersection(role["operations"])
    required = _evidence_names(plan, _selector_contracts(pack, plan.scope_id))
    evidence = tuple(sorted(name for name, entry in manifest["evidence_types"].items()
                            if name in required and plan.scope_id in entry["scopes"]))
    shape = action["payload"]
    if adapter == {"id": "simulated_purchase", "version": 1}:
        shape = _purchase_input_shape(shape)
    schemas = {
        _READ: _object({"evidence_type": {"type": "string", "enum": list(evidence)}}),
        _PROPOSE: _object({"payload": shape}),
        _VERIFY: _object({}),
    }
    definitions = tuple((name, _encode(schema)) for name, schema in schemas.items()
                        if _OPERATIONS[name] in authorized and (name != _READ or evidence))
    return PackToolRegistry(pack, plan, definitions, evidence)
