"""Read a pack target and its current context in the owner read transaction."""

from dataclasses import dataclass
import json

from proofgate.api_protocol import TrustedContext
from proofgate_approvals.pack_authority import bound_action
from proofgate.commands import CommandRejected
from proofgate_evaluation.coordinator import _grant
from proofgate_evaluation.declarative import CompiledPlan
from proofgate_evaluation.pack_preparation import _action_contract
from proofgate_graph.context import _text
from proofgate_graph.source_binding import _reject_constant, _unique_keys
from proofgate_packs.catalog import CompileCatalogPlan, _resolve_catalog
from proofgate_packs.registry import SIMULATION_ADAPTERS
from proofgate_proposals.operations import _TERMINAL
from proofgate_proposals.pack_actions import PackAction, _canonical_body
from proofgate_resolution.model import ResolveAuthority
from proofgate_resolution.resolution import Resolution
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import WorkCut, owner_cut


@dataclass(frozen=True)
class InspectCurrentTarget:
    action_id: str
    action_revision: int
    payload_hash: str
    scope_id: str


@dataclass(frozen=True)
class CurrentTargetObservation:
    action: PackAction
    cut: WorkCut
    catalog: CompiledPlan
    authority_version_ids: tuple[str, ...]
    adapter: tuple[str, int]


def _operator_authority(reader, scope, actor, source, cut, anchors):
    resolved = Resolution(reader, cut.effective_at, cut.recorded_sequence, anchors, historical=False)
    grant = resolved.authority(ResolveAuthority(source, actor, "EXECUTE", scope))
    if grant.status != "RESOLVED" or not grant.selected_version_id:
        raise CommandRejected("UNAUTHORIZED")
    version = reader.version(grant.selected_version_id)
    try:
        claims = json.loads(version.raw_content, object_pairs_hook=_unique_keys, parse_constant=_reject_constant)
        roles = claims["roles"]
        operator = (claims["principal_type"] == "human" and type(roles) is list
                    and "operator" in roles and "agent" not in roles)
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
        operator = False
    if not operator:
        raise CommandRejected("UNAUTHORIZED")
    return tuple(sorted({grant.selected_version_id, *grant.authority_version_ids}))


def _operator_source(catalog, request, context, operator_sources):
    if type(request) is not InspectCurrentTarget or type(context) is not TrustedContext:
        raise CommandRejected("UNAUTHORIZED")
    if (context.workspace_id, context.session_id) != (catalog._context["workspace"], catalog._context["session"]):
        raise CommandRejected("SESSION_MISMATCH")
    if (context.operation != "EXECUTE" or type(context.scopes) is not frozenset
            or type(request.scope_id) is not str or request.scope_id not in context.scopes
            or type(context.principal_id) is not str):
        raise CommandRejected("UNAUTHORIZED")
    source = operator_sources.get((context.principal_id, request.scope_id))
    if source is None:
        raise CommandRejected("UNAUTHORIZED")
    try:
        _text(request.action_id)
        _text(request.scope_id)
    except ValueError as error:
        raise CommandRejected("INVALID_COMMAND") from error
    return source


def _catalog_context(catalog, reader, action, cut, anchors, *, require_operator=False):
    body = _canonical_body(action)
    command = CompileCatalogPlan(action.pack_id, action.scope_id, action.action_type, body.get("environment"))
    plan = _resolve_catalog(catalog, command, cut, reader, anchors)
    pack, current = _action_contract(catalog, action, plan.pack_version, plan.pack_digest)
    if require_operator:
        roles = pack.documents[pack.manifest["authority"]]["roles"]
        operator = roles.get("operator", {})
        if action.scope_id not in operator.get("scopes", ()) or "EXECUTE" not in operator.get("operations", ()):
            raise CommandRejected("UNAUTHORIZED")
    _, adapter = current
    adapter_ref = (adapter["id"], adapter["version"])
    if adapter_ref not in SIMULATION_ADAPTERS:
        raise CommandRejected("ADAPTER_NOT_EXECUTABLE")
    if (action.pack_version, action.pack_digest) != (plan.pack_version, plan.pack_digest):
        _, original = _action_contract(catalog, action, action.pack_version, action.pack_digest)
        if current != original:
            raise CommandRejected("ACTION_SCHEMA_MISMATCH")
    return plan, adapter_ref


def inspect_current_target(catalog, request, context, *, operator_sources, anchors, clock):
    """Observe the current binding using the server-owned operator source map.

    The caller supplies a native catalog in an owner read transaction. The
    observation contains no invocation or execution authority.
    """
    store = catalog._store
    if not store._in_transaction or store._catalog_writable:
        raise CommandRejected("READ_TRANSACTION_REQUIRED")
    source = _operator_source(catalog, request, context, operator_sources)
    reader = EvidenceReader(store)
    cut = owner_cut(reader, clock)
    authority = _grant(reader, source, context.principal_id, "EXECUTE", request.scope_id,
                       cut.effective_at, cut.recorded_sequence, anchors)
    action = bound_action(catalog, request)
    if action.state in _TERMINAL:
        raise CommandRejected("ACTION_TERMINAL")
    plan, adapter = _catalog_context(catalog, reader, action, cut, anchors)
    return CurrentTargetObservation(action, cut, plan, authority, adapter)
