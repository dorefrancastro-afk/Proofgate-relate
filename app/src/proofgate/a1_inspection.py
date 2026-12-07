"""Provision and reopen the installed, fictional read-only inspection workspace."""
from contextlib import contextmanager
from dataclasses import asdict
from datetime import datetime
from hashlib import sha256
import json
import re
from uuid import uuid4

from proofgate_approvals.pack_ledger import ApprovePackAction
from proofgate_evaluation.coordinator import _grant
from proofgate_evaluation.pack_decisions import persist_prepared_verify
from proofgate_evaluation.pack_preparation import BoundEvidenceSource, prepare_pack_evaluation
from proofgate_graph import EvidenceBinding, EvidenceOrigin, PublishBoundSourceVersion, PublishSourceVersion, RevisionBinding
from proofgate_graph.context import ChangeEvent, _record_event
from proofgate_graph.history import History, Ref
from proofgate_graph.versioned import VersionedStore
from proofgate_impact.pack_impact import PackImpactRequest
from proofgate_impact.publication_journal import prepare_publication_journal, stage_publication_journal
from proofgate_packs.catalog import (
    ActivatePack, CatalogCoordinator, CatalogSettings, CompileCatalogPlan, VerifyPackAction, _resolve_catalog,
)
from proofgate_proposals.operations import _identity
from proofgate_proposals.pack_actions import read_action
from proofgate_proposals.pack_intake import ProposePackAction
from proofgate_resolution import AuthorityAnchor
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import WorkCut, owner_cut
from proofgate_evidence.integrity import write_json

from .a1_local import _private_directory, _record
from .api_protocol import TrustedContext
from .catalog import SessionCatalog
from .catalog_cli import _load_examples, _new_root
from .commands import CommandEnvelope, CommandRejected, ResultStatus
from .coordinator import CoordinatorConfig, Lifecycle, SessionInfo, _SessionRuntime
from .demo_v2 import _canonical, companion_document, prepare_document_scenario
from .session_read import _read_current_session

_OPERATIONS = "OPERACIONES"
_DOCUMENTS = "DOCUMENTS"
_SCOPES = (_OPERATIONS, _DOCUMENTS)
_INITIAL = "2026-11-22T12:00:00Z"
_BEFORE = "2026-11-22T12:01:00Z"
_AFTER = "2026-11-22T12:02:00Z"
_END = "2026-11-23T12:00:00Z"
_ISSUER = "inspection-source-issuer"
_OPERATOR = "inspection-operator"
_APPROVER = "inspection-approver"
_ENGINEER = "inspection-engineering"
_SECURITY = "inspection-security"
_CHANGE = "inspection-document-review-v2"
_SEAL = "inspection-navigation.json"
_PURCHASE_AMOUNTS = {"OC101": 45_000, "OC102": 25_000}
_PREVIOUS_FIXTURE_AMOUNTS = {"OC101": 100_000, "OC102": 25_000}
_POLICY_THRESHOLDS = {1: 50_000, 2: 40_000}
_SUBJECTS = (*_PURCHASE_AMOUNTS, "SEC-A", "SEC-B")
_ROWS = tuple(f"{subject}-{phase}" for subject in _SUBJECTS for phase in ("before", "after")) + (
    "document-affected", "document-independent",
)


def _source(source_id, version, kind, payload, scope=None, *, start=_INITIAL, previous=None):
    raw = _canonical(payload)
    return PublishSourceVersion(
        source_id, version, raw.decode(), sha256(raw).hexdigest(), kind, scope, start, None,
        "fictional_fixture", previous,
    )


def _authority(actor, scope, operations, roles=()):
    identity = f"{actor}-{scope.lower()}" if scope else actor
    return _source(identity, f"{identity}-v1", "AUTHORITY", {
        "actor_id": actor, "operations": list(operations), "principal_type": "human", "roles": list(roles),
    }, scope)


def _configuration(root, instant):
    issuer = _authority(_ISSUER, None, ("PUBLISH_SOURCE", "REVOKE_SOURCE"))
    operations = {
        _OPERATOR: ("PUBLISH_PACK", "PROPOSE", "VERIFY"),
        _APPROVER: ("APPROVE",),
        _ENGINEER: ("APPROVE",),
        _SECURITY: ("APPROVE",),
    }
    grants = {(actor, scope): _authority(actor, scope, ops, (actor.removeprefix("inspection-"),))
              for actor, ops in operations.items() for scope in _SCOPES}
    settings = CatalogSettings(CoordinatorConfig(root), lambda: datetime.fromisoformat(instant),
                               {key: grant.source_id for key, grant in grants.items()},
                               (AuthorityAnchor(issuer.source_version_id, issuer.content_hash),))
    return settings, issuer, tuple(grants.values())


@contextmanager
def _native(root):
    with SessionCatalog(root) as lease:
        runtime = _SessionRuntime(lease, VersionedStore)
        try:
            yield runtime.open(), runtime.store
        finally:
            runtime.close()


@contextmanager
def _owner(settings):
    owner = CatalogCoordinator.start(settings)
    try:
        if owner.state is not Lifecycle.READY:
            raise CommandRejected(owner.startup_error or "OWNER_UNAVAILABLE")
        yield owner
    finally:
        owner.shutdown()


def _send(owner, request_id, payload, operation, actor=_OPERATOR):
    session = owner.session
    ctx = TrustedContext(session.workspace_id, session.session_id, actor, frozenset({payload.scope_id}), operation)
    result = owner.submit(CommandEnvelope(request_id, session.session_id, payload), ctx).result(timeout=30)
    if result.status is not ResultStatus.SUCCEEDED:
        raise CommandRejected(result.code or "INSPECTION_FIXTURE_FAILED")
    return result.value


def _change(store, issuer, event_id, operation, target, stamp, *, previous=None):
    body = {"authority_version_id": issuer.source_version_id}
    if previous is not None:
        body["supersedes_version_id"] = previous
    sequence = EvidenceReader(store).cutoff() + 1
    _record_event(History(store), ChangeEvent(
        event_id, operation, target, _ISSUER, stamp, stamp, sequence, _canonical(body).decode(),
    ))
    return sequence


def _publish(store, issuer, draft, *, event_id=None, stamp=_INITIAL):
    store.publish_source_version(draft)
    return _change(store, issuer, event_id or f"inspection-publish:{draft.source_version_id}",
                   "PUBLISH_SOURCE", Ref("SourceVersion", draft.source_version_id), stamp,
                   previous=draft.supersedes)


def _policy(number, *, start=_INITIAL, previous=None):
    return _source("policy-operations", f"policy-operations-v{number}", "POLICY",
                   {"scope_id": _OPERATIONS, "second_approval_above_cents": _POLICY_THRESHOLDS[number]},
                   _OPERATIONS, start=start, previous=previous)


def _purchases(store, issuer):
    supplier, certificate = "inspection-supplier", "inspection-certificate"
    drafts = (
        _policy(1),
        _source(supplier, supplier + "-v1", "SUPPLIER", {
            "display_name": "Proveedor ficticio", "enabled": True, "certificate_source_id": certificate,
        }, _OPERATIONS),
        _source(certificate, certificate + "-v1", "CERTIFICATE", {
            "display_name": "Certificado ficticio", "supplier_id": supplier,
        }, _OPERATIONS),
    )
    for draft in drafts:
        _publish(store, issuer, draft)
    for order, amount in _PURCHASE_AMOUNTS.items():
        quote = f"inspection-quote-{order}"
        body = {"supplier_id": supplier, "currency": "USD",
                "lines": [{"line_id": "item-1", "description": "Insumo ficticio", "quantity": 1,
                           "unit_price_cents": amount}]}
        _publish(store, issuer, _source(quote, quote + "-v1", "QUOTE", body | {"amount_cents": amount}, _OPERATIONS))
        yield order, body | {"quote_version_id": quote + "-v1", "scope_id": _OPERATIONS}


def _bound(session, source, kind, revision, payload):
    origin = EvidenceOrigin("fictional_fixture", "fixture/a1-inspection", _INITIAL, "6" * 64)
    raw = _canonical({"revision": asdict(revision), "origin": asdict(origin), "payload": payload})
    digest = sha256(raw).hexdigest()
    binding = EvidenceBinding(session.workspace_id, session.session_id, _OPERATIONS, revision, origin, digest)
    return PublishBoundSourceVersion(source, source + "-v1", raw.decode(), digest, kind, _OPERATIONS,
                                     _INITIAL, _END, origin.method, evidence_binding=binding)


def _deployments(session, store, issuer):
    for number, review in enumerate(("SEC-A", "SEC-B"), 1):
        target = f"fixture/app-{number}/production"
        artifact = sha256(target.encode()).hexdigest()
        body = {"target": target, "commit": f"{number:040d}", "artifact_digest": artifact,
                "config_revision": f"fixture-config-{number}-v1", "environment": "production"}
        revision = RevisionBinding("fictional-repo", "fixture/ProofGate", target, body["commit"],
                                   f"{number:040d}", "b" * 64, artifact, body["config_revision"], "production")
        report, rollback = f"inspection-report-{number}", f"inspection-rollback-{number}"
        _publish(store, issuer, _source(rollback, rollback + "-v1", "ROLLBACK_PLAN", {
            "plan_id": rollback, "target": target, "environment": "production", "valid_from": _INITIAL, "valid_to": _END,
        }, _OPERATIONS))
        _publish(store, issuer, _bound(session, report, "TEST_REPORT", revision, body | {
            "report_id": report, "result": "PASS", "coverage_pct": 92, "rollback_source_id": rollback,
        }))
        _publish(store, issuer, _bound(session, review, "SECURITY_REVIEW", revision, body | {
            "review_id": review, "approved_target": target, "approved": True, "valid_from": _INITIAL, "valid_to": _END,
        }))
        yield review, body, revision, (BoundEvidenceSource("test_report", report, report + "-v1"),
                                      BoundEvidenceSource("security_review", review, review + "-v1"))


def _proposal(owner, key, command, approvers):
    action = _send(owner, f"propose-{key}", command, "PROPOSE")
    for actor in approvers:
        approval = ApprovePackAction(action.action_id, action.action_revision, action.payload_hash, action.scope_id)
        _send(owner, f"approve-{key}-{actor}", approval, "APPROVE", actor)
    return action


def _verify(owner, key, action):
    return _send(owner, f"verify-{key}", VerifyPackAction(
        action.action_id, action.action_revision, action.payload_hash, action.scope_id,
    ), "VERIFY")


def _verify_deployment(catalog, settings, action, revision, sources):
    # Exercise the shared evaluator with fixed fictional evidence, in the freshly
    # created fixture only. No owner admissions or public write commands are added.
    store = catalog._store
    with store._transaction():
        reader = EvidenceReader(store)
        cut = owner_cut(reader, settings.clock)
        action = read_action(catalog, action.action_id, _OPERATIONS)
        plan = _resolve_catalog(catalog, CompileCatalogPlan("devops", _OPERATIONS, action.action_type, "production"),
                                cut, reader, settings.anchors)
        prepared = prepare_pack_evaluation(
            catalog, action, plan, cut, settings.anchors, sources=sources, required_binding=revision,
        )
        authority = _grant(reader, settings.authority_sources[_OPERATOR, _OPERATIONS], _OPERATOR,
                           "VERIFY", _OPERATIONS, cut.effective_at, cut.recorded_sequence, settings.anchors)
        return persist_prepared_verify(catalog, prepared, uuid4().hex, principal_id=_OPERATOR, authority_ids=authority)


def _domain_phase(root, settings, phase, purchases, deployments, navigation):
    staged = []
    with _owner(settings) as owner:
        for order, body in purchases:
            key = f"{order}-{phase}"
            proposal = ProposePackAction("compras", _OPERATIONS, "purchase_order", _canonical(body | {
                "order_id": order if phase == "before" else f"{order}-policy-v2",
            }))
            action = _proposal(owner, key, proposal, (_APPROVER,))
            _verify(owner, key, action)
            navigation[key] = action.action_id
        for review, body, revision, sources in deployments:
            key = f"{review}-{phase}"
            action = _proposal(owner, key, ProposePackAction(
                "devops", _OPERATIONS, "deploy_application", _canonical(body),
            ), (_ENGINEER, _SECURITY))
            staged.append((action, revision, sources))
            navigation[key] = action.action_id

    with _native(root) as (session, store):
        catalog = store.versioned_catalog(session.workspace_id)
        for action, revision, sources in staged:
            _verify_deployment(catalog, settings, action, revision, sources)


def _documents(root, settings, issuer, document, independent, navigation):
    with _owner(settings) as owner:
        actions = [(_proposal(owner, key, scenario.proposal(), (_APPROVER,)), key)
                   for scenario, key in ((document, "document-affected"), (independent, "document-independent"))]
        for action, key in actions:
            _verify(owner, key, action)
            navigation[key] = action.action_id
    with _native(root) as (session, store):
        sequence = _publish(store, issuer, document.review(2), event_id=_CHANGE, stamp=_AFTER)
        catalog = store.versioned_catalog(session.workspace_id)
        command = PackImpactRequest(_CHANGE, _DOCUMENTS, document.pack.pack_id,
                                    WorkCut(settings.clock(), sequence), change_kind="SOURCE_PUBLICATION")
        ctx = TrustedContext(session.workspace_id, session.session_id, _OPERATOR,
                             frozenset({_DOCUMENTS}), "ASSESS_IMPACT")
        with store._read_transaction():
            observation = prepare_publication_journal(catalog, command, ctx, clock=settings.clock,
                                                      anchors=settings.anchors)
        with store._transaction():
            stage_publication_journal(catalog, observation, ctx, clock=settings.clock)


def _create(root):
    before, issuer, grants = _configuration(root, _BEFORE)
    after, _, _ = _configuration(root, _AFTER)
    document = prepare_document_scenario()
    independent = companion_document(document.pack)
    navigation = {}
    with _native(root) as (session, store):
        for draft in (issuer, *grants, document.review(1), independent.review(1)):
            _publish(store, issuer, draft)
        purchases = tuple(_purchases(store, issuer))
        deployments = tuple(_deployments(session, store, issuer))
    with _owner(before) as owner:
        for pack in _load_examples(3):
            _send(owner, f"activate-{pack.pack_id}", ActivatePack(pack, _OPERATIONS, None), "PUBLISH_PACK")
        _send(owner, "activate-document", document.activation(), "PUBLISH_PACK")
    _domain_phase(root, before, "before", purchases, deployments, navigation)
    with _native(root) as (_, store):
        _publish(store, issuer, _policy(2, start=_AFTER, previous="policy-operations-v1"), stamp=_AFTER)
        _change(store, issuer, "inspection-revoke-sec-a", "REVOKE_SOURCE", Ref("Source", "SEC-A"), _AFTER)
    _domain_phase(root, after, "after", purchases, deployments, navigation)
    _documents(root, after, issuer, document, independent, navigation)
    write_json(root / _SEAL, {"version": 1, "workspace_id": session.workspace_id,
                            "session_id": session.session_id, "actions": navigation})


def _purchase_amounts(native, workspace, session, actions):
    labels = {actions[f"{name}-{phase}"]: (name, phase) for name in _PURCHASE_AMOUNTS
              for phase in ("before", "after")}
    rows = native.execute(
        "MATCH (a:Action {workspace_id:$workspace,session_id:$session,scope_id:$scope})-[:EXECUTES]->"
        "(v:ActionRevision {workspace_id:$workspace,session_id:$session,scope_id:$scope}) "
        "WHERE a.action_id IN $actions AND v.revision_id = a.revision_id AND v.payload_hash = a.payload_hash "
        "AND v.pack_id = 'compras' AND v.action_type = 'purchase_order' "
        "RETURN a.action_id AS id, a.payload_hash AS hash, v.canonical_payload AS payload LIMIT 5",
        {"workspace": workspace, "session": session, "scope": _OPERATIONS, "actions": list(labels)},
    ).data()
    if len(rows) != len(labels) or {row["id"] for row in rows} != labels.keys():
        raise CommandRejected("INSPECTION_NAVIGATION_INVALID")
    observed = {}
    try:
        for row in rows:
            name, phase = labels[row["id"]]
            raw = row["payload"]
            payload = json.loads(raw)["payload"]
            expected_order = name if phase == "before" else f"{name}-policy-v2"
            amount = payload["amount_cents"]
            if (sha256(raw.encode()).hexdigest() != row["hash"] or payload["order_id"] != expected_order
                    or payload["scope_id"] != _OPERATIONS or payload["currency"] != "USD"
                    or type(amount) is not int or not 0 < amount < 2**53):
                raise ValueError
            observed[name, phase] = amount
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        raise CommandRejected("INSPECTION_NAVIGATION_INVALID") from error
    if any(observed[name, "before"] != observed[name, "after"] for name in _PURCHASE_AMOUNTS):
        raise CommandRejected("INSPECTION_NAVIGATION_INVALID")
    amounts = {name: observed[name, "before"] for name in _PURCHASE_AMOUNTS}
    # The board shell is unauthenticated. Only the known fictional fixtures
    # can contribute a display amount to it.
    if amounts not in (_PURCHASE_AMOUNTS, _PREVIOUS_FIXTURE_AMOUNTS):
        raise CommandRejected("INSPECTION_NAVIGATION_INVALID")
    return amounts


def _inspection_state(root):
    _private_directory(root)
    seal = _record(root, _SEAL, {"version", "workspace_id", "session_id", "actions"})
    actions = seal["actions"]
    if (type(actions) is not dict or set(actions) != set(_ROWS)
            or any(type(value) is not str or re.fullmatch("[0-9a-f]{32}", value) is None
                   for value in (*actions.values(), seal["workspace_id"], seal["session_id"]))
            or len(set(actions.values())) != len(actions)):
        raise CommandRejected("INSPECTION_NAVIGATION_INVALID")
    with SessionCatalog(root)._read_existing_lease() as lease:
        session, workspace = lease.active_id(), lease.workspace_id()
        if (session, workspace) != (seal["session_id"], seal["workspace_id"]):
            raise CommandRejected("SESSION_CHANGED")
        path = lease.store_path(session, existing=True)
        info = SessionInfo(session, path, "full", 0, workspace)
        with _read_current_session(lease, info) as (native, _):
            rows = native.execute(
                "MATCH (a:Action {workspace_id:$workspace,session_id:$session}) "
                "RETURN a.action_id AS id, a.proposal_id AS proposal, a.scope_id AS scope LIMIT 11",
                {"workspace": workspace, "session": session},
            ).data()
            references = {(row["id"], row["proposal"], row["scope"]) for row in rows}
            # The labels must still name the exact native proposals created by this fixture.
            expected = {(value, _identity("pack-proposal", session, workspace, f"propose-{key}"),
                         _DOCUMENTS if key.startswith("document-") else _OPERATIONS)
                        for key, value in actions.items()}
            if len(rows) != len(expected) or references != expected:
                raise CommandRejected("INSPECTION_NAVIGATION_INVALID")
            amounts = _purchase_amounts(native, workspace, session, actions)
    return info, actions, amounts


def _reopen(root):
    info, actions, _ = _inspection_state(root)
    return info, actions


def serve_inspection(root, port, *, reopen=False):
    from .catalog_http import create_catalog_app
    from .inspection_board import board_response
    from .local_server import serve_local

    def create_app():
        if not reopen:
            _create(_new_root(root))
        session, actions, amounts = _inspection_state(root)
        settings, _, _ = _configuration(root, _AFTER)
        return create_catalog_app(settings, session, _OPERATIONS, port,
                                  additional_read_scopes=(_DOCUMENTS,),
                                  inspection=board_response(actions, _CHANGE, amounts))

    serve_local(port, create_app)
