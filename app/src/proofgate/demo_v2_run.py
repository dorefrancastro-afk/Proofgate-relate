"""Run the eligible documentary fixture stages on the existing Relate owners."""

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import timedelta
from hashlib import file_digest, sha256
import os
import stat
from uuid import uuid4

from relate import Connection, Error as RelateError

from proofgate_evaluation.pack_decisions import _read_proof
from proofgate_execution.changes import PublishChange
from proofgate_execution.coordinator import ExecutionCoordinator
from proofgate_graph.commands import PublishSourceVersion
from proofgate_graph.schema_v2 import check_v2_layout
from proofgate_graph.versioned import VersionedCatalog, VersionedStore
from proofgate_packs.catalog import CatalogCoordinator, CatalogSettings
from proofgate_proposals.pack_actions import read_action
from proofgate_resolution import AuthorityAnchor

from .api_protocol import TrustedContext
from .catalog import SessionCatalog
from .catalog_cli import _BOOTSTRAP_ACTOR, _DEMO_AT, _VALID_FROM, _authority, _new_root, _publish_authority
from .cli import _report_path, _write_report
from .commands import CommandContext, CommandEnvelope, CommandRejected, ResultStatus
from .coordinator import CoordinatorConfig, Lifecycle, _SessionRuntime
from .demo_v2 import _SCOPE, _canonical, companion_document
from .demo_v2_binding import (
    read_recorded_verify_details, verify_closed_fixture_decision, verify_closed_fixture_publication,
)
from .demo_v2_view import _CURRENT, _HISTORY_PHASES, _reopened_history_digest, _reopened_trace_digest
from .session_read import _active_read_binding, _read_current_session
from .storage import StoreSessionMismatch


_PUBLISHER = "publisher"  # The existing PublishChange fixture admission identity.
_AUTHOR = "fixture-document-author"
_REVIEWER = "fixture-document-reviewer"
_BASE_TIME = _DEMO_AT
_CHANGED_TIME = _BASE_TIME + timedelta(seconds=1)
_STALE_APPROVAL = {"status": "REJECTED", "code": "PAYLOAD_CHANGED"}
_EXPECTED = {
    "A1": {"status": "VALIDATED", "obligations": []},
    "B1": {"status": "VALIDATED", "obligations": []},
    "A2_without_review_or_approval": {"status": "BLOCKED", "obligations": ["APPROVAL_REQUIRED"]},
    "A2_without_review": {"status": "REVIEW_REQUIRED", "obligations": ["EVIDENCE_REQUIRED"]},
    "A2_with_support": {"status": "VALIDATED", "obligations": []},
}


def _grant(actor, operations, roles):
    source = f"pg16-fixture-{actor}"
    raw = _canonical({"actor_id": actor, "operations": operations, "principal_type": "human", "roles": roles})
    return PublishSourceVersion(
        source, f"{source}-v1", raw.decode(), sha256(raw).hexdigest(),
        "AUTHORITY", _SCOPE, _VALID_FROM, None, "fictional_fixture",
    )


def _session_key(session):
    return session.workspace_id, session.session_id, session.store_path, session.durability


def _stage(root, reviews, *, expected=None, grants=(), anchor=None):
    # Like catalog-demo, bootstrap only fixed fixtures in a fresh workspace.
    # A staged version is content, not an effective publication.
    with SessionCatalog(root) as lease:
        if expected is None:
            if lease.active_id() is not None or lease.workspace_id() is not None:
                raise CommandRejected("DATA_DIR_EXISTS")
        elif (lease.active_id(), lease.workspace_id()) != (expected.session_id, expected.workspace_id):
            raise CommandRejected("SESSION_CHANGED")
        runtime = _SessionRuntime(lease, VersionedStore)
        try:
            session = runtime.open()
            if expected is not None and _session_key(session) != _session_key(expected):
                raise CommandRejected("SESSION_CHANGED")
            for sequence, grant in enumerate(grants, 1):
                _publish_authority(runtime.store, grant, anchor, sequence)
            for review in reviews:
                runtime.store.publish_source_version(review)
            return session
        finally:
            runtime.close()


@contextmanager
def _ready(owner, session):
    try:
        if owner.state is not Lifecycle.READY:
            raise CommandRejected(owner.startup_error or "OWNER_UNAVAILABLE")
        if _session_key(owner.session) != _session_key(session):
            raise CommandRejected("SESSION_CHANGED")
        yield owner
    finally:
        owner.shutdown()
    if owner.state is not Lifecycle.STOPPED:
        raise CommandRejected(owner.startup_error or "OWNER_CLOSE_UNAVAILABLE")


def _request(owner, phase, payload, context):
    envelope = CommandEnvelope(f"pg16-{phase}", owner.session.session_id, payload)
    return owner.submit(envelope, context).result(timeout=30)


def _value(result):
    if result.status is not ResultStatus.SUCCEEDED:
        raise CommandRejected(result.code or "PG16_OWNER_COMMAND_FAILED")
    return result.value


def _catalog(owner, phase, payload, operation, actor=_AUTHOR):
    session = owner.session
    context = TrustedContext(session.workspace_id, session.session_id, actor, frozenset({_SCOPE}), operation)
    return _request(owner, phase, payload, context)


def _publish(config, session, anchors, issuer, instant, reviews, report):
    owner = ExecutionCoordinator.start_fixture(
        config, clock=lambda: instant, anchors=anchors,
        authority_sources=((_PUBLISHER, issuer.source_id),), store_factory=VersionedStore,
    )
    with _ready(owner, session):
        for review in reviews:
            identity = review.source_version_id
            event = _value(_request(owner, identity, PublishChange(identity), CommandContext(_PUBLISHER)))
            report["changes"].append({
                "requested": {"source_id": review.source_id, "source_version_id": identity,
                              "source_sha256": review.content_hash, "origin": review.origin},
                "observed": {field: event[field] for field in (
                    "event_id", "event_type", "actor_id", "effective_at", "recorded_sequence",
                )},
            })


def _approval(owner, scenario, action, phase, report):
    observed = _value(_catalog(owner, phase, scenario.approval(action), "APPROVE", _REVIEWER))
    subject = ("action_id", "revision_id", "action_revision", "payload_hash")
    if any(observed.get(field) != getattr(action, field) for field in subject) or observed.get("actor_id") != _REVIEWER:
        raise CommandRejected("PG16_APPROVAL_BINDING_MISMATCH")
    report["approvals"][phase] = {field: observed[field] for field in (
        *subject, "approval_id", "event_id", "actor_id", "recorded_sequence",
    )}


def _verify(owner, scenario, action, phase, section, report):
    decision = _value(_catalog(owner, phase, scenario.verify(action), "VERIFY"))
    observed = decision.as_report()
    report[section][phase] = observed
    if (decision.action_id, decision.revision_id, decision.action_revision, decision.payload_hash) != (
        action.action_id, action.revision_id, action.action_revision, action.payload_hash,
    ):
        raise CommandRejected("PG16_DECISION_BINDING_MISMATCH")
    expected = _EXPECTED[phase]
    obligations = {value["code"] for value in decision.obligations}
    if (decision.status != expected["status"] or not set(expected["obligations"]) <= obligations
            or (decision.status == "VALIDATED" and (obligations or not decision.coverage.complete))):
        report["oracle_differences"].append({
            "phase": phase, "expected": expected,
            "observed": {"status": decision.status, "obligations": sorted(obligations),
                         "coverage_complete": decision.coverage.complete},
        })
        raise CommandRejected("PG16_ORACLE_MISMATCH")
    return decision


def _before_change(owner, primary, independent, report):
    report["activation"] = _value(_catalog(owner, "activate", primary.activation(), "PUBLISH_PACK", _PUBLISHER))
    first = _value(_catalog(owner, "propose-a", primary.proposal(), "PROPOSE"))
    other = _value(_catalog(owner, "propose-b", independent.proposal(), "PROPOSE"))
    _approval(owner, primary, first, "approve-a1", report)
    _approval(owner, independent, other, "approve-b1", report)
    _verify(owner, primary, first, "A1", "baseline", report)
    _verify(owner, independent, other, "B1", "baseline", report)

    second = _value(_catalog(owner, "replace-a", primary.replacement(first), "REPLACE"))
    result = _catalog(owner, "approve-stale", primary.stale_approval(first, second), "APPROVE", _REVIEWER)
    rejection = {"status": result.status.value, "code": result.code}
    report["stale_approval"] = rejection
    if rejection != _STALE_APPROVAL:
        report["oracle_differences"].append({
            "phase": "approve-stale", "expected": _STALE_APPROVAL,
            "observed": rejection,
        })
        raise CommandRejected("PG16_ORACLE_MISMATCH")
    _verify(owner, primary, second, "A2_without_review_or_approval", "targeted_verification", report)
    _approval(owner, primary, second, "approve-a2", report)
    _verify(owner, primary, second, "A2_without_review", "targeted_verification", report)
    return second


@dataclass(frozen=True)
class _ClosedFixtureReadStore:
    _session_id: str
    connection: Connection

    @property
    def _in_transaction(self):
        return self.connection._transaction_open()

    def _execute(self, query, parameters=None):
        return self.connection.execute(query, parameters)


def _verify_reopened_actions(native, binding, report):
    catalog = VersionedCatalog(_ClosedFixtureReadStore(binding.session_id, native), binding.workspace_id)
    decisions = report["baseline"] | report["targeted_verification"]
    expected_pack = report["pack"], report["pack_version"], report["pack_digest"]
    actions = {}
    for decision in decisions.values():
        action_id = decision["action_id"]
        if action_id not in actions:
            try:
                actions[action_id] = read_action(catalog, action_id, report["scope_id"])
            except CommandRejected as error:
                raise CommandRejected("PG16_REOPEN_ACTION_MISMATCH") from error
        action = actions[action_id]
        if ((action.action_id, action.revision_id, action.action_revision, action.payload_hash)
                != (action_id, decision["revision_id"], decision["action_revision"], decision["payload_hash"])
                or (action.pack_id, action.pack_version, action.pack_digest) != expected_pack):
            raise CommandRejected("PG16_REOPEN_ACTION_MISMATCH")


def _require_closed_decision_census(native, context, decisions):
    """Require the fixture's complete, scoped VERIFY inventory before projecting it."""
    expected, ordinal = {}, {}
    for phase in _EXPECTED:
        decision = decisions[phase]
        action_id = decision["action_id"]
        ordinal[action_id] = ordinal.get(action_id, 0) + 1
        expected[decision["decision_id"]] = (action_id, ordinal[action_id], "VERIFY")
    rows = native.execute(
        "MATCH (d:Decision {workspace_id:$workspace,session_id:$session,scope_id:$scope}) "
        "RETURN d.decision_id AS decision_id, d.action_id AS action_id, "
        "d.decision_sequence AS decision_sequence, d.evaluation_operation AS evaluation_operation LIMIT $probe",
        context | {"probe": len(_EXPECTED) + 1},
    ).data()
    observed = {row["decision_id"]: (row["action_id"], row["decision_sequence"], row["evaluation_operation"])
                for row in rows if type(row["decision_sequence"]) is int}
    if len(rows) != len(observed) or len(observed) != len(decisions) or observed != expected:
        raise CommandRejected("PG16_REOPEN_DECISION_MISMATCH")


def _reopened_decisions(native, report, *, show_binding=False):
    decisions = report["baseline"] | report["targeted_verification"]
    if decisions.keys() != _EXPECTED.keys():
        raise CommandRejected("PG16_REOPEN_DECISION_MISMATCH")
    # Use fixture stage order even when the report was reloaded from sorted JSON.
    current = {decisions[phase]["action_id"]: decisions[phase]["decision_id"] for phase in _EXPECTED}
    context = {"workspace": report["workspace_id"], "session": report["session_id"],
               "scope": report["scope_id"]}
    _require_closed_decision_census(native, context, decisions)
    pack = {"pack_id": report["pack"], "pack_version": report["pack_version"],
            "pack_digest": report["pack_digest"], "evaluation_operation": "VERIFY",
            "evaluation_principal_id": _AUTHOR}
    fields = ("decision_id", "action_id", "revision_id", "action_revision", "payload_hash", "status",
              "effective_at", "knowledge_cutoff_sequence")
    observed = {}
    for phase, decision in decisions.items():
        rows = native.execute(
            "MATCH (a:Action {workspace_id:$workspace,session_id:$session,scope_id:$scope,action_id:$action})"
            "-[:VERIFIED_BY]->(d:Decision {workspace_id:$workspace,session_id:$session,"
            "scope_id:$scope,decision_id:$decision}) "
            "RETURN properties(d) AS decision, a.current_decision_id AS pointer LIMIT 2",
            context | {"action": decision["action_id"], "decision": decision["decision_id"]},
        ).data()
        expected = pack | {field: decision[field] for field in fields}
        pointer = current[decision["action_id"]]
        if (len(rows) != 1 or rows[0]["pointer"] != pointer
                or any(rows[0]["decision"].get(field) != value for field, value in expected.items())):
            raise CommandRejected("PG16_REOPEN_DECISION_MISMATCH")
        row = rows[0]["decision"]
        proof = _read_proof(row)
        verify_closed_fixture_decision(native, row, proof, decision)
        if phase == _CURRENT:
            verify_closed_fixture_publication(native, row, proof, decision, report.get("changes"), publisher=_PUBLISHER)
        observed[phase] = {"decision_id": row["decision_id"], "current": pointer == row["decision_id"],
                           "proof_sha256": row["evaluation_contract_sha256"]}
        if phase in _HISTORY_PHASES and show_binding:
            observed[phase].update(read_recorded_verify_details(
                native, row, proof, decision, include_current_summary=phase == _CURRENT,
            ))
        if phase in _HISTORY_PHASES:
            history_proof = _reopened_history_digest(row, proof, decision)
            if history_proof is not None:
                observed[phase].update(decision_sequence=row["decision_sequence"],
                                       history_proof_sha256=history_proof)
            trace_proof = _reopened_trace_digest(row, proof, historical=phase != _CURRENT)
            if trace_proof is not None:
                observed[phase]["trace_proof_sha256"] = trace_proof
    return observed


def _store_digest(binding):
    descriptor = os.open(binding.store_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stored:
        info = os.fstat(stored.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or (info.st_dev, info.st_ino) != binding.store_identity):
            raise StoreSessionMismatch("The documentary store changed")
        return file_digest(stored, "sha256").hexdigest()


def _reopen_verify_history(root, session, report, *, show_binding=False, expected_store_sha256=None):
    """Check only the neutral fixture's own VERIFY history after its owner stopped."""
    try:
        if (report.get("session_id"), report.get("workspace_id")) != (session.session_id, session.workspace_id):
            raise StoreSessionMismatch("The report belongs to another session or workspace")
        with SessionCatalog(root)._read_existing_lease() as lease:
            expected = _active_read_binding(lease, session)
            before = _store_digest(expected)
            if expected_store_sha256 is not None and before != expected_store_sha256:
                raise CommandRejected("PG16_REOPEN_STORE_DIGEST_MISMATCH")
            with _read_current_session(lease, session, expected=expected) as (native, binding):
                check_v2_layout(native.execute)
                observed = _reopened_decisions(native, report, show_binding=show_binding)
                _verify_reopened_actions(native, binding, report)
                # This closed fixture uses a verification-only adapter. Read
                # only existence bits, with no receipt or execution access.
                if any(native.execute(f"MATCH (n:{label}) RETURN 1 AS found LIMIT 1").data()
                       for label in ("ExecutionKey", "ExecutionReceipt", "SimulatedExecution")):
                    raise CommandRejected("PG16_FIXTURE_LEDGER_UNEXPECTED")
            if _store_digest(binding) != before:
                raise CommandRejected("PG16_REOPEN_STORE_CHANGED")
    except StoreSessionMismatch as error:
        raise CommandRejected("PG16_REOPEN_SESSION_MISMATCH") from error
    except BlockingIOError as error:
        raise CommandRejected("PG16_REOPEN_LEASE_UNAVAILABLE") from error
    return {"status": "READ_ONLY_REOPENED", "code": "PG16_VERIFY_HISTORY_MATCHED",
            "reader_process": "SAME_PROCESS", "workspace_id": binding.workspace_id, "session_id": binding.session_id,
            "store_sha256": before, "decisions": observed,
            "receipt_observation": {"status": "ABSENT_IN_FIXTURE_SNAPSHOT"}}


def _blocked(code):
    return {"status": "BLOCKED", "code": code, "observed": None}


def _report(primary, independent):
    pack = primary.pack
    corpus = {"A": [revision.fields() for revision in primary.revisions],
              "B": [revision.fields() for revision in independent.revisions]}
    return {
        "run_id": uuid4().hex, "status": "BLOCKED", "mode": "replay", "scenario": "document-revision",
        "evidence_origin": "fictional_fixture", "pack": pack.pack_id, "pack_version": pack.version,
        "pack_digest": pack.digest, "scope_id": _SCOPE, "adapter": "verification_only@1",
        "corpus": corpus, "corpus_sha256": sha256(_canonical(corpus)).hexdigest(),
        "expected": _EXPECTED | {"stale_approval": _STALE_APPROVAL},
        "workspace_id": None, "session_id": None, "store_ref": None,
        "activation": None, "baseline": {}, "changes": [], "approvals": {}, "stale_approval": None,
        "targeted_verification": {}, "oracle_differences": [], "errors": [],
        "impact": _blocked("PG12_OWNER_PATH_UNAVAILABLE") | {"candidates": None, "independent": None},
        "revalidation": _blocked("PG13_SELECTIVE_OWNER_PATH_UNAVAILABLE") |
        {"mode": None, "reused": None, "recomputed": None},
        "attempts": _blocked("PG14_GATEWAY_UNAVAILABLE"),
        "retry": _blocked("PG15_RECOVERY_UNAVAILABLE"),
        "reopen": _blocked("PG16_VERIFY_REOPEN_NOT_OBSERVED"),
        "receipts": None, "effect_outcome": "UNKNOWN",
    }


def _run_stages(root, primary, other, report, *, show_binding=False):
    bootstrap = _authority(_BOOTSTRAP_ACTOR, _BOOTSTRAP_ACTOR, None, "PUBLISH_SOURCE")
    anchor = AuthorityAnchor(bootstrap.source_version_id, bootstrap.content_hash)
    issuer = _grant(_PUBLISHER, ["PUBLISH_PACK", "PUBLISH_SOURCE"], ["publisher"])
    author = _grant(_AUTHOR, ["PROPOSE", "REPLACE", "VERIFY"], ["operator"])
    reviewer = _grant(_REVIEWER, ["APPROVE"], ["approver"])
    sources = {(_PUBLISHER, _SCOPE): issuer.source_id, (_AUTHOR, _SCOPE): author.source_id,
               (_REVIEWER, _SCOPE): reviewer.source_id}
    initial = primary.review(1), other.review(1)
    session = _stage(root, initial, grants=(bootstrap, issuer, author, reviewer), anchor=anchor)
    report.update(workspace_id=session.workspace_id, session_id=session.session_id,
                  store_ref={"path": session.store_path.relative_to(root).as_posix(),
                             "durability": session.durability})
    config = CoordinatorConfig(root)
    anchors = (anchor,)
    _publish(config, session, anchors, issuer, _BASE_TIME, initial, report)
    baseline = CatalogSettings(config, lambda: _BASE_TIME, sources, anchors)
    with _ready(CatalogCoordinator.start(baseline), session) as owner:
        second = _before_change(owner, primary, other, report)

    changed_review = primary.review(2)
    _stage(root, (changed_review,), expected=session)
    _publish(config, session, anchors, issuer, _CHANGED_TIME, (changed_review,), report)
    change = report["changes"][-1]["observed"]
    report["impact"].update(
        event_id=change["event_id"], event_type=change["event_type"],
        effective_at=change["effective_at"], recorded_sequence=change["recorded_sequence"],
        limitations=["ASSESS_IMPACT_NOT_ADMITTED", "PG35_PROVENANCE_PENDING"],
    )
    # Explicit VERIFY uses the mounted common evaluator. It yields no
    # inference about B's independence, batch completeness, or retained checks.
    updated = CatalogSettings(config, lambda: _CHANGED_TIME, sources, anchors)
    with _ready(CatalogCoordinator.start(updated), session) as owner:
        decision = _verify(owner, primary, second, "A2_with_support", "targeted_verification", report)
    if (decision.effective_at, decision.knowledge_cutoff_sequence) != (
        change["effective_at"], change["recorded_sequence"],
    ):
        raise CommandRejected("PG16_PUBLICATION_CUT_MISMATCH")
    binding_view = {"show_binding": True} if show_binding else {}
    report["reopen"] = _reopen_verify_history(root, session, report, **binding_view)
    report["eligible_stages"] = "COMPLETED"
    return second, decision


def _disk_report(report):
    reopen = report["reopen"]
    if "decisions" not in reopen:
        return report
    # The detail DTOs are for the opt-in stdout view. The report keeps the
    # original shapes and the native CheckResult keeps the original values.
    decisions = {
        phase: {key: value for key, value in observed.items()
                if key not in {"document_binding", "binding_projection_sha256",
                               "approval_summary", "approval_projection_sha256", "check_rules",
                               "checks_projection_sha256", "coverage_projection_sha256"}}
        for phase, observed in reopen["decisions"].items()
    }
    return report | {"reopen": reopen | {"decisions": decisions}}


def replay_document(primary, requested_root, *, view="report"):
    """Run eligible steps and return the still-incomplete PG-16 report."""
    other = companion_document(primary.pack)
    report = _report(primary, other)
    root = action = decision = None
    try:
        root = _new_root(requested_root)
        action, decision = _run_stages(root, primary, other, report, show_binding=view == "decision-center")
    except (OSError, RelateError, RuntimeError, TypeError, ValueError, KeyError) as error:
        report.update(status="ERROR")
        report["errors"].append({"code": getattr(error, "code", "PG16_NATIVE_UNAVAILABLE")})
    if root is not None:
        try:
            path = _report_path(root, report)
            report["report_path"] = path.relative_to(root).as_posix()
            _write_report(path, _disk_report(report))
        except (OSError, RuntimeError, ValueError):
            report.pop("report_path", None)
            report.update(status="ERROR")
            report["errors"].append({"code": "PG16_REPORT_WRITE_FAILED"})
    exit_code = 3 if report["status"] == "BLOCKED" else 1
    if view == "decision-center":
        from .demo_v2_view import project_neutral_view

        return project_neutral_view(report, action, decision), exit_code
    return report, exit_code
