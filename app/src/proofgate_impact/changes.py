"""Bind impact to a reviewed persisted change and the exact evidence it can affect."""

from dataclasses import dataclass, replace
from datetime import datetime
import json

import relate

from proofgate.commands import CommandRejected
from proofgate_approvals.validation import _approval_binding, _check_admission, _historical_authority, _local_events
from proofgate_graph.context import _text
from proofgate_graph.history import Link, Ref
from proofgate_graph.procurement import _action_target, _int64
from proofgate_graph.validation import utc_time
from proofgate_resolution.resolution import Resolution


_TARGETS = {
    "PUBLISH_SOURCE": {"SourceVersion", "ScopeRegistry"},
    "REVOKE_SOURCE": {"Source", "SourceVersion", "ScopeRegistry"},
    "APPROVE": {"Approval"},
    "REVOKE_APPROVAL": {"Approval"},
    "REVOKE_AUTHORITY": {"Source", "SourceVersion"},
}
_LOCAL_APPROVALS = frozenset({"APPROVE", "REVOKE_APPROVAL"})
_PROOF_FAILURES = (AttributeError, KeyError, TypeError, ValueError, relate.Error, TimeoutError)


@dataclass(frozen=True)
class Change:
    id: str
    type: str
    target: Ref
    effective_at: datetime
    recorded_at: datetime
    recorded_sequence: int
    applies_from: datetime
    scope_id: str | None = None
    revision_id: str | None = None
    source_id: str | None = None
    limitations: tuple[str, ...] = ()
    applicable: bool = True
    previous_version_id: str | None = None
    approval_action_id: str | None = None
    invalidate_prior_approvals: bool | None = None


def _read_event(history, event_id):
    ref = Ref("ChangeEvent", _text(event_id))
    row = history.require(ref)
    kind = row.get("event_type")
    if kind not in _TARGETS:
        raise CommandRejected("UNSUPPORTED_CHANGE")
    try:
        (link,) = history.links(ref, "TARGETS")
        target = link.target
        if target.label not in _TARGETS[kind]:
            raise ValueError("Unexpected change target")
        effective = utc_time(row["effective_at"])
        recorded = utc_time(row["recorded_at"])
        sequence = _int64(row["recorded_sequence"])
        details = json.loads(row["details"])
        if not isinstance(details, dict):
            raise ValueError("Change details must be an object")
    except (KeyError, TypeError, ValueError) as error:
        raise CommandRejected("INTEGRITY_ERROR") from error
    matches = history.find("ChangeEvent", {"recorded_sequence": sequence})
    if len(matches) != 1 or matches[0].get("event_id") != ref.id:
        raise CommandRejected("INTEGRITY_ERROR")
    return Change(ref.id, kind, target, effective, recorded, sequence, effective), details


def _scope_details(history, change, revision_id, details):
    scope = _text(history.require(Ref("ScopeRegistry", revision_id))["scope_id"])
    if details.get("scope_revision_id", revision_id) != revision_id:
        raise CommandRejected("INTEGRITY_ERROR")
    previous = details.get("supersedes_scope_revision_id")
    if previous is not None:
        before = history.require(Ref("ScopeRegistry", _text(previous)))
        if previous == revision_id or before.get("scope_id") != scope:
            raise CommandRejected("INTEGRITY_ERROR")
    if change.scope_id not in (None, scope):
        raise CommandRejected("INTEGRITY_ERROR")
    return replace(change, scope_id=scope, revision_id=revision_id)


def _require_version_target(reader, change, details):
    version = reader.version(change.target.id)
    if version is None:
        raise CommandRejected("INTEGRITY_ERROR")
    if change.type == "REVOKE_AUTHORITY" and version.kind != "AUTHORITY":
        raise CommandRejected("INTEGRITY_ERROR")
    if change.type == "REVOKE_SOURCE" and version.kind == "AUTHORITY":
        raise CommandRejected("INTEGRITY_ERROR")
    if details.get("supersedes_version_id", version.supersedes) != version.supersedes:
        raise CommandRejected("INTEGRITY_ERROR")
    return version


def _publication_window(change, version):
    if change.type != "PUBLISH_SOURCE":
        return change
    applies_from = max(change.applies_from, utc_time(version.valid_from))
    change = replace(change, applies_from=applies_from)
    if version.valid_to is not None and applies_from >= utc_time(version.valid_to):
        return replace(change, applicable=False, limitations=("CHANGE_NOT_APPLICABLE",))
    return change


def _version_target(reader, change, details):
    version = _require_version_target(reader, change, details)
    change = replace(
        change, scope_id=version.scope_id, source_id=version.source_id,
        previous_version_id=version.supersedes,
    )
    change = _publication_window(change, version)
    if not change.applicable:
        return change
    revision_id = details.get("scope_revision_id")
    if revision_id is not None:
        if change.type != "PUBLISH_SOURCE" or version.kind != "POLICY":
            raise CommandRejected("INTEGRITY_ERROR")
        change = _scope_details(reader.history, change, _text(revision_id), details)
    return change


def _approval_target(history, change):
    approval = history.require(change.target)
    identity = _text(approval["action_id"])
    action, proposal = _action_target(history, Ref("Action", identity))
    if not _approval_binding(approval, action, history.session_id, identity):
        raise CommandRejected("INTEGRITY_ERROR")
    scope = _text(history.require(proposal)["scope_id"])
    return replace(change, scope_id=scope, approval_action_id=identity), approval


def _logical_target(history, change):
    history.require(change.target)
    if change.type == "REVOKE_SOURCE":
        # Any authority member rules out a source revocation. The rejected
        # inventory need not be materialized to prove that fact.
        authorities = history.query(
            "MATCH (v:SourceVersion {session_id:$session,source_id:$source,kind:'AUTHORITY'}) "
            "RETURN 1 AS found LIMIT 1",
            {"session": history.session_id, "source": change.target.id},
        )
    else:
        authorities = history.find("SourceVersion", {"source_id": change.target.id, "kind": "AUTHORITY"})
    if bool(authorities) != (change.type == "REVOKE_AUTHORITY"):
        raise CommandRejected("INTEGRITY_ERROR")
    return replace(change, source_id=change.target.id)


def _describe_target(reader, change, details):
    history = reader.history
    match change.target.label:
        case "ScopeRegistry":
            return _scope_details(history, change, change.target.id, details), None
        case "Approval":
            return _approval_target(history, change)
        case "SourceVersion":
            change = _version_target(reader, change, details)
        case "Source":
            change = _logical_target(history, change)
    if change.type == "REVOKE_AUTHORITY":
        flag = details.get("invalidate_prior_approvals")
        if type(flag) is not bool:
            raise CommandRejected("INTEGRITY_ERROR")
        change = replace(change, invalidate_prior_approvals=flag)
    return change, None


def _proven_approval_event(history, change, approval):
    local = _local_events(history, change.recorded_sequence)
    events = [event for event in local if event.target == change.target]
    admitted = [event for event in events if event.row["event_type"] == "APPROVE"]
    if len(admitted) != 1 or not _check_admission(history, approval, admitted[0]):
        return None
    return next((event for event in events if event.id == change.id), None)


def _approval_review(reader, change, approval, anchors):
    current = _proven_approval_event(reader.history, change, approval)
    if current is None:
        return "UNKNOWN"
    if current.row["actor_id"] != approval["actor_id"]:
        return "DENIED"
    if change.type == "REVOKE_APPROVAL" and current.prior_cutoff < approval["recorded_sequence"]:
        return "UNKNOWN"
    verdict, _ = _historical_authority(reader, current, anchors, change.scope_id, change.type)
    return verdict


def _trusted_change(reader, change, approval, now, anchors):
    try:
        if change.type in _LOCAL_APPROVALS:
            return _approval_review(reader, change, approval, anchors)
        checked = Resolution(reader, now, change.recorded_sequence, anchors, historical=True).events
        return next((item.verdict for item in checked if item.event.event_id == change.id), "UNKNOWN")
    except _PROOF_FAILURES:
        return "UNKNOWN"


def _reviewed_change(change, verdict):
    if verdict == "AUTHORIZED":
        return change
    limitation = "CHANGE_UNAUTHORIZED" if verdict == "DENIED" else "CHANGE_AUTHORITY_UNVERIFIED"
    return replace(change, applicable=False, limitations=(limitation,))


def load_change(reader, event_id, now, anchors):
    """Read and review a same-session event in the caller's owner transaction."""
    if not isinstance(now, datetime) or now.utcoffset() is None:
        raise ValueError("Impact requires a trusted, timezone-aware clock")
    change, details = _read_event(reader.history, event_id)
    try:
        change, approval = _describe_target(reader, change, details)
    except CommandRejected:
        raise
    except (KeyError, TypeError, ValueError) as error:
        raise CommandRejected("INTEGRITY_ERROR") from error
    if not change.applicable:
        return change
    if change.applies_from > now or change.recorded_at > now:
        return replace(change, applicable=False, limitations=("CHANGE_NOT_EFFECTIVE",))
    verdict = _trusted_change(reader, change, approval, now, anchors)
    return _reviewed_change(change, verdict)


def covered_by_evaluation(change, evaluation):
    decision = evaluation.decision
    return (decision.knowledge_cutoff_sequence >= change.recorded_sequence
            and utc_time(decision.effective_at) >= change.applies_from)


def _available_refs(evaluation):
    coverage = evaluation.coverage
    refs = {edge.target for edge in (*coverage.expected_edges, *coverage.observed_edges)}
    refs.update(Ref("SourceVersion", identity) for identity in evaluation.evidence_version_ids)
    refs.update(Ref("SourceVersion", identity) for identity in evaluation.decision.evaluation_authority_refs)
    refs.update(Ref("ScopeRegistry", identity) for identity in coverage.scope_revisions)
    return refs


def _matches_source(history, change, ref):
    if ref.label == "Source":
        return ref.id == change.source_id
    if ref.label != "SourceVersion":
        return False
    if ref == change.target:
        return True
    if change.target.label == "SourceVersion" and change.type != "PUBLISH_SOURCE":
        return False
    version = history.get(ref)
    return (version is not None and version.get("source_id") == change.source_id
            and (change.scope_id is None or version.get("scope_id") in (None, change.scope_id)))


def _scope_targets(history, change, refs):
    if change.revision_id is None:
        return set()
    matched = set()
    for ref in refs:
        if ref.label == "ScopeRegistry":
            revision = history.get(ref)
            if revision is not None and revision.get("scope_id") == change.scope_id:
                if change.type != "REVOKE_SOURCE" or ref.id == change.revision_id:
                    matched.add(ref)
    return matched


def _authority_targets(history, change, evaluation, refs):
    witnesses = {Ref("SourceVersion", identity) for identity in evaluation.decision.evaluation_authority_refs}
    eligible = refs if change.invalidate_prior_approvals else witnesses
    affected = {ref for ref in eligible if _matches_source(history, change, ref)}
    if change.invalidate_prior_approvals:
        affected.update(_approval_authority_targets(history, change, refs))
    return affected


def _approval_authority_targets(history, change, refs):
    for ref in refs:
        if ref.label != "Approval":
            continue
        row = history.get(ref)
        version_id = None if row is None else row.get("authority_version_id")
        if version_id and _matches_source(history, change, Ref("SourceVersion", version_id)):
            yield ref


def _scope_allows(history, change, evaluation):
    if change.scope_id is None:
        return True
    revisions = (history.get(Ref("ScopeRegistry", identity)) for identity in evaluation.coverage.scope_revisions)
    scopes = {revision["scope_id"] for revision in revisions if revision is not None}
    return not scopes or change.scope_id in scopes


def _declared_source_scopes(history, change, refs):
    if change.type != "PUBLISH_SOURCE" or change.source_id is None:
        return set()
    required = Link("REQUIRES", Ref("Source", change.source_id))
    return {
        ref for ref in refs
        if ref.label == "ScopeRegistry" and required in history.links(ref, "REQUIRES")
    }


def support_targets(history, change, evaluation):
    """Name support worth tracing; a caller must read actual Relate paths independently."""
    if not change.applicable or covered_by_evaluation(change, evaluation):
        return ()
    if not _scope_allows(history, change, evaluation):
        return ()
    refs = _available_refs(evaluation)
    if change.type in _LOCAL_APPROVALS:
        return (change.target,) if change.target in refs else ()
    if change.type == "REVOKE_AUTHORITY":
        return tuple(sorted(_authority_targets(history, change, evaluation, refs)))
    versions = set()
    if change.source_id is not None:
        versions = {ref for ref in refs if _matches_source(history, change, ref)}
    scopes = _scope_targets(history, change, refs) | _declared_source_scopes(history, change, refs)
    return tuple(sorted(versions | scopes))
