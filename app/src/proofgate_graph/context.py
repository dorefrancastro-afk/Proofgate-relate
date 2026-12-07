"""Persist scope revisions, isolated tool reads and the durable event log."""
from dataclasses import dataclass
import json

from proofgate.commands import CommandRejected

from .history import Link, Ref
from .validation import utc_time


_INT64_MAX = 2**63 - 1


@dataclass(frozen=True)
class ScopeRegistry:
    scope_revision_id: str
    scope_id: str
    revision: int
    rules: str
    selector: str
    source_ids: tuple[str, ...]


@dataclass(frozen=True)
class AgentRun:
    run_id: str
    mode: str
    model: str | None = None


@dataclass(frozen=True)
class ToolRead:
    read_id: str
    run_id: str
    tool: str
    observed_at: str
    source_version_ids: tuple[str, ...]


@dataclass(frozen=True)
class ChangeEvent:
    event_id: str
    event_type: str
    target: Ref
    actor_id: str
    effective_at: str
    recorded_at: str
    recorded_sequence: int
    details: str = "{}"


@dataclass(frozen=True)
class ReadScopeRevision:
    scope_revision_id: str


@dataclass(frozen=True)
class ReadChangeEvents:
    cutoff_sequence: int


def _number(value, *, minimum=1):
    if type(value) is not int or not minimum <= value <= _INT64_MAX:
        raise ValueError("Sequence or revision out of range")
    return value


def _text(value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Nonempty text required")
    return value


def _instant(value):
    utc_time(value)
    return value


def _canonical_json(value, shape):
    if not isinstance(value, str):
        raise ValueError("Expected encoded JSON")
    parsed = json.loads(value)
    if not isinstance(parsed, shape):
        raise ValueError("Unexpected JSON shape")
    return json.dumps(parsed, ensure_ascii=False, separators=(",", ":"), sort_keys=True, allow_nan=False)


def _links(ids, label, relation):
    if not isinstance(ids, tuple):
        raise ValueError("Expected a tuple of source identifiers")
    return tuple(Link(relation, Ref(label, _text(value))) for value in ids)


def _record_scope(history, command):
    ref = Ref("ScopeRegistry", command.scope_revision_id)
    fields = {
        "scope_id": _text(command.scope_id), "revision": _number(command.revision),
        "rules": _canonical_json(command.rules, list), "selector": _canonical_json(command.selector, dict),
    }
    links = _links(command.source_ids, "Source", "REQUIRES")
    with history.transaction():
        revisions = history.find("ScopeRegistry", {"scope_id": fields["scope_id"], "revision": fields["revision"]})
        if revisions and any(row["scope_revision_id"] != ref.id for row in revisions):
            raise CommandRejected("VERSION_CONFLICT")
        return history.insert(ref, fields, links)


def _read_scope(history, command):
    with history.read():
        return history.get(Ref("ScopeRegistry", command.scope_revision_id))


def _record_run(history, command):
    fields = {"mode": _text(command.mode), "model": None if command.model is None else _text(command.model)}
    with history.transaction():
        return history.insert(Ref("AgentRun", command.run_id), fields)


def _record_tool_read(history, command):
    fields = {"run_id": _text(command.run_id), "tool": _text(command.tool),
              "observed_at": _instant(command.observed_at)}
    links = (Link("IN_RUN", Ref("AgentRun", command.run_id)),)
    links += _links(command.source_version_ids, "SourceVersion", "READ")
    with history.transaction():
        return history.insert(Ref("ToolRead", command.read_id), fields, links)


def _event_fields(command):
    return {
        "event_type": _text(command.event_type), "actor_id": _text(command.actor_id),
        "effective_at": _instant(command.effective_at), "recorded_at": _instant(command.recorded_at),
        "recorded_sequence": _number(command.recorded_sequence),
        "details": _canonical_json(command.details, dict),
    }


def _last_sequence(history):
    result = history.query(
        "MATCH (event:ChangeEvent {session_id:$session}) "
        "RETURN coalesce(max(event.recorded_sequence), 0) AS sequence",
        {"session": history.session_id},
    )
    return result[0]["sequence"]


def _record_event(history, command):
    ref = Ref("ChangeEvent", command.event_id)
    fields = _event_fields(command)
    links = (Link("TARGETS", command.target),)
    with history.transaction():
        if history.get(ref) is None and fields["recorded_sequence"] <= _last_sequence(history):
            raise CommandRejected("VERSION_CONFLICT")
        return history.insert(ref, fields, links)


def _read_events(history, command):
    cutoff = _number(command.cutoff_sequence, minimum=0)
    with history.read():
        rows = history.query(
            "MATCH (event:ChangeEvent {session_id:$session}) "
            "WHERE event.recorded_sequence <= $cutoff "
            "RETURN properties(event) AS record ORDER BY event.recorded_sequence",
            {"session": history.session_id, "cutoff": cutoff},
        )
        return tuple(row["record"] for row in rows)


HANDLERS = {
    ScopeRegistry: _record_scope,
    ReadScopeRevision: _read_scope,
    AgentRun: _record_run,
    ToolRead: _record_tool_read,
    ChangeEvent: _record_event,
    ReadChangeEvents: _read_events,
}
