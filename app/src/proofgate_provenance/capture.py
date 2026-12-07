"""Store tool observations and instrumented check inputs on the Relate worker."""

from dataclasses import replace
from datetime import timezone
import logging

from proofgate.commands import CommandRejected
from proofgate.storage import CommitOutcomeUnknown
from proofgate_graph.context import _links, _text
from proofgate_graph.history import Link, Ref
from proofgate_graph.outcomes import RecordCheckResult, _json, record_check
from proofgate_resolution.coordinator import _iso
from proofgate_resolution.model import ResolveSource
from proofgate_resolution.resolution import Resolution

from .model import ToolReadCapture


_LOG = logging.getLogger(__name__)
_TOOL_KINDS = {
    "read_policy": "POLICY",
    "read_quote": "QUOTE",
    "read_supplier": "SUPPLIER",
    "read_certificate": "CERTIFICATE",
    "read_context": "BROCHURE",
}
_EMPTY_STATUSES = frozenset({"MISSING", "EXPIRED", "REVOKED", "UNAUTHORIZED"})


def _request(command):
    _text(command.read_id)
    _text(command.run_id)
    tool_name = _text(command.tool_name)
    kind = _TOOL_KINDS.get(tool_name)
    if kind is None:
        raise ValueError("Unknown evidence tool")
    refs = (Ref("Source", _text(command.source_id)),)
    if command.scope_id is not None:
        _text(command.scope_id)
    if command.pinned_version_id is not None:
        refs += (Ref("SourceVersion", _text(command.pinned_version_id)),)
    request = ResolveSource(command.source_id, command.scope_id, kind, command.pinned_version_id)
    return request, refs


def _returned_version(reader, request, resolution):
    selected = resolution.selected_version_id
    version = reader.version(selected)
    if version is None or (
        version.source_version_id, version.source_id, version.kind,
    ) != (selected, request.source_id, request.kind):
        raise CommandRejected("INTEGRITY_ERROR")
    if version.scope_id not in (None, request.scope_id):
        raise CommandRejected("INTEGRITY_ERROR")
    if request.pinned_version_id is not None and selected != request.pinned_version_id:
        raise CommandRejected("INTEGRITY_ERROR")
    return version


def _resolved_observation(reader, request, resolution):
    if resolution.status == "RESOLVED":
        return "RETURNED", resolution.reasons, (_returned_version(reader, request, resolution),)
    if resolution.status in _EMPTY_STATUSES:
        return "EMPTY", resolution.reasons, ()
    return "ERROR", resolution.reasons or ("RESOLUTION_INCOMPLETE",), ()


def _observe(reader, request, now, anchors):
    try:
        with reader.history.read():
            bundle = Resolution(reader, now, reader.cutoff(), anchors, historical=False).run(request)
            (result,) = bundle.requirements
            return _resolved_observation(reader, request, result.resolution)
    except CommitOutcomeUnknown:
        raise
    except TimeoutError:
        return "ERROR", ("RESOLUTION_TIMEOUT",), ()
    except CommandRejected as error:
        return "ERROR", (error.code,), ()
    except Exception as error:
        _LOG.info("Tool evidence lookup failed: %s", type(error).__name__)
        return "ERROR", ("RESOLUTION_UNAVAILABLE",), ()


def _write_read(history, captured, scope_id):
    links = (Link("IN_RUN", Ref("AgentRun", captured.run_id)),)
    links += _links(captured.returned_source_version_ids, "SourceVersion", "READ")
    properties = {
        "run_id": captured.run_id,
        "tool": captured.tool_name,
        "scope_id": scope_id,
        "requested_refs_json": _json([(ref.label, ref.id) for ref in captured.requested_refs]),
        "returned_source_version_ids_json": _json(captured.returned_source_version_ids),
        "observed_at": captured.observed_at,
        "outcome": captured.outcome,
        "reasons_json": _json(captured.reasons),
    }
    with history.transaction():
        history.insert(Ref("ToolRead", captured.read_id), properties, links)


def capture_tool_read(reader, command, now, anchors):
    """Expose source bytes only after the associated ToolRead commit returns."""
    request, requested = _request(command)
    history = reader.history
    if now.utcoffset() is None:
        raise ValueError("Tool observations require the trusted UTC clock")
    now = now.astimezone(timezone.utc)
    with history.read():
        history.require(Ref("AgentRun", command.run_id))
    outcome, reasons, versions = _observe(reader, request, now, anchors)
    captured = ToolReadCapture(
        read_id=command.read_id,
        run_id=command.run_id,
        tool_name=command.tool_name,
        session_id=history.session_id,
        requested_refs=requested,
        returned_source_version_ids=tuple(version.source_version_id for version in versions),
        observed_at=_iso(now),
        outcome=outcome,
        durable=False,
        reasons=reasons,
        returned_versions=versions,
    )
    try:
        _write_read(history, captured, request.scope_id)
    except (CommandRejected, CommitOutcomeUnknown):
        raise
    except Exception as error:
        _LOG.info("ToolRead persistence failed: %s", type(error).__name__)
        return replace(captured, outcome="ERROR", reasons=(*reasons, "CAPTURE_FAILED"),
                       returned_source_version_ids=(), returned_versions=())
    return replace(captured, durable=True)


def capture_check(history, command, at_iso, cutoff):
    """Persist actual observed inputs and the exact native proposal read for the check."""
    from .contracts import action_target

    refs = command.observed_inputs
    if not isinstance(refs, tuple) or not all(isinstance(ref, Ref) for ref in refs):
        raise ValueError("Check inputs must be typed graph references")
    with history.read():
        _, proposal, _ = action_target(
            history, command.action_id, command.action_revision, command.payload_hash
        )
        for ref in refs:
            if ref.label == "PurchaseProposal" and ref != proposal:
                raise CommandRejected("PAYLOAD_CHANGED")
            history.require(ref)
    return record_check(history, RecordCheckResult(
        check_id=command.check_id,
        rule_id=command.rule_id,
        rule_revision=command.rule_revision,
        evaluator_version=command.evaluator_version,
        outcome=command.outcome,
        evaluated_at=at_iso,
        effective_at=at_iso,
        knowledge_cutoff_sequence=cutoff,
        dependencies=(*refs, proposal),
        observed_value=command.observed_value,
        required_value=command.required_value,
    ))
