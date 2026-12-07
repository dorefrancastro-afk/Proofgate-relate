"""Admission for evidence resolution without client-supplied time or cutoff."""
from dataclasses import dataclass, replace
from datetime import datetime
import logging
from typing import Callable

from proofgate.commands import CommandRejected, utc_now
from proofgate_graph import GraphCoordinator
from proofgate_graph.repository import GraphStore

from .model import (
    AuthorityAnchor, ResolutionBundle, ResolveAuthority, ResolveBoundSource, ResolveRequirements, ResolveSource,
)
from .pg35_admissions import OwnerEvidenceAdmissions
from .resolution import Resolution
from .storage import EvidenceReader
from .work_unit import _trusted_time as _trusted_time
from .work_unit import owner_cut


_LOG = logging.getLogger(__name__)
_COMMANDS = (ResolveRequirements, ResolveSource, ResolveBoundSource, ResolveAuthority)


@dataclass(frozen=True)
class _Options:
    coordinator: object
    clock: Callable[[], datetime]
    cutoff_sequence: int | None
    anchors: tuple[AuthorityAnchor, ...]
    owner_admissions: OwnerEvidenceAdmissions | None = None


def _iso(instant):
    return instant.isoformat().replace("+00:00", "Z")


def _cutoff(value, known):
    if value is None:
        return known
    if type(value) is not int or not 0 <= value <= known:
        raise ValueError("Replay cutoff is outside persisted knowledge")
    return value


class ResolutionCoordinator(GraphCoordinator):
    """Read-only local application surface over the existing Relate worker."""

    def __init__(self, options, store_factory):
        super().__init__(options.coordinator, store_factory)
        self._resolution_options = options

    @classmethod
    def start(cls, config, *, anchors=(), store_factory=GraphStore,
              owner_admissions: OwnerEvidenceAdmissions | None = None):
        """Start with optional custody inputs supplied only by trusted local assembly."""
        if owner_admissions is not None and type(owner_admissions) is not OwnerEvidenceAdmissions:
            raise ValueError("Expected owner-held evidence admission inputs")
        options = _Options(config, utc_now, None, tuple(anchors), owner_admissions)
        return super().start(options, store_factory=store_factory)

    @classmethod
    def start_replay(cls, config, *, clock, cutoff_sequence=None, anchors=(), store_factory=GraphStore):
        options = _Options(config, clock, cutoff_sequence, tuple(anchors))
        return super().start(options, store_factory=store_factory)

    def _admission_error(self, command, context):
        error = super()._admission_error(command, context)
        admissions = self._resolution_options.owner_admissions
        if error or admissions is None or type(command.payload) is not ResolveBoundSource:
            return error
        from proofgate.api_protocol import TrustedContext

        session = self._session
        scope = command.payload.scope_id
        if (type(context) is not TrustedContext or context.operation != "GET_EVIDENCE" or type(scope) is not str
                or type(context.scopes) is not frozenset or context.scopes != frozenset({scope})
                or (context.workspace_id, context.session_id, scope)
                != (admissions.workspace_id, admissions.session_id, admissions.scope_id)
                or (context.workspace_id, context.session_id) != (session.workspace_id, session.session_id)):
            return "UNAUTHORIZED"
        return None

    def _dispatch(self, runtime, command):
        payload = command.payload
        if type(payload) not in _COMMANDS:
            raise CommandRejected("INVALID_COMMAND")
        return self._resolve(runtime, payload)

    def _resolve(self, runtime, payload):
        options = self._resolution_options
        reader = EvidenceReader(runtime.store)
        effective_at, cutoff = None, None
        try:
            with reader.history.read():
                cut = owner_cut(reader, options.clock)
                effective_at = _iso(cut.effective_at)
                cutoff = _cutoff(options.cutoff_sequence, cut.recorded_sequence)
                admissions = options.owner_admissions if type(payload) is ResolveBoundSource else None
                resolution = Resolution(reader, cut.effective_at, cutoff, options.anchors,
                                        historical=options.cutoff_sequence is not None, owner_admissions=admissions)
                result = resolution.run(payload)
        except CommandRejected as error:
            if error.code == "CLOCK_UNAVAILABLE":
                _LOG.info("Logical clock failed: %s", type(error.__cause__).__name__)
                return ResolutionBundle(None, None, "UNKNOWN", reasons=("CLOCK_UNAVAILABLE",))
            reason = error.code if error.code in {"REFERENCE_MISSING", "VERSION_CONFLICT"} else "EVIDENCE_UNAVAILABLE"
            return ResolutionBundle(effective_at, cutoff, "UNKNOWN", reasons=(reason,))
        except Exception as error:
            _LOG.info("Evidence read failed: %s", type(error).__name__)
            return ResolutionBundle(effective_at, cutoff, "UNKNOWN", reasons=("EVIDENCE_UNAVAILABLE",))
        return replace(result, effective_at=effective_at, knowledge_cutoff_sequence=cutoff)
