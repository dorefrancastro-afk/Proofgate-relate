"""Register the graph operations on the existing single-owner queue."""
from proofgate.coordinator import Coordinator

from .commands import PublishSourceVersion, ReadSourceHistory, ReadSourceVersion, SchemaVersion
from .context import HANDLERS as CONTEXT_HANDLERS
from .history import HANDLERS as HISTORY_HANDLERS, History
from .outcomes import HANDLERS as OUTCOME_HANDLERS
from .procurement import HANDLERS as PROCUREMENT_HANDLERS
from .repository import GraphStore


_HANDLERS = CONTEXT_HANDLERS | HISTORY_HANDLERS | OUTCOME_HANDLERS | PROCUREMENT_HANDLERS


class GraphCoordinator(Coordinator):
    @classmethod
    def start(cls, config, *, store_factory=GraphStore):
        return super().start(config, store_factory=store_factory)

    def _dispatch(self, runtime, command):
        handler = _HANDLERS.get(type(command.payload))
        if handler is not None:
            return handler(History(runtime.store), command.payload)
        match command.payload:
            case PublishSourceVersion() as publication:
                return runtime.store.publish_source_version(publication)
            case ReadSourceHistory(source_id):
                return runtime.store.source_history(source_id)
            case ReadSourceVersion(version_id):
                return runtime.store.source_version(version_id)
            case SchemaVersion():
                return runtime.store.schema_version()
            case _:
                return super()._dispatch(runtime, command)
