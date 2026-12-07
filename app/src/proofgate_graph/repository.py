"""Worker-local source history, with the Relate graph as its durable authority."""
from hashlib import sha256
from pathlib import Path

from proofgate.commands import CommandRejected
from proofgate.storage import RelateStore, StoreUnavailable

from .commands import (
    BoundSourceVersionRecord, PublishBoundSourceVersion, PublishSourceVersion, SourceVersionRecord,
)
from .schema import check_existing_schema, prepare_schema, schema_version
from .source_binding import binding_required, encode_binding, native_workspace, read_binding
from .validation import utc_time


_VERSION_FIELDS = (
    "session_id", "source_id", "source_version_id", "raw_content", "content_hash",
    "kind", "scope_id", "valid_from", "valid_to", "origin",
)
_PROJECTION = ", ".join(f"v.{field} AS {field}" for field in _VERSION_FIELDS)
_VERSION_RETURN = (
    "OPTIONAL MATCH (s:Source)-[:HAS_VERSION]->(v) "
    "OPTIONAL MATCH (v)-[:SUPERSEDES]->(p:SourceVersion) "
    f"RETURN {_PROJECTION}, s.session_id AS owner_session, s.source_id AS owner_source, "
    "p.source_version_id AS supersedes, p.session_id AS prior_session, p.source_id AS prior_source, "
    "v.sequence AS sequence, v.workspace_id AS workspace_id, "
    "v.binding_json AS binding_json, v.binding_sha256 AS binding_sha256"
)
_BY_VERSION = (
    "MATCH (v:SourceVersion {session_id:$session_id,source_version_id:$source_version_id}) "
    + _VERSION_RETURN
)
_BY_SOURCE = (
    "MATCH (v:SourceVersion {session_id:$session_id,source_id:$source_id}) "
    + _VERSION_RETURN + " ORDER BY sequence"
)
_NEXT_SEQUENCE = (
    "MATCH (v:SourceVersion {session_id:$session_id,source_id:$source_id}) "
    "RETURN coalesce(max(v.sequence), 0) + 1 AS sequence"
)
_CREATE_VERSION = (
    "MERGE (s:Source {session_id:$session_id,source_id:$source_id}) "
    "CREATE (s)-[:HAS_VERSION]->(v:SourceVersion {"
    + ",".join(f"{field}:${field}" for field in (*_VERSION_FIELDS, "sequence"))
    + "}) RETURN v.source_version_id AS id"
)
_LINK_PREVIOUS = (
    "MATCH (v:SourceVersion {session_id:$session_id,source_id:$source_id,"
    "source_version_id:$source_version_id}), "
    "(p:SourceVersion {session_id:$session_id,source_id:$source_id,source_version_id:$supersedes}) "
    "CREATE (v)-[:SUPERSEDES]->(p) RETURN p.source_version_id AS id"
)


_SET_BINDING = (
    "MATCH (v:SourceVersion {session_id:$session_id,source_version_id:$source_version_id}) "
    "SET v += $binding RETURN v.source_version_id AS id"
)


def _content_hash(content: str) -> str:
    return sha256(content.encode("utf-8")).hexdigest()


def _validate_text_fields(command: PublishSourceVersion) -> None:
    required = (command.source_id, command.source_version_id, command.kind, command.origin)
    if any(not isinstance(value, str) or not value for value in required):
        raise ValueError("A source version requires IDs, kind and origin")
    for value in (command.scope_id, command.supersedes):
        if value is not None and (not isinstance(value, str) or not value):
            raise ValueError("Optional source references must be nonempty strings")


def _validate_source_version(command: PublishSourceVersion) -> None:
    _validate_text_fields(command)
    if not isinstance(command.raw_content, str) or _content_hash(command.raw_content) != command.content_hash:
        raise ValueError("Source content does not match its SHA-256")
    start = utc_time(command.valid_from)
    if command.valid_to is not None and utc_time(command.valid_to) <= start:
        raise ValueError("Invalid source validity interval")


def _record(row: dict, workspace) -> SourceVersionRecord:
    fields = {name: row[name] for name in _VERSION_FIELDS} | {"supersedes": row["supersedes"]}
    binding = read_binding(row)
    if binding is None:
        record = SourceVersionRecord(**fields)
    else:
        if binding.workspace_id != workspace():
            raise CommandRejected("INTEGRITY_ERROR")
        record = BoundSourceVersionRecord(**fields, evidence_binding=binding)
    if (record.session_id, record.source_id) != (row["owner_session"], row["owner_source"]):
        raise CommandRejected("INTEGRITY_ERROR")
    if record.supersedes is not None:
        if (record.session_id, record.source_id) != (row["prior_session"], row["prior_source"]):
            raise CommandRejected("INTEGRITY_ERROR")
    if _content_hash(record.raw_content) != record.content_hash:
        raise CommandRejected("INTEGRITY_ERROR")
    return record


def _unique_record(rows, workspace) -> SourceVersionRecord | None:
    if len(rows) > 1:
        raise CommandRejected("INTEGRITY_ERROR")
    return _record(rows[0], workspace) if rows else None



def _store_workspace(store):
    return native_workspace(lambda query: store._execute(query).data(), store._session_id)


def _bound_target(record):
    if isinstance(record, BoundSourceVersionRecord):
        revision = record.evidence_binding.revision
        return record.kind, record.scope_id, revision.repo_id, revision.target, revision.environment
    return None


class GraphStore(RelateStore):
    def __init__(self, path: Path, session_id: str):
        if path.exists():
            with self._open(path, read_only=True) as connection:
                check_existing_schema(connection)
        super().__init__(path, session_id)
        try:
            prepare_schema(self)
        except BaseException as error:
            try:
                self.close()
            except Exception as close_error:
                error.add_note(f"Store close also failed: {type(close_error).__name__}")
            raise

    def schema_version(self) -> str:
        return schema_version(self)

    def source_history(self, source_id: str) -> tuple[SourceVersionRecord, ...]:
        self._check_key(source_id)
        with self._read_transaction():
            rows = self._execute(_BY_SOURCE, {"session_id": self._session_id, "source_id": source_id}).data()
            records = tuple(_record(row, lambda: _store_workspace(self)) for row in rows)
        if len({record.source_version_id for record in records}) != len(records):
            raise CommandRejected("INTEGRITY_ERROR")
        return records

    def publish_source_version(self, command: PublishSourceVersion) -> SourceVersionRecord:
        _validate_source_version(command)
        record = self._publication_record(command)
        with self._transaction():
            existing = self._find_version(record.source_version_id)
            if existing is not None:
                if existing != record:
                    raise CommandRejected("VERSION_CONFLICT")
                return existing
            self._validate_predecessor(record)
            self._create_version(record)
        return record

    def _publication_record(self, command):
        bound = isinstance(command, PublishBoundSourceVersion)
        binding_capable = getattr(self, "_binding_capable", False)
        if bound and not binding_capable:
            raise CommandRejected("INCOMPATIBLE_SOURCE_SCHEMA")
        if binding_capable and binding_required(command.kind) != bound:
            raise ValueError("The source kind and typed evidence binding must agree")
        fields = {name: getattr(command, name) for name in _VERSION_FIELDS if name != "session_id"}
        fields.update(session_id=self._session_id, supersedes=command.supersedes)
        if bound:
            return BoundSourceVersionRecord(**fields, evidence_binding=command.evidence_binding)
        return SourceVersionRecord(**fields)

    def _version_params(self, version_id: str) -> dict:
        return {"session_id": self._session_id, "source_version_id": version_id}

    def source_version(self, version_id: str) -> SourceVersionRecord | None:
        self._check_key(version_id)
        with self._read_transaction():
            return self._find_version(version_id)

    def _find_version(self, version_id: str) -> SourceVersionRecord | None:
        rows = self._execute(_BY_VERSION, self._version_params(version_id)).data()
        return _unique_record(rows, lambda: _store_workspace(self))

    def _validate_predecessor(self, record: SourceVersionRecord) -> None:
        if record.supersedes is None:
            return
        previous = self._find_version(record.supersedes)
        if previous is None or previous.source_id != record.source_id:
            raise CommandRejected("REFERENCE_MISSING")
        if _bound_target(previous) != _bound_target(record):
            raise CommandRejected("REFERENCE_MISSING")

    def _create_version(self, record: SourceVersionRecord) -> None:
        identity = {"session_id": record.session_id, "source_id": record.source_id}
        sequence = self._execute(_NEXT_SEQUENCE, identity).single()["sequence"]
        parameters = {field: getattr(record, field) for field in (*_VERSION_FIELDS, "supersedes")}
        parameters["sequence"] = sequence
        if isinstance(record, BoundSourceVersionRecord):
            binding = encode_binding(record.evidence_binding, parameters, workspace_id=_store_workspace(self))
        else:
            binding = None
        created = self._execute(_CREATE_VERSION, parameters).data()
        if created != [{"id": record.source_version_id}]:
            raise StoreUnavailable("Relate did not create the requested version")
        if binding is not None:
            bound = self._execute(_SET_BINDING, self._version_params(record.source_version_id) | {"binding": binding})
            if bound.data() != created:
                raise StoreUnavailable("Relate did not attach the requested evidence binding")
        if record.supersedes is not None:
            linked = self._execute(_LINK_PREVIOUS, parameters).data()
            if linked != [{"id": record.supersedes}]:
                raise StoreUnavailable("Relate did not link the predecessor")
