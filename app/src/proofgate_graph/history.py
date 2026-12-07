"""Session-scoped Relate access for typed immutable graph records."""
from dataclasses import dataclass
from hashlib import sha256
import re

from proofgate.commands import CommandRejected

from .source_binding import binding_required, native_workspace, read_binding


KEYS = {
    "Source": "source_id",
    "SourceVersion": "source_version_id",
    "ScopeRegistry": "scope_revision_id",
    "ChangeEvent": "event_id",
    "AgentRun": "run_id",
    "ToolRead": "read_id",
    "PurchaseProposal": "proposal_revision_id",
    "Approval": "approval_id",
    "Action": "action_id",
    "CheckResult": "check_id",
    "Decision": "decision_id",
    "ExecutionReceipt": "receipt_id",
    "DecisionIndexRepair": "repair_id",
}
_DEPENDENCIES = frozenset({
    "Source", "SourceVersion", "ScopeRegistry", "PurchaseProposal", "Approval", "CheckResult",
})
_EDGE_TARGETS = {
    ("Source", "HAS_VERSION"): {"SourceVersion"},
    ("SourceVersion", "SUPERSEDES"): {"SourceVersion"},
    ("ToolRead", "READ"): {"SourceVersion"},
    ("ToolRead", "IN_RUN"): {"AgentRun"},
    ("PurchaseProposal", "PREPARED_BY"): {"AgentRun"},
    ("Approval", "APPROVES"): {"PurchaseProposal"},
    ("Action", "EXECUTES"): {"PurchaseProposal"},
    ("Action", "VERIFIED_BY"): {"Decision"},
    ("Action", "HAS_RECEIPT"): {"ExecutionReceipt"},
    ("ExecutionReceipt", "AUTHORIZED_BY"): {"Decision"},
    ("ScopeRegistry", "REQUIRES"): {"Source"},
    ("Action", "USES_SCOPE"): {"ScopeRegistry"},
    ("Decision", "USES_SCOPE"): {"ScopeRegistry"},
    ("Decision", "DEPENDS_ON"): _DEPENDENCIES,
    ("CheckResult", "DEPENDS_ON"): _DEPENDENCIES,
    ("ChangeEvent", "TARGETS"): {"Source", "SourceVersion", "ScopeRegistry", "Approval", "Action"},
}
_MUTABLE_ACTION = {"state", "current_decision_id"}
_HASH_FIELDS = {
    "SourceVersion": ("raw_content", "content_hash"),
    "PurchaseProposal": ("canonical_payload", "payload_hash"),
}


def _verified_record(ref, record, workspace=None):
    names = _HASH_FIELDS.get(ref.label)
    if names is not None:
        content, digest = (record.get(name) for name in names)
        if not isinstance(content, str) or sha256(content.encode("utf-8")).hexdigest() != digest:
            raise CommandRejected("INTEGRITY_ERROR")
    if ref.label == "SourceVersion":
        binding = read_binding(record)
        if binding is not None and workspace is not None and binding.workspace_id != workspace():
            raise CommandRejected("INTEGRITY_ERROR")
    return record


@dataclass(frozen=True, order=True)
class Ref:
    label: str
    id: str


@dataclass(frozen=True, order=True)
class Link:
    relation: str
    target: Ref


@dataclass(frozen=True)
class ReadGraphRecord:
    ref: Ref


@dataclass(frozen=True)
class ReadGraphLinks:
    ref: Ref
    relation: str | None = None


def _validate_ref(ref):
    if not isinstance(ref, Ref) or ref.label not in KEYS or not isinstance(ref.id, str) or not ref.id:
        raise ValueError("Invalid graph reference")


def _allows(source, edge):
    return edge.target.label in _EDGE_TARGETS.get((source.label, edge.relation), ())


def _node(variable, label, identity_parameter):
    return f"({variable}:{label} {{session_id:$session, {KEYS[label]}:${identity_parameter}}})"


def _one(rows):
    if len(rows) > 1:
        raise CommandRejected("INTEGRITY_ERROR")
    return rows[0] if rows else None


def _name(value):
    if not isinstance(value, str) or re.fullmatch(r"[a-z][a-z0-9_]*", value) is None:
        raise ValueError("Invalid graph property name")
    return value


def _without(mapping, excluded):
    return {key: value for key, value in mapping.items() if key not in excluded and value is not None}


def _restore_link(ref, row, session):
    labels = row["labels"]
    target = row["record"]
    if len(labels) != 1 or labels[0] not in KEYS or target.get("session_id") != session:
        raise CommandRejected("INTEGRITY_ERROR")
    label = labels[0]
    identity = target.get(KEYS[label])
    link = Link(row["relation"], Ref(label, identity))
    if not identity or not isinstance(identity, str) or not _allows(ref, link):
        raise CommandRejected("INTEGRITY_ERROR")
    return link


class History:
    """Run on the single Relate worker. Mutation handlers own their transaction."""

    def __init__(self, store):
        self._store = store
        self.session_id = store._session_id

    def transaction(self):
        return self._store._transaction()

    def read(self):
        return self._store._read_transaction()

    def query(self, cypher, parameters=None):
        return self._store._execute(cypher, parameters).data()

    def get(self, ref):
        _validate_ref(ref)
        pattern = _node("n", ref.label, "id")
        row = _one(self.query(f"MATCH {pattern} RETURN properties(n) AS record",
                              {"session": self.session_id, "id": ref.id}))
        return _verified_record(ref, row["record"], self._native_workspace) if row is not None else None

    def _native_workspace(self):
        return native_workspace(self.query, self.session_id)

    def require(self, ref):
        record = self.get(ref)
        if record is None:
            raise CommandRejected("REFERENCE_MISSING")
        return record

    def find(self, label, filters, *, order_by=None):
        if label not in KEYS or "session_id" in filters:
            raise ValueError("Invalid graph search")
        filters = {_name(key): value for key, value in filters.items()}
        clauses = [f"n.{name} = $field_{name}" for name in filters]
        condition = " WHERE " + " AND ".join(clauses) if clauses else ""
        order = f" ORDER BY n.{_name(order_by)}" if order_by is not None else ""
        params = {"session": self.session_id, **{f"field_{k}": v for k, v in filters.items()}}
        query = f"MATCH (n:{label} {{session_id:$session}}){condition} RETURN properties(n) AS record{order}"
        records = [row["record"] for row in self.query(query, params)]
        if label == "SourceVersion":
            return [_verified_record(Ref(label, record["source_version_id"]), record, self._native_workspace)
                    for record in records]
        return records

    def insert(self, ref, fields, links=(), *, mutable=(), mutable_links=()):
        _validate_ref(ref)
        props = self._properties(ref, fields)
        if ref.label == "SourceVersion":
            self._require_source_repository(props)
        self._validate_links(ref, links)
        existing = self.get(ref)
        if existing is not None:
            self._check_duplicate(ref, existing, props, links, mutable, mutable_links)
            return existing
        for edge in links:
            self.require(edge.target)
        rows = self.query(f"CREATE (n:{ref.label}) SET n += $props RETURN properties(n) AS record",
                          {"props": props})
        for edge in links:
            self.link(ref, edge)
        return rows[0]["record"]

    def _require_source_repository(self, props):
        carries_binding = {"binding_json", "binding_sha256"} & props.keys()
        v2_kind = getattr(self._store, "_binding_capable", False) and binding_required(props.get("kind"))
        if carries_binding or v2_kind:
            raise ValueError("Typed evidence must use the source version repository")

    def _properties(self, ref, fields):
        props = _without(fields, ())
        primary = KEYS[ref.label]
        for name, value in (("session_id", self.session_id), (primary, ref.id)):
            if name in props and props[name] != value:
                raise ValueError("Conflicting scope or graph identity")
            props[name] = value
        return props

    @staticmethod
    def _validate_links(ref, links):
        for edge in links:
            _validate_ref(edge.target)
            if not _allows(ref, edge):
                raise ValueError("Invalid graph relationship direction")
        if len(set(links)) != len(links):
            raise ValueError("Duplicate graph relationship")

    def _check_duplicate(self, ref, existing, proposed, links, mutable, mutable_links):
        actual_edges = {edge for edge in self.links(ref) if edge.relation not in mutable_links}
        expected_edges = {edge for edge in links if edge.relation not in mutable_links}
        content_matches = _without(existing, mutable) == _without(proposed, mutable)
        if not content_matches or actual_edges != expected_edges:
            raise CommandRejected("VERSION_CONFLICT")

    def links(self, ref, relation=None):
        _validate_ref(ref)
        if relation is not None and (ref.label, relation) not in _EDGE_TARGETS:
            raise ValueError("Invalid graph relationship")
        pattern = _node("n", ref.label, "id")
        selector = f"[r:{relation}]" if relation is not None else "[r]"
        rows = self.query(
            f"MATCH {pattern}-{selector}->(p) "
            "RETURN type(r) AS relation, labels(p) AS labels, properties(p) AS record",
            {"session": self.session_id, "id": ref.id},
        )
        links = tuple(_restore_link(ref, row, self.session_id) for row in rows)
        if len(set(links)) != len(links):
            raise CommandRejected("INTEGRITY_ERROR")
        return tuple(sorted(links))

    def link(self, source, edge):
        _validate_ref(source)
        self._validate_links(source, (edge,))
        first = _node("n", source.label, "id")
        second = _node("p", edge.target.label, "target")
        params = {"session": self.session_id, "id": source.id, "target": edge.target.id}
        result = _one(self.query(f"MATCH {first}, {second} MERGE (n)-[:{edge.relation}]->(p) RETURN 1 AS linked",
                                 params))
        if result is None:
            raise CommandRejected("REFERENCE_MISSING")

    def update(self, ref, fields):
        _validate_ref(ref)
        if ref.label != "Action" or not fields.keys() <= _MUTABLE_ACTION:
            raise ValueError("Only derived Action fields may be updated")
        pattern = _node("n", ref.label, "id")
        params = {"session": self.session_id, "id": ref.id, "fields": fields}
        row = _one(self.query(f"MATCH {pattern} SET n += $fields RETURN properties(n) AS record", params))
        if row is None:
            raise CommandRejected("REFERENCE_MISSING")
        return row["record"]


def read_record(history, command):
    with history.read():
        return history.get(command.ref)


def read_links(history, command):
    with history.read():
        return history.links(command.ref, command.relation)


HANDLERS = {ReadGraphRecord: read_record, ReadGraphLinks: read_links}
