"""ProofGate layout preflight and transactional schema preparation."""

from collections import Counter
from collections.abc import Callable
from enum import Enum

from relate import Connection, Cursor

from proofgate.storage import RelateStore, StoreUnavailable


SCHEMA_VERSION = "proofgate.graph.v1"


class _Layout(Enum):
    UNVERSIONED = 0
    SOURCE_HISTORY = 1
    COMPLETE = 2


_SOURCE_MARKER = {"namespace": "proofgate", "version": SCHEMA_VERSION}
_COMPLETE_MARKER = {**_SOURCE_MARKER, "layout_revision": _Layout.COMPLETE.value}
_READ_MARKERS = "MATCH (m:ProofGateSchema) RETURN properties(m) AS marker"
_CREATE_MARKER = (
    "CREATE (m:ProofGateSchema {namespace:$namespace, version:$version, "
    "layout_revision:$layout_revision}) RETURN properties(m) AS marker"
)
_UPGRADE_MARKER = (
    "MATCH (m:ProofGateSchema {namespace:$namespace, version:$version}) "
    "SET m.layout_revision=$layout_revision RETURN properties(m) AS marker"
)

_SOURCE_CONSTRAINTS = (
    ("proofgate_schema_namespace", "ProofGateSchema", ("namespace",)),
    ("proofgate_source_identity", "Source", ("session_id", "source_id")),
    ("proofgate_source_version_identity", "SourceVersion", ("session_id", "source_version_id")),
)
_ADDITIONAL_CONSTRAINTS = (
    ("proofgate_scope_revision_identity", "ScopeRegistry", ("session_id", "scope_revision_id")),
    ("proofgate_change_event_identity", "ChangeEvent", ("session_id", "event_id")),
    ("proofgate_event_recorded_sequence", "ChangeEvent", ("session_id", "recorded_sequence")),
    ("proofgate_agent_run_identity", "AgentRun", ("session_id", "run_id")),
    ("proofgate_tool_read_identity", "ToolRead", ("session_id", "read_id")),
    ("proofgate_proposal_revision_identity", "PurchaseProposal", ("session_id", "proposal_revision_id")),
    ("proofgate_proposal_business_revision", "PurchaseProposal", ("session_id", "proposal_id", "action_revision")),
    ("proofgate_action_identity", "Action", ("session_id", "action_id")),
    ("proofgate_approval_identity", "Approval", ("session_id", "approval_id")),
    ("proofgate_decision_identity", "Decision", ("session_id", "decision_id")),
    ("proofgate_action_decision_sequence", "Decision", ("session_id", "action_id", "decision_sequence")),
    ("proofgate_check_identity", "CheckResult", ("session_id", "check_id")),
    ("proofgate_receipt_identity", "ExecutionReceipt", ("session_id", "receipt_id")),
    ("proofgate_receipt_action", "ExecutionReceipt", ("session_id", "action_id")),
    ("proofgate_decision_index_repair_identity", "DecisionIndexRepair", ("session_id", "repair_id")),
)
_SOURCE_INDEXES = (
    ("proofgate_versions_by_source", "SourceVersion", ("session_id", "source_id")),
)
_ADDITIONAL_INDEXES = (
    ("proofgate_scopes_by_scope", "ScopeRegistry", ("session_id", "scope_id", "revision")),
)
_CONSTRAINTS = {
    _Layout.UNVERSIONED: (),
    _Layout.SOURCE_HISTORY: _SOURCE_CONSTRAINTS,
    _Layout.COMPLETE: (*_SOURCE_CONSTRAINTS, *_ADDITIONAL_CONSTRAINTS),
}
_INDEXES = {
    _Layout.UNVERSIONED: (),
    _Layout.SOURCE_HISTORY: _SOURCE_INDEXES,
    _Layout.COMPLETE: (*_SOURCE_INDEXES, *_ADDITIONAL_INDEXES),
}

_PG05_LABELS = {("ProofGateSession",), ("ProofGateValue",)}
_PG05_EDGES = {(("ProofGateSession",), "HAS_PROBE_VALUE", ("ProofGateValue",))}
_SOURCE_LABELS = {("ProofGateSchema",), ("Source",), ("SourceVersion",)}
_SOURCE_EDGES = {
    (("Source",), "HAS_VERSION", ("SourceVersion",)),
    (("SourceVersion",), "SUPERSEDES", ("SourceVersion",)),
}
_READ_EDGE_SHAPES = (
    "MATCH (a)-[r]->(b) "
    "RETURN DISTINCT labels(a) AS source, type(r) AS relation, labels(b) AS target"
)
_SHOW_CONSTRAINTS = "SHOW CONSTRAINTS"
_SHOW_INDEXES = "SHOW INDEXES"
_Execute = Callable[[str], Cursor]


class GraphSchemaMismatch(StoreUnavailable):
    """The store cannot be used with this version of the ProofGate graph."""

    startup_code = "INCOMPATIBLE_SCHEMA"


def check_existing_schema(connection: Connection) -> None:
    """Reject incompatible stores without opening them for writing."""
    _inspect_layout(connection.execute)


def prepare_schema(store: RelateStore) -> None:
    """Install or upgrade a recognized layout in one owner-thread transaction."""
    with store._transaction():
        layout = _inspect_layout(store._execute)
        if layout is _Layout.COMPLETE:
            return
        _write_layout(store, layout)
        _check_catalog(store._execute, _Layout.COMPLETE)


def schema_version(store: RelateStore) -> str:
    """Return the logical version read from the persisted graph marker."""
    return _require_complete_marker(store._read(_READ_MARKERS))["version"]


def _require_complete_marker(markers: list[dict]) -> dict:
    if _marker_layout(markers) is not _Layout.COMPLETE:
        raise GraphSchemaMismatch("The complete ProofGate graph marker is missing")
    return markers[0]["marker"]


def _marker_layout(markers: list[dict]) -> _Layout:
    if not markers:
        return _Layout.UNVERSIONED
    if markers == [{"marker": _SOURCE_MARKER}]:
        return _Layout.SOURCE_HISTORY
    if markers == [{"marker": _COMPLETE_MARKER}] and type(markers[0]["marker"]["layout_revision"]) is int:
        return _Layout.COMPLETE
    raise GraphSchemaMismatch("The store has an unrecognized ProofGate graph marker")


def _inspect_layout(execute: _Execute) -> _Layout:
    layout = _marker_layout(execute(_READ_MARKERS).data())
    _check_catalog(execute, layout)
    if layout is not _Layout.COMPLETE:
        _check_legacy_graph(execute, layout)
    return layout


def _check_legacy_graph(execute: _Execute, layout: _Layout) -> None:
    labels = _PG05_LABELS
    edges = _PG05_EDGES
    if layout is _Layout.SOURCE_HISTORY:
        labels = labels | _SOURCE_LABELS
        edges = edges | _SOURCE_EDGES

    label_rows = execute("MATCH (n) RETURN DISTINCT labels(n) AS labels").data()
    if {tuple(row["labels"]) for row in label_rows} - labels:
        raise GraphSchemaMismatch("The store has labels outside the recognized legacy layout")

    edge_rows = execute(_READ_EDGE_SHAPES).data()
    observed = {
        (tuple(row["source"]), row["relation"], tuple(row["target"])) for row in edge_rows
    }
    if observed - edges:
        raise GraphSchemaMismatch("The store has relationships outside the recognized legacy layout")


def _write_layout(store: RelateStore, layout: _Layout) -> None:
    previous_constraints = _CONSTRAINTS[layout]
    for name, label, fields in _CONSTRAINTS[_Layout.COMPLETE][len(previous_constraints):]:
        keys = ", ".join(f"n.{field}" for field in fields)
        store._execute(f"CREATE CONSTRAINT {name} FOR (n:{label}) REQUIRE ({keys}) IS UNIQUE")

    previous_indexes = _INDEXES[layout]
    for name, label, fields in _INDEXES[_Layout.COMPLETE][len(previous_indexes):]:
        keys = ", ".join(f"n.{field}" for field in fields)
        store._execute(f"CREATE RANGE INDEX {name} FOR (n:{label}) ON ({keys})")

    marker_query = _CREATE_MARKER if layout is _Layout.UNVERSIONED else _UPGRADE_MARKER
    _require_complete_marker(store._execute(marker_query, _COMPLETE_MARKER).data())


def _check_catalog(execute: _Execute, layout: _Layout) -> None:
    _check_constraints(execute(_SHOW_CONSTRAINTS).data(), _CONSTRAINTS[layout])
    _check_indexes(execute(_SHOW_INDEXES).data(), _CONSTRAINTS[layout], _INDEXES[layout])


def _check_constraints(rows, constraints) -> None:
    expected = Counter(
        (name, "NODE_PROPERTY_UNIQUENESS", "NODE", (label,), fields, name)
        for name, label, fields in constraints
    )
    observed = Counter((row["name"], *_catalog_shape(row), row["ownedIndex"]) for row in rows)
    if observed != expected:
        raise GraphSchemaMismatch("The store's constraints do not match the recognized ProofGate layout")


def _check_indexes(rows, constraints, indexes) -> None:
    expected = Counter(
        (None, "LOOKUP", entity, (), (), None, "ONLINE")
        for entity in ("NODE", "RELATIONSHIP")
    )
    expected.update(
        (name, "RANGE", "NODE", (label,), fields, name, "ONLINE") for name, label, fields in constraints
    )
    expected.update(
        (name, "RANGE", "NODE", (label,), fields, None, "ONLINE") for name, label, fields in indexes
    )
    observed = Counter(
        (None if row["type"] == "LOOKUP" else row["name"], *_catalog_shape(row),
         row["owningConstraint"], row["state"])
        for row in rows
    )
    if observed != expected:
        raise GraphSchemaMismatch("The store's indexes do not match the recognized ProofGate layout")


def _catalog_shape(row: dict) -> tuple:
    return (
        row["type"], row["entityType"], tuple(row["labelsOrTypes"] or ()),
        tuple(row["properties"] or ()),
    )
