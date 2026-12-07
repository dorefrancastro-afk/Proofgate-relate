"""Native v2 schema and exact graph comparison for detached migration."""

from collections import Counter
from dataclasses import dataclass
import json

from proofgate.commands import CommandRejected
from proofgate_evidence.integrity import EvidenceError, sha256
from proofgate_execution import ledger

from . import schema
from .history import KEYS, Ref, _EDGE_TARGETS, _verified_record
from .procurement import proposal_ref


SCHEMA_VERSION_V2 = "proofgate.graph.v2"
_BASE_LAYOUT_REVISION = schema._Layout.COMPLETE.value
_INDEXED_LAYOUT_REVISION = 3
_PUBLICATION_INDEX_LABEL = "PublicationImpactIndex"
_PUBLICATION_INDEX_IDENTITY = ("workspace_id", "session_id", "scope_id", "pack_id", "change_id", "generation")
_PUBLICATION_INDEX_CONSTRAINT = (
    "proofgate_v2_publication_index_generation", _PUBLICATION_INDEX_LABEL, _PUBLICATION_INDEX_IDENTITY,
)
CATALOG_RELATIONS = {
    "DomainPackVersion": {"PolicyVersion": "HAS_POLICY", "RuleVersion": "USES_RULE"},
    "PolicyVersion": {"RuleVersion": "USES_RULE"},
    "RuleVersion": {"RuleVersion": "REQUIRES_RULE"},
}
CATALOG_CONSTRAINTS = tuple(
    (f"proofgate_v2_{name}_identity", label, ("workspace_id", "session_id", "logical_id", "version"))
    for name, label in (("pack", "DomainPackVersion"), ("policy", "PolicyVersion"), ("rule", "RuleVersion"))
)
_METADATA = {"ProofGateSchema", "ProofGateExecutionSchema", "ProofGateSession", "ProofGateValue"}
_IDENTITY = KEYS | {
    "ProofGateSchema": "namespace", "ProofGateExecutionSchema": "namespace",
    "ProofGateSession": "id", "ProofGateValue": "key", "ExecutionKey": "key_hash",
    "SimulatedExecution": "effect_id", "ActionRevision": "revision_id",
    **dict.fromkeys(CATALOG_RELATIONS, "version_id"),
}
_LEDGER_LABELS = {"ExecutionReceipt": "receipts", "SimulatedExecution": "effects",
                  "ExecutionKey": "idempotency_keys"}
_REVISIONS = (
    ("proofgate_preview_revision_identity", "ActionRevision",
     ("workspace_id", "session_id", "revision_id")),
    ("proofgate_preview_proposal_revision", "ActionRevision",
     ("workspace_id", "session_id", "logical_proposal_id", "revision")),
)
_BINDINGS = {"EXECUTES": "Action", "APPROVES": "Approval"}
_LEGACY_TARGETS = _EDGE_TARGETS | {
    ("ProofGateSession", "HAS_PROBE_VALUE"): {"ProofGateValue"},
    ("SimulatedExecution", "FOR_ACTION"): {"Action"},
    ("SimulatedExecution", "PRODUCED_RECEIPT"): {"ExecutionReceipt"},
}
_PREVIEW_TARGETS = _LEGACY_TARGETS | {
    ("Approval", "AUTHORIZED_BY"): {"SourceVersion"},
    ("Decision", "DEPENDS_ON"): _LEGACY_TARGETS[("Decision", "DEPENDS_ON")] | {"ActionRevision", "DomainPackVersion"},
    ("CheckResult", "DEPENDS_ON"): _LEGACY_TARGETS[("CheckResult", "DEPENDS_ON")] | {
        "ActionRevision", "CheckResult", "RuleVersion",
    },
    ("ActionRevision", "SUPERSEDES"): {"ActionRevision"},
    ("ChangeEvent", "TARGETS"): _LEGACY_TARGETS[("ChangeEvent", "TARGETS")] | {"DomainPackVersion"},
} | {
    (label, relation): {"ActionRevision"} for relation, label in _BINDINGS.items()
} | {
    (source, relation): {target}
    for source, targets in CATALOG_RELATIONS.items() for target, relation in targets.items()
}
_REVISION_FIELDS = ("schema_version", "scope_id", "canonical_payload", "payload_hash")


def _encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _require(condition, code="MIGRATION_GRAPH_INTEGRITY"):
    if not condition:
        raise EvidenceError(code)


@dataclass(frozen=True)
class _Node:
    label: str
    fields: dict

    def fingerprint(self):
        return sha256(_encode((self.label, self.fields)))


@dataclass(frozen=True)
class _Edge:
    source: int
    kind: str
    target: int
    fields: dict

    def fingerprint(self, nodes):
        return sha256(_encode((nodes[self.source], self.kind, nodes[self.target], self.fields)))


@dataclass(frozen=True)
class NativeGraph:
    nodes: dict[int, _Node]
    edges: tuple[_Edge, ...]

    def signature(self):
        nodes = {identity: node.fingerprint() for identity, node in self.nodes.items()}
        return sorted(nodes.values()), sorted(edge.fingerprint(nodes) for edge in self.edges)

    def summary(self):
        return {"nodes": len(self.nodes), "edges": len(self.edges),
                "sha256": sha256(_encode(self.signature()))}

    def ledger(self):
        counts = {label: 0 for label in _LEDGER_LABELS.values()}
        rows = []
        for node in self.nodes.values():
            field = _LEDGER_LABELS.get(node.label)
            if field is not None:
                counts[field] += 1
                rows.append(node.fingerprint())
        return {**counts, "sha256": sha256(_encode(sorted(rows)))}


def read_graph(execute, session_id, workspace_id, *, preview=False):
    """Read the complete native graph. Engine IDs are used only within this projection."""
    rows = execute("MATCH (n) RETURN id(n) AS node, labels(n) AS labels, properties(n) AS fields").data()
    nodes = {}
    keys = set()
    for row in rows:
        label = _node_label(row["labels"])
        if not preview:
            _require(label not in CATALOG_RELATIONS, "INCOMPATIBLE_MIGRATION_SOURCE")
        fields = row["fields"]
        identity = _verified_identity(label, fields, session_id, workspace_id)
        _require(identity not in keys)
        keys.add(identity)
        nodes[row["node"]] = _Node(label, fields)
    _require(len(nodes) == len(rows))
    edges = tuple(_Edge(row["source"], row["kind"], row["target"], row["fields"]) for row in execute(
        "MATCH (a)-[r]->(b) RETURN id(a) AS source, type(r) AS kind, "
        "id(b) AS target, properties(r) AS fields"
    ).data())
    targets = _PREVIEW_TARGETS if preview else _LEGACY_TARGETS
    for edge in edges:
        _verify_edge(edge, nodes, targets)
    return NativeGraph(nodes, edges)


def _verify_edge(edge, nodes, expected):
    source, target = nodes.get(edge.source), nodes.get(edge.target)
    _require(source is not None and target is not None)
    _require(target.label in expected.get((source.label, edge.kind), ()))


def _node_label(labels):
    _require(len(labels) == 1 and labels[0] in _IDENTITY, "INCOMPATIBLE_MIGRATION_SOURCE")
    return labels[0]


def _verified_identity(label, fields, session_id, workspace_id):
    if label not in _METADATA:
        _require(fields.get("session_id") == session_id, "MIGRATION_CONTEXT_MISMATCH")
    if label in (*CATALOG_RELATIONS, "ActionRevision") or "workspace_id" in fields:
        _require(fields.get("workspace_id") == workspace_id, "MIGRATION_CONTEXT_MISMATCH")
    identity = fields.get(_IDENTITY[label])
    _require(isinstance(identity, str) and identity)
    _verified_record(Ref(label, identity), fields)
    return label, identity


def _revision(proposal, workspace_id):
    fields = proposal.fields
    revision_id = proposal_ref(fields["proposal_id"], fields["action_revision"]).id
    _require(fields["proposal_revision_id"] == revision_id)
    return _Node("ActionRevision", {
        "workspace_id": workspace_id, "session_id": fields["session_id"], "revision_id": revision_id,
        "logical_proposal_id": fields["proposal_id"], "revision": fields["action_revision"],
        **{key: fields[key] for key in _REVISION_FIELDS},
    })


def _binding(fields):
    return tuple(fields[key] for key in ("session_id", "proposal_id", "action_revision", "payload_hash"))


def _revised_edges(source, revision_nodes):
    edges = []
    rewritten = []
    seen = Counter()
    actions = {node.fields["action_id"]: node for node in source.nodes.values() if node.label == "Action"}
    for edge in source.edges:
        if edge.kind not in _BINDINGS:
            edges.append(edge)
            continue
        origin = source.nodes[edge.source]
        target = source.nodes[edge.target]
        _require(origin.label == _BINDINGS[edge.kind] and target.label == "PurchaseProposal")
        _check_binding(origin, target, actions)
        seen[edge.source] += 1
        edges.append(_Edge(edge.source, edge.kind, revision_nodes[edge.target], edge.fields))
        rewritten.append(edge)
    expected = Counter({identity: 1 for identity, node in source.nodes.items() if node.label in _BINDINGS.values()})
    _require(seen == expected)
    return tuple(edges), tuple(rewritten)


def _check_binding(origin, proposal, actions):
    bound = _binding(origin.fields)
    _require(bound == _binding(proposal.fields))
    if origin.label == "Approval":
        action = actions.get(origin.fields["action_id"])
        _require(action is not None and bound == _binding(action.fields))


@dataclass(frozen=True)
class RevisionPlan:
    source: NativeGraph
    target: NativeGraph
    revisions: tuple[_Node, ...]
    rewrites: tuple[_Edge, ...]

    def id_map(self):
        return {revision.fields["revision_id"]: revision.fields["revision_id"] for revision in self.revisions}


def plan_revisions(source, workspace_id):
    _require(not any(node.label == "ActionRevision" for node in source.nodes.values()),
             "INCOMPATIBLE_MIGRATION_SOURCE")
    proposals = {identity: _revision(node, workspace_id) for identity, node in source.nodes.items()
                 if node.label == "PurchaseProposal"}
    pairs = {identity: -offset for offset, identity in enumerate(proposals, start=1)}
    nodes = {key: _preview_node(node, workspace_id) for key, node in source.nodes.items()}
    nodes.update({pairs[key]: value for key, value in proposals.items()})
    edges, rewrites = _revised_edges(source, pairs)
    return RevisionPlan(source, NativeGraph(nodes, edges), tuple(proposals.values()), rewrites)


def _preview_node(node, workspace_id):
    if node.label == "ProofGateSchema":
        return _Node(node.label, node.fields | {"version": SCHEMA_VERSION_V2})
    if node.label == "ProofGateSession":
        return _Node(node.label, node.fields | {"workspace_id": workspace_id})
    return node


def install_v2_layout(execute):
    for name, label, keys in (*_REVISIONS, *CATALOG_CONSTRAINTS):
        properties = ", ".join(f"n.{key}" for key in keys)
        execute(f"CREATE CONSTRAINT {name} FOR (n:{label}) REQUIRE ({properties}) IS UNIQUE")
    execute("MATCH (s:ProofGateSchema {namespace:'proofgate'}) SET s.version=$version",
            {"version": SCHEMA_VERSION_V2})


def _retarget(execute, source, edge, workspace_id):
    label = _BINDINGS[edge.kind]
    key = KEYS[label]
    original = source.nodes[edge.source].fields
    revision_id = source.nodes[edge.target].fields["proposal_revision_id"]
    bind = {"id": original[key], "session": original["session_id"], "revision": revision_id,
            "workspace": workspace_id, "fields": edge.fields}
    rows = execute(
        f"MATCH (a:{label} {{session_id:$session,{key}:$id}})-[old:{edge.kind}]->"
        "(p:PurchaseProposal {session_id:$session,proposal_revision_id:$revision}), "
        "(v:ActionRevision {workspace_id:$workspace,session_id:$session,revision_id:$revision}) "
        f"CREATE (a)-[fresh:{edge.kind}]->(v) SET fresh += $fields DELETE old "
        f"RETURN a.{key} AS id", bind,
    ).data()
    _require(rows == [{"id": original[key]}])


def write_preview(execute, plan, session_id, workspace_id):
    """Apply exactly the planned changes within the detached store's owner transaction."""
    install_v2_layout(execute)
    for revision in plan.revisions:
        execute("CREATE (v:ActionRevision) SET v += $fields", {"fields": revision.fields})
    for edge in plan.rewrites:
        _retarget(execute, plan.source, edge, workspace_id)
    execute("MATCH (s:ProofGateSession {id:$session}) SET s.workspace_id=$workspace",
            {"session": session_id, "workspace": workspace_id})


def _install_publication_index_layout(store):
    """Extend a verified base v2 fixture in its existing owner transaction."""
    if not store._in_transaction or store._catalog_writable is not True:
        raise CommandRejected("CATALOG_TRANSACTION_REQUIRED")
    execute = store._execute
    check_v2_layout(execute)
    if execute(f"MATCH (n:{_PUBLICATION_INDEX_LABEL}) RETURN 1 AS found LIMIT 1").data():
        raise schema.GraphSchemaMismatch("The base store contains unverified publication index data")
    name, label, keys = _PUBLICATION_INDEX_CONSTRAINT
    properties = ", ".join(f"n.{key}" for key in keys)
    execute(f"CREATE CONSTRAINT {name} FOR (n:{label}) REQUIRE ({properties}) IS UNIQUE")
    rows = execute(
        "MATCH (s:ProofGateSchema {namespace:'proofgate',version:$version,layout_revision:$previous}) "
        "SET s.layout_revision=$next RETURN properties(s) AS marker",
        {"version": SCHEMA_VERSION_V2, "previous": _BASE_LAYOUT_REVISION, "next": _INDEXED_LAYOUT_REVISION},
    ).data()
    require_v2_marker(rows, layout_revision=_INDEXED_LAYOUT_REVISION)
    check_v2_layout(execute, layout_revision=_INDEXED_LAYOUT_REVISION)


def require_v2_marker(rows, *, layout_revision=_BASE_LAYOUT_REVISION):
    if type(layout_revision) is not int or layout_revision not in (_BASE_LAYOUT_REVISION, _INDEXED_LAYOUT_REVISION):
        raise schema.GraphSchemaMismatch("Unsupported ProofGate v2 layout revision")
    marker = schema._COMPLETE_MARKER | {"version": SCHEMA_VERSION_V2, "layout_revision": layout_revision}
    if rows != [{"marker": marker}] or type(rows[0]["marker"]["layout_revision"]) is not int:
        raise schema.GraphSchemaMismatch("Unrecognized ProofGate v2 marker")
    return marker


def check_v2_layout(execute, *, layout_revision=_BASE_LAYOUT_REVISION):
    """Confirm one explicitly selected v2 layout. Default callers keep the base layout."""
    require_v2_marker(execute(schema._READ_MARKERS).data(), layout_revision=layout_revision)
    complete = schema._Layout.COMPLETE
    markers = execute(ledger._READ_MARKER).data()
    _require(ledger._matches_marker(markers), "MIGRATION_PREVIEW_INTEGRITY")
    constraints = (*schema._CONSTRAINTS[complete], *ledger._ADDITIONAL_CONSTRAINTS, *_REVISIONS,
                   *CATALOG_CONSTRAINTS)
    if layout_revision == _INDEXED_LAYOUT_REVISION:
        constraints = (*constraints, _PUBLICATION_INDEX_CONSTRAINT)
    schema._check_constraints(execute(schema._SHOW_CONSTRAINTS).data(), constraints)
    schema._check_indexes(execute(schema._SHOW_INDEXES).data(), constraints, schema._INDEXES[complete])
