"""Fixed private export of historical VERIFY observations, without a store copy."""

from dataclasses import asdict, dataclass, fields
import json
from typing import Literal

from proofgate.commands import CommandRejected
from proofgate_evaluation.model import decision_status
from proofgate_evaluation.pack_decisions import _EVALUATOR, _PROOF_VERSION, _coverage_contract_version, _json, pack_check_id
from proofgate_evaluation.persistence import _decode_edges
from proofgate_evaluation.rules import RuleCheck
from proofgate_graph.history import Ref
from proofgate_packs.catalog import _rule_reference
from proofgate_packs.registry import CORE_CONTRACT_VERSION, OPERATOR_REGISTRY_VERSION
from proofgate_provenance.pack_contract import SelectorDependency
from proofgate_provenance.pack_coverage import _MAX_VERIFY_EDGES, _validate_verify_witness_paths
from proofgate_provenance.pack_routes import _cardinality
from proofgate_provenance.routes import RouteEdge

from .integrity import EvidenceError, _MAX_JSON, decode_json, identifier, reject_sensitive, sha256
from .v2_manifest import HistoricalMetadataManifest, HistoricalRuntimePins, _digest, _sequence, verify_historical_manifest


_SCHEMA = "proofgate.evidence.v2.verify-documents.1"
_ROUTE_SUPPLEMENT_SCHEMA = "proofgate.evidence.v2.verify-routes.1"
_HEADER = "verify-header.json"
_OBSERVATIONS = "verification.json"
_MANIFEST = "manifest.json"
_DOCUMENTS = (_OBSERVATIONS, _HEADER)
_MAX_CHECKS = 2_000
_MAX_SELECTOR_ITEMS_PER_CHECK = 128


@dataclass(frozen=True)
class HistoricalCheckObservation:
    check_id: str
    rule_id: str
    rule_revision: int
    rule_sha256: str
    outcome: str
    row_sha256: str


_CHECK_FIELDS = frozenset(field.name for field in fields(HistoricalCheckObservation))


@dataclass(frozen=True)
class HistoricalVerifyProjection:
    header: HistoricalMetadataManifest
    checks: tuple[HistoricalCheckObservation, ...]
    validated_paths_sha256: str
    selector_dependencies: tuple[SelectorDependency, ...] | None = None


@dataclass(frozen=True)
class HistoricalDossierPins:
    workspace_id: str
    session_id: str
    scope_id: str
    header_sha256: str
    runtime: HistoricalRuntimePins


@dataclass(frozen=True)
class HistoricalVerifyDossier:
    files: tuple[tuple[str, bytes], ...]
    manifest_sha256: str


def _canonical(document):
    raw = (json.dumps(document, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
           + "\n").encode("utf-8")
    reject_sensitive(raw)
    return raw


def _header(raw, pins):
    if type(pins) is not HistoricalDossierPins:
        raise EvidenceError("V2_DOSSIER_PINS_REQUIRED")
    return verify_historical_manifest(
        raw, expected_sha256=pins.header_sha256, workspace_id=pins.workspace_id,
        session_id=pins.session_id, scope_id=pins.scope_id, runtime_pins=pins.runtime,
    )


def _record(fields):
    if (type(fields) is not dict or fields.keys() != _CHECK_FIELDS
            or not identifier(fields["rule_id"]) or not _sequence(fields["rule_revision"], 1)
            or not all(_digest(fields[key]) for key in ("check_id", "rule_sha256", "row_sha256"))
            or fields["outcome"] not in ("PASS", "FAIL", "UNKNOWN")):
        raise EvidenceError("V2_DOSSIER_CHECK_INVALID")
    return HistoricalCheckObservation(**fields)


def _check_observations(raw, header):
    reject_sensitive(raw)
    document = decode_json(raw)
    if (type(document) is not dict or document.keys() != {"header_sha256", "validated_paths_sha256", "checks"}
            or document["header_sha256"] != header.sha256 or not _digest(document["validated_paths_sha256"])
            or type(document["checks"]) is not list or not 0 < len(document["checks"]) <= _MAX_CHECKS):
        raise EvidenceError("V2_DOSSIER_OBSERVATIONS_INVALID")
    rows = tuple(map(_record, document["checks"]))
    if (len({row.check_id for row in rows}) != len(rows)
            or len({row.rule_id for row in rows}) != len(rows)):
        raise EvidenceError("V2_DOSSIER_DUPLICATE_CHECK")
    decision = decode_json(header.canonical_bytes)["decision"]
    if any(row.check_id != pack_check_id(
        decision["workspace_id"], decision["session_id"], decision["decision_id"],
        row.rule_id, row.rule_revision, row.rule_sha256,
    ) for row in rows):
        raise EvidenceError("V2_DOSSIER_CHECK_ID_MISMATCH")
    if (decision["coverage_status"] != "COMPLETE"
            or decision_status(tuple(RuleCheck(row.outcome) for row in rows), True) != decision["status"]):
        raise EvidenceError("V2_DOSSIER_OUTCOME_MISMATCH")
    if raw != _canonical(document):
        raise EvidenceError("V2_DOSSIER_NONCANONICAL")


def _manifest(files):
    return _canonical({
        "schema_version": _SCHEMA, "record_kind": "HISTORICAL_VERIFY_DOCUMENTS",
        "files": [{"path": name, "size_bytes": len(files[name]), "sha256": sha256(files[name])}
                  for name in _DOCUMENTS],
    })


def _dossier(files):
    if (type(files) is not dict or files.keys() != {_MANIFEST, *_DOCUMENTS}
            or not all(type(raw) is bytes and 0 < len(raw) <= _MAX_JSON for raw in files.values())):
        raise EvidenceError("V2_DOSSIER_FILE_SET_INVALID")
    return HistoricalVerifyDossier(tuple(sorted(files.items())), sha256(files[_MANIFEST]))


def prepare_historical_dossier(
    projection: HistoricalVerifyProjection, *, pins: HistoricalDossierPins,
) -> HistoricalVerifyDossier:
    """Assemble immutable leaf bytes from an already-authorized native projection."""
    if (type(projection) is not HistoricalVerifyProjection or type(projection.header) is not HistoricalMetadataManifest
            or type(projection.checks) is not tuple or not 0 < len(projection.checks) <= _MAX_CHECKS
            or not all(type(row) is HistoricalCheckObservation for row in projection.checks)):
        raise EvidenceError("V2_DOSSIER_PROJECTION_REQUIRED")
    header = _header(projection.header.canonical_bytes, pins)
    if header != projection.header:
        raise EvidenceError("V2_DOSSIER_HEADER_MISMATCH")
    if not _digest(projection.validated_paths_sha256):
        raise EvidenceError("V2_DOSSIER_OBSERVATIONS_INVALID")
    checks = [asdict(row) for row in projection.checks]
    for record in checks:
        _record(record)
    observations = _canonical({
        "header_sha256": header.sha256, "checks": checks,
        "validated_paths_sha256": projection.validated_paths_sha256,
    })
    if len(observations) > _MAX_JSON:
        raise EvidenceError("V2_DOSSIER_FILE_SET_INVALID")
    _check_observations(observations, header)
    files = {_HEADER: header.canonical_bytes, _OBSERVATIONS: observations}
    files[_MANIFEST] = _manifest(files)
    return _dossier(files)


def verify_historical_dossier(
    files: dict[str, bytes], *, manifest_sha256: str, pins: HistoricalDossierPins,
) -> HistoricalVerifyDossier:
    """Read back subject-bound documents using separately retained hash and context pins.

    Integrity does not establish origin, current permission or semantic replay.
    This format contains no snapshot, raw source content or ledger.
    """
    if type(files) is not dict:
        raise EvidenceError("V2_DOSSIER_FILE_SET_INVALID")
    files = files.copy()
    dossier = _dossier(files)
    if not _digest(manifest_sha256) or dossier.manifest_sha256 != manifest_sha256:
        raise EvidenceError("V2_DOSSIER_MANIFEST_DIGEST_MISMATCH")
    if files[_MANIFEST] != _manifest(files):
        raise EvidenceError("V2_DOSSIER_MANIFEST_MISMATCH")
    header = _header(files[_HEADER], pins)
    _check_observations(files[_OBSERVATIONS], header)
    return dossier



def compare_historical_readback(
    files: dict[str, bytes], projection: HistoricalVerifyProjection, *, manifest_sha256: str,
    pins: HistoricalDossierPins,
) -> tuple[str, ...]:
    """Return changed document names against a second authorized native projection."""
    archived = verify_historical_dossier(files, manifest_sha256=manifest_sha256, pins=pins)
    readback = dict(prepare_historical_dossier(projection, pins=pins).files)
    return tuple(name for name, raw in archived.files if name != _MANIFEST and readback[name] != raw)


@dataclass(frozen=True)
class HistoricalCheckInventoryComparison:
    status: Literal["MATCHED", "DIFFERENT", "INCOMPLETE"]
    reason: str | None = None
    check_count: int | None = None


def _compare_custodied_check_inventory(
    dossier: HistoricalVerifyDossier, raw: bytes, *, verify_paths: bool = False,
) -> HistoricalCheckInventoryComparison:
    """Compare ordered checks and, when requested, paths with the exact retained VERIFY contract."""
    if not raw:
        return HistoricalCheckInventoryComparison("INCOMPLETE", "VERIFY_CONTRACT_MISSING")
    files = dict(dossier.files)
    subject = decode_json(files[_HEADER])["decision"]
    if sha256(raw) != subject["evaluation_contract_sha256"]:
        return HistoricalCheckInventoryComparison("DIFFERENT", "VERIFY_CONTRACT_DIGEST_MISMATCH")
    try:
        reject_sensitive(raw)
        proof = decode_json(raw)
        if (type(proof) is not dict or type(proof.get("version")) is not int
                or proof["version"] != _PROOF_VERSION):
            return HistoricalCheckInventoryComparison("INCOMPLETE", "VERIFY_CONTRACT_UNSUPPORTED")
        record = proof.get("record")
        expected = {name: value for name, value in subject.items() if name != "evaluation_contract_sha256"}
        if (type(record) is not dict or not expected.keys() <= record.keys()
                or "evaluated_at" not in record or raw != _json(proof).encode("utf-8")):
            return HistoricalCheckInventoryComparison("INCOMPLETE", "VERIFY_CONTRACT_INVALID")
        _coverage_contract_version(proof)
        if (_json(expected) != _json({name: record[name] for name in expected})
                or record["evaluated_at"] != expected["effective_at"]):
            return HistoricalCheckInventoryComparison("DIFFERENT", "VERIFY_CONTRACT_SUBJECT_MISMATCH")

        inventory, planned = proof.get("checks"), proof.get("planned_inputs")
        if (type(inventory) is not list or not 0 < len(inventory) <= _MAX_CHECKS
                or not all(type(item) is list and len(item) == 2 and all(map(_digest, item)) for item in inventory)
                or type(planned) is not list or not 0 < len(planned) <= _MAX_CHECKS
                or not all(type(item) is dict for item in planned)
                or proof.get("limitations") != [] or proof.get("plan_limitations") != []):
            return HistoricalCheckInventoryComparison("INCOMPLETE", "VERIFY_CONTRACT_INVENTORY_INVALID")
        observations = decode_json(files[_OBSERVATIONS])
        rows = tuple(map(_record, observations["checks"]))
        if inventory != [[row.check_id, row.row_sha256] for row in rows] or len(planned) != len(rows):
            return HistoricalCheckInventoryComparison("DIFFERENT", "VERIFY_CHECK_INVENTORY_MISMATCH")
        for observed, row in zip(planned, rows, strict=True):
            rule = _rule_reference(subject["pack_id"], row.rule_id, row.rule_revision)
            expected_rule = {
                "rule_id": row.rule_id, "rule_version": row.rule_revision, "rule_sha256": row.rule_sha256,
                "check": asdict(Ref("CheckResult", row.check_id)), "rule": asdict(Ref("RuleVersion", rule.identity)),
            }
            if _json({key: observed.get(key) for key in expected_rule}) != _json(expected_rule):
                return HistoricalCheckInventoryComparison("DIFFERENT", "VERIFY_CHECK_RULE_MISMATCH")
    except (EvidenceError, KeyError, TypeError, ValueError, RecursionError):
        return HistoricalCheckInventoryComparison("INCOMPLETE", "VERIFY_CONTRACT_INVALID")
    if verify_paths:
        paths = proof.get("paths")
        if paths is None or paths == []:
            return HistoricalCheckInventoryComparison("INCOMPLETE", "VERIFY_CONTRACT_ROUTES_MISSING")
        try:
            encoded_paths = _json(paths).encode("utf-8")
            _archived_path_count(encoded_paths, subject, rows)
        except (CommandRejected, EvidenceError, ValueError, RecursionError):
            return HistoricalCheckInventoryComparison("INCOMPLETE", "VERIFY_CONTRACT_ROUTES_INVALID")
        if sha256(encoded_paths) != observations["validated_paths_sha256"]:
            return HistoricalCheckInventoryComparison("DIFFERENT", "VERIFY_CONTRACT_ROUTES_MISMATCH")
    return HistoricalCheckInventoryComparison("MATCHED", check_count=len(rows))


@dataclass(frozen=True)
class HistoricalRoutesComparison:
    status: Literal["MATCHED", "DIFFERENT", "INCOMPLETE"]
    reason: str | None = None
    path_count: int | None = None


def _archived_path_count(raw: bytes, subject, checks: tuple[HistoricalCheckObservation, ...]) -> int:
    paths = decode_json(raw)
    if type(paths) is not list or not paths:
        raise EvidenceError("ROUTE_DOCUMENT_INVALID")
    steps = 0
    for path in paths:
        if type(path) is not list or not path:
            raise EvidenceError("ROUTE_DOCUMENT_INVALID")
        steps += len(path)
        if steps > _MAX_VERIFY_EDGES or not all(
            type(edge) is list and len(edge) == 5
            and all(type(field) is str and field for field in edge)
            for edge in path
        ):
            raise EvidenceError("ROUTE_DOCUMENT_INVALID")
    # Native route JSON uses the same canonical encoding without a trailing newline.
    if raw != _canonical(paths)[:-1]:
        raise EvidenceError("ROUTE_DOCUMENT_INVALID")

    witnesses = tuple(map(_decode_edges, paths))
    edges = {edge for witness in witnesses for edge in witness}
    _validate_verify_witness_paths(witnesses, edges, action_id=subject["action_id"],
                                   revision_id=subject["revision_id"], decision_id=subject["decision_id"])
    rule_by_check = {
        Ref("CheckResult", check.check_id): Ref(
            "RuleVersion", _rule_reference(subject["pack_id"], check.rule_id, check.rule_revision).identity,
        )
        for check in checks
    }
    expected = {
        "Action": {subject["action_id"]}, "ActionRevision": {subject["revision_id"]},
        "Decision": {subject["decision_id"]}, "CheckResult": {check.id for check in rule_by_check},
        "RuleVersion": {rule.id for rule in rule_by_check.values()},
    }
    actual = {label: set() for label in expected}
    approval_edges = {}
    for edge in edges:
        for ref in (edge.source, edge.target):
            if ref.label in actual:
                actual[ref.label].add(ref.id)
            if ref.label == "Approval":
                approval_edges.setdefault(ref, [])
        if edge.source.label == "Approval":
            approval_edges[edge.source].append(edge)
    if any(_cardinality(approval, None, outgoing) for approval, outgoing in approval_edges.items()):
        raise EvidenceError("ROUTE_DOCUMENT_INVALID")
    decision = Ref("Decision", subject["decision_id"])
    linked = {
        edge.target.id for edge in edges if edge.source == decision and edge.relation == "DEPENDS_ON"
        and edge.target.label == "CheckResult"
    }
    revision = Ref("ActionRevision", subject["revision_id"])
    required_bindings = {
        RouteEdge(check, "DEPENDS_ON", target)
        for check, rule in rule_by_check.items() for target in (revision, rule)
    }
    archived_bindings = {
        edge for edge in edges
        if edge.source.label == "CheckResult" and edge.target.label in ("ActionRevision", "RuleVersion")
    }
    if actual != expected or linked != expected["CheckResult"] or archived_bindings != required_bindings:
        raise EvidenceError("ROUTE_DOCUMENT_INVALID")
    required_prerequisites = {
        RouteEdge(rule_by_check[edge.source], "REQUIRES_RULE", rule_by_check[edge.target])
        for edge in edges
        if edge.relation == "DEPENDS_ON" and edge.source.label == edge.target.label == "CheckResult"
    }
    if {edge for edge in edges if edge.relation == "REQUIRES_RULE"} != required_prerequisites:
        raise EvidenceError("ROUTE_DOCUMENT_INVALID")
    return len(witnesses)


def _compare_route_bytes(raw, expected_sha256, subject, checks):
    if sha256(raw) != expected_sha256:
        return HistoricalRoutesComparison("DIFFERENT", "ROUTE_BYTES_DIFFER")
    try:
        path_count = _archived_path_count(raw, subject, checks)
    except (CommandRejected, EvidenceError, ValueError, RecursionError):
        return HistoricalRoutesComparison("INCOMPLETE", "ROUTE_DOCUMENT_INVALID")
    return HistoricalRoutesComparison("MATCHED", path_count=path_count)


def _compare_custodied_routes(
    dossier: HistoricalVerifyDossier, raw: bytes, *, routes_sha256: str, header_sha256: str,
) -> HistoricalRoutesComparison:
    """Check a separately pinned supplement against an already verified dossier."""
    if not raw:
        return HistoricalRoutesComparison("INCOMPLETE", "ROUTE_MATERIAL_MISSING")
    if sha256(raw) != routes_sha256:
        return HistoricalRoutesComparison("DIFFERENT", "ROUTE_SUPPLEMENT_DIGEST_MISMATCH")

    try:
        record = decode_json(raw)
        if (type(record) is not dict or record.keys() != {"schema_version", "manifest_sha256", "header_sha256", "routes"}
                or record["schema_version"] != _ROUTE_SUPPLEMENT_SCHEMA
                or not all(_digest(record[key]) for key in ("manifest_sha256", "header_sha256"))
                or raw != _canonical(record)):
            return HistoricalRoutesComparison("INCOMPLETE", "ROUTE_SUPPLEMENT_INVALID")
        if (record["manifest_sha256"], record["header_sha256"]) != (dossier.manifest_sha256, header_sha256):
            return HistoricalRoutesComparison("DIFFERENT", "ROUTE_SUPPLEMENT_BINDING_MISMATCH")
        if record["routes"] is None or record["routes"] == []:
            return HistoricalRoutesComparison("INCOMPLETE", "ROUTE_MATERIAL_MISSING")
        if type(record["routes"]) is not list:
            return HistoricalRoutesComparison("INCOMPLETE", "ROUTE_DOCUMENT_INVALID")
        route_bytes = _canonical(record["routes"])[:-1]
    except (EvidenceError, ValueError, RecursionError):
        return HistoricalRoutesComparison("INCOMPLETE", "ROUTE_SUPPLEMENT_INVALID")

    files = dict(dossier.files)
    observations = decode_json(files[_OBSERVATIONS])
    subject = decode_json(files[_HEADER])["decision"]
    checks = tuple(HistoricalCheckObservation(**check) for check in observations["checks"])
    return _compare_route_bytes(route_bytes, observations["validated_paths_sha256"], subject, checks)


def compare_historical_dossier_routes(
    files: dict[str, bytes] | None, archived_routes: bytes | None,
    projection: HistoricalVerifyProjection | None, *, manifest_sha256: str,
    pins: HistoricalDossierPins,
) -> HistoricalRoutesComparison:
    """Compare saved route bytes with an independently authorized native projection.

    The projection already carries the digest of paths validated by the owner.
    It checks the saved subjects and witness shape without opening a store.
    Source provenance and semantic replay are outside this comparison.
    """
    if (files is None or projection is None or archived_routes is None
            or (type(archived_routes) is bytes and not archived_routes)):
        return HistoricalRoutesComparison("INCOMPLETE", "ROUTE_MATERIAL_MISSING")
    if type(archived_routes) is not bytes or len(archived_routes) > _MAX_JSON:
        return HistoricalRoutesComparison("INCOMPLETE", "ROUTE_DOCUMENT_INVALID")
    try:
        changed = compare_historical_readback(files, projection, manifest_sha256=manifest_sha256, pins=pins)
    except EvidenceError as error:
        return HistoricalRoutesComparison("INCOMPLETE", error.code)
    if changed:
        return HistoricalRoutesComparison("INCOMPLETE", "NATIVE_PROJECTION_DIFFERS")
    subject = decode_json(projection.header.canonical_bytes)["decision"]
    return _compare_route_bytes(archived_routes, projection.validated_paths_sha256, subject, projection.checks)


@dataclass(frozen=True)
class HistoricalSelectorComparison:
    status: Literal["MATCHED", "DIFFERENT", "INCOMPLETE"]
    reason: str | None = None
    dependency_count: int | None = None


def _selector_chain_from_archive(raw, subject, check):
    proof = decode_json(raw)
    if (type(proof) is not dict or type(proof.get("version")) is not int
            or proof["version"] != _PROOF_VERSION or type(proof.get("record")) is not dict
            or _coverage_contract_version(proof) != 2):
        raise EvidenceError("SELECTOR_CONTRACT_UNSUPPORTED")
    if raw != _json(proof).encode("utf-8"):
        raise EvidenceError("SELECTOR_CONTRACT_NONCANONICAL")
    expected = {name: value for name, value in subject.items() if name != "evaluation_contract_sha256"}
    record = proof["record"]
    if not expected.keys() <= record.keys():
        raise EvidenceError("SELECTOR_CONTRACT_INVALID")
    if _json(expected) != _json({name: record[name] for name in expected}):
        return None
    entries = proof["selector_dependencies"]
    if not all(type(entry) is dict and type(entry.get("check")) is dict for entry in entries):
        raise EvidenceError("SELECTOR_CONTRACT_INVALID")
    check_ref = asdict(check)
    chain = [entry for entry in entries if entry["check"] == check_ref]
    if len(chain) > _MAX_SELECTOR_ITEMS_PER_CHECK:
        raise EvidenceError("SELECTOR_CHECK_LIMIT")
    sources = set()
    for entry in chain:
        for field in ("child", "parent"):
            ref = entry.get(field)
            if (type(ref) is not dict or ref.keys() != {"id", "label"} or ref["label"] != "SourceVersion"
                    or not identifier(ref["id"])):
                raise EvidenceError("SELECTOR_CONTRACT_INVALID")
            sources.add(ref["id"])
    if len(sources) > _MAX_SELECTOR_ITEMS_PER_CHECK:
        raise EvidenceError("SELECTOR_CHECK_LIMIT")
    return chain


def compare_historical_dossier_selector_chain(
    files: dict[str, bytes] | None, archived_contract: bytes | None,
    projection: HistoricalVerifyProjection | None, *, check_id: str, manifest_sha256: str, pins: HistoricalDossierPins,
) -> HistoricalSelectorComparison:
    """Compare one chain using an owner read and the separately retained original VERIFY bytes.

    The existing header pin commits to the original evaluation contract;
    this comparator neither finds that archive nor derives a pin from it.
    """
    if (files is None or type(projection) is not HistoricalVerifyProjection
            or type(archived_contract) is not bytes or not 0 < len(archived_contract) <= _MAX_JSON):
        return HistoricalSelectorComparison("INCOMPLETE", "SELECTOR_MATERIAL_MISSING")

    try:
        changed = compare_historical_readback(files, projection, manifest_sha256=manifest_sha256, pins=pins)
    except EvidenceError as error:
        return HistoricalSelectorComparison("INCOMPLETE", error.code)
    if changed:
        return HistoricalSelectorComparison("INCOMPLETE", "NATIVE_PROJECTION_DIFFERS")
    runtime = pins.runtime
    if (runtime.evaluator_version, runtime.core_contract_version, runtime.operator_registry_version) != (
        _EVALUATOR, CORE_CONTRACT_VERSION, OPERATOR_REGISTRY_VERSION,
    ):
        return HistoricalSelectorComparison("INCOMPLETE", "SELECTOR_RUNTIME_UNSUPPORTED")

    check = Ref("CheckResult", check_id)
    entries = projection.selector_dependencies
    if (not _digest(check_id) or not any(row.check_id == check_id for row in projection.checks)
            or type(entries) is not tuple or not all(type(entry) is SelectorDependency for entry in entries)):
        return HistoricalSelectorComparison("INCOMPLETE", "SELECTOR_CHECK_UNPROVEN")
    native = tuple(entry for entry in entries if entry.check == check)
    if not native:
        return HistoricalSelectorComparison("INCOMPLETE", "SELECTOR_CHECK_UNPROVEN")
    if (len(native) > _MAX_SELECTOR_ITEMS_PER_CHECK
            or len({ref for entry in native for ref in (entry.child, entry.parent)}) > _MAX_SELECTOR_ITEMS_PER_CHECK):
        return HistoricalSelectorComparison("INCOMPLETE", "SELECTOR_CHECK_LIMIT")

    subject = decode_json(projection.header.canonical_bytes)["decision"]
    if sha256(archived_contract) != subject["evaluation_contract_sha256"]:
        return HistoricalSelectorComparison("DIFFERENT", "SELECTOR_CONTRACT_DIGEST_MISMATCH")
    try:
        archived = _selector_chain_from_archive(archived_contract, subject, check)
    except EvidenceError as error:
        return HistoricalSelectorComparison("INCOMPLETE", error.code)
    except (KeyError, TypeError, ValueError):
        return HistoricalSelectorComparison("INCOMPLETE", "SELECTOR_CONTRACT_INVALID")
    if archived is None:
        return HistoricalSelectorComparison("DIFFERENT", "SELECTOR_CONTRACT_SUBJECT_MISMATCH")
    if not archived:
        return HistoricalSelectorComparison("INCOMPLETE", "SELECTOR_CHECK_UNPROVEN")
    if _json(archived) != _json([asdict(entry) for entry in native]):
        return HistoricalSelectorComparison("DIFFERENT", "SELECTOR_CHAIN_MISMATCH")
    return HistoricalSelectorComparison("MATCHED", dependency_count=len(native))
