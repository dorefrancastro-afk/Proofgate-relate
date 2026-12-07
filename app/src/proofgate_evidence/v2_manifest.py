"""Prepare a metadata-only v2 historical dossier manifest."""

from dataclasses import asdict, dataclass
import json

from proofgate_graph.validation import utc_time

from .integrity import EvidenceError, _DIGEST, _MAX_JSON, decode_json, identifier, reject_sensitive, sha256


SCHEMA = "proofgate.evidence.v2.metadata.1"
# This archived schema supports this evaluation contract independently of the
# installed runtime. A new evaluator or registry must be admitted explicitly.
_SUPPORTED_EVALUATION_CONTRACT = ("proofgate.declarative.v2", 1, 1)
_IDENTITIES = (
    "workspace_id", "session_id", "scope_id", "scope_revision", "action_id",
    "revision_id", "decision_id", "pack_id", "evaluator_version",
)
_DIGESTS = ("payload_hash", "pack_digest", "evaluation_contract_sha256")
_VERSIONS = ("action_revision", "decision_sequence", "pack_version")
_FIELDS = (*_IDENTITIES, *_DIGESTS, *_VERSIONS, "effective_at", "knowledge_cutoff_sequence",
           "evaluation_operation", "status", "coverage_status")


@dataclass(frozen=True)
class HistoricalRuntimePins:
    evaluator_version: str
    core_contract_version: int
    operator_registry_version: int
    python_version: str
    relate_version: str
    software_lock_sha256: str


@dataclass(frozen=True)
class HistoricalMetadataManifest:
    canonical_bytes: bytes
    sha256: str


def _digest(value):
    return isinstance(value, str) and _DIGEST.fullmatch(value) is not None


def _sequence(value, minimum):
    return type(value) is int and minimum <= value < 2**63


def _decision_fields(record):
    if type(record) is not dict or not set(_FIELDS) <= record.keys():
        raise EvidenceError("V2_HISTORICAL_METADATA_INVALID")
    fields = {key: record[key] for key in _FIELDS}
    if not all(identifier(fields[key]) for key in _IDENTITIES):
        raise EvidenceError("V2_HISTORICAL_METADATA_INVALID")
    if not all(_digest(fields[key]) for key in _DIGESTS):
        raise EvidenceError("V2_HISTORICAL_METADATA_INVALID")
    if not all(_sequence(fields[key], 1) for key in _VERSIONS):
        raise EvidenceError("V2_HISTORICAL_METADATA_INVALID")
    return fields


def _validate_cut(fields):
    if not _sequence(fields["knowledge_cutoff_sequence"], 0):
        raise EvidenceError("V2_HISTORICAL_CUT_INVALID")
    try:
        utc_time(fields["effective_at"])
    except (TypeError, ValueError) as error:
        raise EvidenceError("V2_HISTORICAL_CUT_INVALID") from error


def _validate_decision(fields):
    status = fields["status"]
    coverage = fields["coverage_status"]
    if fields["evaluation_operation"] != "VERIFY":
        raise EvidenceError("V2_HISTORICAL_OPERATION_UNSUPPORTED")
    if status not in ("VALIDATED", "BLOCKED", "REVIEW_REQUIRED") or coverage not in ("COMPLETE", "INCOMPLETE"):
        raise EvidenceError("V2_HISTORICAL_METADATA_INVALID")
    if status == "VALIDATED" and coverage != "COMPLETE":
        raise EvidenceError("V2_HISTORICAL_METADATA_INVALID")


def _runtime_fields(pins, evaluator_version):
    if type(pins) is not HistoricalRuntimePins or pins.evaluator_version != evaluator_version:
        raise EvidenceError("V2_HISTORICAL_RUNTIME_INCOMPATIBLE")
    if not all(identifier(value) for value in (pins.python_version, pins.relate_version)):
        raise EvidenceError("V2_HISTORICAL_RUNTIME_INCOMPATIBLE")
    if not all(_sequence(value, 1) for value in (pins.core_contract_version, pins.operator_registry_version)):
        raise EvidenceError("V2_HISTORICAL_RUNTIME_INCOMPATIBLE")
    if not _digest(pins.software_lock_sha256):
        raise EvidenceError("V2_HISTORICAL_RUNTIME_INCOMPATIBLE")
    return asdict(pins)


def prepare_historical_manifest(record: dict, pins: HistoricalRuntimePins) -> HistoricalMetadataManifest:
    """Encode an owner-verified Decision projection and separately obtained runtime pins.

    The caller supplies authorized, verified inputs. This function accepts no
    paths, document bytes, or access context, and does not authenticate the
    supplied metadata. Its output is a metadata header for a future dossier.
    """
    decision = _decision_fields(record)
    _validate_cut(decision)
    _validate_decision(decision)
    runtime = _runtime_fields(pins, decision["evaluator_version"])
    manifest = {"schema_version": SCHEMA, "decision": decision, "runtime_pins": runtime}
    raw = (json.dumps(manifest, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
           + "\n").encode("utf-8")
    reject_sensitive(raw)
    return HistoricalMetadataManifest(raw, sha256(raw))


def verify_historical_manifest(
    raw: bytes, *, expected_sha256: str, workspace_id: str, session_id: str, scope_id: str,
    runtime_pins: HistoricalRuntimePins,
) -> HistoricalMetadataManifest:
    """Verify detached VERIFY metadata against pins retained by its authorized caller.

    Check bytes, context and support for the declared evaluation contract.
    Python, Relate and lock pins describe the historical environment. This
    operation accepts no path and performs no replay or graph read.
    """
    if type(raw) is not bytes or not 0 < len(raw) <= _MAX_JSON or not _digest(expected_sha256):
        raise EvidenceError("V2_HISTORICAL_METADATA_INVALID")
    if sha256(raw) != expected_sha256:
        raise EvidenceError("V2_HISTORICAL_METADATA_DIGEST_MISMATCH")
    context = workspace_id, session_id, scope_id
    if not all(map(identifier, context)):
        raise EvidenceError("V2_HISTORICAL_METADATA_CONTEXT_INVALID")
    reject_sensitive(raw)
    document = decode_json(raw)
    if (type(document) is not dict or document.keys() != {"schema_version", "decision", "runtime_pins"}
            or document["schema_version"] != SCHEMA):
        raise EvidenceError("V2_HISTORICAL_METADATA_SCHEMA_UNSUPPORTED")
    decision = _decision_fields(document["decision"])
    if tuple(decision[key] for key in ("workspace_id", "session_id", "scope_id")) != context:
        raise EvidenceError("V2_HISTORICAL_METADATA_CONTEXT_MISMATCH")
    canonical = prepare_historical_manifest(decision, runtime_pins)
    if canonical.canonical_bytes != raw:
        raise EvidenceError("V2_HISTORICAL_METADATA_NONCANONICAL")
    if (runtime_pins.evaluator_version, runtime_pins.core_contract_version,
            runtime_pins.operator_registry_version) != _SUPPORTED_EVALUATION_CONTRACT:
        raise EvidenceError("V2_HISTORICAL_RUNTIME_INCOMPATIBLE")
    return canonical
