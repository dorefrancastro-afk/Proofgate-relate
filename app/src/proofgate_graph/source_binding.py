"""Typed provenance coordinates for bytes stored in a SourceVersion.

These coordinates describe a producer's evidence. They do not authenticate a
provider, grant authority, or assert that tests or scans passed.
"""
from dataclasses import asdict, dataclass
from hashlib import sha256
import json

from proofgate.commands import CommandRejected
from proofgate.value_formats import hex_digest as _hex

from .validation import utc_time


_COMMON_ORIGINS = {"fictional_fixture", "manual_verified", "unverified"}
_ORIGINS_BY_KIND = {
    "GIT_REVISION": _COMMON_ORIGINS | {"checkout"},
    "ARTIFACT": _COMMON_ORIGINS | {"checkout"},
    "TEST_REPORT": _COMMON_ORIGINS | {"github_actions", "local_runner"},
    "SECURITY_REVIEW": _COMMON_ORIGINS | {"trivy"},
}
_BINDING_COORDINATES = ("source_id", "source_version_id", "kind")


@dataclass(frozen=True)
class RevisionBinding:
    repo_id: str
    repository: str
    target: str
    commit_sha: str
    tree_sha: str
    lock_sha256: str
    artifact_sha256: str
    config_revision: str
    environment: str


@dataclass(frozen=True)
class EvidenceOrigin:
    method: str
    reference: str
    observed_at: str
    manifest_sha256: str
    workflow_id: str | None = None
    run_id: str | None = None
    job_id: str | None = None
    head_sha: str | None = None


@dataclass(frozen=True)
class EvidenceBinding:
    workspace_id: str
    session_id: str
    scope_id: str
    revision: RevisionBinding
    origin: EvidenceOrigin
    evidence_sha256: str


def binding_required(kind):
    return isinstance(kind, str) and kind in _ORIGINS_BY_KIND


def _text(value):
    if (type(value) is not str or not value or value.strip() != value
            or any(ord(character) < 32 or ord(character) == 127 for character in value)):
        raise ValueError("An evidence coordinate must be nonempty text")


def _revision(revision):
    if type(revision) is not RevisionBinding:
        raise ValueError("A typed revision binding is required")
    for item in (revision.repo_id, revision.repository, revision.target,
                 revision.config_revision, revision.environment):
        _text(item)
    for value in (revision.commit_sha, revision.tree_sha):
        _hex(value, 40)
    for value in (revision.lock_sha256, revision.artifact_sha256):
        _hex(value, 64)


def _ci_origin(origin, commit_sha):
    ids = (origin.workflow_id, origin.run_id, origin.job_id, origin.head_sha)
    if origin.method == "github_actions":
        for item in ids[:-1]:
            _text(item)
        _hex(origin.head_sha, 40)
        if origin.head_sha != commit_sha:
            raise ValueError("The CI head differs from the evidence commit")
    elif any(item is not None for item in ids):
        raise ValueError("CI coordinates require a CI origin")


def _origin(origin, kind, commit_sha):
    if type(origin) is not EvidenceOrigin or not isinstance(origin.method, str):
        raise ValueError("A typed evidence origin is required")
    if origin.method not in _ORIGINS_BY_KIND[kind]:
        raise ValueError("The evidence kind and origin are incompatible")
    _text(origin.reference)
    utc_time(origin.observed_at)
    _hex(origin.manifest_sha256, 64)
    _ci_origin(origin, commit_sha)


def _validate(binding, record):
    if type(binding) is not EvidenceBinding or not binding_required(record["kind"]):
        raise ValueError("A typed binding is required for this evidence kind")
    _hex(binding.workspace_id, 32)
    _hex(binding.evidence_sha256, 64)
    _text(binding.session_id)
    _text(binding.scope_id)
    _revision(binding.revision)
    _origin(binding.origin, record["kind"], binding.revision.commit_sha)
    declared = (binding.session_id, binding.scope_id, binding.origin.method, binding.evidence_sha256)
    stored = tuple(record.get(field) for field in ("session_id", "scope_id", "origin", "content_hash"))
    if declared != stored:
        raise ValueError("Evidence binding differs from the source version")
    _check_document(record["raw_content"], binding)


def _unique_keys(items):
    values = dict(items)
    if len(values) != len(items):
        raise ValueError("Duplicate evidence document key")
    return values


def _reject_constant(_value):
    raise ValueError("Non-finite number in evidence document")


def _check_document(text, binding):
    try:
        document = json.loads(text, object_pairs_hook=_unique_keys, parse_constant=_reject_constant)
    except (TypeError, RecursionError) as error:
        raise ValueError("Malformed evidence document") from error
    if not isinstance(document, dict):
        raise ValueError("An evidence document must be an object")
    if document.get("revision") != asdict(binding.revision) or document.get("origin") != asdict(binding.origin):
        raise ValueError("Evidence bytes assert a different revision or origin")


def _canonical(binding, record):
    context = {key: record[key] for key in _BINDING_COORDINATES}
    return json.dumps(
        {"version": 1, "source": context, "evidence": asdict(binding)},
        ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    )


def _digest(text):
    return sha256(text.encode("utf-8")).hexdigest()


def encode_binding(binding, record, *, workspace_id):
    """Build immutable native properties after checking the owner context."""
    _validate(binding, record)
    if binding.workspace_id != workspace_id:
        raise ValueError("Evidence does not belong to this workspace")
    text = _canonical(binding, record)
    return {"workspace_id": workspace_id, "binding_json": text, "binding_sha256": _digest(text)}


def _decode(text):
    data = json.loads(text)["evidence"]
    revision = RevisionBinding(**data.pop("revision"))
    origin = EvidenceOrigin(**data.pop("origin"))
    return EvidenceBinding(**data, revision=revision, origin=origin)


def read_binding(record):
    """Validate persisted coordinates and their canonical hash."""
    text = record.get("binding_json")
    digest = record.get("binding_sha256")
    if text is None and digest is None:
        return None
    try:
        if not isinstance(text, str) or _digest(text) != digest:
            raise ValueError("Invalid binding digest")
        binding = _decode(text)
        _validate(binding, record)
        if binding.workspace_id != record.get("workspace_id") or _canonical(binding, record) != text:
            raise ValueError("Invalid binding context or serialization")
    except (AttributeError, KeyError, RecursionError, TypeError, ValueError) as error:
        raise CommandRejected("INTEGRITY_ERROR") from error
    return binding


def native_workspace(query, session_id):
    """Read the sole native owner on the existing transaction and connection."""
    rows = query("MATCH (s:ProofGateSession) RETURN s.id AS session_id, s.workspace_id AS workspace_id")
    if len(rows) != 1 or rows[0]["session_id"] != session_id:
        raise CommandRejected("INTEGRITY_ERROR")
    return rows[0]["workspace_id"]
