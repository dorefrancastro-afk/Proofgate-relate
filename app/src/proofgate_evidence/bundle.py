"""Build, authorize and deliver a fixed-format native evidence dossier privately."""

from dataclasses import dataclass
from datetime import datetime, timezone
from importlib.metadata import PackageNotFoundError, version
from io import BytesIO
import os
from pathlib import Path
from platform import python_version
from tempfile import TemporaryDirectory
from uuid import uuid4
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from proofgate.storage import RelateStore, WorkspaceMismatch
from proofgate_evaluation.model import EVALUATOR_VERSION

from .integrity import (
    DOCUMENTS, MANIFEST, SCHEMA, STORE, EvidenceError, V1DossierPins, create_manifest, export_identifier,
    identifier, open_bundle, output_path, publish_directory, read_manifest, sha256, write_json,
)

EXPORTER_VERSION = "1.0.0"
RELATE_VERSION = "1.2.0"
METADATA_KEYS = ("session_id", "decision_id", "effective_at", "knowledge_cutoff_sequence", "evaluator_version", "origin_mode")


@dataclass(frozen=True)
class ExportRecord:
    directory: Path
    export_id: str
    session_id: str
    decision_id: str
    manifest_sha256: str

    def public(self):
        return {"export_id": self.export_id, "session_id": self.session_id, "decision_id": self.decision_id,
                "status": "complete", "format": SCHEMA, "manifest_sha256": self.manifest_sha256}


def _record(path, bundle):
    manifest = bundle.manifest
    return ExportRecord(path, manifest["export_id"], manifest["session_id"], manifest["decision_id"],
                        sha256(bundle.manifest_bytes))


def require_versions(manifest):
    if manifest["software_versions"]["relate"] != RELATE_VERSION or version("relate-db") != RELATE_VERSION:
        raise EvidenceError("RELATE_VERSION_UNAVAILABLE")
    if manifest["evaluator_version"] != EVALUATOR_VERSION:
        raise EvidenceError("EVALUATOR_VERSION_UNAVAILABLE")


def verify_custodied_v1(directory: Path, pins: V1DossierPins) -> None:
    """Verify sealed bytes and the original version contract without opening Relate."""
    with open_bundle(directory, pins=pins) as bundle:
        manifest = bundle.manifest
        if manifest["software_versions"]["exporter"] != EXPORTER_VERSION:
            raise EvidenceError("EXPORTER_VERSION_UNAVAILABLE")
        try:
            require_versions(manifest)
        except PackageNotFoundError as error:
            raise EvidenceError("RELATE_VERSION_UNAVAILABLE") from error


def _check_export_binding(bundle, directory, session_id, workspace_id):
    with TemporaryDirectory(prefix=".proofgate-export-check-", dir=directory) as scratch:
        path = Path(scratch) / STORE
        path.write_bytes(bundle.read(STORE))
        try:
            with RelateStore._open(path, read_only=True) as connection:
                RelateStore.check_workspace(connection, session_id, workspace_id)
        except WorkspaceMismatch:
            raise EvidenceError("EXPORT_NOT_FOUND", 404) from None


def _snapshot_documents(staging, snapshot):
    from .historical import project

    with RelateStore._open(staging / STORE, read_only=True) as connection:
        RelateStore.check_workspace(connection, snapshot.session_id, snapshot.workspace_id)
        return project(connection, snapshot.session_id, snapshot.decision_id)


def _base_metadata(snapshot, export_id, historical):
    metadata = historical["metadata"]
    if metadata["session_id"] != snapshot.session_id or metadata["decision_id"] != snapshot.decision_id:
        raise EvidenceError("SNAPSHOT_CONTEXT_MISMATCH")
    return {
        **{key: metadata[key] for key in METADATA_KEYS},
        "workspace_id": snapshot.workspace_id,
        "limitations": metadata.get("limitations", []),
        "export_id": export_id,
        "export_cutoff_sequence": snapshot.export_cutoff_sequence,
        "exported_at_utc": datetime.now(timezone.utc).isoformat(),
        "maintenance": {"pause_ms": snapshot.pause_ms},
        "software_versions": {"python": python_version(), "relate": version("relate-db"),
                              "exporter": EXPORTER_VERSION},
    }


def _assemble(staging, snapshot, export_id):
    historical = _snapshot_documents(staging, snapshot)
    documents = historical["documents"]
    if set(documents) != set(DOCUMENTS):
        raise EvidenceError("INCOMPLETE_HISTORICAL_PROJECTION")
    for name, document in documents.items():
        write_json(staging / name, document)
    manifest = _base_metadata(snapshot, export_id, historical)
    require_versions(manifest)
    create_manifest(staging, manifest)


def _exact_record(bundle, record):
    return (bundle.manifest["export_id"] == record.export_id
            and sha256(bundle.manifest_bytes) == record.manifest_sha256)


def _zip_entry(archive, name, raw):
    info = ZipInfo(name)
    info.compress_type = ZIP_DEFLATED
    info.external_attr = 0o100600 << 16
    archive.writestr(info, raw)


def _role(alias):
    if alias not in {"reviewer", "operator"}:
        raise EvidenceError("UNAUTHORIZED", 403)


class ExportService:
    """API paths are server-generated; an offline file-owner CLI can name a separate output."""

    def __init__(self, data_dir):
        self.data_dir = Path(data_dir).absolute()
        self.root = self.data_dir / "exports"

    def _api_root(self):
        if self.root.is_symlink() or self.data_dir.resolve(strict=True) != self.data_dir:
            raise EvidenceError("INVALID_EXPORT_ROOT")
        self.root.mkdir(mode=0o700, exist_ok=True)
        info = self.root.stat(follow_symlinks=False)
        if not self.root.is_dir() or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise EvidenceError("INVALID_EXPORT_ROOT")
        return self.root

    def _destination(self, output, export_id):
        if output is None:
            return output_path(self._api_root() / export_id)
        return output_path(output, protected=(self.data_dir,))

    def create(self, owner, session_id, alias, scopes, decision_id, *, output=None):
        _role(alias)
        if not identifier(decision_id) or not export_identifier(session_id):
            raise EvidenceError("INVALID_EXPORT_IDENTITY")
        export_id = uuid4().hex
        final = self._destination(output, export_id)
        with TemporaryDirectory(prefix=".pg20-export-", dir=final.parent) as scratch:
            stage = Path(scratch)
            snapshot = owner.capture_snapshot(session_id, alias, scopes, decision_id, stage / STORE)
            _assemble(stage, snapshot, export_id)
            with open_bundle(stage) as validated:
                record = _record(final, validated)
            publish_directory(stage, final)
        return record

    def get(self, owner, session_id, alias, scopes, export_id):
        _role(alias)
        if not export_identifier(export_id) or not self.root.is_dir() or self.root.is_symlink():
            raise EvidenceError("EXPORT_NOT_FOUND", 404)
        directory = self.root / export_id
        try:
            manifest, manifest_hash = read_manifest(directory)
        except EvidenceError:
            raise EvidenceError("EXPORT_NOT_FOUND", 404) from None
        if (manifest["export_id"] != export_id or manifest["session_id"] != session_id
                or manifest.get("workspace_id") != owner.workspace_id):
            raise EvidenceError("EXPORT_NOT_FOUND", 404)
        with open_bundle(directory) as bundle:
            if sha256(bundle.manifest_bytes) != manifest_hash:
                raise EvidenceError("BUNDLE_HASH_MISMATCH")
            _check_export_binding(bundle, self.root, session_id, manifest["workspace_id"])
            authorization = owner.authorize_snapshot(session_id, alias, scopes, manifest["decision_id"])
            if manifest["workspace_id"] != authorization.workspace_id:
                raise EvidenceError("EXPORT_NOT_FOUND", 404)
            return _record(directory, bundle)

    def download(self, record):
        output = BytesIO()
        with open_bundle(record.directory) as bundle, ZipFile(output, "w") as archive:
            if not _exact_record(bundle, record):
                raise EvidenceError("BUNDLE_HASH_MISMATCH")
            _zip_entry(archive, MANIFEST, bundle.manifest_bytes)
            for name in (STORE, *DOCUMENTS):
                _zip_entry(archive, name, bundle.read(name))
        return output.getvalue()
