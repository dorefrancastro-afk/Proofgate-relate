"""Build or verify a detached ActionRevision preview of a sealed dossier."""

from hashlib import file_digest
import json
import os
from pathlib import Path
import re
import stat
from tempfile import TemporaryDirectory
from uuid import uuid4

import relate

from proofgate.snapshot import snapshot_fingerprint
from proofgate.storage import CommitOutcomeUnknown, RelateStore, StoreUnavailable, WorkspaceMismatch
from proofgate_evidence.bundle import METADATA_KEYS, require_versions
from proofgate_evidence.historical import project
from proofgate_evidence.integrity import (
    DOCUMENTS, MANIFEST, STORE, EvidenceError, ValidatedBundle, _directory, _read_leaf, _validate_files,
    decode_json, export_identifier, open_bundle, output_path, publish_directory, reject_sensitive, sha256, write_json,
)
from proofgate_execution.ledger import _inspect_layout

from .migration_ledger import verify_migration_ledger
from .schema import SCHEMA_VERSION, GraphSchemaMismatch
from .schema_v2 import SCHEMA_VERSION_V2, check_v2_layout, plan_revisions, read_graph, write_preview


REPORT = "migration-report.json"
ID_MAP = "id-map.json"
_OUTPUT_MARKERS = (".proofgate.lock", ".proofgate-workspace.json", ".proofgate-replay.lock")


def _manifest(bundle, expected):
    if sha256(bundle.manifest_bytes) != expected:
        raise EvidenceError("SOURCE_MANIFEST_MISMATCH")
    require_versions(bundle.manifest)
    return bundle.manifest


def _destination(source, destination):
    final = output_path(destination, protected=(source,))
    info = final.parent.stat()
    if info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise EvidenceError("INVALID_OUTPUT_PATH")
    if any(os.path.lexists(parent / marker) for parent in final.parents for marker in _OUTPUT_MARKERS):
        raise EvidenceError("MIGRATION_DESTINATION_WORKSPACE", 409)
    return final


def _write_store(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def _verify_context(connection, session_id, workspace_id):
    try:
        RelateStore.check_workspace(connection, session_id, workspace_id)
    except WorkspaceMismatch as error:
        raise EvidenceError("MIGRATION_CONTEXT_MISMATCH") from error


def _verify_documents(connection, bundle):
    manifest = bundle.manifest
    projected = project(connection, manifest["session_id"], manifest["decision_id"])
    if any(projected["metadata"][key] != manifest.get(key) for key in METADATA_KEYS):
        raise EvidenceError("MIGRATION_SOURCE_PROJECTION_MISMATCH")
    if any(projected["documents"][name] != bundle.document(name) for name in DOCUMENTS):
        raise EvidenceError("MIGRATION_SOURCE_PROJECTION_MISMATCH")


def _read_original(path, bundle):
    manifest = bundle.manifest
    session = manifest["session_id"]
    source_workspace = manifest.get("workspace_id")
    with RelateStore._open(path, read_only=True) as connection:
        if _inspect_layout(connection.execute) is not None:
            raise EvidenceError("INCOMPATIBLE_MIGRATION_SOURCE")
        _verify_context(connection, session, source_workspace)
        graph = read_graph(connection.execute, session, source_workspace)
        _verify_documents(connection, bundle)
        verify_migration_ledger(connection, graph, session)
    return graph


def _build_preview(path, plan, session, workspace_id):
    store = RelateStore(path, session)
    try:
        with store._transaction():
            write_preview(store._execute, plan, session, workspace_id)
    finally:
        store.close()


def _verify_preview(path, plan, session, workspace_id):
    with RelateStore._open(path, read_only=True) as connection:
        _verify_context(connection, session, workspace_id)
        check_v2_layout(connection.execute)
        graph = read_graph(connection.execute, session, workspace_id, preview=True)
    if graph.signature() != plan.target.signature():
        raise EvidenceError("MIGRATION_PREVIEW_INTEGRITY")
    return graph


def _report(manifest, expected, source_store, output_store, workspace, plan, graph):
    return {
        "status": "validated_preview",
        "source_schema": SCHEMA_VERSION,
        "target_schema": SCHEMA_VERSION_V2,
        "session_id": manifest["session_id"],
        "source_workspace_id": manifest.get("workspace_id"),
        "workspace_id": workspace,
        "source_manifest_sha256": expected,
        "source_store_sha256": source_store,
        "target_store_sha256": output_store,
        "graph_before": plan.source.summary(),
        "graph_after": graph.summary(),
        "ledger_before": plan.source.ledger(),
        "ledger_after": graph.ledger(),
        "id_map": plan.id_map(),
        "rollback_ref": {"manifest_sha256": expected, "store_sha256": source_store},
        "activation": "none",
    }


def _write_stage(stage, bundle, manifest, expected):
    store = stage / STORE
    contents = bundle.read(STORE)
    _write_store(store, contents)
    before = _read_original(store, bundle)
    session = manifest["session_id"]
    workspace = manifest.get("workspace_id") or uuid4().hex
    plan = plan_revisions(before, workspace)
    _build_preview(store, plan, session, workspace)
    after = _verify_preview(store, plan, session, workspace)
    output_store, _ = snapshot_fingerprint(store)
    report = _report(manifest, expected, sha256(contents), output_store, workspace, plan, after)
    write_json(stage / ID_MAP, report["id_map"])
    write_json(stage / REPORT, report)
    return report


def _publish(stage, final):
    try:
        publish_directory(stage, final)
    except OSError as error:
        raise EvidenceError("MIGRATION_PUBLICATION_UNCERTAIN", 503) from error


def _migrate_stage(source, final, expected):
    with open_bundle(source) as bundle:
        manifest = _manifest(bundle, expected)
        with TemporaryDirectory(prefix=".pg06-migration-", dir=final.parent) as directory:
            stage = Path(directory)
            report = _write_stage(stage, bundle, manifest, expected)
            with open_bundle(source) as retained:
                _manifest(retained, expected)
            _publish(stage, final)
            return report


def _require_digest(value, error):
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise EvidenceError(error)


def _private_input(path, directory):
    info = os.fstat(directory)
    if (info.st_uid != os.geteuid() or info.st_mode & 0o077
            or not os.path.samestat(path.lstat(), info)):
        raise EvidenceError("INVALID_MIGRATION_INPUT")


def _store_seal(directory):
    descriptor = os.open(STORE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size < 1:
            raise EvidenceError("INVALID_MIGRATION_INPUT")
        digest = file_digest(stream, "sha256").hexdigest()
    return digest, info.st_dev, info.st_ino, info.st_size


def _sealed_preview_documents(directory, expected_report_sha256):
    _validate_files(directory, {STORE, REPORT, ID_MAP})
    report, id_map = (_read_leaf(directory, name) for name in (REPORT, ID_MAP))
    if sha256(report) != expected_report_sha256:
        raise EvidenceError("MIGRATION_REPORT_MISMATCH")
    for item in (report, id_map):
        reject_sensitive(item)
    return report, id_map


def _recheck_original_documents(directory, bundle):
    try:
        _validate_files(directory, {STORE, MANIFEST, *DOCUMENTS})
        if _read_leaf(directory, MANIFEST) != bundle.manifest_bytes:
            raise EvidenceError("SOURCE_MANIFEST_MISMATCH")
        for name in DOCUMENTS:
            bundle.read(name)
    except EvidenceError as error:
        raise EvidenceError("MIGRATION_INPUT_CHANGED") from error


def _verify_delivered(source, preview, manifest_pin, report_pin):
    with _directory(source) as original, _directory(preview) as delivered:
        _private_input(source, original)
        _private_input(preview, delivered)
        if any(os.path.lexists(parent / marker) for parent in preview.parents for marker in _OUTPUT_MARKERS):
            raise EvidenceError("MIGRATION_DESTINATION_WORKSPACE", 409)
        bundle = ValidatedBundle(original)
        manifest = _manifest(bundle, manifest_pin)
        docs = _sealed_preview_documents(delivered, report_pin)
        report, id_map = map(decode_json, docs)
        if type(report) is not dict or report.get("status") != "validated_preview" or report.get("activation") != "none":
            raise EvidenceError("MIGRATION_REPORT_MISMATCH")
        workspace = report.get("workspace_id")
        if not export_identifier(workspace) or manifest.get("workspace_id", workspace) != workspace:
            raise EvidenceError("MIGRATION_CONTEXT_MISMATCH")
        source_seal, preview_seal = _store_seal(original), _store_seal(delivered)
        if source_seal[0] != sha256(bundle.read(STORE)):
            raise EvidenceError("MIGRATION_SOURCE_STORE_MISMATCH")
        if preview_seal[0] != report.get("target_store_sha256"):
            raise EvidenceError("MIGRATION_PREVIEW_STORE_MISMATCH")

        # Use the live directory handles for the same fixed leaf that was
        # hashed. Both stores are closed dossiers outside runtime workspaces.
        before = _read_original(Path(f"/proc/self/fd/{original}") / STORE, bundle)
        plan = plan_revisions(before, workspace)
        after = _verify_preview(Path(f"/proc/self/fd/{delivered}") / STORE, plan, manifest["session_id"], workspace)
        recomputed = _report(manifest, manifest_pin, source_seal[0], preview_seal[0], workspace, plan, after)
        if json.dumps(report, sort_keys=True) != json.dumps(recomputed, sort_keys=True):
            raise EvidenceError("MIGRATION_REPORT_MISMATCH")
        if id_map != recomputed["id_map"]:
            raise EvidenceError("MIGRATION_ID_MAP_MISMATCH")
        if recomputed["ledger_before"] != recomputed["ledger_after"]:
            raise EvidenceError("MIGRATION_PREVIEW_LEDGER_MISMATCH")

        _private_input(source, original)
        _private_input(preview, delivered)
        if (_sealed_preview_documents(delivered, report_pin) != docs
                or (_store_seal(original), _store_seal(delivered)) != (source_seal, preview_seal)):
            raise EvidenceError("MIGRATION_INPUT_CHANGED")
        _recheck_original_documents(original, bundle)
    return recomputed | {
        "status": "verified_preview",
        "original_recheck": {"status": "MATCHED", "files": sorted({STORE, MANIFEST, *DOCUMENTS})},
    }


def verify_closed_preview(source_bundle: Path, preview: Path, *, expected_manifest_sha256: str,
                          expected_report_sha256: str) -> dict:
    """Verify a delivered preview using independently retained manifest and report pins."""
    _require_digest(expected_manifest_sha256, "INVALID_SOURCE_MANIFEST_SHA256")
    _require_digest(expected_report_sha256, "INVALID_MIGRATION_REPORT_SHA256")
    source, target = Path(source_bundle).absolute(), Path(preview).absolute()
    if source.is_relative_to(target) or target.is_relative_to(source):
        raise EvidenceError("INVALID_MIGRATION_INPUT")
    try:
        return _verify_delivered(source, target, expected_manifest_sha256, expected_report_sha256)
    except GraphSchemaMismatch as error:
        raise EvidenceError("INCOMPATIBLE_MIGRATION_SCHEMA") from error
    except (StoreUnavailable, relate.Error) as error:
        raise EvidenceError("MIGRATION_STORAGE_FAILED", 503) from error
    except OSError as error:
        raise EvidenceError("MIGRATION_IO_FAILED", 503) from error
    except (KeyError, TypeError, ValueError) as error:
        raise EvidenceError("MIGRATION_GRAPH_INTEGRITY") from error


def migrate_closed_copy(source_bundle: Path, destination: Path, *, expected_manifest_sha256: str) -> dict:
    """Verify v1 evidence, migrate a private copy and publish a non-operational preview."""
    _require_digest(expected_manifest_sha256, "INVALID_SOURCE_MANIFEST_SHA256")
    source = Path(source_bundle).absolute()
    try:
        final = _destination(source, destination)
        return _migrate_stage(source, final, expected_manifest_sha256)
    except GraphSchemaMismatch as error:
        raise EvidenceError("INCOMPATIBLE_MIGRATION_SCHEMA") from error
    except (CommitOutcomeUnknown, StoreUnavailable, relate.Error) as error:
        raise EvidenceError("MIGRATION_STORAGE_FAILED", 503) from error
    except OSError as error:
        raise EvidenceError("MIGRATION_IO_FAILED", 503) from error
    except (KeyError, TypeError, ValueError) as error:
        raise EvidenceError("MIGRATION_GRAPH_INTEGRITY") from error
