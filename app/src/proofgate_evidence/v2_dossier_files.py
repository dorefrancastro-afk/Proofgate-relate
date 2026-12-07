"""Keep the documented historical VERIFY leaves in a private local directory."""

import os
from pathlib import Path
from tempfile import TemporaryDirectory

from .integrity import EvidenceError, _directory, _read_leaf, _validate_files, output_path, publish_directory
from .v2_dossier import (
    HistoricalCheckInventoryComparison, HistoricalDossierPins, HistoricalRoutesComparison,
    HistoricalVerifyDossier, HistoricalVerifyProjection, _DOCUMENTS, _MANIFEST, _compare_custodied_check_inventory,
    _compare_custodied_routes, prepare_historical_dossier, verify_historical_dossier,
)
from .v2_manifest import _digest


_LEAVES = {_MANIFEST, *_DOCUMENTS}


def _private_directory(descriptor):
    info = os.fstat(descriptor)
    if info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise EvidenceError("V2_DOSSIER_PRIVATE_DIRECTORY_REQUIRED")


def _load(descriptor, *, manifest_sha256, pins):
    _private_directory(descriptor)
    _validate_files(descriptor, _LEAVES)
    files = {name: _read_leaf(descriptor, name) for name in sorted(_LEAVES)}
    return verify_historical_dossier(files, manifest_sha256=manifest_sha256, pins=pins)


def _dossier_at_root(descriptor, manifest_sha256, pins):
    if not _digest(manifest_sha256):
        raise EvidenceError("V2_DOSSIER_MANIFEST_DIGEST_INVALID")
    _private_directory(descriptor)
    try:
        child = os.open(manifest_sha256, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
    except FileNotFoundError as error:
        raise EvidenceError("BUNDLE_NOT_FOUND", 404) from error
    except OSError as error:
        raise EvidenceError("INVALID_BUNDLE_PATH") from error
    try:
        return _load(child, manifest_sha256=manifest_sha256, pins=pins)
    finally:
        os.close(child)


def read_private_historical_dossier(
    root: Path, *, manifest_sha256: str, pins: HistoricalDossierPins,
) -> HistoricalVerifyDossier:
    """Read only the fixed child named by the caller's independently retained digest."""
    if not _digest(manifest_sha256):
        raise EvidenceError("V2_DOSSIER_MANIFEST_DIGEST_INVALID")
    with _directory(root) as descriptor:
        return _dossier_at_root(descriptor, manifest_sha256, pins)


def read_custodied_historical_routes(
    root: Path, *, manifest_sha256: str, pins: HistoricalDossierPins, routes_sha256: str,
) -> HistoricalRoutesComparison:
    """Check the fixed supplement sibling under the same private custody root."""
    if not routes_sha256:
        return HistoricalRoutesComparison("INCOMPLETE", "ROUTE_SUPPLEMENT_PIN_MISSING")
    if not _digest(routes_sha256):
        return HistoricalRoutesComparison("INCOMPLETE", "ROUTE_SUPPLEMENT_PIN_INVALID")
    with _directory(root) as descriptor:
        dossier = _dossier_at_root(descriptor, manifest_sha256, pins)
        try:
            raw = _read_leaf(descriptor, f"{dossier.manifest_sha256}.routes.json", allow_empty=True)
        except EvidenceError as error:
            reason = "ROUTE_MATERIAL_MISSING" if error.code == "BUNDLE_ENTRY_MISSING" else error.code
            return HistoricalRoutesComparison("INCOMPLETE", reason)
        return _compare_custodied_routes(dossier, raw, routes_sha256=routes_sha256,
                                         header_sha256=pins.header_sha256)


def read_custodied_check_inventory(
    root: Path, *, manifest_sha256: str, pins: HistoricalDossierPins, verify_paths: bool = False,
) -> HistoricalCheckInventoryComparison:
    """Read the fixed contract sibling under the verified private custody descriptor."""
    with _directory(root) as descriptor:
        dossier = _dossier_at_root(descriptor, manifest_sha256, pins)
        try:
            raw = _read_leaf(descriptor, f"{dossier.manifest_sha256}.verify-contract.json", allow_empty=True)
        except EvidenceError as error:
            reason = "VERIFY_CONTRACT_MISSING" if error.code == "BUNDLE_ENTRY_MISSING" else error.code
            return HistoricalCheckInventoryComparison("INCOMPLETE", reason)
        return _compare_custodied_check_inventory(dossier, raw, verify_paths=verify_paths)


def write_private_historical_dossier(
    root: Path, projection: HistoricalVerifyProjection, *, pins: HistoricalDossierPins,
) -> HistoricalVerifyDossier:
    """Persist only projected documents under an existing owner-only output root.

    The caller supplies a stable, dedicated dossier root and the result of an
    authorized read. This function cannot grant access or copy a native store.
    """
    root = Path(root).absolute()
    dossier = prepare_historical_dossier(projection, pins=pins)
    with _directory(root) as descriptor:
        _private_directory(descriptor)
    final = output_path(root / dossier.manifest_sha256)
    try:
        with TemporaryDirectory(prefix=".verify-documents-", dir=root) as scratch:
            staging = Path(scratch)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            for name, raw in dossier.files:
                with os.fdopen(os.open(staging / name, flags, 0o600), "wb") as stream:
                    stream.write(raw)
                    stream.flush()
                    os.fsync(stream.fileno())
            with _directory(staging) as descriptor:
                _load(descriptor, manifest_sha256=dossier.manifest_sha256, pins=pins)
            publish_directory(staging, final)
    except OSError as error:
        raise EvidenceError("V2_DOSSIER_WRITE_FAILED", 503) from error
    return dossier
