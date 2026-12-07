"""Private terminal entry points for the PG20 evidence workflows."""

from argparse import ArgumentParser
import json
import os
from pathlib import Path
from subprocess import TimeoutExpired

from proofgate.api_protocol import ApiError, ApiSettings
from proofgate.catalog import SessionCatalog
from proofgate.commands import CommandRejected, utc_now
from proofgate.replay_runtime import ReplayFailure, replay_directory
from proofgate.replay_seed import load_fixture
from proofgate_evidence.bundle import ExportService, verify_custodied_v1
from proofgate_evidence.integrity import SCHEMA, EvidenceError, V1DossierPins
from proofgate_evidence.replay import replay_bundle


_DOCUMENT_INTEGRITY_VERIFIED = "DOCUMENT_INTEGRITY_VERIFIED"
_ROUTE_DOCUMENT_INTEGRITY_VERIFIED = "ROUTE_DOCUMENT_INTEGRITY_VERIFIED"
_CHECK_INVENTORY_VERIFIED = "CHECK_INVENTORY_VERIFIED"
_LEGACY_V1_INTEGRITY_VERIFIED = "LEGACY_V1_INTEGRITY_VERIFIED"


def _parse_v1_dossier(argv):
    parser = ArgumentParser(
        prog="proofgate verify-dossier v1", allow_abbrev=False,
        description="Comprobar los bytes y las versiones de un expediente v1 sellado, sin replay.",
        epilog="Usar el SHA-256 y la identidad de custodia conservados por separado.",
    )
    parser.set_defaults(legacy_v1=True)
    parser.add_argument("--root", required=True, type=Path, help="Directorio privado del expediente v1 existente.")
    for name in ("manifest-sha256", "workspace-id", "session-id"):
        parser.add_argument(f"--{name}", required=True)
    return parser.parse_args(argv)


def _parse_verify_dossier(argv):
    if argv[:1] == ["v1"]:
        return _parse_v1_dossier(argv[1:])
    parser = ArgumentParser(
        prog="proofgate verify-dossier", allow_abbrev=False,
        description="Verificar un expediente VERIFY ya custodiado por el dueño local.",
        epilog="Usar referencias custodiadas por separado. Para expedientes v1: verify-dossier v1 --help.",
    )
    parser.set_defaults(legacy_v1=False)
    parser.add_argument("--root", required=True, type=Path, help="Raíz privada de custodia existente.")
    for name in ("manifest-sha256", "header-sha256", "workspace-id", "session-id", "scope-id",
                 "evaluator-version", "python-version", "relate-version", "software-lock-sha256"):
        parser.add_argument(f"--{name}", required=True)
    for name in ("core-contract-version", "operator-registry-version"):
        parser.add_argument(f"--{name}", required=True, type=int)
    parser.add_argument("--routes-sha256", nargs="?", const="",
                        help="Cotejar el suplemento hermano con el SHA-256 retenido por separado.")
    parser.add_argument("--check-inventory", action="store_true",
                        help="Cotejar los checks con el contrato custodiado <manifest-sha256>.verify-contract.json. "
                             "Con --routes-sha256, cotejar también las rutas con ese VERIFY.")
    return parser.parse_args(argv)


def _parse(command, argv):
    if command == "verify-dossier":
        return _parse_verify_dossier(argv)
    parser = ArgumentParser(prog=f"proofgate {command}")
    required = ("--data-dir", "--decision-id") if command == "export" else ("--bundle",)
    for option in required:
        parser.add_argument(option, required=True, type=str if option == "--decision-id" else Path)
    parser.add_argument("--output", type=Path, required=True)
    return parser.parse_args(argv)


def _cli_settings():
    fixture = load_fixture()
    scopes = frozenset(row["scope_id"] for row in fixture.base["scope_registries"])
    return ApiSettings(fixture, fixture.anchors, dict(fixture.authority_sources), utc_now,
                       {"max_nodes": 2000, "max_edges": 6000}, scopes)


def _export(args):
    from proofgate_evidence.maintenance import MaintenanceOwner

    if args.data_dir.absolute().resolve(strict=True) != args.data_dir.absolute():
        raise EvidenceError("INVALID_DATA_DIR")
    with replay_directory(args.data_dir, create=False) as root:
        if root.stat().st_uid != os.geteuid():
            raise EvidenceError("DATA_DIR_OWNER_REQUIRED", 403)
        catalog = SessionCatalog(root)
        session_id = catalog.active_id()
        if session_id is None:
            raise EvidenceError("SESSION_NOT_FOUND", 404)
        catalog.store_path(session_id, existing=True)
        settings = _cli_settings()
        owner = MaintenanceOwner(root, settings, None, 30, initialize=False)
        try:
            owner.open()
            record = ExportService(root).create(owner, session_id, "reviewer", settings.scope_universe,
                                                args.decision_id, output=args.output)
        finally:
            owner.close()
    return {**record.public(), "status": "passed", "process_id": os.getpid()}


def _result(command, args):
    if command == "export":
        return _export(args)
    if command == "verify-dossier":
        return _verify_dossier(args)
    return replay_bundle(args.bundle, args.output)


def _verify_dossier(args):
    if args.legacy_v1:
        pins = V1DossierPins(args.manifest_sha256, args.workspace_id, args.session_id)
        verify_custodied_v1(args.root, pins)
        return {"status": _LEGACY_V1_INTEGRITY_VERIFIED, "format": SCHEMA}

    from proofgate_evidence.v2_dossier import HistoricalDossierPins
    from proofgate_evidence.v2_dossier_files import (
        read_custodied_check_inventory, read_custodied_historical_routes, read_private_historical_dossier,
    )
    from proofgate_evidence.v2_manifest import HistoricalRuntimePins

    runtime = HistoricalRuntimePins(
        evaluator_version=args.evaluator_version, core_contract_version=args.core_contract_version,
        operator_registry_version=args.operator_registry_version, python_version=args.python_version,
        relate_version=args.relate_version, software_lock_sha256=args.software_lock_sha256,
    )
    pins = HistoricalDossierPins(
        workspace_id=args.workspace_id, session_id=args.session_id, scope_id=args.scope_id,
        header_sha256=args.header_sha256, runtime=runtime,
    )
    if not args.check_inventory and args.routes_sha256 is None:
        read_private_historical_dossier(args.root, manifest_sha256=args.manifest_sha256, pins=pins)
        return {"status": _DOCUMENT_INTEGRITY_VERIFIED}

    report = {}
    try:
        if args.routes_sha256 is not None:
            routes = read_custodied_historical_routes(
                args.root, manifest_sha256=args.manifest_sha256, pins=pins, routes_sha256=args.routes_sha256,
            )
            if routes.status != "MATCHED":
                return {"status": routes.status, "error": {"code": routes.reason}}
            report.update(status=_ROUTE_DOCUMENT_INTEGRITY_VERIFIED, path_count=routes.path_count)
        if args.check_inventory:
            inventory = read_custodied_check_inventory(
                args.root, manifest_sha256=args.manifest_sha256, pins=pins,
                verify_paths=args.routes_sha256 is not None,
            )
            if inventory.status != "MATCHED":
                return {"status": inventory.status, "error": {"code": inventory.reason}}
            report.update(status=_CHECK_INVENTORY_VERIFIED, check_count=inventory.check_count)
    except EvidenceError as error:
        return {"status": "INCOMPLETE", "error": {"code": error.code}}
    return report


_DOMAIN_ERRORS = (EvidenceError, ApiError, ReplayFailure, CommandRejected)
_LOCAL_ERRORS = (TimeoutExpired, FileNotFoundError, OSError, RuntimeError, ValueError)
_LOCAL_CODES = {
    TimeoutExpired: "HISTORICAL_WORKER_TIMEOUT",
    FileNotFoundError: "REQUIRED_LOCAL_PATH_MISSING",
}


def _failure(error):
    code = error.code if isinstance(error, _DOMAIN_ERRORS) else _LOCAL_CODES.get(type(error), "LOCAL_EVIDENCE_FAILED")
    return {"status": "error", "error": {"code": code}}


def dispatch(command, argv):
    args = _parse(command, argv)
    try:
        report = _result(command, args)
    except (*_DOMAIN_ERRORS, *_LOCAL_ERRORS) as error:
        report = _failure(error)
    print(json.dumps(report, ensure_ascii=False, sort_keys=True, allow_nan=False))
    verified = {"passed", _DOCUMENT_INTEGRITY_VERIFIED, _ROUTE_DOCUMENT_INTEGRITY_VERIFIED,
                _LEGACY_V1_INTEGRITY_VERIFIED, _CHECK_INVENTORY_VERIFIED}
    return 0 if report["status"] in verified else 1
