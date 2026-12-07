"""Operate the installed inspection profile and its local fictional catalog."""

from argparse import ArgumentParser
from contextlib import redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import re
import stat
from tempfile import TemporaryDirectory

from proofgate_evidence.integrity import (
    EvidenceError, _DIGEST, _directory, _read_leaf, decode_json, export_identifier, publish_directory, write_json,
)

from .commands import CommandRejected
from .workspace import canonical_root


_INSTALL_FIELDS = {"version", "commit", "tree", "lock_sha256"}
_FIXTURE_FIELDS = {"version", "data_dir", "run_id", "report_sha256", "store_sha256"}
_GIT = re.compile(r"[a-f0-9]{40}")
_INTEGRATION_BLOCKERS = {
    "impact": "PG35_C04_A1_ADMISSION_MISSING",
    "writer": "PG14_WRITER_NOT_REGISTERED",
    "rest": "REST_V2_PRODUCT_OPERATIONS_UNAVAILABLE",
}


def _reply(status, **fields):
    print(json.dumps({"status": status, **fields}, sort_keys=True))


def _private_directory(path):
    with _directory(path) as descriptor:
        info = os.fstat(descriptor)
        if info.st_uid != os.geteuid() or info.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise EvidenceError("A1_PRIVATE_DIRECTORY_REQUIRED")


def _record(parent, leaf, fields):
    with _directory(parent) as directory:
        body = decode_json(_read_leaf(directory, leaf, max_bytes=8192))
    if type(body) is not dict or set(body) != fields or type(body["version"]) is not int or body["version"] != 1:
        raise EvidenceError("A1_LOCAL_RECORD_INVALID")
    return body


def _identity(root):
    _private_directory(root)
    body = _record(root, "installation.json", _INSTALL_FIELDS)
    if not all(type(body[key]) is str and _GIT.fullmatch(body[key]) for key in ("commit", "tree")) or not (
        type(body["lock_sha256"]) is str and _DIGEST.fullmatch(body["lock_sha256"])
    ):
        raise EvidenceError("A1_INSTALLATION_INVALID")
    return body


def _binding(config, root):
    _private_directory(config)
    return _fixture(_record(config, "binding.json", _FIXTURE_FIELDS), root)


def _save_binding(config, fixture):
    with TemporaryDirectory(prefix=".fixture-", dir=config.parent) as name:
        staging = Path(name)
        write_json(staging / "binding.json", fixture)
        try:
            publish_directory(staging, config)
        except (CommandRejected, EvidenceError) as error:
            if error.code == "OUTPUT_EXISTS":
                raise EvidenceError("A1_FIXTURE_ALREADY_CONFIGURED") from error
            raise


def _fixture(body, root):
    if not export_identifier(body["run_id"]) or not all(
        type(body[key]) is str and _DIGEST.fullmatch(body[key]) for key in ("report_sha256", "store_sha256")
    ):
        raise EvidenceError("A1_FIXTURE_BINDING_INVALID")
    if type(body["data_dir"]) is not str or not body["data_dir"] or len(body["data_dir"]) > 4096:
        raise EvidenceError("A1_FIXTURE_LOCATION_INVALID")
    path = Path(body["data_dir"])
    if not path.is_absolute() or path.resolve(strict=True) != path or path.is_relative_to(root):
        raise EvidenceError("A1_FIXTURE_LOCATION_INVALID")
    _private_directory(path)
    return body


def _inspect(launch, lock, fixture, *, board):
    options = ["--lock-sha256", lock, "--mode", "inspect"]
    for key in ("data_dir", "run_id", "report_sha256", "store_sha256"):
        options.extend(("--" + key.replace("_", "-"), fixture[key]))
    if board:
        options.extend(("--view", "decision-center", "--local-board"))
    return launch(options)


def _arguments(argv):
    parser = ArgumentParser(prog="proofgate-a1", description="Inspeccionar un fixture documental cerrado en primer plano.")
    commands = parser.add_subparsers(dest="command", required=True)
    configure = commands.add_parser("configure", help="Vincular un fixture existente al perfil privado.")
    configure.add_argument("--data-dir", required=True, type=Path)
    for key in ("run-id", "report-sha256", "store-sha256"):
        configure.add_argument("--" + key, required=True)
    start = commands.add_parser("start", help="Reabrir el fixture y emitir el tablero HTML.")
    start.add_argument("--runtime", choices=("inspection", "integrated"), default="inspection")
    catalog = commands.add_parser("catalog", help="Servir el catálogo ficticio v3 en 127.0.0.1.")
    catalog.add_argument("--data-dir", required=True, type=Path, help="Directorio privado nuevo para el catálogo.")
    catalog.add_argument("--port", required=True, type=int)
    inspection = commands.add_parser("inspection", help="Servir el Decision Center con un fixture Relate privado.")
    inspection.add_argument("--data-dir", required=True, type=Path)
    inspection.add_argument("--port", required=True, type=int)
    inspection.add_argument("--reopen", action="store_true", help="Reabrir el mismo fixture sin volver a sembrarlo.")
    demo = commands.add_parser("demo-only", help="Ejecutar Compras ficticias dentro de un namespace aislado.")
    demo.add_argument("--data-dir", type=Path, required=True, help="Ruta privada nueva y desechable.")
    commands.add_parser("reopen", help="Reabrir el mismo fixture y emitir su resultado JSON.")
    commands.add_parser("check", help="Validar runtime, ambos borradores y el fixture si está vinculado.")
    commands.add_parser("status", help="Mostrar el alcance y la identidad de la instalación.")
    return parser.parse_args(argv)


def main(root, launch, argv):
    args = _arguments(argv)
    if args.command == "start" and args.runtime == "integrated":
        _reply("A1_INTEGRATED_RUNTIME_UNAVAILABLE", blockers=_INTEGRATION_BLOCKERS)
        return 2

    try:
        identity = _identity(root)
        lock, state = identity["lock_sha256"], root / "state"
        _private_directory(state)
        config = state / "fixture"
        configured = config.exists() or config.is_symlink()
        if args.command == "status":
            if configured:
                _binding(config, root)
            _reply("A1_LOCAL_INSPECTION", installation=identity, fixture_configured=configured,
                   lifecycle="FOREGROUND", integrated="UNAVAILABLE")
            return 0
        if args.command in ("catalog", "inspection", "demo-only"):
            data_dir = args.data_dir.absolute() if args.command == "demo-only" else canonical_root(args.data_dir)
            if data_dir.is_relative_to(root) or (
                configured and data_dir.is_relative_to(Path(_binding(config, root)["data_dir"]))
            ):
                raise EvidenceError("A1_CATALOG_LOCATION_INVALID")
            with redirect_stdout(StringIO()) as detail:
                status = launch(["--lock-sha256", lock, "--mode", "preflight"])
            if status:
                print(detail.getvalue(), end="")
                return status
            if args.command == "demo-only":
                from .a1_demo_release import run_demo

                _reply(**run_demo(data_dir, identity))
                return 0
            if args.command == "inspection":
                from .a1_inspection import serve_inspection

                serve_inspection(data_dir, args.port, reopen=args.reopen)
                return 0

            from .catalog_cli import main as serve_catalog

            return serve_catalog(["--data-dir", str(data_dir), "--fixture-version", "3",
                                  "--serve-port", str(args.port)])
        if args.command == "configure":
            fixture = _fixture({
                "version": 1, "data_dir": str(args.data_dir.absolute()), "run_id": args.run_id,
                "report_sha256": args.report_sha256, "store_sha256": args.store_sha256,
            }, root)
            if configured:
                raise EvidenceError("A1_FIXTURE_ALREADY_CONFIGURED")
            detail = StringIO()
            with redirect_stdout(detail):
                result = _inspect(launch, lock, fixture, board=False)
            if result:
                print(detail.getvalue(), end="")
                return result
            _save_binding(config, fixture)
            _reply("A1_FIXTURE_CONFIGURED")
            return 0
        if args.command == "check":
            for options in (["--mode", "preflight"], *(
                ["--mode", "validate-pack", "--draft-pack", pack] for pack in ("compras", "devops")
            )):
                status = launch(["--lock-sha256", lock, *options])
                if status:
                    return status
            if not configured:
                _reply("A1_FIXTURE_NOT_CONFIGURED")
                return 0

        if not configured:
            raise EvidenceError("A1_FIXTURE_NOT_CONFIGURED")
        fixture = _binding(config, root)
        return _inspect(launch, lock, fixture, board=args.command == "start")
    except (CommandRejected, EvidenceError) as error:
        _reply("ERROR", code=error.code)
        return 2
    except (OSError, RuntimeError, ValueError):
        _reply("ERROR", code="A1_LOCAL_INPUT_UNAVAILABLE")
        return 2
    except KeyboardInterrupt:
        _reply("A1_INSPECTION_INTERRUPTED")
        return 130
