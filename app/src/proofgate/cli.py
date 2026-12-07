"""Command line entry point for local deterministic ProofGate replay."""
from argparse import ArgumentParser
from pathlib import Path
from tempfile import NamedTemporaryFile
import json
import os
import sys

from .replay import MODE, SCENARIOS, ScenarioReplay, new_report
from .replay_inspect import inspect_action
from .replay_oracle import ScenarioMismatch
from .replay_runtime import ReplayFailure, create_session, replay_directory
from .replay_seed import load_fixture


def _parser():
    parser = ArgumentParser(prog="proofgate", description="Taller Norte ficticio en Relate.")
    actions = parser.add_subparsers(dest="command", required=True)
    demo = actions.add_parser("demo", help="Ejecutar un escenario ficticio en una sesión nueva.")
    demo.add_argument("--scenario", choices=sorted(SCENARIOS), required=True)
    demo.add_argument("--mode", choices=(MODE,), required=True)
    inspect = actions.add_parser("inspect", help="Consultar una acción y su evidencia persistida.")
    inspect.add_argument("--action-id", required=True)
    inspect.add_argument("--session-id")
    reset = actions.add_parser("reset-scenario", help="Crear otra sesión y preservar las anteriores.")
    for operation in (demo, inspect, reset):
        operation.add_argument("--data-dir", type=Path, required=True)
    return parser


def _report_path(root, report):
    folder = root / "reports"
    if folder.is_symlink():
        raise ReplayFailure("INVALID_DATA_DIR", "La carpeta reports debe ser directa.")
    folder.mkdir(mode=0o700, exist_ok=True)
    return folder / f"{report['run_id']}.json"


def _write_report(path, report):
    with NamedTemporaryFile(dir=path.parent, mode="w", encoding="utf-8", delete=False) as stream:
        temporary = Path(stream.name)
        try:
            json.dump(report, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        except Exception:
            temporary.unlink(missing_ok=True)
            raise
    try:
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _failure(error):
    if isinstance(error, ScenarioMismatch):
        return {"code": "ORACLE_MISMATCH", "message": str(error), "phase": error.phase,
                "expected": error.expected, "observed": error.observed}
    code = getattr(error, "code", None)
    return {"code": code or "REPLAY_FAILED", "message": str(error)}


def _demo(root, args):
    bundle = load_fixture()
    prior, session = create_session(root)
    report = new_report(session, bundle, args.scenario, prior)
    path = _report_path(root, report)
    report["report_path"] = path.relative_to(root).as_posix()
    try:
        ScenarioReplay(root, bundle, report).run()
    except Exception as error:
        report.update(status="error", error=_failure(error))
    _write_report(path, report)
    return report


def _reset(root):
    prior, session = create_session(root)
    return {"status": "passed", "session_id": session.session_id, "previous_session_id": prior,
            "store_path": session.store_path.name, "durability": session.durability, "mode": None,
            "created_session": True, "process_id": os.getpid()}


def _dispatch(root, args):
    if args.command == "demo":
        return _demo(root, args)
    if args.command == "inspect":
        result = inspect_action(root, args.action_id, args.session_id)
        return {"status": "passed", "process_id": os.getpid(), **result}
    return _reset(root)


def _summary(report):
    if report["status"] == "error":
        return report["error"]["message"]
    if "scenario" in report:
        states = ", ".join(f"{order} {state}" for order, state in sorted(report["states"].items()))
        return f"Taller Norte (ficticio, replay) · {states} · recibos: {report['receipt_count']}"
    if "order_id" in report:
        return f"{report['order_id']} · {report['state']} · sesión {report['session_id']}"
    return f"Nueva sesión {report['session_id']}"


def main(argv=None):
    args = _parser().parse_args(argv)
    try:
        with replay_directory(args.data_dir, create=args.command != "inspect") as root:
            report = _dispatch(root, args)
    except Exception as error:
        report = {"status": "error", "error": _failure(error)}
    print(json.dumps(report, ensure_ascii=False, sort_keys=True))
    print(_summary(report), file=sys.stderr)
    return 0 if report["status"] == "passed" else 1
