"""Inspect the previously recorded neutral document fixture in a closed owner."""

from argparse import ArgumentParser
import json
import os
from pathlib import Path

from proofgate_evidence.integrity import _DIGEST, _directory, _read_leaf, decode_json, export_identifier, sha256

from .catalog import SessionCatalog
from .commands import CommandRejected
from .coordinator import SessionInfo
from .demo_v2 import _SCOPE, _canonical, prepare_document_scenario
from .demo_v2_view import _HISTORY_PHASES


def _matches_saved_decisions(saved, native):
    saved_bytes = _canonical(saved)
    if saved_bytes == _canonical(native):
        return True

    # Older reports pin the original VERIFY proof but predate its two
    # derived historical trace digests. Both must be available on readback.
    history = _HISTORY_PHASES[:-1]
    if not all("trace_proof_sha256" in native[phase] for phase in history):
        return False
    earlier_format = native | {
        phase: {key: value for key, value in native[phase].items() if key != "trace_proof_sha256"}
        for phase in history
    }
    return saved_bytes == _canonical(earlier_format)


def _inspect(args):
    if not export_identifier(args.run_id) or not all(
        _DIGEST.fullmatch(value) for value in (args.report_sha256, args.store_sha256)
    ):
        raise CommandRejected("PG16_INSPECT_PIN_INVALID")
    root = SessionCatalog(args.data_dir).root
    leaf = f"{args.run_id}.json"
    with _directory(root / "reports") as descriptor:
        raw = _read_leaf(descriptor, leaf)
    if sha256(raw) != args.report_sha256:
        raise CommandRejected("PG16_REPORT_DIGEST_MISMATCH")

    report = decode_json(raw)
    pack = prepare_document_scenario().pack
    expected = {
        "run_id": args.run_id, "report_path": f"reports/{leaf}",
        "mode": "replay", "scenario": "document-revision", "evidence_origin": "fictional_fixture",
        "scope_id": _SCOPE, "pack": pack.pack_id, "pack_digest": pack.digest,
        "adapter": "verification_only@1", "status": "BLOCKED", "eligible_stages": "COMPLETED",
        "effect_outcome": "UNKNOWN", "errors": [], "oracle_differences": [],
    }
    if (not isinstance(report, dict) or any(report.get(key) != value for key, value in expected.items())
            or type(report.get("pack_version")) is not int or report["pack_version"] != pack.version):
        raise CommandRejected("PG16_REPORT_CONTEXT_MISMATCH")

    session, workspace = report.get("session_id"), report.get("workspace_id")
    if not all(export_identifier(identity) for identity in (session, workspace)):
        raise CommandRejected("PG16_REPORT_CONTEXT_MISMATCH")
    store_name = f"{session}.rl"
    reopen = report.get("reopen")
    if (report.get("store_ref") != {"path": store_name, "durability": "full"}
            or "receipts" not in report or report["receipts"] is not None or not isinstance(reopen, dict)
            or (reopen.get("status"), reopen.get("workspace_id"), reopen.get("session_id"),
                reopen.get("store_sha256")) != ("READ_ONLY_REOPENED", workspace, session, args.store_sha256)):
        raise CommandRejected("PG16_REPORT_CONTEXT_MISMATCH")

    from .demo_v2_run import _disk_report, _reopen_verify_history

    bound = SessionInfo(session, root / store_name, "full", 0, workspace)
    display = args.view == "decision-center"
    observed = _reopen_verify_history(root, bound, report, show_binding=display,
                                      expected_store_sha256=args.store_sha256)
    reopened = report | {"reopen": observed}
    confirmed = _disk_report(reopened)["reopen"]["decisions"]
    if not _matches_saved_decisions(reopen.get("decisions"), confirmed):
        raise CommandRejected("PG16_REOPEN_DECISION_MISMATCH")
    if display:
        from .demo_v2_view import project_reopened_view

        return project_reopened_view(reopened)
    return observed | {"reader_process": "STANDALONE_CLI", "reader_pid": os.getpid(),
                       "report_sha256": args.report_sha256, "effect_outcome": "UNKNOWN"}


def main(argv=None, *, present=None):
    from relate import Error as RelateError

    parser = ArgumentParser(prog="proofgate inspect-document",
                            description="Cotejar el informe del fixture documental en Relate de solo lectura.")
    parser.add_argument("--data-dir", required=True, type=Path)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--report-sha256", required=True)
    parser.add_argument("--store-sha256", required=True)
    parser.add_argument("--view", choices=("report", "decision-center"), default="report")
    args = parser.parse_args(argv)
    try:
        report = _inspect(args)
    except (OSError, RelateError, RuntimeError, TypeError, ValueError, KeyError) as error:
        print(json.dumps({"status": "ERROR", "code": getattr(error, "code", "PG16_INSPECT_UNAVAILABLE")}))
        return 1
    if present is not None and args.view == "decision-center":
        present(report)
    else:
        print(json.dumps(report, ensure_ascii=False, sort_keys=True, allow_nan=False))
    return 0
