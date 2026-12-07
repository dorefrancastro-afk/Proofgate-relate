"""Verify an archive, then replay in a fresh process over a disposable store copy."""

from contextlib import contextmanager
import json
import os
import re
from pathlib import Path
from subprocess import run
import sys
from tempfile import TemporaryDirectory

from .bundle import METADATA_KEYS, require_versions
from .integrity import (
    DOCUMENTS, STORE, EvidenceError, open_bundle, output_path, publish_directory, sha256, write_json,
)


@contextmanager
def _workspace(parent):
    with TemporaryDirectory(prefix=".pg20-replay-work-", dir=parent) as directory:
        yield Path(directory)


def _child_env(work):
    env = {key: os.environ[key] for key in ("PYTHONPATH", "LANG", "LC_ALL", "TZ") if key in os.environ}
    env.update(PYTHONDONTWRITEBYTECODE="1", PYTHONNOUSERSITE="1", TMPDIR=str(work))
    return env


def _worker_message(raw):
    try:
        payload = json.loads(raw)
    except ValueError:
        return {}
    return payload if isinstance(payload, dict) else {}


def _child_failure(payload):
    detail = payload.get("error")
    code = detail.get("code") if isinstance(detail, dict) else None
    if isinstance(code, str) and re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", code):
        return EvidenceError(code)
    return EvidenceError("HISTORICAL_WORKER_FAILED")


def _read_child(completed):
    payload = _worker_message(completed.stdout)
    if completed.returncode:
        raise _child_failure(payload)
    if payload.get("status") not in {"passed", "error"} or not isinstance(payload.get("differences"), list):
        raise EvidenceError("INVALID_WORKER_REPORT")
    return payload


def _in_child(work, expected, store_bytes):
    store = work / STORE
    descriptor = os.open(store, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(store_bytes)
    write_json(work / "input.json", expected)
    try:
        completed = run(
            [sys.executable, "-B", "-m", "proofgate_evidence.worker", str(work)],
            env=_child_env(work), capture_output=True, check=False, timeout=60,
        )
    except OSError as error:
        raise EvidenceError("HISTORICAL_WORKER_UNAVAILABLE", 503) from error
    finally:
        if sha256(store.read_bytes()) != sha256(store_bytes):
            raise EvidenceError("WORK_COPY_MODIFIED")
    return _read_child(completed)


def _inputs(bundle_dir):
    with open_bundle(bundle_dir) as checked:
        require_versions(checked.manifest)
        metadata = {key: checked.manifest[key] for key in METADATA_KEYS}
        metadata["limitations"] = checked.manifest["limitations"]
        expected = {"metadata": metadata, "documents": {name: checked.document(name) for name in DOCUMENTS}}
        if "workspace_id" in checked.manifest:
            expected["workspace_id"] = checked.manifest["workspace_id"]
        return checked.manifest, sha256(checked.manifest_bytes), expected, checked.read(STORE)


def replay_bundle(bundle_dir, output):
    origin = Path(bundle_dir).absolute()
    target = output_path(output, protected=(origin,))
    manifest, manifest_hash, expected, store_bytes = _inputs(origin)
    with _workspace(target.parent) as work:
        observed = _in_child(work, expected, store_bytes)
    with _workspace(target.parent) as report_dir:
        result = {
            **observed,
            "export_id": manifest["export_id"],
            "session_id": manifest["session_id"],
            "decision_id": manifest["decision_id"],
            "manifest_sha256": manifest_hash,
            "origin_mode": manifest["origin_mode"],
        }
        write_json(report_dir / "replay_report.json", result)
        publish_directory(report_dir, target)
    return result
