"""Collect private PG-35 Trivy originals for the two retained source subjects."""

import argparse
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from hashlib import sha256
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from time import monotonic
from uuid import uuid4

if __name__ == "__main__":
    scripts_dir = Path(__file__).resolve().parent
    sys.path[:0] = [str(scripts_dir), str(scripts_dir.parent / "app/src")]

from pg35_execution_package import direct_root, new_output, pin, private_open, restore, verify_package, write_private
from pg35_prepare_runner import (
    PreparationError, SLOTS, canonical, decode, is_hex, read_direct, read_pinned_bytes, retained_runtime,
)
from pg35_produce_runner import PORTABLE_MANIFESTS, local_runner, producer_identity
from pg35_source_visits import (
    CaptureError, MAX_ARCHIVE, MAX_TRACE, TRIVY_SHA256, TRIVY_VERSION, digest, extract_archive,
    inventory, measure_visits, require, safe_path, tracked_tree,
)
from proofgate_evidence.integrity import EvidenceError
from proofgate_graph.pg35_scan_audit import ScanPairPins, audit_scan_pair, scan_argv
from proofgate_graph.source_binding import RevisionBinding
from proofgate_graph.validation import utc_time


SCHEMA = "proofgate.pg35.security-collection/v1"
SOURCE_PREFIX = "/subject/"
MAX_DB_BYTES = 4 * 1024**3
PRODUCER_PATHS = (
    "scripts/pg35_produce_security.py", "scripts/pg35_produce_runner.py", "scripts/pg35_execution_package.py",
    "scripts/pg35_prepare_runner.py", "scripts/pg35_source_visits.py", "app/src/proofgate_graph/pg35_scan_audit.py",
    "app/src/proofgate_graph/pg35_custody.py", "app/src/proofgate_graph/source_binding.py",
    "app/src/proofgate_graph/validation.py", "app/src/proofgate_evidence/integrity.py",
    "app/src/proofgate/value_formats.py", "app/src/proofgate_graph/pg35_split_capture.py",
)


@dataclass(frozen=True)
class Database:
    sha256: str
    metadata_sha256: str
    updated_at: str
    next_update: str


@dataclass(frozen=True)
class Invocation:
    argv: tuple[str, ...]
    stdout: bytes
    stderr: bytes
    started_at: str
    finished_at: str
    exit_code: int

    def record(self):
        return {"argv": list(self.argv), "version": TRIVY_VERSION, "binary_sha256": TRIVY_SHA256,
                "started_at": self.started_at, "finished_at": self.finished_at, "exit_code": self.exit_code}


def require_db_window(db, start, finish):
    require(utc_time(db.updated_at) <= start <= finish < utc_time(db.next_update),
            "TRIVY_DATABASE_STALE_OR_OUTSIDE_SCAN_WINDOW")


def read_database(root, expected, expected_metadata, now):
    require(is_hex(expected) and is_hex(expected_metadata), "TRIVY_DATABASE_PINS_REQUIRED")
    raw = read_pinned_bytes(root / "metadata.json", expected_metadata)
    body = decode(raw)
    require(type(body.get("Version")) is int and body["Version"] == 2, "TRIVY_DATABASE_SCHEMA_MISMATCH")
    require(all(type(body.get(key)) is str for key in ("UpdatedAt", "NextUpdate")), "TRIVY_DATABASE_METADATA_INVALID")
    db = Database(expected, expected_metadata, body["UpdatedAt"], body["NextUpdate"])
    require_db_window(db, now, now)
    return db, raw


def provision_cache(root, cache, db, metadata):
    (cache / "db").mkdir(mode=0o700, parents=True)
    source = root / "trivy.db"
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    target = cache / "db/trivy.db"
    with os.fdopen(os.open(source, flags), "rb") as incoming:
        info = os.fstat(incoming.fileno())
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= MAX_DB_BYTES, "TRIVY_DATABASE_FILE_INVALID")
        with open(target, "xb", opener=private_open) as outgoing:
            remaining = info.st_size
            while remaining:
                chunk = incoming.read(min(remaining, 1024**2))
                require(bool(chunk), "TRIVY_DATABASE_FILE_CHANGED")
                outgoing.write(chunk)
                remaining -= len(chunk)
            require(not incoming.read(1), "TRIVY_DATABASE_FILE_CHANGED")
    write_private(cache / "db/metadata.json", metadata)
    write_private(cache / "runner.json", b"{}")
    require_database_bytes(cache, db)


def require_database_bytes(cache, db):
    path = cache / "db/trivy.db"
    require(path.resolve(strict=True) == path and 0 < path.stat().st_size <= MAX_DB_BYTES
            and digest(path) == db.sha256
            and sha256(read_direct(cache / "db/metadata.json")).hexdigest() == db.metadata_sha256,
            "TRIVY_DATABASE_BYTES_MISMATCH")


def invoke(runner, mounts, argv):
    start, deadline = runner.stamp(), monotonic() + 240
    sandbox = runner.isolated_argv(mounts, argv)
    with subprocess.Popen(sandbox, env=runner._ENV, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
        try:
            stdout, stderr = runner.read_output(process, (32 * 1024**2, MAX_TRACE), deadline)
            exit_code = process.wait(timeout=max(0, deadline - monotonic()))
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
    return Invocation(tuple(argv), stdout, stderr, start, runner.stamp(), exit_code)


def _report(invocation, scope, subject, db, *, files, packages):
    require(invocation.argv == scan_argv(scope, source_trace=scope == "tracked_source"), "PG35_SCAN_COMMAND_MISMATCH")
    require_db_window(db, utc_time(invocation.started_at), utc_time(invocation.finished_at))
    require(invocation.exit_code == 0 and bool(invocation.stdout), "TRIVY_SCAN_UNAVAILABLE")
    raw = invocation.stdout.decode("utf-8")
    body = decode(invocation.stdout)
    rows = body.get("Results", [])
    require(type(rows) is list and all(type(row) is dict for row in rows), "TRIVY_RESULTS_INVALID")
    require(not any(row.get("Secrets") for row in rows), "SECRET_MATCH_RAW_WITHHELD")
    if scope == "tracked_source":
        details = {"artifact_sha256": subject.artifact_sha256, "files": len(files), "scanners": ["misconfig", "secret"]}
    else:
        details = {"lock_sha256": subject.lock_sha256, "analyzed_packages": packages, "scanners": ["vuln"]}
    return canonical({"version": 1, "subject": asdict(subject), "started_at": invocation.started_at,
                      "finished_at": invocation.finished_at, "command": list(invocation.argv),
                      "scanner_version": TRIVY_VERSION, "db_sha256": db.sha256, "db_updated_at": db.updated_at,
                      "db_next_update_at": db.next_update, "exit_code": invocation.exit_code,
                      "scope": {"kind": scope, **details}, "raw": raw,
                      "raw_sha256": sha256(invocation.stdout).hexdigest(), "diagnostics": []}), rows


def source_visits(subject, source, rows, files, run, inv):
    visits = measure_visits(source.stderr.decode("utf-8").splitlines(), files, mount_prefix=SOURCE_PREFIX)
    config = visits["misconfig"]
    paths = {safe_path(row["Target"].removeprefix(SOURCE_PREFIX)) for row in rows if row.get("Class") == "config"}
    require(paths <= files.keys(), "TRIVY_CONFIG_TARGET_OUTSIDE_INVENTORY")
    config["report_paths"] = sorted(paths)
    if paths != set(config["observed_paths"]):
        config["status"] = "INCONSISTENT"

    missing = {path for path, entry in files.items() if entry["bytes"] > 0} - set(visits["secret"]["observed_paths"])
    diagnostics = []
    if missing:
        diagnostics.append("TRIVY_SOURCE_SECRET_VISITS_INCOMPLETE")
    if config["status"] != "OBSERVED":
        diagnostics.append("TRIVY_SOURCE_CONFIG_VISITS_UNPROVEN")
    body = {"schema": "proofgate.pg35.source-visits.v1", "subject": asdict(subject), "technical_only": True,
            "tracked_count": len(files), "report_sha256": sha256(source.stdout).hexdigest(),
            "run_sha256": sha256(run).hexdigest(), "trace_sha256": sha256(source.stderr).hexdigest(),
            "inventory_sha256": sha256(inv).hexdigest(), "scanners": visits,
            "observations_sha256": sha256(canonical(visits)).hexdigest(),
            "byte_or_rule_completeness": "NOT_MEASURED", "admission": "NOT_ELIGIBLE"}
    return canonical(body), diagnostics


def capture_pair(subject, files, lock, packages, db, source, lock_scan):
    require(utc_time(source.finished_at) <= utc_time(lock_scan.started_at), "TRIVY_INVOCATION_ORDER_MISMATCH")
    first, source_rows = _report(source, "tracked_source", subject, db, files=files, packages=packages)
    second, _ = _report(lock_scan, "lock_projection", subject, db, files=files, packages=packages)
    run, inv = canonical(source.record()), canonical(files)
    visits, diagnostics = source_visits(subject, source, source_rows, files, run, inv)
    outputs = {"source.run.json": run, "source.inventory.json": inv, "source.visits.json": visits,
               "source.raw.json": source.stdout, "source.stderr.log": source.stderr, "trivy-source.json": first,
               "lock.run.json": canonical(lock_scan.record()), "lock.raw.json": lock_scan.stdout,
               "lock.stderr.log": lock_scan.stderr, "trivy-lock.json": second, "requirements.lock": lock}
    pins = ScanPairPins(subject, sha256(first).hexdigest(), sha256(second).hexdigest(), TRIVY_VERSION,
                        db.sha256, db.updated_at, db.next_update, len(files))
    try:
        review = audit_scan_pair(first, second, lock_bytes=lock, pins=pins)
    except EvidenceError as error:
        diagnostics.append(error.code)
    else:
        if review.security_review_required:
            diagnostics.append("TRIVY_FINDINGS_REQUIRE_REVIEW")
    return outputs, diagnostics


def collect_subject(runner, package, restored, scratch, output, scanner, cache, db, plan, item, slot):
    subject_data = plan["subjects"][slot]["subject"]
    subject = RevisionBinding(**{key: subject_data[key] for key in RevisionBinding.__dataclass_fields__})
    expected = tracked_tree(restored / "inputs" / slot, subject_data)
    archive_bytes = read_direct(package / item["archive"], MAX_ARCHIVE)
    require(sha256(archive_bytes).hexdigest() == subject.artifact_sha256, "SUBJECT_ARCHIVE_MISMATCH")
    archive = scratch / "source.tar"
    write_private(archive, archive_bytes)
    source = scratch / "source"
    source.mkdir(mode=0o700)
    extract_archive(archive, source, expected)
    files = inventory(source, expected)
    lock = read_direct(source / "requirements.lock")
    require(sha256(lock).hexdigest() == subject.lock_sha256, "SUBJECT_LOCK_MISMATCH")
    packages = len(runner.lock_packages(source / "requirements.lock"))
    projection = scratch / "lock/requirements.txt"
    write_private(projection, lock)
    mounts = [(scanner, "/trivy", False), (cache, "/cache", True)]
    first = invoke(runner, [*mounts, (source, "/subject", False)], scan_argv("tracked_source", source_trace=True))
    require_database_bytes(cache, db)
    second = invoke(runner, [*mounts, (projection.parent, "/subject", False)], scan_argv("lock_projection"))
    require_database_bytes(cache, db)
    require(inventory(source, expected) == files and read_direct(projection) == lock
            and digest(scanner) == TRIVY_SHA256, "TRIVY_INPUT_DRIFT")
    originals, diagnostics = capture_pair(subject, files, lock, packages, db, first, second)
    originals["source.tar"] = archive_bytes
    return save_capture(output, slot, subject, db, originals, diagnostics)


def save_capture(output, slot, subject, db, originals, diagnostics):
    output.mkdir(mode=0o700)
    for name, raw in originals.items():
        write_private(output / name, raw)
    summary = {"schema": SCHEMA, "slot": slot, "collection_id": uuid4().hex, "subject": asdict(subject),
               "status": "CAPTURE_INCOMPLETE" if diagnostics else "CAPTURE_RECORDED",
               "diagnostics": diagnostics, "files": {name: pin(raw) for name, raw in originals.items()},
               "database": asdict(db), "admission": "NOT_ELIGIBLE", "review": "NOT_ISSUED"}
    receipt = canonical(summary)
    write_private(output / "capture.json", receipt)
    return {"slot": slot, "subject": summary["subject"], "status": summary["status"],
            "diagnostics": diagnostics, "capture_sha256": sha256(receipt).hexdigest()}


def execute(args):
    package, db_root = direct_root(args.package), direct_root(args.db_directory)
    runtime = direct_root(args.runtime_root)
    scanner, output = args.scanner.absolute(), args.output.absolute()
    repo = Path(__file__).resolve().parents[1]
    require(not any(output.is_relative_to(root) for root in (package, db_root, runtime, repo)),
            "EXECUTION_OUTPUT_MUST_BE_EXTERNAL")
    require(args.manifest_sha256 in PORTABLE_MANIFESTS, "PORTABLE_PROFILE_NOT_SUPPORTED_FOR_EXECUTION")
    identity = producer_identity(args.producer_commit, entries={path: path for path in PRODUCER_PATHS})
    db, metadata = read_database(db_root, args.db_sha256, args.db_metadata_sha256, datetime.now(timezone.utc))
    require(scanner.resolve(strict=True) == scanner and scanner.is_file() and digest(scanner) == TRIVY_SHA256,
            "TRIVY_BINARY_PIN_MISMATCH")
    require(sys.implementation.name == "cpython" and sys.version_info[:3] == (3, 12, 14)
            and sys.flags.isolated and Path(sys.prefix) == runtime / "ci-local-001/venv",
            "RETAINED_ISOLATED_INTERPRETER_REQUIRED")
    with TemporaryDirectory(prefix="pg35-security-", dir=direct_root(output.parent)) as directory:
        scratch = Path(directory)
        runner = local_runner(package / "retained", scratch)
        runner.no_network(args.outer_net)
        base_mount = [(Path(sys.base_prefix), sys.base_prefix, False)]
        runner.require_loopback(str(Path(sys.executable).resolve(strict=True)), base_mount)
        manifest, plan = verify_package(package, args.manifest_sha256)
        runtime_inputs = retained_runtime(runtime, plan["retained_sha256"]["inputs/wheelhouse-manifest.json"])
        cache = scratch / "cache"
        provision_cache(db_root, cache, db, metadata)
        version = invoke(runner, [(scanner, "/trivy", False)], ("/trivy", "--version"))
        require(version.exit_code == 0 and version.stdout.splitlines()[:1] == [b"Version: " + TRIVY_VERSION.encode()],
                "TRIVY_VERSION_MISMATCH")
        restored = scratch / "subjects"
        restore(package, args.manifest_sha256, restored)
        new_output(output)
        write_private(output / "database.metadata.json", metadata)
        write_private(output / "trivy-version.stdout", version.stdout)
        write_private(output / "trivy-version.stderr", version.stderr)
        toolchain = {"binary_sha256": TRIVY_SHA256, "run": version.record(),
                     "stdout": pin(version.stdout), "stderr": pin(version.stderr)}
        summaries = []
        for slot in SLOTS:
            private = scratch / slot
            private.mkdir(mode=0o700)
            try:
                summary = collect_subject(runner, package, restored, private, output / slot, scanner,
                                          cache, db, plan, manifest["subjects"][slot], slot)
            except (CaptureError, PreparationError, EvidenceError) as error:
                summary = {"slot": slot, "subject": manifest["subjects"][slot],
                           "status": "CAPTURE_INCOMPLETE", "diagnostics": [str(error)]}
            summaries.append(summary)

    return {"schema": SCHEMA, "producer": identity, "scans": summaries, "runtime_inputs": runtime_inputs,
            "package_manifest_sha256": args.manifest_sha256, "database": asdict(db), "scanner": toolchain,
            "status": "CAPTURE_RECORDED" if all(row["status"] == "CAPTURE_RECORDED" for row in summaries)
            else "CAPTURE_INCOMPLETE", "admission": "NOT_ELIGIBLE", "review": "NOT_ISSUED"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("package", "runtime-root", "db-directory", "scanner", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("manifest-sha256", "db-sha256", "db-metadata-sha256", "producer-commit", "outer-net"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args(argv)
    try:
        report = execute(args)
        write_private(args.output / "collection.json", canonical(report))
    except (CaptureError, PreparationError) as error:
        print(canonical({"status": "REFUSED", "diagnostic": str(error), "admission": "NOT_ELIGIBLE"}).decode())
        return 2
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, subprocess.SubprocessError, tarfile.TarError) as error:
        code = str(error)
        if not code.isascii() or not code.isupper() or not code.replace("_", "").isalnum():
            code = "SECURITY_COLLECTION_INPUT_OR_EXECUTION_INVALID"
        print(canonical({"status": "REFUSED", "diagnostic": code, "admission": "NOT_ELIGIBLE"}).decode())
        return 2
    print(canonical(report).decode())
    return 0 if report["status"] == "CAPTURE_RECORDED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
