"""Capture technical Trivy source visits for one pinned PG-35 Git artifact."""
import argparse
from datetime import datetime, timezone
from hashlib import file_digest, sha1, sha256
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tarfile


TRIVY_SHA256 = "6a972c69606c7b3ea4c6bdcc6fc9332ea9ad38381624310c1e85cc77345909f3"
TRIVY_VERSION = "0.76.2"
SUBJECT_FIELDS = (
    "repo_id", "repository", "target", "commit_sha", "tree_sha", "lock_sha256",
    "artifact_sha256", "config_revision", "environment",
)
SCAN = (
    "--debug", "fs", "--scanners", "secret,misconfig", "--skip-db-update", "--skip-java-db-update",
    "--skip-check-update", "--offline-scan", "--skip-version-check", "--disable-telemetry", "--no-progress",
    "--exit-code", "0", "--format", "json", "--ignorefile", "/dev/null", "--secret-config", "", ".",
)
MAX_ARCHIVE = 64 * 1024 * 1024
MAX_TRACE = 64 * 1024 * 1024
CHUNK = re.compile(r'file_path=("(?:[^"\\]|\\.)*") content_len=([0-9]+) num_rules=([0-9]+)')
CONFIG = re.compile(r'file_path=("(?:[^"\\]|\\.)*")')
VISIT_DIAGNOSTICS = (
    ("DEBUG", "[secret] scanChunk called"),
    ("DEBUG", "Scanned config file"),
    ("INFO", "Detected config files"),
)


class CaptureError(ValueError):
    """The requested technical observation could not be bound to this input."""


def require(condition, diagnostic):
    if not condition:
        raise CaptureError(diagnostic)


def digest(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def canonical(document):
    return json.dumps(document, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def write_json(path, document):
    with path.open("xb") as stream:
        stream.write(canonical(document) + b"\n")


def distinct_keys(pairs):
    document = dict(pairs)
    require(len(document) == len(pairs), "DUPLICATE_DOCUMENT_KEY")
    return document


def safe_path(value):
    require(type(value) is str and bool(value) and value.isprintable() and "\\" not in value,
            "INVALID_SOURCE_PATH")
    path = PurePosixPath(value)
    require(value == path.as_posix() and not path.is_absolute() and path.parts
            and not {".", "..", ".git"}.intersection(path.parts), "INVALID_SOURCE_PATH")
    return value


def observed_path(quoted, files, mount_prefix):
    path = json.loads(quoted)
    if mount_prefix is not None and type(path) is str:
        path = path.removeprefix(mount_prefix)
    path = safe_path(path)
    require(path in files, "VISIT_OUTSIDE_TRACKED_INVENTORY")
    return path


def coverage(files, paths, status):
    return {"status": status, "observed_count": len(paths), "observed_paths": sorted(paths),
            "unobserved_paths": sorted(files.keys() - paths)}


def measure_visits(lines, files, *, mount_prefix=None):
    """Report file-level observations, without inferring rule or byte completeness."""
    secrets, config = set(), set()
    declared = []
    for line in lines:
        fields = line.rstrip("\r\n").split("\t", 3)
        event = tuple(fields[1:3])
        if event not in VISIT_DIAGNOSTICS:
            continue
        require(len(fields) == 4, "MISSING_VISIT_FIELDS")
        detail = fields[3]
        if event == VISIT_DIAGNOSTICS[0]:
            match = CHUNK.fullmatch(detail)
            require(match is not None, "INVALID_SECRET_VISIT")
            path = observed_path(match[1], files, mount_prefix)
            if int(match[2]) > 0 and int(match[3]) > 0:
                secrets.add(path)
        elif event == VISIT_DIAGNOSTICS[1]:
            match = CONFIG.fullmatch(detail)
            require(match is not None, "INVALID_CONFIG_VISIT")
            config.add(observed_path(match[1], files, mount_prefix))
        else:
            match = re.fullmatch(r"num=([0-9]+)", detail)
            require(match is not None, "INVALID_CONFIG_COUNT")
            declared.append(int(match[1]))
    secret_state = "OBSERVED" if secrets else "NO_VISIT_EVIDENCE"
    if not declared and not config:
        config_state = "NO_VISIT_EVIDENCE"
    elif declared != [len(config)]:
        config_state = "INCONSISTENT"
    else:
        config_state = "OBSERVED" if config else "NO_TARGETS"
    return {"secret": coverage(files, secrets, secret_state),
            "misconfig": coverage(files, config, config_state) | {"native_target_counts": declared}}


def read_subject(path):
    require(path.stat().st_size <= 8192, "SUBJECT_TOO_LARGE")
    subject = json.loads(path.read_bytes(), object_pairs_hook=distinct_keys)
    require(type(subject) is dict and subject.keys() == set(SUBJECT_FIELDS), "SUBJECT_INVALID")
    for key in ("commit_sha", "tree_sha", "lock_sha256", "artifact_sha256"):
        size = 40 if key in ("commit_sha", "tree_sha") else 64
        require(type(subject[key]) is str and re.fullmatch(r"[0-9a-f]{" + str(size) + "}", subject[key]),
                "SUBJECT_DIGEST_INVALID")
    for key in ("repo_id", "repository", "target", "config_revision", "environment"):
        value = subject[key]
        require(type(value) is str and len(value) <= 200 and re.fullmatch(r"[A-Za-z0-9_.:/-]+", value),
                "SUBJECT_COORDINATE_INVALID")
    return subject


def git(repo, *command, input=None):
    env = {"PATH": os.defpath, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
    return subprocess.check_output(["git", "--no-replace-objects", "-C", str(repo), *command],
                                   env=env, input=input, timeout=30)


def tracked_tree(repo, subject, *, allow_bare=False):
    if allow_bare and git(repo, "rev-parse", "--is-bare-repository").strip() == b"true":
        root = git(repo, "rev-parse", "--absolute-git-dir").decode().strip()
    else:
        root = git(repo, "rev-parse", "--show-toplevel").decode().strip()
    require(Path(root) == repo, "GIT_ROOT_MISMATCH")
    commit, tree = subject["commit_sha"], subject["tree_sha"]
    require(git(repo, "cat-file", "-t", commit).strip() == b"commit", "GIT_COMMIT_MISMATCH")
    require(git(repo, "rev-parse", commit + "^{tree}").decode().strip() == tree, "GIT_TREE_MISMATCH")
    entries = {}
    for line in git(repo, "ls-tree", "-rz", "--full-tree", tree).split(b"\0"):
        if line:
            attributes, name = line.decode("utf-8").split("\t", 1)
            mode, kind, blob = attributes.split()
            require(mode in ("100644", "100755") and kind == "blob", "UNSUPPORTED_GIT_ENTRY")
            entries[safe_path(name)] = mode, blob
    require(0 < len(entries) <= 100_000 and "requirements.lock" in entries, "TRACKED_INVENTORY_INVALID")
    return entries


def extract_archive(archive, root, expected):
    directories = {parent.as_posix() for name in expected for parent in PurePosixPath(name).parents}
    with tarfile.open(archive, "r:") as stream:
        members, names = [], set()
        for member in stream:
            name = safe_path(member.name)
            require(name not in names, "DUPLICATE_ARCHIVE_MEMBER")
            names.add(name)
            if member.isfile():
                require(name in expected and 0 <= member.size <= MAX_ARCHIVE, "ARCHIVE_FILE_NOT_TRACKED")
            else:
                require(member.isdir() and name in directories,
                        "UNSUPPORTED_ARCHIVE_MEMBER")
            members.append(member)
        require(sum(member.isfile() for member in members) == len(expected), "ARCHIVE_MEMBERS_MISMATCH")
        stream.extractall(root, members=members, filter="data")


def inventory(root, expected):
    files = {}
    for path in root.rglob("*"):
        require(not path.is_symlink(), "UNSUPPORTED_SOURCE_ENTRY")
        if path.is_dir():
            continue
        relative = safe_path(path.relative_to(root).as_posix())
        require(relative in expected and path.is_file() and path.stat().st_size <= MAX_ARCHIVE,
                "SOURCE_ENTRY_MISMATCH")
        raw = path.read_bytes()
        mode, blob = expected[relative]
        actual_blob = sha1(f"blob {len(raw)}\0".encode() + raw, usedforsecurity=False).hexdigest()
        actual_mode = "100755" if path.stat().st_mode & 0o100 else "100644"
        require((actual_mode, actual_blob) == (mode, blob), "SOURCE_BLOB_MISMATCH")
        files[relative] = {"git_blob": blob, "mode": mode, "bytes": len(raw), "sha256": sha256(raw).hexdigest()}
    require(files.keys() == expected.keys(), "SOURCE_INVENTORY_MISMATCH")
    return files


def scan_source(scanner, root, output):
    require(digest(scanner) == TRIVY_SHA256, "TRIVY_BINARY_PIN_MISMATCH")
    env = {"PATH": os.defpath, "HOME": str(output), "TZ": "UTC", "LANG": "C.UTF-8"}
    version = subprocess.check_output([str(scanner), "--version"], env=env, timeout=10).decode()
    require(version.splitlines()[:1] == ["Version: " + TRIVY_VERSION], "TRIVY_VERSION_MISMATCH")
    cache = output / "cache"
    cache.mkdir(mode=0o700)
    args = [str(scanner), "--config", "/dev/null", "--cache-dir", str(cache), "--timeout", "2m", *SCAN]
    started = datetime.now(timezone.utc).isoformat()
    with (output / "trivy.raw.json").open("xb") as raw, (output / "trivy.debug.log").open("xb") as trace:
        ran = subprocess.run(args, cwd=root, env=env, stdout=raw, stderr=trace, timeout=135, check=False)
    return {"argv": args, "version": TRIVY_VERSION, "binary_sha256": TRIVY_SHA256, "started_at": started,
            "finished_at": datetime.now(timezone.utc).isoformat(), "exit_code": ran.returncode}


def capture(repo, scanner, subject, output):
    expected = tracked_tree(repo, subject)
    output.mkdir(mode=0o700)
    archive, root = output / "source.tar", output / "subject"
    with archive.open("xb") as stream:
        env = {"PATH": os.defpath, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
        subprocess.run(["git", "--no-replace-objects", "-C", str(repo), "-c", "tar.umask=0022",
                        "archive", "--format=tar", subject["commit_sha"]], env=env, stdout=stream,
                       timeout=30, check=True)
    require(0 < archive.stat().st_size <= MAX_ARCHIVE and digest(archive) == subject["artifact_sha256"],
            "SOURCE_ARCHIVE_MISMATCH")
    root.mkdir(mode=0o700)
    extract_archive(archive, root, expected)
    before = inventory(root, expected)
    require(before["requirements.lock"]["sha256"] == subject["lock_sha256"], "SOURCE_LOCK_MISMATCH")
    write_json(output / "inventory.json", before)
    run = scan_source(scanner, root, output)
    write_json(output / "run.json", run)
    require(run["exit_code"] == 0, "TRIVY_SOURCE_RUN_FAILED")
    require(inventory(root, expected) == before and digest(archive) == subject["artifact_sha256"]
            and digest(scanner) == TRIVY_SHA256, "INPUT_DRIFT_AFTER_SCAN")
    trace, raw = output / "trivy.debug.log", output / "trivy.raw.json"
    require(0 < trace.stat().st_size <= MAX_TRACE and 0 < raw.stat().st_size <= MAX_TRACE,
            "TRIVY_OUTPUT_LIMIT")
    report = json.loads(raw.read_bytes(), object_pairs_hook=distinct_keys)
    require(type(report) is dict and type(report.get("SchemaVersion")) is int and report["SchemaVersion"] == 2
            and report.get("ArtifactType") == "filesystem" and report.get("ArtifactName") == ".",
            "TRIVY_REPORT_MISMATCH")
    require(type(report.get("Trivy")) is dict and report["Trivy"].get("Version") == TRIVY_VERSION,
            "TRIVY_REPORT_VERSION_MISMATCH")
    with trace.open(encoding="utf-8") as stream:
        visits = measure_visits(stream, before)
    results = report.get("Results", [])
    require(type(results) is list and all(type(row) is dict for row in results), "TRIVY_RESULTS_INVALID")
    config = visits["misconfig"]
    raw_config = {safe_path(row.get("Target")) for row in results if row.get("Class") == "config"}
    require(raw_config <= before.keys(), "CONFIG_REPORT_OUTSIDE_TRACKED_INVENTORY")
    if raw_config != set(config["observed_paths"]):
        config["status"] = "INCONSISTENT"
    config["report_paths"] = sorted(raw_config)
    write_json(output / "visits.json", {
        "schema": "proofgate.pg35.source-visits.v1", "subject": subject, "technical_only": True,
        "subject_coordinates_origin": "OPERATOR_SUPPLIED_AND_BOUND_TO_GIT_BYTES",
        "tracked_count": len(before), "inventory_sha256": digest(output / "inventory.json"),
        "run_sha256": digest(output / "run.json"), "trace_sha256": digest(trace), "report_sha256": digest(raw),
        "scanners": visits, "observations_sha256": sha256(canonical(visits)).hexdigest(),
        "database": "NOT_USED_FOR_SOURCE_SCANNERS", "vulnerability_scan": "NOT_RUN",
        "byte_or_rule_completeness": "NOT_MEASURED", "authority": "NOT_ATTESTED",
        "admission": "NOT_ELIGIBLE",
    })


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("repo", "scanner", "subject", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    try:
        output = args.output.parent.resolve(strict=True) / args.output.name
        require(args.output.name not in ("", ".", "..") and not output.exists() and not output.is_symlink(),
                "OUTPUT_MUST_BE_NEW")
        repo = args.repo.resolve(strict=True)
        require(not output.is_relative_to(repo), "OUTPUT_MUST_BE_OUTSIDE_CHECKOUT")
        capture(repo, args.scanner.resolve(strict=True), read_subject(args.subject), output)
    except CaptureError as error:
        print(error, file=sys.stderr)
        return 2
    except (ValueError, OSError, subprocess.SubprocessError, tarfile.TarError):
        print("SOURCE_VISIT_CAPTURE_FAILED", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
