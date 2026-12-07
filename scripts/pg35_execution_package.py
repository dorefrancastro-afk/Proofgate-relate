"""Build and restore the private PG-35 preparation package before execution.

Only Git and file verification run here. A restored mount table is a contract
for review by the executor. This program does not mount paths or run subjects.
"""
import argparse
import os
from pathlib import Path
import subprocess
import tarfile
from tempfile import TemporaryDirectory

from pg35_prepare_runner import (
    CAPTURE_MODULE, MAX_ARCHIVE, SLOTS, PreparationError, canonical, digest, fixture_plan, is_hex, package_pins,
    prepare_runner, read_direct, read_pinned_json, require, retained_runtime,
)
from pg35_source_visits import CaptureError, extract_archive, git, inventory, safe_path, tracked_tree


SCHEMA = "pg35.private-mount-package/v1"
BUNDLE = "subjects.bundle"
PLAN = "plan.json"
TOOLS = ("pg35_execution_package.py", "pg35_prepare_runner.py", "pg35_source_visits.py")
RETAINED_RUNNER = (
    "runner/run_candidate.py", "runner/verify_subject.py", "runner/README-runner.md",
    "runner/retained-coverage-proposal/measure_coverage.py",
    "runner/retained-coverage-proposal/PROPOSAL.md",
)
KEEP_PREFIXES = ("inputs/", "fixtures/", "specs/")
GIT_OPTIONS = ("-c", "protocol.allow=never", "-c", "protocol.file.allow=always",
               "-c", "core.logAllRefUpdates=false")
HISTORICAL_STAGE_COMMITS = (
    "a1bea0f6c4983498fcc0210e7c94350fee12fd7a", "77e6e8701063477c1f5b967d635594f2c2242297",
    "08646604dd89c3478b28409c2a22c00b7fb16e4a", "9fc1096b717b5c1feca507480da403ebb5cfd846",
    "cb7513dccb45108b8ac721d730519b730884f36e", "37fbfcaefae53c74d68f752575091c23933b91d2",
    "32a50924cefe66dbb27a26c721eb51c3376afc15",
)
GIT_READ_ENV = {
    "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_NO_REPLACE_OBJECTS": "1",
    "GIT_OPTIONAL_LOCKS": "0", "GIT_ALLOW_PROTOCOL": "",
}


def write_private(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "xb", opener=private_open) as stream:
        stream.write(raw)


def private_open(path, flags):
    return os.open(path, flags, 0o600)


def direct_root(path):
    path = path.absolute()
    require(path.is_dir() and path.resolve() == path, "DIRECT_DIRECTORY_REQUIRED")
    return path


def new_output(output):
    output = output.absolute()
    direct_root(output.parent)
    try:
        output.mkdir(mode=0o700)
    except FileExistsError:
        raise PreparationError("OUTPUT_ALREADY_EXISTS") from None
    return output


def pin(raw):
    return {"bytes": len(raw), "sha256": digest(raw)}


def selected_retained(pins):
    return sorted(name for name in pins if name.startswith(KEEP_PREFIXES) or name in RETAINED_RUNNER)


def subject_refs(plan):
    return {
        slot: {
            "ref": f"refs/heads/pg35/{slot}",
            "commit_sha": body["subject"]["commit_sha"], "tree_sha": body["subject"]["tree_sha"],
            "archive": f"source/{slot}.tar", "artifact_sha256": body["subject"]["artifact_sha256"],
        }
        for slot, body in plan["subjects"].items()
    }


def bundle_refs(directory, bundle, subjects):
    expected = {item["ref"]: item["commit_sha"] for item in subjects.values()}
    pointer_rows = git(directory, "bundle", "list-heads", str(bundle)).decode("ascii").splitlines()
    rows = [row.split(" ", 1) for row in pointer_rows]
    actual = {ref: sha for sha, ref in rows}
    require(len(rows) == len(actual) and actual == expected, "BUNDLE_REFS_MISMATCH")


def create_bundle(repo, output, subjects):
    # Git's ordinary bundle packing can reuse source deltas and object order.
    # Feed a canonical object list to Git's pack writer for a stable v2 bundle.
    require(git(repo, "rev-parse", "--show-object-format").strip() == b"sha1", "BUNDLE_OBJECT_FORMAT_UNSUPPORTED")
    commits = sorted(item["commit_sha"] for item in subjects.values())
    objects = git(repo, "rev-list", "--objects", "--no-object-names", *commits).decode("ascii").splitlines()
    require(0 < len(objects) == len(set(objects)) <= 100_000
            and all(is_hex(oid, 40) for oid in objects), "BUNDLE_OBJECT_SET_INVALID")
    stream = ("\n".join(sorted(objects)) + "\n").encode("ascii")
    packed = git(repo, "pack-objects", "--stdout", "--no-reuse-object", "--no-reuse-delta",
                 "--window=0", "--threads=1", "--compression=6", input=stream)
    heads = sorted((item["ref"], item["commit_sha"]) for item in subjects.values())
    header = ("# v2 git bundle\n" + "".join(f"{sha} {ref}\n" for ref, sha in heads) + "\n").encode("ascii")
    require(packed.startswith(b"PACK") and len(header) + len(packed) <= MAX_ARCHIVE, "BUNDLE_SIZE_INVALID")
    write_private(output, header + packed)
    bundle_refs(output.parent, output, subjects)


def prepare(repo, retained, retained_pin, output):
    repo, retained = direct_root(repo), direct_root(retained)
    require(not any(output.absolute().is_relative_to(root) for root in (repo, retained)),
            "OUTPUT_MUST_BE_OUTSIDE_INPUTS")
    plan = prepare_runner(retained, retained_pin, repo)
    subjects = subject_refs(plan)
    upstream = package_pins(retained, retained_pin)
    require(all(name in upstream for name in RETAINED_RUNNER), "RETAINED_RUNNER_INPUT_MISSING")
    root = new_output(output)
    files = {}

    def copy(name, raw):
        write_private(root / name, raw)
        files[name] = pin(raw)

    for name in selected_retained(upstream):
        raw = read_direct(retained / name, MAX_ARCHIVE)
        require(digest(raw) == upstream[name], "RETAINED_FILE_MISMATCH")
        copy(f"retained/{name}", raw)
    raw = read_direct(retained / "SHA256SUMS")
    require(digest(raw) == retained_pin, "RETAINED_FILE_MISMATCH")
    copy("retained/SHA256SUMS", raw)
    for name in TOOLS:
        copy(f"tools/{name}", read_direct(Path(__file__).resolve().parent / name))
    copy(f"tools/{CAPTURE_MODULE.name}", read_direct(CAPTURE_MODULE))
    copy(PLAN, canonical(plan))
    for item in subjects.values():
        raw = git(repo, "-c", "tar.umask=0022", "archive", "--format=tar", item["commit_sha"])
        require(len(raw) <= MAX_ARCHIVE and digest(raw) == item["artifact_sha256"], "SUBJECT_ARCHIVE_MISMATCH")
        copy(item["archive"], raw)
    bundle = root / BUNDLE
    create_bundle(repo, bundle, subjects)
    files[BUNDLE] = pin(read_direct(bundle, MAX_ARCHIVE))
    manifest = canonical({"schema": SCHEMA, "inputs_manifest_sha256": retained_pin,
                          "files": files, "subjects": subjects})
    write_private(root / "manifest.json", manifest)
    return {"status": "PREPARATION_PACKAGE_WRITTEN", "manifest_sha256": digest(manifest),
            "subjects": subjects, "producer_execution": "NOT_RUN", "admission": "NOT_EVALUATED"}


def verify_package(root, expected):
    manifest = read_pinned_json(root / "manifest.json", expected)
    require(manifest.keys() == {"schema", "inputs_manifest_sha256", "files", "subjects"}
            and manifest["schema"] == SCHEMA, "PACKAGE_MANIFEST_INVALID")
    files = manifest["files"]
    for name in files:
        safe_path(name)
    disk_files = set()
    for path in root.rglob("*"):
        require(not path.is_symlink(), "PACKAGE_PATH_NOT_DIRECT")
        if not path.is_dir():
            disk_files.add(path.relative_to(root).as_posix())
    require(disk_files == set(files) | {"manifest.json"} and "manifest.json" not in files,
            "PACKAGE_INVENTORY_MISMATCH")
    for name, expected in files.items():
        require(pin(read_direct(root / name, MAX_ARCHIVE)) == expected, "PACKAGE_FILE_MISMATCH")
    retained = root / "retained"
    upstream = package_pins(retained, manifest["inputs_manifest_sha256"])
    retained_names = selected_retained(upstream)
    expected_files = {
        PLAN, BUNDLE, *(f"tools/{tool}" for tool in TOOLS), *(f"source/{slot}.tar" for slot in SLOTS),
        "retained/SHA256SUMS", *(f"retained/{name}" for name in retained_names),
    }
    require(set(files) in (expected_files, expected_files | {f"tools/{CAPTURE_MODULE.name}"}),
            "PACKAGE_INVENTORY_MISMATCH")
    for name in retained_names:
        require(files[f"retained/{name}"]["sha256"] == upstream[name], "RETAINED_FILE_MISMATCH")
    plan = read_pinned_json(root / PLAN, files[PLAN]["sha256"])
    subjects = subject_refs(plan)
    require(subjects.keys() == set(SLOTS) and subjects == manifest["subjects"], "SUBJECT_REF_MISMATCH")
    for slot, item in subjects.items():
        path = f"inputs/subject-{slot}.json"
        retained_subject = read_pinned_json(retained / path, upstream[path])
        require(plan["subjects"][slot]["subject"] == retained_subject
                and files[item["archive"]]["sha256"] == item["artifact_sha256"], "SUBJECT_INPUT_MISMATCH")
    bundle_refs(root, root / BUNDLE, subjects)
    return manifest, plan


def restore_git(bundle, worktree, item, pinned_subject):
    git(worktree, "init", "--template=")
    ref = item["ref"]
    git(worktree, *GIT_OPTIONS, "fetch", "--no-tags", "--no-write-fetch-head", "--no-auto-maintenance",
        str(bundle), f"{ref}:{ref}")
    git(worktree, "symbolic-ref", "HEAD", ref)
    git(worktree, "read-tree", ref)
    git(worktree, "fsck", "--full", "--strict")
    require(git(worktree, "rev-parse", "HEAD").decode().strip() == item["commit_sha"]
            and git(worktree, "rev-parse", "HEAD^{tree}").decode().strip() == item["tree_sha"]
            and not git(worktree, "remote")
            and not (worktree / ".git/objects/info/alternates").exists()
            and git(worktree, "rev-parse", "--is-shallow-repository").strip() == b"false"
            and not git(worktree, "status", "--porcelain", "--untracked-files=all"), "RESTORED_GIT_MISMATCH")
    require(len(tracked_tree(worktree, pinned_subject)) == pinned_subject["git_files"], "RESTORED_GIT_MISMATCH")
    for commit in HISTORICAL_STAGE_COMMITS:
        try:
            git(worktree, "merge-base", "--is-ancestor", commit, ref)
        except subprocess.CalledProcessError:
            raise PreparationError("REQUIRED_STAGE_HISTORY_MISSING") from None


def mount_table(plan, subjects, runtime_check):
    rows = {}
    for slot, item in subjects.items():
        rows[slot] = {
            "git_ref": item["ref"], "git_head": item["commit_sha"], "git_tree": item["tree_sha"],
            "mounts": [
                {"root": "restored", "path": f"inputs/{slot}", "target": "/subject", "mode": "read_only"},
                {"root": "package", "path": "retained/fixtures", "target": "/fixtures", "mode": "read_only"},
                {"root": "package", "path": item["archive"], "target": "/subject-source.tar", "mode": "read_only"},
                {"root": "runtime", "path": ".", "target": "/retained-runtime", "mode": "read_only"},
                {"root": "restored", "path": f"output/{slot}", "target": "/output", "mode": "read_write"},
            ],
            "git_inside_subject": ".git", "verified_stage_ancestors": list(HISTORICAL_STAGE_COMMITS),
            "partitions": plan["subjects"][slot]["lanes"],
        }
    return {
        "schema": "pg35.mount-table/v1", "status": "MOUNTS_PREPARED_NOT_APPLIED", "producer_execution": "NOT_RUN",
        "admission": "NOT_EVALUATED", "runtime_inputs": runtime_check,
        "environment": plan["fixtures"]["environment"] | GIT_READ_ENV
        | {"PYTHONPATH": "/subject/app/src:/subject/tests"},
        "known_execution_blockers": ["REVIEWED_SPLIT_PRODUCER_REQUIRED", "PG09_WRITABLE_LEASE_ON_READ_ONLY_FIXTURE"],
        "workdir": "/subject", "isolated_loopback": "REQUIRED", "external_egress": "FORBIDDEN",
        "subjects": rows,
    }


def restore(package, expected, output, runtime_root=None):
    root = direct_root(package)
    manifest, plan = verify_package(root, expected)
    retained = root / "retained"
    pins = package_pins(retained, manifest["inputs_manifest_sha256"])
    fixtures = "inputs/fixture-manifest.json"
    verified_fixtures = fixture_plan(retained, read_pinned_json(retained / fixtures, pins[fixtures]))
    require(plan["fixtures"] == verified_fixtures, "FIXTURE_PLAN_MISMATCH")
    runtime = "EXTERNAL_INPUT_NOT_CHECKED"
    if runtime_root is not None:
        runtime = retained_runtime(runtime_root, pins["inputs/wheelhouse-manifest.json"])
    require(not output.absolute().is_relative_to(root), "OUTPUT_MUST_BE_OUTSIDE_PACKAGE")
    destination = new_output(output)
    bundle = root / BUNDLE
    subjects = manifest["subjects"]
    with TemporaryDirectory(dir=destination) as directory:
        scratch = Path(directory)
        git(scratch, "init", "--bare", "--template=")
        git(scratch, *GIT_OPTIONS, "fetch", "--no-tags", "--no-write-fetch-head", "--no-auto-maintenance",
            str(bundle), *(f'{item["ref"]}:{item["ref"]}' for item in subjects.values()))
        git(scratch, "bundle", "verify", str(bundle))
        reproduced = prepare_runner(retained, manifest["inputs_manifest_sha256"], scratch)
        require(canonical(reproduced) == canonical(plan), "PLAN_REPRODUCTION_MISMATCH")
        for slot in SLOTS:
            item = subjects[slot]
            pinned = plan["subjects"][slot]["subject"]
            worktree = destination / "inputs" / slot
            worktree.mkdir(mode=0o700, parents=True)
            expected_tree = tracked_tree(scratch, pinned, allow_bare=True)
            extract_archive(root / item["archive"], worktree, expected_tree)
            inventory(worktree, expected_tree)
            restore_git(bundle, worktree, item, pinned)
            (destination / "output" / slot).mkdir(mode=0o700, parents=True)
    mounts = mount_table(plan, subjects, runtime)
    write_private(destination / "mounts.json", canonical(mounts))
    return {"status": "RESTORED_INPUTS_MATCH", "manifest_sha256": expected, "subjects": subjects,
            "producer_execution": "NOT_RUN", "admission": "NOT_EVALUATED"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("prepare")
    build.add_argument("--repo", required=True, type=Path)
    build.add_argument("--retained", required=True, type=Path)
    build.add_argument("--retained-sha256", required=True)
    build.add_argument("--output", required=True, type=Path)
    unpack = commands.add_parser("restore")
    unpack.add_argument("--package", required=True, type=Path)
    unpack.add_argument("--manifest-sha256", required=True)
    unpack.add_argument("--output", required=True, type=Path)
    unpack.add_argument("--runtime-root", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "prepare":
            result = prepare(args.repo, args.retained, args.retained_sha256, args.output)
        else:
            result = restore(args.package, args.manifest_sha256, args.output, args.runtime_root)
    except (PreparationError, CaptureError) as error:
        print(canonical({"status": "REFUSED", "diagnostic": str(error), "producer_execution": "NOT_RUN"}).decode())
        return 2
    except (OSError, KeyError, TypeError, AttributeError, ValueError, RecursionError,
            subprocess.SubprocessError, tarfile.TarError):
        print('{"diagnostic":"PACKAGE_INPUT_INVALID","producer_execution":"NOT_RUN","status":"REFUSED"}')
        return 2
    print(canonical(result).decode())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
