"""Check the local v2 environment and dispatch only the neutral documentary demo."""

from argparse import ArgumentParser
from base64 import b64encode
from hashlib import sha256
from importlib.metadata import distributions
import json
from pathlib import Path
import platform
import re
import sys
import sysconfig


_PIN = re.compile(r"([a-zA-Z0-9][a-zA-Z0-9_.-]*)==([a-zA-Z0-9][a-zA-Z0-9_.+!-]*)")
_GAP = re.compile(r"[-_.]+")
_SHA256 = re.compile(r"[a-f0-9]{64}")
_GLIBC_RELEASE = re.compile(r"([0-9]+)\.([0-9]+)(?:\.[0-9]+)?")

_BOARD_ASSETS = {
    "app/web/presentation.js": "d7b53af8db4acc0344c6ff534e7aa3a42b24ee96049fd3bf7a02f226ccf31950",
    "app/web/v2_panel.js": "a367d31f95ac79e48f1ea54fc08640811440a3d1892a80bde31fbc090f8a23bf",
}
_PANEL_IMPORT = "import {humanize} from './presentation.js';\n"
_BOARD_STYLE = (
    "body{font:1rem/1.55 system-ui,sans-serif;max-width:70rem;margin:2rem auto;padding:0 1rem}"
    "section{border-top:1px solid;padding:.6rem 0}dt{font-weight:600}dd,li{overflow-wrap:anywhere}"
    "nav ul{display:flex;flex-wrap:wrap;gap:.5rem 1.25rem;padding:0;list-style:none}"
    "[tabindex='-1']{scroll-margin-block:12px}"
    "a:focus-visible,[tabindex='-1']:focus{outline:3px solid #075985;outline-offset:3px}"
)


class PreflightError(ValueError):
    pass


def _package_key(name):
    return _GAP.sub("-", name).lower()


def _locked_versions(raw):
    versions = {}
    for line in raw.decode("utf-8").splitlines():
        entry = line.strip()
        if not entry or entry.startswith("#"):
            continue
        matched = _PIN.fullmatch(entry)
        if matched is None:
            raise PreflightError("LOCK_FORMAT_UNSUPPORTED")
        name, version = matched.groups()
        name = _package_key(name)
        if name in versions:
            raise PreflightError("LOCK_DUPLICATE_DISTRIBUTION")
        versions[name] = version
    if not versions or "relate-db" not in versions:
        raise PreflightError("LOCK_MISSING_RUNTIME")
    return versions


def _require_glibc():
    library, version = platform.libc_ver()
    release = _GLIBC_RELEASE.fullmatch(version)
    if library != "glibc" or release is None or tuple(map(int, release.groups())) < (2, 17):
        raise PreflightError("GLIBC_2_17_REQUIRED")


def _isolated_site_paths():
    if sys.platform != "linux" or platform.machine() not in ("x86_64", "AMD64"):
        raise PreflightError("LINUX_X86_64_REQUIRED")
    if sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 12):
        raise PreflightError("CPYTHON_3_12_REQUIRED")
    _require_glibc()
    if sys.prefix == sys.base_prefix or not sys.flags.isolated:
        raise PreflightError("VENV_ISOLATED_INTERPRETER_REQUIRED")
    prefix = Path(sys.prefix).resolve(strict=True)
    cfg = prefix / "pyvenv.cfg"
    settings = [
        value.strip().lower()
        for line in cfg.read_text(encoding="utf-8").splitlines()
        for name, separator, value in (line.partition("="),)
        if separator and name.strip().lower() == "include-system-site-packages"
    ]
    if settings != ["false"]:
        raise PreflightError("VENV_GLOBAL_PACKAGES_ENABLED")
    paths = {Path(sysconfig.get_path(name)).resolve(strict=True) for name in ("purelib", "platlib")}
    if not all(path.is_relative_to(prefix) for path in paths):
        raise PreflightError("VENV_PACKAGE_PATH_UNPROVEN")
    return tuple(map(str, sorted(paths)))


def _preflight(root, expected_sha256):
    raw = (root / "requirements.lock").read_bytes()
    if not _SHA256.fullmatch(expected_sha256) or sha256(raw).hexdigest() != expected_sha256:
        raise PreflightError("LOCK_DIGEST_MISMATCH")
    locked = _locked_versions(raw)
    installed = {}
    for item in distributions(path=_isolated_site_paths()):
        name = item.metadata.get("Name")
        if not name:
            continue
        name = _package_key(name)
        if name in locked:
            if name in installed:
                raise PreflightError("VENV_DUPLICATE_DISTRIBUTION")
            installed[name] = item.version
    if installed != locked:
        raise PreflightError("VENV_LOCKED_VERSIONS_MISMATCH")
    source = root / "app" / "src"
    if not source.is_dir() or source.resolve(strict=True) != source:
        raise PreflightError("CANDIDATE_SOURCE_MISSING")
    return source, installed


def _inline_hash(source):
    return "'sha256-" + b64encode(sha256(source.encode("utf-8")).digest()).decode("ascii") + "'"


def _load_local_board(root):
    sources = []
    for name, digest in _BOARD_ASSETS.items():
        path = root / name
        if path.resolve(strict=True) != path or not path.is_file():
            raise PreflightError("LOCAL_BOARD_ASSET_MISMATCH")
        with path.open("rb") as stream:
            raw = stream.read(65_537)
        if len(raw) > 65_536 or sha256(raw).hexdigest() != digest:
            raise PreflightError("LOCAL_BOARD_ASSET_MISMATCH")
        sources.append(raw.decode("utf-8"))
    helpers, panel = sources
    helpers = re.sub(r"^export function ", "function ", helpers, flags=re.MULTILINE)
    panel = panel.removeprefix(_PANEL_IMPORT).replace("export function renderV2Panel(", "function renderV2Panel(", 1)

    def render(view):
        # Callers pass the projection of a fixture replay or verified closed snapshot.
        if (type(view) is not dict or view.get("kind") != "NEUTRAL_DECISION_CENTER"
                or view.get("evidence_origin") != "fictional_fixture"):
            raise PreflightError("LOCAL_BOARD_VIEW_MISMATCH")
        payload = json.dumps(view, sort_keys=True, ensure_ascii=True, allow_nan=False)
        literal = json.dumps(payload).replace("<", r"\u003c")
        script = (
            "\n(() => {\nconst {humanize} = (() => {\n" + helpers + "\nreturn {humanize};\n})();\n" + panel
            + "\nconst view = JSON.parse(" + literal + ");\n"
            "renderV2Panel(document.getElementById('board'), {neutralReplay: view});\n})();\n"
        )
        policy = (
            "default-src 'none'; base-uri 'none'; form-action 'none'; "
            f"script-src {_inline_hash(script)}; style-src {_inline_hash(_BOARD_STYLE)}"
        )
        snapshot = ""
        if view.get("observation_origin") == "CLOSED_FIXTURE_SNAPSHOT":
            snapshot = ("<p>Read-only snapshot. Current decision refers to the saved fixture at its recorded cutoff.</p>\n")
        return (
            '<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
            f'<meta http-equiv="Content-Security-Policy" content="{policy}">\n'
            '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
            f'<title>ProofGate Local Decision Center</title>\n<style>{_BOARD_STYLE}</style>\n'
            f'</head>\n<body>\n{snapshot}<main id="board"><p>Verification view unavailable.</p></main>\n'
            f'<script>{script}</script>\n</body>\n</html>'
        )

    return render


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    root = Path(__file__).resolve().parents[2]
    if argv and argv[0] == "a1-local":
        if root.name != "source" or root.parent / "venv" != Path(sys.prefix).resolve() or not sys.flags.isolated:
            print(json.dumps({"status": "ERROR", "code": "A1_INSTALLED_INTERPRETER_REQUIRED"}))
            return 2
        sys.path.insert(0, str(root / "app" / "src"))
        from proofgate.a1_local import main as run_a1

        return run_a1(root.parent, main, argv[1:])

    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("preflight", "plan", "replay", "inspect", "validate-pack"),
                        default="preflight")
    parser.add_argument("--draft-pack", choices=("compras", "devops"),
                        help="Validate the selected v3 draft shipped in the private A1 profile.")
    parser.add_argument("--lock-sha256", required=True, help="Expected digest from the installation manifest")
    parser.add_argument("--view", choices=("report", "decision-center"), default="report",
                        help="Optional passive stdout view for replay or inspect.")
    parser.add_argument("--local-board", action="store_true", help="Show the passive decision center as local HTML.")
    parser.add_argument("--data-dir", type=Path, help="New replay directory or existing closed fixture for inspection")
    parser.add_argument("--run-id", help="Closed fixture report identifier for inspection")
    parser.add_argument("--report-sha256", help="Expected SHA-256 of the retained fixture report")
    parser.add_argument("--store-sha256", help="Expected SHA-256 of the retained fixture store")
    parser.add_argument("--benchmark-evidence", type=Path, help="Private directory of existing benchmark evidence")
    parser.add_argument("--benchmark-review-sha256", help="SHA-256 of review.json held separately")
    parser.add_argument("--candidate-sha", help="Candidate commit from the verified source inventory")
    parser.add_argument("--candidate-tree", help="Candidate tree from the verified source inventory")
    args = parser.parse_args(argv)
    if (args.mode == "validate-pack") != (args.draft_pack is not None):
        parser.error("--mode validate-pack and --draft-pack must be used together")
    fixture_mode = args.mode in ("replay", "inspect")
    if args.local_board and (not fixture_mode or args.view != "decision-center"):
        parser.error("--local-board requires --mode replay or inspect with --view decision-center")
    if args.view != "report" and not fixture_mode:
        parser.error("--view decision-center requires replay or inspect")
    if args.mode == "inspect" and any(value is not None for value in (
        args.benchmark_evidence, args.benchmark_review_sha256, args.candidate_sha, args.candidate_tree,
    )):
        parser.error("inspect shows fixture evidence only")
    if fixture_mode != (args.data_dir is not None):
        parser.error("--data-dir is required only for replay or inspect")
    inspect_inputs = (args.run_id, args.report_sha256, args.store_sha256)
    if args.mode == "inspect" and not all(inspect_inputs):
        parser.error("inspect requires --run-id, --report-sha256 and --store-sha256")
    if args.mode != "inspect" and any(value is not None for value in inspect_inputs):
        parser.error("report and store pins are only accepted for inspect")
    try:
        source, installed = _preflight(root, args.lock_sha256)
    except PreflightError as error:
        print(json.dumps({"status": "ERROR", "code": str(error)}))
        return 2
    except (OSError, UnicodeError):
        print(json.dumps({"status": "ERROR", "code": "LOCAL_INPUT_UNAVAILABLE"}))
        return 2
    if args.mode == "preflight":
        print(json.dumps({"status": "ENVIRONMENT_MATCH", "lock_sha256": args.lock_sha256,
                          "relate_db": installed["relate-db"], "product_execution": "NOT_RUN"}, sort_keys=True))
        return 0

    sys.path.insert(0, str(source))
    from proofgate.__main__ import dispatch

    if args.mode == "validate-pack":
        draft = root / "app" / "fixtures" / "packs" / args.draft_pack / "3"
        return dispatch(["catalog-validate", "--pack-dir", str(draft)])

    if args.mode == "inspect":
        command = ["inspect-document", "--data-dir", str(args.data_dir), "--run-id", args.run_id,
                   "--report-sha256", args.report_sha256, "--store-sha256", args.store_sha256, "--view", args.view]
    else:
        command = ["demo", "--pack", "fixture_document", "--scenario", "document-revision", "--mode", args.mode]
        if args.data_dir is not None:
            command.extend(("--data-dir", str(args.data_dir), "--view", args.view))
    if args.local_board:
        if args.mode == "inspect":
            from proofgate.demo_v2_inspect import main as run_document
        else:
            from proofgate.demo_v2 import main as run_document

        try:
            render = _load_local_board(root)
        except PreflightError as error:
            print(json.dumps({"status": "ERROR", "code": str(error)}))
        except (OSError, UnicodeError):
            print(json.dumps({"status": "ERROR", "code": "LOCAL_BOARD_ASSET_UNAVAILABLE"}))
        else:
            def present(view):
                if args.benchmark_evidence is not None and all(
                    (args.benchmark_review_sha256, args.candidate_sha, args.candidate_tree)
                ):
                    from proofgate_benchmark.v2_board import board_benchmark

                    fixture = root / "app/fixtures/packs/fixture_document/1/manifest.json"
                    try:
                        fixture_sha256 = sha256(fixture.read_bytes()).hexdigest()
                    except OSError:
                        experiment = "NOT_MEASURED"
                    else:
                        experiment = board_benchmark(
                            args.benchmark_evidence, review_sha256=args.benchmark_review_sha256,
                            candidate_sha=args.candidate_sha, tree_sha=args.candidate_tree, lock_sha256=args.lock_sha256,
                            fixture_sha256=fixture_sha256, view=view,
                        )
                    view = view | {"experiment": experiment}
                sys.stdout.buffer.write((render(view) + "\n").encode("utf-8"))

            try:
                return run_document(command[1:], present=present)
            except PreflightError as error:
                print(json.dumps({"status": "ERROR", "code": str(error)}))
        return 2
    return dispatch(command)


if __name__ == "__main__":
    raise SystemExit(main())
