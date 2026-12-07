"""Exercise the local board route without running the retained VERIFY again."""

from contextlib import redirect_stdout
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from io import BytesIO, StringIO, TextIOWrapper
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from proofgate import demo_v2, demo_v2_run


ROOT = Path(__file__).resolve().parents[1]
LAUNCHER = ROOT / "packaging/local/v2_launch.py"
LOCK = "f062c7880026d8e21036110cfd3f3b6115bd64b5f3bac2ccfab160f633e24484"
SEALED = "2955350ddad6c46923c7b6adc30b32ce1ec0fdb8a8770a9de789499971c43c76"
SEALED_PATH = os.environ.get("PROOFGATE_PG24_SEALED_VIEW")


def launcher_module():
    loader = spec_from_file_location("pg24_board_launcher", LAUNCHER)
    module = module_from_spec(loader)
    loader.loader.exec_module(module)
    return module


class LocalLauncherPlatformTests(unittest.TestCase):
    def test_accepts_supported_glibc_releases(self):
        launcher = launcher_module()
        for version in ("2.17", "2.17.1", "2.41"):
            with self.subTest(version=version), patch.object(launcher.platform, "libc_ver",
                                                               return_value=("glibc", version)):
                launcher._require_glibc()

    def test_unproven_glibc_stops_before_inspecting_installed_dependencies(self):
        launcher = launcher_module()
        for library in (("glibc", "2.16"), ("musl", "1.2.5"), ("", ""), ("glibc", "unknown")):
            with (
                self.subTest(library=library),
                patch.object(launcher.platform, "libc_ver", return_value=library),
                patch.object(launcher, "distributions") as packages,
                redirect_stdout(StringIO()) as output,
            ):
                self.assertEqual(launcher.main(["--mode", "preflight", "--lock-sha256", LOCK]), 2)
                self.assertEqual(json.loads(output.getvalue()), {"status": "ERROR", "code": "GLIBC_2_17_REQUIRED"})
                packages.assert_not_called()


class PrivateLocalBoardTests(unittest.TestCase):
    def test_board_cannot_run_in_plan_mode_or_change_the_report_view(self):
        for mode, args in (("plan", []), ("replay", ["--data-dir", "unopened board test"])):
            with self.subTest(mode=mode):
                process = subprocess.run(
                    [sys.executable, "-I", "-B", str(LAUNCHER), "--lock-sha256", LOCK, "--mode", mode,
                     *args, "--local-board"], cwd=ROOT, capture_output=True, text=True, timeout=15,
                )
                self.assertEqual(process.returncode, 2)
                self.assertIn("--local-board requires --mode replay or inspect with --view decision-center", process.stderr)
                self.assertEqual(process.stdout, "")

    def test_current_checkout_loads_the_pinned_passive_renderer(self):
        render = launcher_module()._load_local_board(ROOT)
        html = render({"kind": "NEUTRAL_DECISION_CENTER", "evidence_origin": "fictional_fixture"})
        self.assertIn("Content-Security-Policy", html)
        self.assertIn("[tabindex='-1']{scroll-margin-block:12px}", html)
        self.assertIn('id="board"', html)
        self.assertNotIn("<script src=", html)

    def test_changed_or_missing_renderer_is_rejected(self):
        launcher = launcher_module()
        with TemporaryDirectory(prefix="pg24-assets-") as temporary:
            folder = Path(temporary)
            with self.assertRaises((OSError, ValueError)):
                launcher._load_local_board(folder)
            for name in launcher._BOARD_ASSETS:
                asset = folder / name
                asset.parent.mkdir(parents=True, exist_ok=True)
                asset.write_bytes((ROOT / name).read_bytes())
            (folder / "app/web/v2_panel.js").write_text("/* intentionally changed local test source */")
            with self.assertRaisesRegex(ValueError, "LOCAL_BOARD_ASSET_MISMATCH"):
                launcher._load_local_board(folder)

    @unittest.skipUnless(SEALED_PATH, "independently retained native launcher stdout not provisioned")
    def test_opt_in_launcher_presents_exact_retained_projection_once(self):
        raw = Path(SEALED_PATH).read_bytes()
        self.assertEqual(sha256(raw).hexdigest(), SEALED)
        view = json.loads(raw)
        launcher = launcher_module()
        output = TextIOWrapper(BytesIO(), encoding="ascii")
        self.addCleanup(output.close)
        with TemporaryDirectory(prefix="pg24-local-board-") as temporary:
            fresh = Path(temporary) / "unopened run"
            args = ["--lock-sha256", LOCK, "--mode", "replay", "--view", "decision-center",
                    "--local-board", "--data-dir", str(fresh)]
            with (patch.object(demo_v2, "prepare_document_scenario", autospec=True) as scenario,
                  patch.object(demo_v2_run, "replay_document", autospec=True, return_value=(view, 3)) as replay,
                  redirect_stdout(output)):
                result = launcher.main(args)
            self.assertEqual(result, 3)
            replay.assert_called_once_with(scenario.return_value, fresh, view="decision-center")
            self.assertFalse(fresh.exists())

        html = output.buffer.getvalue().decode("utf-8")
        self.assertIn('<main id="board">', html)
        self.assertNotIn("<script src=", html)
        self.assertIn("default-src 'none'", html)
        body = re.search(r'<script>\n(.*?)\n</script>', html, re.DOTALL)[1]
        self.assertEqual(html.count("</script>"), 1)
        payload = re.search(r"^const view = JSON\.parse\((.*)\);$", body, re.MULTILINE)[1]
        self.assertEqual(json.loads(json.loads(payload)), view)
        target = os.environ.get("PROOFGATE_PG24_TEST_PAGE")
        if target:
            with Path(target).open("x", encoding="utf-8") as stream:
                stream.write(html)


if __name__ == "__main__":
    unittest.main()
