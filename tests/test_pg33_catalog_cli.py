"""Run the fictional catalogue demo through its real CLI."""

import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from proofgate import catalog_cli
from proofgate_packs import load_pack


ROOT = Path(__file__).resolve().parents[1]
PACKS = ROOT / "app/fixtures/packs"


class CatalogDemoCliTests(TestCase):
    def setUp(self):
        self.scratch = Path(self.enterContext(TemporaryDirectory()))
        self.target = self.scratch / "catalog"

    def _run(self, *options):
        return subprocess.run(
            [sys.executable, "-B", "-m", "proofgate", "catalog-demo", "--data-dir", str(self.target), *options],
            cwd=self.scratch, env={**os.environ, "PYTHONPATH": str(ROOT / "app/src")},
            capture_output=True, text=True, timeout=60,
        )

    def _check_catalog(self, version, *options):
        run = self._run(*options)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        report = json.loads(run.stdout)
        self.assertEqual((report["status"], report["evidence_origin"], report["scope_id"]),
                         ("passed", "fictional_fixture", "OPERACIONES"))
        self.assertEqual(report["activations"], report["discoveries"])
        self.assertEqual(len(report["discoveries"]), 2)
        for row in report["discoveries"]:
            pack = row["pack_id"]
            with self.subTest(pack=pack):
                expected = json.loads((PACKS / pack / str(version) / "manifest.json").read_bytes())
                self.assertEqual((row["version"], row["digest"], row["status"]),
                                 (version, expected["manifest_sha256"], "ACTIVE"))
                self.assertEqual(row["action_types"], sorted(expected["action_types"]))
                self.assertTrue(row["event_id"])
        self.assertEqual({row["pack_id"] for row in report["discoveries"]}, {"compras", "devops"})
        self.assertTrue((self.target / report["store_path"]).exists())

    def test_demo_starts_the_native_catalog_with_both_packaged_v3_packs(self):
        self._check_catalog(3, "--fixture-version", "3")

    def test_demo_default_still_uses_both_v1_packs(self):
        self._check_catalog(1)

    def test_unsupported_version_does_not_create_a_workspace(self):
        run = self._run("--fixture-version", "2")
        self.assertEqual(run.returncode, 2)
        self.assertFalse(self.target.exists())

    def test_discordant_pack_identity_stops_before_creating_a_workspace(self):
        swapped = load_pack(PACKS / "devops" / "3")
        with patch("proofgate_packs.load_pack", return_value=swapped), patch("builtins.print") as printed:
            status = catalog_cli.main(["--data-dir", str(self.target), "--fixture-version", "3"])
        self.assertEqual(status, 1)
        self.assertEqual(json.loads(printed.call_args.args[0]),
                         {"status": "error", "error": {"code": "CATALOG_FIXTURE_MISMATCH"}})
        self.assertFalse(self.target.exists())
