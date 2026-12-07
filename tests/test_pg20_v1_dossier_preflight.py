"""Exercise the local verification entry on the retained fictional v1 dossier."""

from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless
from unittest.mock import patch

from proofgate.evidence import dispatch


_SEALED = os.environ.get("PROOFGATE_PG20_SEALED_DOSSIER")
_MANIFEST_SHA = "d6d85a247dadff7ad800dc769333361bd7c4f376127d8f05df4d359283694337"
_STORE_SHA = "424af249f516844e0a3bdbdce6b66e69f4aa1191a56ff0f521d3ef50d4011e33"
_WORKSPACE = "ddec362e8f0e47938b0889268c4bab77"
_SESSION = "857a230c2dcc458885682260bf76d06c"


def _digest(path):
    return sha256(path.read_bytes()).hexdigest()


def _arguments(directory, **overrides):
    options = {
        "root": directory, "manifest-sha256": _MANIFEST_SHA, "workspace-id": _WORKSPACE,
        "session-id": _SESSION,
    } | overrides
    return ["v1", *(item for name, value in options.items() if value is not None
                    for item in (f"--{name}", str(value)))]


@skipUnless(_SEALED, "Provide the retained PG-06 source dossier (PROOFGATE_PG20_SEALED_DOSSIER)")
class SealedV1DossierTests(TestCase):
    def setUp(self):
        self.source = Path(_SEALED)
        self.assertEqual(_digest(self.source / "manifest.json"), _MANIFEST_SHA)
        self.assertEqual(_digest(self.source / "store.rl"), _STORE_SHA)

    def cli(self, directory=None, **overrides):
        return subprocess.run(
            [sys.executable, "-B", "-m", "proofgate", "verify-dossier",
             *_arguments(directory or self.source, **overrides)],
            capture_output=True, text=True, timeout=15, check=False,
        )

    def assert_rejected(self, result, code):
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertEqual(json.loads(result.stdout), {"status": "error", "error": {"code": code}})

    def copy_dossier(self):
        scratch = Path(self.enterContext(TemporaryDirectory(prefix="pg20 v1 contract ")))
        return shutil.copytree(self.source, scratch / "sealed-copy")

    def test_cli_checks_sealed_original_in_place(self):
        def inventory():
            return {path.name: (_digest(path), path.stat().st_mode, path.stat().st_mtime_ns)
                    for path in self.source.iterdir()}

        before = inventory()
        result = self.cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertEqual(json.loads(result.stdout),
                         {"status": "LEGACY_V1_INTEGRITY_VERIFIED", "format": "proofgate.evidence.v1"})
        self.assertEqual(inventory(), before)

    def test_requires_independent_pin_and_exact_custody_context(self):
        self.assert_rejected(self.cli(**{"manifest-sha256": "a" * 64}), "BUNDLE_MANIFEST_HASH_MISMATCH")
        self.assert_rejected(self.cli(**{"manifest-sha256": "missing"}), "INVALID_BUNDLE_MANIFEST_SHA256")
        for field in ("workspace-id", "session-id"):
            with self.subTest(field=field):
                self.assert_rejected(self.cli(**{field: "other-context"}), "BUNDLE_CONTEXT_MISMATCH")
        omitted = self.cli(**{"manifest-sha256": None})
        self.assertEqual(omitted.returncode, 2)
        self.assertIn("--manifest-sha256", omitted.stderr)
        self.assertEqual(omitted.stdout, "")

    def test_pinned_manifest_still_needs_supported_schema_and_versions(self):
        copy = self.copy_dossier()
        manifest_file = copy / "manifest.json"
        cases = [
            (("schema_version",), "proofgate.evidence.v2", "UNSUPPORTED_BUNDLE_SCHEMA"),
            (("evaluator_version",), "proofgate.evaluator.v2", "EVALUATOR_VERSION_UNAVAILABLE"),
            (("software_versions", "exporter"), "2.0.0", "EXPORTER_VERSION_UNAVAILABLE"),
            (("software_versions", "relate"), "1.2.1", "RELATE_VERSION_UNAVAILABLE"),
            (("software_versions", "exporter"), None, "INVALID_MANIFEST_VERSIONS"),
            (("workspace_id",), None, "BUNDLE_CONTEXT_MISMATCH"),
        ]
        for field, value, code in cases:
            with self.subTest(field=field, value=value):
                manifest = json.loads((self.source / "manifest.json").read_bytes())
                container = manifest if len(field) == 1 else manifest[field[0]]
                if value is None:
                    container.pop(field[-1])
                else:
                    container[field[-1]] = value
                manifest_file.write_text(json.dumps(manifest), encoding="utf-8")
                self.assert_rejected(self.cli(copy, **{"manifest-sha256": _digest(manifest_file)}), code)

    def test_manifest_pin_cannot_hide_an_altered_member_or_nonprivate_directory(self):
        copy = self.copy_dossier()
        member = copy / "receipt.json"
        member.write_bytes(member.read_bytes().replace(b"null", b"true"))
        self.assert_rejected(self.cli(copy), "BUNDLE_HASH_MISMATCH")
        (copy / "receipt.json").write_bytes((self.source / "receipt.json").read_bytes())
        copy.chmod(0o750)
        self.assert_rejected(self.cli(copy), "BUNDLE_PRIVATE_DIRECTORY_REQUIRED")

    def test_dispatch_reads_no_native_store_or_replay(self):
        with patch("proofgate.evidence.replay_bundle", side_effect=AssertionError("no replay")), \
                patch("proofgate.storage.RelateStore._open", side_effect=AssertionError("no Relate open")), \
                patch("builtins.print"):
            self.assertEqual(dispatch("verify-dossier", _arguments(self.source)), 0)
