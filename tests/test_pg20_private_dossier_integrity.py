"""Verify a fixed fictional documentary dossier through the local owner entry."""

from dataclasses import replace
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from proofgate_evidence.integrity import EvidenceError
from proofgate_evidence.v2_dossier import (
    HistoricalCheckObservation, HistoricalDossierPins, HistoricalVerifyProjection, prepare_historical_dossier,
)
from proofgate_evidence.v2_dossier_files import read_private_historical_dossier
from proofgate_evidence.v2_manifest import HistoricalMetadataManifest, HistoricalRuntimePins


_FIXTURE = Path(__file__).with_name("fixtures") / "pg20_verify_documents"
_MANIFEST_SHA = "409dff0ac9b12b17bf82aa2f98d9e0fdc181487232068065f74a6e159879f858"
_CHECK_ID = "6ddd34ae773e2c001ac40a0186c1b7e64786cd537aeef6eb32b9bc0ffe2efc9e"
_HEADER_SHA = "3ff4cbe5e6e212f8da0f6bc9bfd4527a7c90155121af37826eb59d4865e43cd9"
_LOCK_SHA = "f062c7880026d8e21036110cfd3f3b6115bd64b5f3bac2ccfab160f633e24484"
_RUNTIME = HistoricalRuntimePins("proofgate.declarative.v2", 1, 1, "3.12.14", "1.2.0", _LOCK_SHA)
_PINS = HistoricalDossierPins("doc-fixture-workspace", "doc-fixture-session", "DOCUMENTS", _HEADER_SHA, _RUNTIME)


class PrivateDossierIntegrityTests(TestCase):
    def setUp(self):
        directory = Path(self.enterContext(TemporaryDirectory(prefix="pg20 private dossier ")))
        self.root = directory / "custody"
        self.root.mkdir(mode=0o700)
        # The older immutable test record used a placeholder identity. Build
        # the positive fixture from a check with a canonical native identity.
        header = HistoricalMetadataManifest((_FIXTURE / "verify-header.json").read_bytes(), _HEADER_SHA)
        observation = HistoricalCheckObservation(
            _CHECK_ID, "reviewer_intent", 1, "f" * 64, "PASS", "0" * 64,
        )
        dossier = prepare_historical_dossier(
            HistoricalVerifyProjection(header, (observation,), "d" * 64), pins=_PINS,
        )
        self.assertEqual(dossier.manifest_sha256, _MANIFEST_SHA)
        self.child = self.root / _MANIFEST_SHA
        self.child.mkdir(mode=0o700)
        for name, raw in dossier.files:
            (self.child / name).write_bytes(raw)

    def read(self, pins=_PINS):
        return read_private_historical_dossier(self.root, manifest_sha256=_MANIFEST_SHA, pins=pins)

    def cli(self, **overrides):
        options = {
            "root": self.root, "manifest-sha256": _MANIFEST_SHA, "header-sha256": _HEADER_SHA,
            "workspace-id": _PINS.workspace_id, "session-id": _PINS.session_id, "scope-id": _PINS.scope_id,
            "evaluator-version": _RUNTIME.evaluator_version, "core-contract-version": _RUNTIME.core_contract_version,
            "operator-registry-version": _RUNTIME.operator_registry_version,
            "python-version": _RUNTIME.python_version, "relate-version": _RUNTIME.relate_version,
            "software-lock-sha256": _LOCK_SHA,
        } | overrides
        args = [item for name, value in options.items() if value is not None for item in (f"--{name}", str(value))]
        return subprocess.run([sys.executable, "-B", "-m", "proofgate", "verify-dossier", *args],
                              capture_output=True, text=True, timeout=15, check=False)

    def assert_rejected(self, result, error):
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertEqual(json.loads(result.stdout), {"status": "error", "error": {"code": error}})

    def test_command_verifies_only_the_three_custodied_leaves(self):
        self.addCleanup(self.child.chmod, 0o700)
        for path in self.child.iterdir():
            path.chmod(0o400)
        self.child.chmod(0o500)

        def inventory():
            return {p.name: (p.read_bytes(), stat.S_IMODE(p.stat().st_mode), p.stat().st_mtime_ns)
                    for p in self.child.iterdir()}

        before = inventory()
        result = self.cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertEqual(json.loads(result.stdout), {"status": "DOCUMENT_INTEGRITY_VERIFIED"})
        self.assertEqual(inventory(), before)
        self.assertEqual({p.name for p in self.root.iterdir()}, {_MANIFEST_SHA})

    def test_exact_custody_context_cut_pin_and_software_are_required(self):
        for flags, expected in (
            ({"session-id": "another-fixture-session"}, "V2_HISTORICAL_METADATA_CONTEXT_MISMATCH"),
            ({"scope-id": "OTHER"}, "V2_HISTORICAL_METADATA_CONTEXT_MISMATCH"),
            ({"header-sha256": "4" * 64}, "V2_HISTORICAL_METADATA_DIGEST_MISMATCH"),
            ({"relate-version": "1.2.1"}, "V2_HISTORICAL_METADATA_NONCANONICAL"),
            ({"evaluator-version": "other-evaluator"}, "V2_HISTORICAL_RUNTIME_INCOMPATIBLE"),
        ):
            with self.subTest(flags=tuple(flags)):
                self.assert_rejected(self.cli(**flags), expected)
        omitted = self.cli(**{"header-sha256": None})
        self.assertEqual(omitted.returncode, 2)
        self.assertIn("--header-sha256", omitted.stderr)
        self.assertEqual(omitted.stdout, "")

    def fixture_with_runtime(self, **runtime):
        """Encode inert versions with matching leaf and manifest hashes."""
        def encoded(value):
            return (json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode()

        header = json.loads((self.child / "verify-header.json").read_bytes())
        observations = json.loads((self.child / "verification.json").read_bytes())
        manifest = json.loads((self.child / "manifest.json").read_bytes())
        header["runtime_pins"].update(runtime)
        if "evaluator_version" in runtime:
            header["decision"]["evaluator_version"] = runtime["evaluator_version"]
        header_bytes = encoded(header)
        header_pin = sha256(header_bytes).hexdigest()
        observations["header_sha256"] = header_pin
        files = {"verify-header.json": header_bytes, "verification.json": encoded(observations)}
        for member in manifest["files"]:
            raw = files[member["path"]]
            member.update(sha256=sha256(raw).hexdigest(), size_bytes=len(raw))
        files["manifest.json"] = encoded(manifest)
        manifest_pin = sha256(files["manifest.json"]).hexdigest()
        root = self.root / manifest_pin
        root.mkdir(mode=0o700)
        for name, raw in files.items():
            (root / name).write_bytes(raw)
        flags = {name.replace("_", "-"): value for name, value in runtime.items()}
        return flags | {"manifest-sha256": manifest_pin, "header-sha256": header_pin}

    def test_unknown_evaluation_contract_is_rejected_even_when_all_custody_pins_match(self):
        code = "V2_HISTORICAL_RUNTIME_INCOMPATIBLE"
        for version in (
            {"evaluator_version": "fixture-unknown-evaluator"},
            {"core_contract_version": 2},
            {"operator_registry_version": 2},
        ):
            with self.subTest(declared_contract=version):
                flags = self.fixture_with_runtime(**version)
                child = self.root / flags["manifest-sha256"]
                before = {p.name: p.read_bytes() for p in child.iterdir()}
                self.assert_rejected(self.cli(**flags), code)
                routes = self.cli(**flags, **{"routes-sha256": "1" * 64})
                self.assertEqual(routes.returncode, 1, routes.stderr)
                self.assertEqual(json.loads(routes.stdout), {"status": "INCOMPLETE", "error": {"code": code}})
                self.assertEqual({p.name: p.read_bytes() for p in child.iterdir()}, before)

    def test_documentary_verification_preserves_recorded_environment_pins(self):
        flags = self.fixture_with_runtime(python_version="3.12.13", relate_version="1.2.1",
                                          software_lock_sha256="2" * 64)
        result = self.cli(**flags)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {"status": "DOCUMENT_INTEGRITY_VERIFIED"})

    def test_changed_or_missing_document_fails_without_creating_files(self):
        item = self.child / "verification.json"
        item.write_bytes(item.read_bytes() + b" ")
        self.assert_rejected(self.cli(), "V2_DOSSIER_MANIFEST_MISMATCH")
        item.unlink()
        self.assert_rejected(self.cli(), "BUNDLE_ENTRY_MISSING")
        self.assertEqual({p.name for p in self.child.iterdir()}, {"manifest.json", "verify-header.json"})

    def test_private_root_child_and_exact_inventory_are_required(self):
        for where in (self.root, self.child):
            with self.subTest(path=where.name):
                where.chmod(0o755)
                try:
                    self.assert_rejected(self.cli(), "V2_DOSSIER_PRIVATE_DIRECTORY_REQUIRED")
                finally:
                    where.chmod(0o700)
        (self.child / "unrelated.json").write_text("{}")
        self.assert_rejected(self.cli(), "UNDECLARED_BUNDLE_ENTRY")
        self.assert_rejected(self.cli(**{"manifest-sha256": "1" * 64}), "BUNDLE_NOT_FOUND")

    def test_reader_opens_child_from_live_root_descriptor(self):
        original = os.open
        checked = []

        def observe(path, flags, *args, **kwargs):
            if path == _MANIFEST_SHA:
                descriptor = kwargs["dir_fd"]
                info = os.fstat(descriptor)
                checked.append((info.st_dev, info.st_ino, flags))
            return original(path, flags, *args, **kwargs)

        with patch("proofgate_evidence.v2_dossier_files.os.open", side_effect=observe):
            result = self.read()
        self.assertEqual(result.manifest_sha256, _MANIFEST_SHA)
        self.assertEqual(len(checked), 1)
        device, inode, flags = checked[0]
        self.assertEqual((device, inode), (self.root.stat().st_dev, self.root.stat().st_ino))
        self.assertEqual(flags & os.O_ACCMODE, os.O_RDONLY)
        self.assertEqual(flags & (os.O_DIRECTORY | os.O_NOFOLLOW), os.O_DIRECTORY | os.O_NOFOLLOW)

    def test_reader_rejects_unrelated_header_reference(self):
        with self.assertRaises(EvidenceError) as failure:
            self.read(replace(_PINS, header_sha256="1" * 64))
        self.assertEqual(failure.exception.code, "V2_HISTORICAL_METADATA_DIGEST_MISMATCH")
