"""Verify the existing sealed migration fixture using the local inspection CLI."""

from contextlib import contextmanager, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from proofgate.__main__ import dispatch
from proofgate_evidence import integrity
from proofgate_evidence.integrity import EvidenceError
from proofgate_execution import ledger
from proofgate_graph import migration


FIXTURE = os.environ.get("PROOFGATE_PG06_SEALED_PAIR")
SOURCE_PIN = "d6d85a247dadff7ad800dc769333361bd7c4f376127d8f05df4d359283694337"
REPORT_PIN = "e7e5b5c6d9c0681acb40a2e4b34f0b73d571d2ede93227ac4a57e79c08d80437"


@unittest.skipUnless(FIXTURE, "independently sealed migration pair not provisioned")
class DeliveredPreviewTests(unittest.TestCase):
    def setUp(self):
        self.original = Path(FIXTURE) / "original-dossier"
        self.preview = Path(FIXTURE) / "preview"
        self.files_before = self.fingerprints()
        self.addCleanup(lambda: self.assertEqual(self.fingerprints(), self.files_before))

    def fingerprints(self):
        return {leaf: sha256(leaf.read_bytes()).hexdigest()
                for root in (self.original, self.preview) for leaf in sorted(root.iterdir())}

    def arguments(self, source_pin=SOURCE_PIN, report_pin=REPORT_PIN, extra_args=()):
        return ["migrate-copy", "--input-bundle", str(self.original), "--manifest-sha256", source_pin,
                "--verify-preview", str(self.preview), "--report-sha256", report_pin, *extra_args]

    def verify(self, source_pin=SOURCE_PIN, report_pin=REPORT_PIN, extra_args=()):
        return subprocess.run(
            [sys.executable, "-B", "-m", "proofgate", *self.arguments(source_pin, report_pin, extra_args)],
            capture_output=True, text=True, check=False, timeout=30,
        )

    def test_reopens_original_and_delivered_preview_and_matches_exact_seal(self):
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
        reported = json.loads(result.stdout)
        sealed = json.loads((self.preview / "migration-report.json").read_bytes())
        self.assertEqual(reported.pop("original_recheck"),
                         {"status": "MATCHED", "files": sorted({integrity.MANIFEST, *integrity.FILES})})
        self.assertEqual(reported, sealed | {"status": "verified_preview"})
        self.assertEqual(reported["activation"], "none")
        self.assertEqual(reported["ledger_before"], reported["ledger_after"])
        self.assertEqual(reported["ledger_after"]["receipts"], 1)
        self.assertEqual(reported["id_map"], json.loads((self.preview / "id-map.json").read_bytes()))

    def test_final_recheck_reads_each_original_document_after_the_preview(self):
        inspect_preview = migration._verify_preview
        read_leaf = integrity._read_leaf

        for altered in integrity.DOCUMENTS:
            with self.subTest(document=altered):
                after_preview = False

                def inspect_then_allow_injection(*args):
                    nonlocal after_preview
                    result = inspect_preview(*args)
                    after_preview = True
                    return result

                def observe_leaf(directory, name, **kwargs):
                    raw = read_leaf(directory, name, **kwargs)
                    if after_preview and name == altered:
                        # Change the observed bytes at the same size, never the fixture.
                        return bytes([raw[0] ^ 1]) + raw[1:]
                    return raw

                output = StringIO()
                with (patch.object(migration, "_verify_preview", side_effect=inspect_then_allow_injection),
                      patch.object(integrity, "_read_leaf", side_effect=observe_leaf),
                      redirect_stdout(output)):
                    status = dispatch(self.arguments())
                self.assertTrue(after_preview)
                self.assertEqual(status, 1)
                self.assertEqual(json.loads(output.getvalue()),
                                 {"status": "error", "error": {"code": "MIGRATION_INPUT_CHANGED"}})

    def test_preview_requires_an_exact_integer_ledger_layout_revision(self):
        native_open = migration.RelateStore._open

        for revision in (True, "1", 1.0):
            with self.subTest(value=revision, kind=type(revision).__name__):
                preview_reads = []

                @contextmanager
                def observe_marker(path, *, read_only=False):
                    self.assertTrue(read_only)
                    with native_open(path, read_only=read_only) as connection:
                        if path.parent.resolve() != self.preview.resolve():
                            yield connection
                            return

                        def execute(query, *args, **kwargs):
                            preview_reads.append(query)
                            result = connection.execute(query, *args, **kwargs)
                            if query != ledger._READ_MARKER:
                                return result
                            [row] = result.data()
                            marker = row["marker"]
                            self.assertIs(type(marker["layout_revision"]), int)
                            rows = [{"marker": marker | {"layout_revision": revision}}]
                            return SimpleNamespace(data=lambda: rows)

                        yield SimpleNamespace(execute=execute)

                output = StringIO()
                with patch.object(migration.RelateStore, "_open", side_effect=observe_marker), redirect_stdout(output):
                    status = dispatch(self.arguments())
                self.assertEqual((status, json.loads(output.getvalue())),
                                 (1, {"status": "error", "error": {"code": "MIGRATION_PREVIEW_INTEGRITY"}}))
                self.assertEqual(preview_reads[-1], ledger._READ_MARKER)

    def test_requires_both_independent_pins(self):
        for source, report, code in (
            ("0" * 64, REPORT_PIN, "SOURCE_MANIFEST_MISMATCH"),
            (SOURCE_PIN, "0" * 64, "MIGRATION_REPORT_MISMATCH"),
        ):
            with self.subTest(code=code):
                result = self.verify(source, report)
                self.assertEqual((result.returncode, json.loads(result.stdout)),
                                 (1, {"status": "error", "error": {"code": code}}))

    def test_valid_report_cannot_cover_an_unrelated_map(self):
        read_leaf = migration._read_leaf

        def different_map(directory, name, **kwargs):
            if name == migration.ID_MAP:
                return b"{}"
            return read_leaf(directory, name, **kwargs)

        with patch.object(migration, "_read_leaf", side_effect=different_map):
            with self.assertRaisesRegex(EvidenceError, "MIGRATION_ID_MAP_MISMATCH"):
                self.inspect()

    def test_unrelated_preview_store_digest_is_rejected_before_native_open(self):
        original = self.files_before[self.original / migration.STORE]
        with (patch.object(migration, "_store_seal", side_effect=((original,), ("0" * 64,))),
              patch.object(migration, "_read_original") as read_original):
            with self.assertRaisesRegex(EvidenceError, "MIGRATION_PREVIEW_STORE_MISMATCH"):
                self.inspect()
            read_original.assert_not_called()

    def inspect(self):
        return migration.verify_closed_preview(self.original, self.preview, expected_manifest_sha256=SOURCE_PIN,
                                               expected_report_sha256=REPORT_PIN)

    def test_read_only_and_creation_modes_are_mutually_exclusive(self):
        result = self.verify(extra_args=("--output", str(self.preview)))
        self.assertEqual(result.returncode, 2)
        self.assertIn("not allowed with argument", result.stderr)
        self.assertEqual(result.stdout, "")
