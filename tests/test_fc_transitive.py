import json
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from proofgate import fc_transitive as policy
from scripts import fc_dependency_evidence as evidence


class PublicDependencyEvidenceTests(unittest.TestCase):
    def test_relational_impact_matches_the_pinned_runtime_paths_after_reopen(self):
        with TemporaryDirectory() as temp:
            graph = Path(temp) / "dependencies.rl"
            evidence.build_graph(graph)
            result = evidence.inspect(graph)
            self.assertEqual(result, evidence.inspect(graph))
        self.assertEqual(result["affected"], [evidence.ORIGINAL])
        self.assertEqual(result["paths"][evidence.INDEPENDENT], [])
        self.assertEqual(result["paths"][evidence.ORIGINAL], [
            "actions/checkout@4.2.2", "@actions/core@1.10.1", "@actions/http-client@2.2.1", "undici@5.28.4",
        ])
        self.assertEqual(result["paths"][evidence.REPLACEMENT][-1], "undici@5.29.0")
        self.assertEqual(result["advisory_edges"], [{
            "advisory": "GHSA-cxrh-j4jr-qwg3",
            "source_sha256": policy.metadata()["advisory"]["sha256"],
            "affected_version": "5.28.4",
        }])
        self.assertTrue(policy.dependency_review(evidence.ORIGINAL, False))
        self.assertFalse(policy.dependency_review(evidence.ORIGINAL, True))
        self.assertTrue(policy.dependency_review(evidence.REPLACEMENT, True))
        self.assertTrue(policy.dependency_review(evidence.INDEPENDENT, True))

    def test_modified_source_and_altered_manifest_both_fail_closed(self):
        with TemporaryDirectory() as temp, patch.object(policy, "DATA", Path(temp)):
            source = Path(__file__).parents[1] / "docs/final-closure/public-data/checkout"
            shutil.copytree(source, temp, dirs_exist_ok=True)
            advisory = Path(temp) / "advisory.json"
            advisory.write_bytes(advisory.read_bytes() + b" ")
            with self.assertRaisesRegex(ValueError, "Public source SHA-256 mismatch: advisory.json"):
                policy.dependency_review(evidence.ORIGINAL, True)
            manifest = Path(temp) / "manifest.json"
            parsed = json.loads(manifest.read_bytes())
            parsed["snapshots"][evidence.ORIGINAL]["reference"] = "different"
            manifest.write_text(json.dumps(parsed), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Public source SHA-256 mismatch: manifest.json"):
                policy.snapshot(evidence.ORIGINAL)
