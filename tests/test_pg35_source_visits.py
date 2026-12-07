"""PG-35 capture parses only pinned native Trivy visit diagnostics."""
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from pg35_source_visits import CaptureError, measure_visits


TIME = "2026-11-28T16:00:00Z"
FILES = {"app.py": {}, 'a "note".txt': {}, "Dockerfile": {}, "empty.txt": {}}


def event(level, name, fields):
    return f"{TIME}\t{level}\t{name}\t{fields}"


def chunk(path, size, rules=105):
    return event("DEBUG", "[secret] scanChunk called",
                 f"file_path={json.dumps(path)} content_len={size} num_rules={rules}")


def config_count(count):
    return event("INFO", "Detected config files", f"num={count}")


class SourceVisitTests(unittest.TestCase):
    def test_deduplicates_secret_chunks_without_counting_dispatch_or_empty_files(self):
        scan = [
            event("DEBUG", "[secret] scanStream called", 'file_path="Dockerfile" buffer_size=65536'),
            chunk("app.py", 3), chunk("app.py", 3), chunk('a "note".txt', 42),
            chunk("empty.txt", 0), chunk("Dockerfile", 20, rules=0), config_count(0),
        ]
        result = measure_visits(scan, FILES)
        self.assertEqual(result["secret"]["observed_paths"], ['a "note".txt', "app.py"])
        self.assertEqual(result["secret"]["unobserved_paths"], ["Dockerfile", "empty.txt"])
        self.assertEqual(result["misconfig"]["status"], "NO_TARGETS")

    def test_configuration_requires_real_diagnostic_path_and_count(self):
        scan = [config_count(1), event("DEBUG", "Scanned config file", 'file_path="Dockerfile"')]
        result = measure_visits(scan, FILES)
        self.assertEqual(result["misconfig"]["observed_paths"], ["Dockerfile"])
        self.assertEqual(result["misconfig"]["status"], "OBSERVED")
        self.assertEqual(result["secret"]["status"], "NO_VISIT_EVIDENCE")

    def test_unobserved_and_inconsistent_are_never_complete(self):
        self.assertEqual(measure_visits([], FILES)["misconfig"]["status"], "NO_VISIT_EVIDENCE")
        self.assertEqual(measure_visits([config_count(2)], FILES)["misconfig"]["status"], "INCONSISTENT")

    def test_invalid_or_out_of_scope_visit_is_rejected(self):
        cases = [chunk("../outside.py", 8), chunk("/absolute.py", 8),
                 event("DEBUG", "[secret] scanChunk called", 'file_path="app.py" content_len=abc num_rules=10')]
        for row in cases:
            with self.subTest(row=row), self.assertRaises(CaptureError):
                measure_visits([row], FILES)

    def test_unfamiliar_log_messages_and_unrelated_findings_do_not_count(self):
        rows = [event("DEBUG", "[rego] Scanning inputs", "count=1"),
                event("DEBUG", "[secret] Using streaming scanner", 'file_path="app.py"'), config_count(0)]
        self.assertEqual(measure_visits(rows, FILES)["secret"]["observed_paths"], [])
