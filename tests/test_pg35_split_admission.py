"""Inert v3 test-admission documents with both original interpreter partitions."""

from dataclasses import asdict, replace
import json
import unittest

from proofgate_graph.pg35_authority import AdmissionError, SplitTestOriginals, SplitTestPolicy
from test_pg35_manual_admission import (
    END, FINISH, ORACLE, ORACLE_PATH, REVISION, START, SUITE, canonical, digest, fixture, verified,
)

PORTABLE = "2" * 64
PYTHON_SHA = "3" * 64
RUN_ID = "split-run"
BASE = "/fixture/base/bin/python"
VENV = "/retained-runtime/ci-local-001/venv/bin/python"
SUITE_ARGS = ["-s", "-B", "-m", "unittest", "-v"]


def _bytes(value):
    return canonical(value).encode()


def split_fixture(*, alter=None):
    claim, options = fixture()
    manifest_subject = asdict(REVISION) | {"git_files": 100, "executable_files": 1}
    oracle = {"path": ORACLE_PATH, "sha256": "4" * 64}
    source = {"path": "app/src/example.py", "sha256": "5" * 64, "eligible": [1, 2, 3]}
    lanes, records, plan_lanes = {}, {}, {}
    logs = {"base": b"base original log", "venv": b"venv original log"}
    for name, version, executable, hits in (
        ("base", "base-cpython-3.12.14", BASE, [1, 2]),
        ("venv", "locked-venv-cpython-3.12.14", VENV, [2]),
    ):
        cases = [f"example.{name}"]
        actual = [executable, "-s", "-B", "/producer/pg35_split_worker.py", name, *cases]
        plan_lanes[name] = {"interpreter": version, "unittest_options": SUITE_ARGS, "case_ids": cases, "expected": 1}
        observed = {"case_results": {cases[0]: "PASSED"},
                    "line_inventory": {"version": 1, "scheme": "cpython-3.12-line-table-v1",
                                       "files": [source | {"executed": hits}]}}
        header = {"slot": "C0", "lane": name, "run_id": RUN_ID, "exit_code": 0,
                  "argv": [version, *SUITE_ARGS, *cases], "log_sha256": digest(logs[name]),
                  "started_at": START, "finished_at": FINISH}
        lanes[name] = header | observed
        records[name] = header | {"actual_argv": actual, "diagnostic": None,
                                  "observation": {"complete": True, "tests_run": 1, **observed}}
    plan = {"schema": "pg35.runner-preparation/v1", "retained_sha256": {"specs/oraculo-C04-A1-propuesto.json": ORACLE},
            "subjects": {"C0": {"subject": manifest_subject, "suite_sha256": SUITE,
                                "retained_regression_oracle": oracle, "sources": [source], "lanes": plan_lanes}}}
    capture = {"schema": "pg35.split-capture/v1", "slot": "C0", "plan_sha256": digest(_bytes(plan)), "lanes": lanes}
    coverage = {"version": 1, "covered_lines": 2, "total_lines": 3}
    summary = {"status": "CAPTURE_VERIFIED", "subject": manifest_subject, "run_id": RUN_ID, "case_count": 2,
               "regression_oracle": oracle, "proposed_c04_oracle_sha256": ORACLE,
               "coverage": {"covered_lines": 2, "total_lines": 3}}
    collection = {"schema": "pg35.split-producer-run/v1", "status": "INCOMPLETE", "subjects": {"C0": summary},
                  "producer": {"commit_sha": "6" * 40, "tree_sha": "7" * 40},
                  "producer_execution": "OBSERVED", "provenance": "UNVERIFIED", "admission": "NOT_EVALUATED",
                  "finished_at": FINISH, "portable_manifest_sha256": PORTABLE, "plan_sha256": digest(_bytes(plan)),
                  "runtime_inputs": {"python_binary_sha256": PYTHON_SHA}}
    if alter is not None:
        alter(plan, capture, records, coverage, collection)
    plan_pin = digest(_bytes(plan))
    capture["plan_sha256"] = collection["plan_sha256"] = plan_pin
    summary.update(capture_sha256=digest(_bytes(capture)), coverage_sha256=digest(_bytes(coverage)))
    collection_raw = _bytes(collection)
    binding = options["binding"]
    origin = replace(binding.origin, manifest_sha256=digest(collection_raw))
    raw = canonical({"revision": asdict(REVISION), "origin": asdict(origin), "report_sha256": digest(_bytes(capture)),
                     "payload": {"result": "PASS", "coverage_pct": 66}})
    binding = replace(binding, origin=origin, evidence_sha256=digest(raw))
    record = options["record"] | {"raw_content": raw, "content_hash": digest(raw)}
    claim.update(version=3, binding=asdict(binding), source=claim["source"] | {"content_hash": digest(raw)})
    claim["review"].update(report_sha256=digest(_bytes(capture)),
                           coverage={"raw": canonical(coverage), "sha256": digest(_bytes(coverage)), "percent": 66})
    policy = SplitTestPolicy(
        workspace_id=binding.workspace_id, session_id=binding.session_id, scope_id=binding.scope_id,
        revision=binding.revision, reviewer_id="reviewer", authority_version_id="review-grant",
        valid_from=START, valid_to=END, suite_sha256=SUITE, oracle_sha256=ORACLE, expected_tests=2,
        runner_id="producer", slot="C0", plan_sha256=plan_pin, portable_manifest_sha256=PORTABLE,
        producer_commit="6" * 40, producer_tree="7" * 40, base_python=BASE, python_binary_sha256=PYTHON_SHA,
    )
    originals = SplitTestOriginals(_bytes(plan), collection_raw, _bytes(capture), _bytes(coverage),
                                   _bytes(records["base"]), _bytes(records["venv"]), logs["base"], logs["venv"],
                                   _bytes(records["base"]["observation"]), _bytes(records["venv"]["observation"]))
    claim["manual"]["originals"] = {name: digest(raw) for name, raw in originals.by_name().items()}
    return claim, options | {"binding": binding, "record": record, "manual_policy": policy, "originals": originals}


class SplitAdmissionTests(unittest.TestCase):
    def test_separate_originals_and_shared_denominator_require_independent_review(self):
        claim, options = split_fixture()
        self.assertEqual(verified(claim, options).coverage_pct, 66)
        with self.assertRaisesRegex(AdmissionError, "PG35_ATTESTATION_UNTRUSTED"):
            verified(claim, options, pinned=False)

    def test_changed_log_and_wrong_slot_fail(self):
        claim, options = split_fixture()
        with self.assertRaisesRegex(AdmissionError, "PG35_SPLIT_ORIGINAL_MISMATCH"):
            verified(claim, options | {"originals": replace(options["originals"], venv_log=b"crossed")})
        with self.assertRaises(AdmissionError):
            verified(claim, options | {"manual_policy": replace(options["manual_policy"], slot="C1")})

    def test_changed_or_incomplete_originals_cannot_admit(self):
        alterations = (
            lambda p, c, r, v, a: c["lanes"].pop("base"),
            lambda p, c, r, v, a: c["lanes"]["base"]["case_results"].clear(),
            lambda p, c, r, v, a: p["subjects"]["C0"]["lanes"]["base"]["case_ids"].append("example.base"),
            lambda p, c, r, v, a: c["lanes"]["venv"].update(run_id="other"),
            lambda p, c, r, v, a: r["base"]["actual_argv"].__setitem__(0, "/wrong/python"),
            lambda p, c, r, v, a: c["lanes"]["base"]["line_inventory"]["files"][0].update(executed=[4]),
            lambda p, c, r, v, a: v.update(total_lines=30),
            lambda p, c, r, v, a: a["subjects"]["C0"].update(subject={"target": "another-subject"}),
        )
        for alter in alterations:
            with self.subTest(alter=alter), self.assertRaises(AdmissionError):
                verified(*split_fixture(alter=alter))

    def test_optional_legacy_or_missing_originals_fail_for_v3(self):
        claim, options = split_fixture()
        for originals in (None, fixture()[1]["originals"]):
            with self.subTest(originals=type(originals)), self.assertRaises(AdmissionError):
                verified(claim, options | {"originals": originals})
