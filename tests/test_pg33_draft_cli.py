"""Exercise draft checks without importing a native runtime or changing the fixture."""

from hashlib import sha256
import json
from pathlib import Path
from shutil import copytree
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from proofgate_packs import PackValidationError, load_pack
from proofgate_packs.manifest import validate_publication
from test_pg33_manifest import encode, signed


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "app/fixtures/packs/fixture_document/1"
DIGEST = "fe8fd28be5d62557011c034e0a1a7a5274f3f7438300560abbfa91e67b2182bb"
RULE = "rules/exact.json"
SCHEMA = "actions/document.schema.json"

_AUDITED_START = """
import runpy, sys
forbidden_leaf = sys.argv.pop(1)
sys.argv = ["proofgate", *sys.argv[1:]]
def verify_scope(event, args):
    if event == "import" and args[0].partition(".")[0] in {"relate", "proofgate_graph"}:
        raise AssertionError("native module imported by draft validation")
    if forbidden_leaf and event == "open" and type(args[0]) is str and args[0].endswith(forbidden_leaf):
        raise AssertionError("unexpected draft member was opened")
sys.addaudithook(verify_scope)
runpy.run_module("proofgate", run_name="__main__")
"""


def snapshot(folder):
    return {path.relative_to(folder).as_posix(): sha256(path.read_bytes()).hexdigest()
            for path in folder.rglob("*") if path.is_file() and not path.is_symlink()}


class DraftValidationCliTests(unittest.TestCase):
    def setUp(self):
        self.scratch = Path(self.enterContext(TemporaryDirectory(prefix="pg33-draft-")))
        self.draft = self.scratch / "neutral pack"
        copytree(FIXTURE, self.draft)
        self.manifest = self.draft / "manifest.json"

    def run_cli(self, *, forbid_open=None, folder=None, args=()):
        invocation = [sys.executable, "-B", "-m", "proofgate"]
        if forbid_open is not None:
            invocation = [sys.executable, "-B", "-c", _AUDITED_START, forbid_open]
        return subprocess.run(
            [*invocation, "catalog-validate", "--pack-dir", str(folder or self.draft), *args],
            cwd=self.scratch, capture_output=True, text=True, timeout=15,
        )

    def check_result(self, run, exit_code):
        self.assertEqual(run.returncode, exit_code, run.stdout + run.stderr)
        self.assertEqual(run.stderr, "")
        return json.loads(run.stdout)

    def change(self, change):
        names = json.loads(self.manifest.read_bytes())
        files = {name: json.loads((self.draft / name).read_bytes()) for name in names.pop("files")}
        names.pop("manifest_sha256")
        change(names, files)
        manifest, encoded = signed(names, files)
        self.manifest.write_bytes(manifest)
        for name, content in encoded.items():
            (self.draft / name).write_bytes(content)

    def assert_rejected(self, code, field, **options):
        before = snapshot(self.scratch)
        run = self.run_cli(**options)
        result = self.check_result(run, 1)
        self.assertEqual(snapshot(self.scratch), before)
        self.assertEqual(result, {"status": "DRAFT_INVALID", "diagnostics": [{"code": code, "path": field}]})
        self.assertNotIn(str(self.scratch), run.stdout)

    def test_normal_cli_accepts_document_draft_without_native_module_or_writes(self):
        before = snapshot(self.scratch)
        result = self.check_result(self.run_cli(forbid_open=""), 0)
        self.assertEqual(result, {
            "status": "DRAFT_VALIDATED", "diagnostics": [], "version": 1, "manifest_sha256": DIGEST,
            "counts": {"actions": 1, "evidence_types": 1, "rules": 2, "declared_scopes": 1},
        })
        self.assertEqual(snapshot(self.scratch), before)
        self.assertFalse(list(self.scratch.rglob("*.rl")))

    def test_unknown_operator_reports_field_without_value(self):
        self.change(lambda config, files: files[RULE]["operator"].update(id="unregistered_fixture_operator"))
        self.assert_rejected("OPERATOR_UNKNOWN", "$.rules[1].operator")

    def test_reports_independent_rule_errors_in_manifest_order(self):
        self.change(lambda config, files: (
            files["rules/approval.json"]["params"].update(minimum=0),
            files[RULE]["operator"].update(id="unregistered_fixture_operator"),
        ))
        before = snapshot(self.scratch)
        run = self.run_cli(forbid_open="")
        result = self.check_result(run, 1)
        self.assertEqual(result, {"status": "DRAFT_INVALID", "diagnostics": [
            {"code": "INVALID_FIELD", "path": "$.rules[0].params.minimum"},
            {"code": "OPERATOR_UNKNOWN", "path": "$.rules[1].operator"},
        ]})
        self.assertNotIn("unregistered_fixture_operator", run.stdout)
        self.assertNotIn(str(self.scratch), run.stdout)
        self.assertEqual(snapshot(self.scratch), before)
        self.assertFalse(list(self.scratch.rglob("*.rl")))
        with self.assertRaises(PackValidationError) as original:
            load_pack(self.draft)
        self.assertEqual((original.exception.code, original.exception.path),
                         ("INVALID_FIELD", "$.rules[0].params.minimum"))

    def test_inconsistent_roster_stops_before_rule_diagnostics(self):
        self.change(lambda config, files: (
            files["rules/approval.json"]["params"].update(minimum=0),
            files[RULE]["operator"].update(id="unregistered_fixture_operator"),
            files.update({"rules/unreferenced.json": {"fixture": "unused"}}),
        ))
        self.assert_rejected("FILE_SET_MISMATCH", "$.files", forbid_open="unreferenced.json")

    def test_schema_and_scope_diagnostics_are_structural(self):
        self.change(lambda config, files: files[SCHEMA]["payload"].update(additionalProperties=True))
        self.assert_rejected("SCHEMA_INVALID", "$.action_types[0].schema.payload")
        self.change(lambda config, files: (files[SCHEMA]["payload"].update(additionalProperties=False),
                                           files[RULE]["selector"].update(scopes=["UNDECLARED_SCOPE"])))
        self.assert_rejected("REFERENCE_UNKNOWN", "$.rules[1].selector.scopes")

    def test_selection_diagnostic_does_not_echo_type_identifier(self):
        def change(config, files):
            types = config["evidence_types"]
            types["PrivateFixtureAlias"] = types.pop("document_review")
            files["evidence/review.schema.json"]["selection"] = {
                "mode": "SCOPE_SOURCE", "sources": {"UNDECLARED_SCOPE": "fixture_source"},
            }

        self.change(change)
        self.assert_rejected("REFERENCE_CONTEXT", "$.evidence_types[0].schema.selection.sources")

    def test_rule_cycle_is_rejected_without_evaluation(self):
        self.change(lambda config, files: files[RULE].update(requires=[{"id": "exact_document_review", "version": 1}]))
        self.assert_rejected("RULE_CYCLE", "$.rules")

    def test_undeclared_authority_is_not_opened(self):
        self.change(lambda config, files: files.pop("authority.json"))
        self.assert_rejected("REFERENCE_UNKNOWN", "$.authority", forbid_open="authority.json")

    def test_declared_but_unreferenced_member_is_not_opened(self):
        self.change(lambda config, files: files.update({"rules/unreferenced.json": {"fixture": "unused"}}))
        self.assert_rejected("FILE_SET_MISMATCH", "$.files", forbid_open="unreferenced.json")

    def test_unlisted_file_is_rejected_without_reading_its_contents(self):
        (self.draft / "rules/unlisted.json").write_bytes(encode({"fixture": "unlisted"}))
        self.assert_rejected("FILE_SET_MISMATCH", "$.files", forbid_open="unlisted.json")

    def test_linked_member_is_rejected(self):
        original = self.draft / RULE
        outside = self.scratch / "another fictional draft.json"
        outside.write_bytes(original.read_bytes())
        original.unlink()
        original.hardlink_to(outside)
        self.assert_rejected("FILE_UNSAFE", "$.files[4]")
        original.unlink()
        original.symlink_to(outside)
        self.assert_rejected("FILE_UNSAFE", "$.files[4]")

    def test_store_and_activation_arguments_are_unavailable(self):
        for arg in ("--data-dir", "--activate"):
            with self.subTest(arg=arg):
                unopened = self.scratch / "unopened"
                run = self.run_cli(args=(arg, str(unopened)))
                self.assertEqual(run.returncode, 2)
                self.assertNotIn(str(unopened), run.stderr + run.stdout)
                self.assertFalse(unopened.exists())

    def test_document_draft_shows_rule_versions_hashes_and_order(self):
        before = snapshot(self.scratch)
        result = self.check_result(self.run_cli(forbid_open="", args=(
            "--action-type", "verify_publication", "--scope-id", "DOCUMENTS",
        )), 0)
        self.assertEqual(result["status"], "DRAFT_VALIDATED")
        self.assertEqual(result["selection"], {
            "status": "DRAFT_SELECTORS_MATCHED", "authority": "NOT_CHECKED", "publication": "NOT_CHECKED",
            "applicable_rules": [
                {"rule_id": "exact_document_review", "version": 1, "requires": [],
                 "sha256": "93bc4460f5f975c89925f1b741b11b7aecd09674a2110ad23c8752f6801f1bd1"},
                {"rule_id": "reviewer_intent", "version": 1, "requires": [],
                 "sha256": "c1fecb5cd7abe0324f9172f3d48f2016de70f4ce31704c11f7a66dccc0ed675f"},
            ],
            "rejected_selectors": [], "reasons": [],
        })
        self.assertEqual(snapshot(self.scratch), before)

    def test_devops_draft_separates_environment_and_keeps_prerequisites(self):
        root = FIXTURE.parents[1] / "devops"
        for version, rule_version, rule_hash in (
            (2, 1, "a128244d3a1d26bdf4329d9d163a7fa9cc5f84135c10d61c90e02adbe83247bf"),
            (3, 2, "6c3a78b5f010b894340f93da8f2d02d2f2b26631ad6333a01b2eddec603adc60"),
        ):
            for environment in ("production", "staging"):
                with self.subTest(version=version, environment=environment):
                    folder = root / str(version)
                    before = snapshot(folder)
                    result = self.check_result(self.run_cli(forbid_open="", folder=folder, args=(
                        "--action-type", "deploy_application", "--scope-id", "OPERACIONES",
                        "--environment", environment,
                    )), 0)["selection"]
                    self.assertEqual(result["status"], "DRAFT_SELECTORS_MATCHED")
                    order = [rule["rule_id"] for rule in result["applicable_rules"]]
                    rules = {rule["rule_id"]: rule for rule in result["applicable_rules"]}
                    target = "coverage_min" if environment == "production" else "staging_coverage_min"
                    self.assertEqual(rules[target], {
                        "rule_id": target, "version": rule_version if target == "coverage_min" else 1,
                        "sha256": rule_hash if target == "coverage_min" else
                        "deebe462015c4a716fccca7e7618e5d47d7c5fcd2ce91459a6207b2d7d24d75e",
                        "requires": [{"rule_id": "artifact_matches", "version": 1}],
                    })
                    self.assertEqual(rules["artifact_matches"]["requires"],
                                     [{"rule_id": "test_report_present", "version": 1}])
                    self.assertLess(order.index("test_report_present"), order.index("artifact_matches"))
                    self.assertLess(order.index("artifact_matches"), order.index(target))
                    expected_exclusion = {"staging_coverage_min", "staging_approvals"} if target == "coverage_min" else {
                        "coverage_min", "production_approvals",
                    }
                    self.assertEqual({row["rule_id"] for row in result["rejected_selectors"]}, expected_exclusion)
                    self.assertEqual({row["reason"] for row in result["rejected_selectors"]}, {"ENVIRONMENT_MISMATCH"})
                    self.assertEqual(snapshot(folder), before)

    def test_missing_or_invalid_selector_context_reports_no_partial_plan(self):
        devops = FIXTURE.parents[1] / "devops/3"
        for flags, reason in (
            (("--scope-id", "OPERACIONES"), "SELECTOR_INPUT_UNAVAILABLE"),
            (("--scope-id", "OPERACIONES", "--environment", "private-marker"), "SELECTOR_INPUT_INVALID"),
            (("--scope-id", "private-marker", "--environment", "production"), "ACTION_TYPE_UNAVAILABLE"),
        ):
            with self.subTest(flags=flags):
                run = self.run_cli(forbid_open="", folder=devops,
                                   args=("--action-type", "deploy_application", *flags))
                result = self.check_result(run, 3)
                self.assertEqual(result["status"], "DRAFT_VALIDATED")
                self.assertEqual(result["selection"], {
                    "status": "DRAFT_SELECTION_INCOMPLETE", "authority": "NOT_CHECKED", "publication": "NOT_CHECKED",
                    "applicable_rules": None, "rejected_selectors": [], "reasons": [reason],
                })
                self.assertNotIn("private-marker", run.stdout + run.stderr)

    def test_environment_option_requires_a_text_field_in_the_action_schema(self):
        context = ("--action-type", "verify_publication", "--scope-id", "DOCUMENTS")
        for shape, value in (({"type": "boolean"}, "false"), ({"type": "integer", "unit": "count"}, "1")):
            with self.subTest(declared_type=shape["type"]):
                def declare_environment(_manifest, files):
                    files[SCHEMA]["payload"]["properties"]["environment"] = shape

                self.change(declare_environment)
                before = snapshot(self.scratch)
                omitted = self.check_result(self.run_cli(forbid_open="", args=context), 0)
                self.assertEqual(omitted["selection"]["status"], "DRAFT_SELECTORS_MATCHED")
                rejected = self.check_result(self.run_cli(
                    forbid_open="", args=(*context, "--environment", value),
                ), 3)
                self.assertEqual(rejected["status"], "DRAFT_VALIDATED")
                self.assertEqual(rejected["selection"], {
                    "status": "DRAFT_SELECTION_INCOMPLETE", "authority": "NOT_CHECKED", "publication": "NOT_CHECKED",
                    "applicable_rules": None, "rejected_selectors": [], "reasons": ["SELECTOR_INPUT_INVALID"],
                })
                self.assertEqual(snapshot(self.scratch), before)
                self.assertFalse(list(self.scratch.rglob("*.rl")))

    def test_environment_selector_literal_requires_declared_format(self):
        def declare(_manifest, files):
            files[SCHEMA]["payload"]["properties"]["environment"] = {"type": "string", "format": "sha256"}
            files[RULE]["selector"]["environment"] = "production"

        self.change(declare)
        self.assert_rejected("REFERENCE_UNKNOWN", "$.rules[1].selector.environment", forbid_open="")
        # Structural loads retain the exact bytes of historical packs.
        pack = load_pack(self.draft)
        before = snapshot(self.scratch)
        with self.assertRaises(PackValidationError) as raised:
            validate_publication(pack)
        self.assertEqual((raised.exception.code, raised.exception.path),
                         ("REFERENCE_UNKNOWN", "$.rules[1].selector.environment"))
        self.assertEqual(snapshot(self.scratch), before)

    def test_environment_cli_requires_declared_format_before_selecting_rules(self):
        context = ("--action-type", "verify_publication", "--scope-id", "DOCUMENTS")
        valid = "a" * 64

        def declare(_manifest, files):
            files[SCHEMA]["payload"]["properties"]["environment"] = {"type": "string", "format": "sha256"}
            files[RULE]["selector"]["environment"] = valid
            files["rules/approval.json"]["selector"]["environment"] = valid

        self.change(declare)
        before = snapshot(self.scratch)
        validate_publication(load_pack(self.draft))
        accepted = self.check_result(self.run_cli(forbid_open="", args=(*context, "--environment", valid)), 0)
        self.assertEqual(accepted["selection"]["status"], "DRAFT_SELECTORS_MATCHED")
        self.assertEqual(len(accepted["selection"]["applicable_rules"]), 2)
        for candidate in ("production", valid.upper(), " " + valid):
            with self.subTest(candidate=candidate):
                invalid = self.check_result(self.run_cli(forbid_open="", args=(*context, "--environment", candidate)), 3)
                self.assertEqual(invalid["status"], "DRAFT_VALIDATED")
                self.assertEqual(invalid["selection"], {
                    "status": "DRAFT_SELECTION_INCOMPLETE", "authority": "NOT_CHECKED", "publication": "NOT_CHECKED",
                    "applicable_rules": None, "rejected_selectors": [], "reasons": ["SELECTOR_INPUT_INVALID"],
                })
        self.assertEqual(snapshot(self.scratch), before)
        self.assertFalse(list(self.scratch.rglob("*.rl")))

    def test_environment_cli_combines_git_sha_format_and_exact_enum(self):
        context = ("--action-type", "verify_publication", "--scope-id", "DOCUMENTS")
        valid = "a" * 40

        def declare(_manifest, files):
            files[SCHEMA]["payload"]["properties"]["environment"] = {
                "type": "string", "format": "git_sha", "enum": [valid, "production"],
            }
            files[RULE]["selector"]["environment"] = valid
            files["rules/approval.json"]["selector"]["environment"] = valid

        self.change(declare)
        matched = self.check_result(self.run_cli(forbid_open="", args=(*context, "--environment", valid)), 0)
        self.assertEqual(matched["selection"]["status"], "DRAFT_SELECTORS_MATCHED")
        for invalid in ("production", "b" * 40):
            with self.subTest(invalid=invalid):
                rejected = self.check_result(self.run_cli(forbid_open="", args=(*context, "--environment", invalid)), 3)
                self.assertEqual(rejected["selection"]["reasons"], ["SELECTOR_INPUT_INVALID"])
                self.assertIsNone(rejected["selection"]["applicable_rules"])

    def test_environment_cli_utc_format_preserves_timestamp_grammar(self):
        def declare(_manifest, files):
            files[SCHEMA]["payload"]["properties"]["environment"] = {"type": "string", "format": "utc_datetime"}

        self.change(declare)
        context = ("--action-type", "verify_publication", "--scope-id", "DOCUMENTS", "--environment")
        valid = self.check_result(self.run_cli(forbid_open="", args=(*context, "2026-11-26T12:00:00Z")), 0)
        self.assertEqual(valid["selection"]["status"], "DRAFT_SELECTORS_MATCHED")
        for invalid in ("2026-11-26T12:00:00+00:00", "2026-11-31T12:00:00Z"):
            with self.subTest(invalid=invalid):
                result = self.check_result(self.run_cli(forbid_open="", args=(*context, invalid)), 3)
                self.assertEqual(result["selection"]["reasons"], ["SELECTOR_INPUT_INVALID"])

    def test_environment_format_is_checked_for_comparison_baseline_without_changing_structural_load(self):
        def declare(_manifest, files):
            files[SCHEMA]["payload"]["properties"]["environment"] = {"type": "string", "format": "sha256"}
            files[RULE]["selector"]["environment"] = "production"

        self.change(declare)
        baseline = self.scratch / "baseline"
        copytree(self.draft, baseline)
        copytree(FIXTURE, self.draft, dirs_exist_ok=True)
        old = load_pack(baseline)
        self.assertEqual(old.documents[RULE]["selector"]["environment"], "production")

        before = snapshot(self.scratch)
        result = self.check_result(self.run_cli(forbid_open="", args=("--compare-with", str(baseline))), 3)
        self.assertEqual(result["status"], "DRAFT_VALIDATED")
        self.assertEqual(result["comparison"], {
            "status": "DRAFT_COMPARISON_INDETERMINATE", "authority": "NOT_CHECKED", "publication": "NOT_CHECKED",
            "rules": None, "diagnostics": [{"code": "REFERENCE_UNKNOWN", "path": "$.rules[1].selector.environment"}],
        })
        self.assertEqual(snapshot(self.scratch), before)

    def test_valid_context_with_no_matches_is_distinct_from_missing_context(self):
        def production_only(_config, files):
            files[SCHEMA]["payload"]["properties"]["environment"] = {
                "type": "string", "enum": ["production", "staging"],
            }
            files[RULE]["selector"]["environment"] = "production"
            files["rules/approval.json"]["selector"]["environment"] = "production"

        self.change(production_only)
        run = self.run_cli(forbid_open="", args=(
            "--action-type", "verify_publication", "--scope-id", "DOCUMENTS", "--environment", "staging",
        ))
        selection = self.check_result(run, 3)["selection"]
        self.assertEqual(selection["status"], "DRAFT_NO_APPLICABLE_RULES")
        self.assertEqual(selection["applicable_rules"], [])
        self.assertEqual(selection["reasons"], ["NO_APPLICABLE_RULES"])
        self.assertEqual(len(selection["rejected_selectors"]), 2)

    def test_invalid_prerequisite_never_produces_a_draft_selection(self):
        self.change(lambda config, files: files[RULE].update(requires=[{"id": "reviewer_intent", "version": 2}]))
        self.assert_rejected("REFERENCE_UNKNOWN", "$.rules[1].requires", args=(
            "--action-type", "verify_publication", "--scope-id", "DOCUMENTS",
        ))

    def test_selection_requires_both_context_fields_before_opening_the_pack(self):
        for name in ("--action-type", "--scope-id", "--environment"):
            with self.subTest(name=name):
                run = self.run_cli(forbid_open="manifest.json", args=(name, "private-marker"))
                self.assertEqual(run.returncode, 2)
                self.assertEqual(run.stdout, "")
                self.assertIn("argumentos inválidos", run.stderr)
                self.assertNotIn("private-marker", run.stderr)


    def test_comparison_detects_changed_content_or_prerequisites_under_same_rule_version(self):
        def change_minimum(rule):
            rule["params"]["minimum"] = 2

        def change_prerequisite(rule):
            rule["requires"] = [{"id": "exact_document_review", "version": 1}]

        for change in (change_minimum, change_prerequisite):
            with self.subTest(change=change.__name__):
                copytree(FIXTURE, self.draft, dirs_exist_ok=True)

                def new_version(config, files):
                    config["version"] = 2
                    change(files["rules/approval.json"])

                self.change(new_version)
                before = snapshot(self.scratch)
                run = self.run_cli(forbid_open="", args=("--compare-with", str(FIXTURE)))
                comparison = self.check_result(run, 1)["comparison"]
                self.assertEqual(comparison["status"], "DRAFT_RULE_VERSION_CONFLICT")
                self.assertEqual(comparison["baseline_manifest_sha256"], DIGEST)
                self.assertEqual(comparison["rules"][-1], {
                    "rule_id": "reviewer_intent", "baseline_version": 1, "draft_version": 1,
                    "change": "RULE_VERSION_CONTENT_CONFLICT",
                })
                self.assertEqual(comparison["authority"], "NOT_CHECKED")
                self.assertEqual(comparison["publication"], "NOT_CHECKED")
                self.assertEqual(snapshot(self.scratch), before)
                self.assertNotIn(str(self.draft), run.stdout)
                self.assertNotIn("minimum", run.stdout)
                self.assertFalse(list(self.scratch.rglob("*.rl")))

    def test_comparison_reports_valid_changes_between_existing_devops_versions(self):
        root = FIXTURE.parents[1] / "devops"
        run = self.run_cli(forbid_open="", folder=root / "3", args=("--compare-with", str(root / "2")))
        comparison = self.check_result(run, 0)["comparison"]
        self.assertEqual(comparison["status"], "DRAFT_NO_RULE_VERSION_CONFLICT")
        rules = {rule["rule_id"]: rule for rule in comparison["rules"]}
        self.assertEqual(rules["coverage_min"], {
            "rule_id": "coverage_min", "baseline_version": 1, "draft_version": 2, "change": "VERSION_CHANGED",
        })
        self.assertEqual(rules["staging_coverage_min"], {
            "rule_id": "staging_coverage_min", "baseline_version": 1, "draft_version": 1, "change": "UNCHANGED",
        })

    def test_comparison_retains_additions_and_removals(self):
        def swap_rule(config, files):
            config["version"] = 2
            files[RULE]["rule_id"] = "review_replacement"

        self.change(swap_rule)
        run = self.run_cli(forbid_open="", args=("--compare-with", str(FIXTURE)))
        comparison = self.check_result(run, 0)["comparison"]
        rules = {rule["rule_id"]: rule for rule in comparison["rules"]}
        self.assertEqual(rules["exact_document_review"], {
            "rule_id": "exact_document_review", "baseline_version": 1, "draft_version": None, "change": "REMOVED",
        })
        self.assertEqual(rules["review_replacement"], {
            "rule_id": "review_replacement", "baseline_version": None, "draft_version": 1, "change": "ADDED",
        })

    def test_comparison_uses_canonical_content_even_when_raw_bytes_differ(self):
        manifest = json.loads(self.manifest.read_bytes())
        path = self.draft / RULE
        raw = json.dumps(json.loads(path.read_bytes()), indent=2).encode()
        self.assertNotEqual(raw, path.read_bytes())
        path.write_bytes(raw)
        manifest.pop("manifest_sha256")
        manifest["version"] = 2
        manifest["files"][RULE] = sha256(raw).hexdigest()
        manifest["manifest_sha256"] = sha256(encode(manifest)).hexdigest()
        self.manifest.write_bytes(encode(manifest))
        run = self.run_cli(forbid_open="", args=("--compare-with", str(FIXTURE)))
        comparison = self.check_result(run, 0)["comparison"]
        self.assertEqual(comparison["status"], "DRAFT_NO_RULE_VERSION_CONFLICT")
        self.assertEqual({rule["change"] for rule in comparison["rules"]}, {"UNCHANGED"})

    def test_comparison_abstains_without_an_eligible_baseline(self):
        devops = FIXTURE.parents[1] / "devops/2"
        missing = self.scratch / "private-baseline-missing"
        linked = self.scratch / "private-baseline-link"
        linked.symlink_to(FIXTURE, target_is_directory=True)
        for args, code in (
            (("--compare-with",), "BASELINE_MISSING"),
            (("--compare-with", str(missing)), "FILE_UNSAFE"),
            (("--compare-with", str(linked)), "FILE_UNSAFE"),
            (("--compare-with", str(devops)), "BASELINE_PACK_MISMATCH"),
            (("--compare-with", str(FIXTURE)), "BASELINE_NOT_OLDER"),
        ):
            with self.subTest(code=code):
                run = self.run_cli(forbid_open="", args=args)
                result = self.check_result(run, 3)
                self.assertEqual(result["status"], "DRAFT_VALIDATED")
                comparison = result["comparison"]
                self.assertEqual(comparison["status"], "DRAFT_COMPARISON_INDETERMINATE")
                self.assertIsNone(comparison["rules"])
                self.assertEqual(comparison["diagnostics"][0]["code"], code)
                self.assertNotIn("private-baseline", run.stdout + run.stderr)

    def test_comparison_and_selection_remain_independent_draft_checks(self):
        def increase_approval(config, files):
            config["version"] = 2
            files["rules/approval.json"]["params"]["minimum"] = 2

        self.change(increase_approval)
        result = self.check_result(self.run_cli(forbid_open="", args=(
            "--compare-with", str(FIXTURE), "--action-type", "verify_publication", "--scope-id", "DOCUMENTS",
        )), 1)
        self.assertEqual(result["comparison"]["status"], "DRAFT_RULE_VERSION_CONFLICT")
        self.assertEqual(result["selection"]["status"], "DRAFT_SELECTORS_MATCHED")
        plan = result["comparison"]["revalidation_plan"]
        self.assertEqual(plan["status"], "DRAFT_RECHECK_INCOMPLETE")
        self.assertIsNone(plan["recompute_checks"])
        self.assertEqual(plan["reasons"], ["RULE_VERSION_CONTENT_CONFLICT"])

    def test_revalidation_plan_rechecks_changed_rule_then_its_dependent(self):
        baseline = self.scratch / "document baseline"
        copytree(FIXTURE, baseline)
        self.draft = baseline
        self.manifest = baseline / "manifest.json"

        def add_dependency(_config, files):
            files[RULE]["requires"] = [{"id": "reviewer_intent", "version": 1}]

        self.change(add_dependency)
        self.draft = self.scratch / "neutral pack"
        self.manifest = self.draft / "manifest.json"
        copytree(baseline, self.draft, dirs_exist_ok=True)

        def change_rule(config, files):
            config["version"] = 2
            files[RULE]["version"] = 2
            files["rules/approval.json"]["version"] = 2
            files["rules/approval.json"]["params"]["minimum"] = 2
            files[RULE]["requires"][0]["version"] = 2

        self.change(change_rule)
        before = snapshot(self.scratch)
        result = self.check_result(self.run_cli(forbid_open="", args=(
            "--compare-with", str(baseline), "--action-type", "verify_publication", "--scope-id", "DOCUMENTS",
        )), 0)
        plan = result["comparison"]["revalidation_plan"]
        self.assertEqual(plan["status"], "DRAFT_RECHECK_PLAN")
        self.assertEqual(plan["reuse"], "NOT_EVALUATED")
        self.assertEqual(plan["reasons"], [])
        self.assertEqual(plan["removed_checks"], [])
        rule, dependent = plan["recompute_checks"]
        self.assertEqual((rule["rule_id"], dependent["rule_id"]), ("reviewer_intent", "exact_document_review"))
        self.assertEqual(rule, {
            **result["selection"]["applicable_rules"][0],
            "previous_version": 1, "reason": "RULE_VERSION_CHANGED", "affected_prerequisites": [],
        })
        self.assertEqual(dependent, {
            **result["selection"]["applicable_rules"][1],
            "previous_version": 1, "reason": "RULE_VERSION_CHANGED",
            "affected_prerequisites": [{"rule_id": "reviewer_intent", "version": 2}],
        })
        self.assertEqual(snapshot(self.scratch), before)
        self.assertFalse(list(self.scratch.rglob("*.rl")))

    def test_revalidation_plan_uses_the_declared_canonical_environment_formats(self):
        cases = (
            ("sha256", "a" * 64, ("A" * 64, "short", "b" * 64)),
            ("git_sha", "c" * 40, ("C" * 40, "short", "d" * 40)),
            ("utc_datetime", "2026-11-26T12:00:00Z",
             ("2026-11-26T12:00:00+00:00", "2026-11-31T12:00:00Z", "2026-11-26t12:00:00z")),
        )
        for format_name, valid, invalid in cases:
            with self.subTest(format=format_name):
                copytree(FIXTURE, self.draft, dirs_exist_ok=True)

                def declare(_manifest, files):
                    payload = files[SCHEMA]["payload"]
                    shape = {"type": "string", "format": format_name}
                    if format_name != "utc_datetime":
                        shape["enum"] = [valid]
                    payload["properties"]["environment"] = shape
                    payload["required"].append("environment")
                    if format_name != "utc_datetime":
                        for name in (RULE, "rules/approval.json"):
                            files[name]["selector"]["environment"] = valid

                self.change(declare)
                baseline = self.scratch / f"baseline-{format_name}"
                copytree(self.draft, baseline)

                def increase_approval(manifest, files):
                    manifest["version"] = 2
                    approval = files["rules/approval.json"]
                    approval["version"] = 2
                    approval["params"]["minimum"] = 2

                self.change(increase_approval)
                context = ("--compare-with", str(baseline), "--action-type", "verify_publication",
                           "--scope-id", "DOCUMENTS")
                before = snapshot(self.scratch)
                matched = self.check_result(self.run_cli(forbid_open="", args=(*context, "--environment", valid)), 0)
                self.assertEqual(matched["selection"]["status"], "DRAFT_SELECTORS_MATCHED")
                plan = matched["comparison"]["revalidation_plan"]
                self.assertEqual(plan["status"], "DRAFT_RECHECK_PLAN")
                self.assertEqual(plan["reuse"], "NOT_EVALUATED")
                self.assertEqual(plan["removed_checks"], [])
                self.assertEqual(plan["reasons"], [])
                self.assertEqual([(item["rule_id"], item["previous_version"], item["version"], item["reason"])
                                  for item in plan["recompute_checks"]],
                                 [("reviewer_intent", 1, 2, "RULE_VERSION_CHANGED")])
                for candidate in (None, *invalid):
                    with self.subTest(candidate=candidate):
                        args = context if candidate is None else (*context, "--environment", candidate)
                        exit_code = 0 if candidate is None and format_name == "utc_datetime" else 3
                        rejected = self.check_result(self.run_cli(forbid_open="", args=args), exit_code)
                        self.assertEqual(rejected["comparison"]["revalidation_plan"], {
                            "status": "DRAFT_RECHECK_INCOMPLETE", "reuse": "NOT_EVALUATED",
                            "recompute_checks": None, "removed_checks": None, "reasons": ["SELECTOR_CONTEXT_UNPROVEN"],
                        })
                self.assertEqual(snapshot(self.scratch), before)
                self.assertFalse(list(self.scratch.rglob("*.rl")))


    def test_revalidation_plan_abstains_when_draft_changes_an_action_schema(self):
        def change_schema(config, files):
            config["version"] = 2
            schema = files[SCHEMA]
            schema["schema_version"] = 2
            schema["payload"]["properties"]["note"] = {"type": "string"}

        self.change(change_schema)
        result = self.check_result(self.run_cli(forbid_open="", args=(
            "--compare-with", str(FIXTURE), "--action-type", "verify_publication", "--scope-id", "DOCUMENTS",
        )), 0)
        self.assertEqual(result["comparison"]["revalidation_plan"], {
            "status": "DRAFT_RECHECK_INCOMPLETE", "reuse": "NOT_EVALUATED",
            "recompute_checks": None, "removed_checks": None, "reasons": ["NON_RULE_CONTRACT_CHANGED"],
        })

    def test_revalidation_plan_flags_rule_added_to_selection_and_keeps_removed_rule_separate(self):
        def replace_rule(config, files):
            config["version"] = 2
            files[RULE]["rule_id"] = "replacement_document_review"

        self.change(replace_rule)
        result = self.check_result(self.run_cli(forbid_open="", args=(
            "--compare-with", str(FIXTURE), "--action-type", "verify_publication", "--scope-id", "DOCUMENTS",
        )), 0)
        plan = result["comparison"]["revalidation_plan"]
        self.assertEqual(plan["status"], "DRAFT_RECHECK_PLAN")
        self.assertEqual([(item["rule_id"], item["reason"]) for item in plan["recompute_checks"]],
                         [("replacement_document_review", "RULE_ADDED_TO_SELECTION")])
        self.assertEqual([(item["rule_id"], item["version"]) for item in plan["removed_checks"]],
                         [("exact_document_review", 1)])

    def test_revalidation_plan_remains_unmeasured_when_no_rules_change_or_context_is_missing(self):
        self.change(lambda config, _files: config.update(version=2))
        common = ("--compare-with", str(FIXTURE), "--action-type", "verify_publication", "--scope-id")
        known = self.check_result(self.run_cli(forbid_open="", args=(*common, "DOCUMENTS")), 0)
        self.assertEqual(known["comparison"]["revalidation_plan"], {
            "status": "DRAFT_RECHECK_PLAN", "reuse": "NOT_EVALUATED",
            "recompute_checks": [], "removed_checks": [], "reasons": [],
        })
        unknown = self.check_result(self.run_cli(forbid_open="", args=(*common, "PRIVATE_CONTEXT")), 3)
        self.assertEqual(unknown["comparison"]["revalidation_plan"], {
            "status": "DRAFT_RECHECK_INCOMPLETE", "reuse": "NOT_EVALUATED",
            "recompute_checks": None, "removed_checks": None, "reasons": ["SELECTOR_CONTEXT_UNPROVEN"],
        })

if __name__ == "__main__":
    unittest.main()
