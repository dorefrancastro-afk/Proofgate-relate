"""Independent values for an initial pure PG34 compiler and evaluator."""

from dataclasses import asdict, FrozenInstanceError, replace
from hashlib import sha256
import json
from pathlib import Path
import unittest

from proofgate_evaluation.declarative import (
    PlanCompilationError, SelectedEvidence, compile_plan, evaluate_plan, recompile_plan,
)
from proofgate_graph.commands import BoundSourceVersionRecord, SourceVersionRecord
from proofgate_graph.history import Ref
from proofgate_graph.source_binding import EvidenceBinding, EvidenceOrigin, RevisionBinding
from proofgate_graph.validation import utc_time
from proofgate_packs import load_pack, validate_pack
from proofgate_resolution.model import (
    BoundSourceResolution, EvidenceEvent, ObservedBinding, ReviewedEvent, SourceResolution,
)
from proofgate_resolution.sources import select_source


PACKS = Path(__file__).resolve().parents[1] / "app" / "fixtures" / "packs"
START = "2026-11-22T12:00:00Z"
NOW = "2026-11-22T12:01:00Z"
END = "2026-11-22T12:02:00Z"
WORKSPACE = "7" * 32
SESSION = "fixture-session"
SCOPE = "OPERACIONES"
BUY = (("quote_present", 1), ("quote_supplier", 1), ("quote_total", 1))
DEPLOY = (("test_report_present", 1), ("artifact_matches", 1), ("coverage_min", 1))
FIRST_REV = RevisionBinding(
    "fixture-repository", "fixture/project", "fixture/A1/production", "1" * 40, "2" * 40,
    "3" * 64, "4" * 64, "fixture-configuration", "production",
)


def raw(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def digest(value):
    return sha256(value).hexdigest()


def selection(pack, rules, **changes):
    return {
        "status": "RESOLVED", "scope_id": SCOPE, "scope_revision": "fixture-activation",
        "workspace_id": WORKSPACE, "session_id": SESSION,
        "pack_id": pack.pack_id, "pack_version": pack.version, "pack_digest": pack.digest,
        "effective_at": NOW, "knowledge_cutoff_sequence": 7, "rejected_selectors": (), "reasons": (),
        "applicable_rule_versions": tuple({"rule_id": name, "version": version} for name, version in rules),
    } | changes


def changed_pack(pack, path, **changes):
    return changed_documents(pack, {path: changes})


def changed_documents(pack, documents):
    files = dict(pack.files)
    manifest = pack.manifest
    manifest["version"] = 2
    for path, changes in documents.items():
        files[path] = raw(json.loads(files[path]) | changes)
        manifest["files"][path] = digest(files[path])
    manifest.pop("manifest_sha256")
    manifest["manifest_sha256"] = digest(raw(manifest))
    return validate_pack(raw(manifest), files)


def extra_action_fields(pack, fields):
    path = "actions/purchase-order.schema.json"
    shape = pack.documents[path]["payload"]
    return path, {"payload": shape | {"properties": shape["properties"] | fields}}


def compare_purchase(pack, operator, inputs, parameters, fields=None):
    definitions = {
        "rules/quote-total.json": {
            "version": 2, "operator": {"id": operator, "version": 1}, "inputs": inputs, "params": parameters,
        },
    }
    if fields:
        path, changes = extra_action_fields(pack, fields)
        definitions[path] = changes
    return changed_documents(pack, definitions)


def deployment(revision):
    return {
        "target": revision.target, "commit": revision.commit_sha, "artifact_digest": revision.artifact_sha256,
        "config_revision": revision.config_revision, "environment": revision.environment,
    }


def report(percent, revision, *, payload=None, workspace_id=WORKSPACE):
    origin = EvidenceOrigin("fictional_fixture", "fixture/local-report", START, "6" * 64)
    contents = raw({
        "payload": deployment(revision) | {"report_id": "fictional-CI-report", "coverage_pct": percent,
                                         "result": "PASS"} | (payload or {}),
        "revision": asdict(revision), "origin": asdict(origin),
    })
    version = BoundSourceVersionRecord(
        "fixture-report", "fixture-report-v1", contents.decode(), digest(contents),
        "TEST_REPORT", SCOPE, START, END, origin.method, session_id=SESSION,
        evidence_binding=EvidenceBinding(workspace_id, SESSION, SCOPE, revision, origin, digest(contents)),
    )
    resolution = BoundSourceResolution(
        version.source_id, "RESOLVED", version.source_version_id, (version.source_version_id,),
        required_binding=revision, observed_bindings=(
            ObservedBinding(version.source_version_id, revision, origin.method, version.content_hash, START, END),),
    )
    return SelectedEvidence(resolution, version)


def quote(**changes):
    contents = raw({
        "supplier_id": "fixture-supplier", "amount_cents": 40000, "currency": "USD",
        "lines": [{"description": "Fixture", "line_id": "1", "quantity": 1, "unit_price_cents": 40000}],
    } | changes)
    version = SourceVersionRecord(
        "fixture-quote", "fixture-quote-v1", contents.decode(), digest(contents), "QUOTE",
        SCOPE, START, END, "fictional_fixture", session_id=SESSION,
    )
    return SelectedEvidence(
        SourceResolution(version.source_id, "RESOLVED", version.source_version_id, (version.source_version_id,)),
        version,
    )


def outcomes(result):
    return tuple(item.check.outcome for item in result.checks)


class DeclarativeCompilerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compras = load_pack(PACKS / "compras" / "1")
        cls.devops = load_pack(PACKS / "devops" / "1")

    def compra(self, pack=None, rules=BUY):
        pack = pack or self.compras
        return compile_plan(pack, selection(pack, rules), action_type="purchase_order")

    def deploy(self, pack=None, rules=DEPLOY, environment="production", **changes):
        pack = pack or self.devops
        return compile_plan(pack, selection(pack, rules, **changes), action_type="deploy_application",
                            environment=environment)

    def test_plan_retains_sealed_identities_and_scope_cut_in_topological_order(self):
        plan = self.compra()
        self.assertEqual((plan.pack_id, plan.pack_version, plan.pack_digest),
                         ("compras", 1, self.compras.digest))
        self.assertEqual((plan.scope_id, plan.scope_revision, plan.effective_at, plan.knowledge_cutoff_sequence),
                         (SCOPE, "fixture-activation", NOW, 7))
        self.assertEqual((plan.workspace_id, plan.session_id), (WORKSPACE, SESSION))
        self.assertEqual(tuple((rule.rule_id, rule.version) for rule in plan.rules), BUY)
        self.assertEqual(plan.rules[1].requires, (BUY[0],))
        self.assertEqual(json.loads(plan.rules[1].selector),
                         {"action_type": "purchase_order", "scopes": [SCOPE, "SERVICIOS"]})
        self.assertEqual(plan.rules[2].rule_sha256, self.compras.manifest["files"]["rules/quote-total.json"])
        with self.assertRaises(FrozenInstanceError):
            plan.rules[0].version = 2

    def test_compiler_rejects_omitted_reordered_or_unresolved_native_selection(self):
        ref = {"rule_id": "quote_present", "version": 1}
        cases = (
            {"applicable_rule_versions": (ref,)}, {"applicable_rule_versions": (ref | {"version": True},)},
            {"applicable_rule_versions": tuple(reversed(selection(self.compras, BUY)["applicable_rule_versions"]))},
            {"pack_digest": "f" * 64}, {"status": "UNKNOWN"}, {"scope_revision": ""},
            {"knowledge_cutoff_sequence": True}, {"effective_at": "2026-11-22T12:01:00"},
            {"workspace_id": "not-a-workspace-id"}, {"session_id": None},
        )
        for changes in cases:
            with self.subTest(changes=changes), self.assertRaises(PlanCompilationError):
                compile_plan(self.compras, selection(self.compras, BUY, **changes), action_type="purchase_order")

    def test_compiler_requires_exact_integer_versions_in_pack_and_rule_order(self):
        pack = load_pack(PACKS / "fixture_document" / "1")
        rules = (("exact_document_review", 1), ("reviewer_intent", 1))
        chosen = selection(pack, rules, scope_id="DOCUMENTS")
        compiled = compile_plan(pack, chosen, action_type="verify_publication")
        self.assertIs(type(compiled.pack_version), int)
        self.assertEqual((compiled.pack_version, compiled.pack_digest), (1, pack.digest))
        self.assertEqual(tuple((item.rule_id, item.version) for item in compiled.rules), rules)
        self.assertTrue(all(type(item.version) is int for item in compiled.rules))
        for value in (True, 1.0):
            for field, altered, code in (
                ("pack version", replace(pack, version=value), "CATALOG_PACK_INVALID"),
                ("rule order version", replace(pack, rule_order=((rules[0][0], value), rules[1])),
                 "RULE_SELECTION_INVALID"),
            ):
                with self.subTest(kind=type(value).__name__, field=field):
                    with self.assertRaises(PlanCompilationError) as rejected:
                        compile_plan(altered, chosen, action_type="verify_publication")
                    self.assertEqual(rejected.exception.code, code)

    def test_recompile_preserves_a_canonical_plan_and_rejects_buffer_aliases(self):
        pack = load_pack(PACKS / "fixture_document" / "1")
        plan = compile_plan(pack, selection(pack, pack.rule_order, scope_id="DOCUMENTS"),
                            action_type="verify_publication")
        rule = plan.rules[0]
        first, *other_inputs = rule.inputs
        rebuilt = recompile_plan(pack, plan)
        self.assertEqual(rebuilt, plan)
        self.assertIsNot(rebuilt, plan)
        for buffer in (bytearray, memoryview):
            fields = {
                "parameters": replace(rule, parameters=buffer(rule.parameters)),
                "selector": replace(rule, selector=buffer(rule.selector)),
                "schema": replace(rule, inputs=(replace(first, schema=buffer(first.schema)), *other_inputs)),
            }
            for name, changed in fields.items():
                with self.subTest(buffer=buffer.__name__, field=name):
                    supplied = replace(plan, rules=(changed, *plan.rules[1:]))
                    self.assertEqual(supplied, plan)
                    with self.assertRaisesRegex(PlanCompilationError, "COMPILED_PLAN_MISMATCH"):
                        recompile_plan(pack, supplied)

    def test_recompile_rejects_mutable_fields_nested_under_approval_conditions(self):
        pack = compare_purchase(
            self.compras, "distinct_approvals", {"approvals": {"source": "native_approvals"}},
            {"minimum": 1, "roles": ["approver"], "additional_above": {
                "field": "amount_cents", "unit": "usd_cents", "additional": 1,
                "threshold": {"source": "evidence", "type": "policy", "field": "second_approval_above_cents"},
            }},
        )
        plan = self.compra(pack, (*BUY[:2], ("quote_total", 2)))
        self.assertEqual(recompile_plan(pack, plan), plan)
        rule = plan.rules[-1]
        for name in ("approval_condition", "approval_threshold"):
            with self.subTest(field=name):
                field = getattr(rule, name)
                changed = replace(rule, **{name: replace(field, schema=bytearray(field.schema))})
                supplied = replace(plan, rules=(*plan.rules[:-1], changed))
                self.assertEqual(plan, supplied)
                with self.assertRaisesRegex(PlanCompilationError, "COMPILED_PLAN_MISMATCH"):
                    recompile_plan(pack, supplied)

    def test_recompile_checks_exact_types_inside_nested_containers(self):
        class NoncanonicalTuple(tuple):
            pass

        plan = self.compra()
        evidence_type, origins = plan.evidence_origins[0]
        supplied = replace(plan, evidence_origins=((evidence_type, NoncanonicalTuple(origins)),
                                                   *plan.evidence_origins[1:]))
        self.assertEqual(plan, supplied)
        with self.assertRaisesRegex(PlanCompilationError, "COMPILED_PLAN_MISMATCH"):
            recompile_plan(self.compras, supplied)

    def test_proven_selector_exclusion_is_distinct_from_missing_input(self):
        omitted = ({"rule_id": "coverage_min", "version": 1, "reason": "ENVIRONMENT_MISMATCH"},)
        plan = self.deploy(rules=DEPLOY[:2], environment="staging", rejected_selectors=omitted)
        self.assertEqual(tuple((rule.rule_id, rule.version) for rule in plan.rules), DEPLOY[:2])
        self.assertEqual(plan.rejected_selectors, (("coverage_min", 1, "ENVIRONMENT_MISMATCH"),))
        with self.assertRaises(PlanCompilationError):
            self.deploy(rules=DEPLOY[:2], environment=None, rejected_selectors=omitted)
        result = evaluate_plan(plan, deployment(FIRST_REV), {}, session_id=SESSION)
        self.assertEqual(result.outcome, "UNKNOWN")
        self.assertIn("ACTION_CONTEXT_MISMATCH", result.checks[0].check.reason_codes)

    def test_same_engine_matches_independent_fictional_pack_expectations(self):
        purchase = evaluate_plan(self.compra(), {"supplier_id": "fixture-supplier", "amount_cents": 40000},
                                 {"quote": quote()}, session_id=SESSION)
        self.assertEqual((purchase.outcome, outcomes(purchase)), ("PASS", ("PASS", "PASS", "PASS")))
        self.assertEqual(purchase.checks[2].check.input_refs, (Ref("SourceVersion", "fixture-quote-v1"),))
        for percent in (88, 92, 85):
            with self.subTest(percent=percent):
                revision = FIRST_REV
                result = evaluate_plan(self.deploy(), deployment(revision), {"test_report": report(percent, revision)},
                                       session_id=SESSION, required_binding=revision)
                self.assertEqual((result.outcome, outcomes(result)), ("PASS", ("PASS", "PASS", "PASS")))
                self.assertEqual((result.checks[2].check.observed_value, result.checks[2].check.required_value),
                                 (percent, 80))

    def test_predicate_counter_observes_real_calls_without_changing_results(self):
        action = deployment(FIRST_REV)
        for evidence, session, count in (
            ({"test_report": report(90, FIRST_REV)}, SESSION, 3),
            ({}, SESSION, 0),
            ({"test_report": report(90, FIRST_REV)}, "foreign", 0),
        ):
            with self.subTest(count=count, session=session, has_evidence=bool(evidence)):
                options = {"session_id": session, "required_binding": FIRST_REV}
                baseline = evaluate_plan(self.deploy(), action, evidence, **options)
                called = []
                measured = evaluate_plan(
                    self.deploy(), action, evidence, on_predicate_call=lambda: called.append(True), **options,
                )
                self.assertEqual(asdict(measured), asdict(baseline))
                self.assertEqual(len(measured.checks), 3)
                self.assertEqual(len(called), count)

    def test_predicate_counter_excludes_skipped_prerequisites(self):
        pack = changed_pack(self.compras, "rules/quote-total.json", version=2,
                            requires=[{"id": "quote_supplier", "version": 1}])
        plan = self.compra(pack, (*BUY[:2], ("quote_total", 2)))
        called = []
        result = evaluate_plan(
            plan, {"supplier_id": "different-supplier", "amount_cents": 40000}, {"quote": quote()},
            session_id=SESSION, on_predicate_call=lambda: called.append(True),
        )
        self.assertEqual(outcomes(result), ("PASS", "FAIL", "UNKNOWN"))
        self.assertEqual(result.checks[2].check.reason_codes, ("PREREQUISITE_UNPROVEN",))
        self.assertEqual(len(called), 2)

    def test_independently_proven_fail_survives_an_unknown_and_fails_prerequisites(self):
        purchase = evaluate_plan(self.compra(), {"supplier_id": "different-supplier", "amount_cents": True},
                                 {"quote": quote()}, session_id=SESSION)
        self.assertEqual((purchase.outcome, outcomes(purchase)), ("FAIL", ("PASS", "FAIL", "UNKNOWN")))
        pack = changed_pack(self.compras, "rules/quote-total.json", version=2,
                            requires=[{"id": "quote_supplier", "version": 1}])
        dependent = evaluate_plan(self.compra(pack, (*BUY[:2], ("quote_total", 2))),
                                  {"supplier_id": "different-supplier", "amount_cents": 40000},
                                  {"quote": quote()}, session_id=SESSION)
        self.assertEqual((dependent.outcome, outcomes(dependent)), ("FAIL", ("PASS", "FAIL", "UNKNOWN")))
        self.assertEqual(dependent.checks[2].check.reason_codes, ("PREREQUISITE_UNPROVEN",))

    def test_missing_conflicting_tampered_and_cross_session_facts_are_unknown(self):
        selected = quote()
        cases = (
            ({}, "EVIDENCE_MISSING"),
            ({"quote": replace(selected, resolution=replace(selected.resolution, status="CONFLICT",
                                                          reasons=("SOURCE_CONFLICT",)))}, "SOURCE_CONFLICT"),
            ({"quote": replace(selected, version=replace(selected.version, raw_content="{}"))}, "EVIDENCE_INVALID"),
            ({"quote": replace(selected, version=replace(selected.version, session_id="foreign"))}, "EVIDENCE_INVALID"),
            ({"quote": replace(selected, version=replace(selected.version, source_version_id="other"))}, "EVIDENCE_INVALID"),
            ({"quote": replace(selected, version=replace(selected.version, valid_to=NOW))}, "EVIDENCE_INVALID"),
        )
        for evidence, reason in cases:
            with self.subTest(reason=reason):
                result = evaluate_plan(self.compra(), {"supplier_id": "fixture-supplier", "amount_cents": 40000},
                                       evidence, session_id=SESSION)
                self.assertEqual((result.outcome, outcomes(result)), ("UNKNOWN", ("UNKNOWN",) * 3))
                self.assertEqual(result.checks[0].check.reason_codes, (reason,))

    def test_bound_report_requires_actual_selected_revision_and_allowed_origin(self):
        newer = replace(FIRST_REV, commit_sha="f" * 40)
        selected = report(91, FIRST_REV)
        cases = (
            (selected, newer), (selected, None),
            (replace(selected, resolution=replace(selected.resolution, observed_bindings=())), FIRST_REV),
            (report(90, FIRST_REV, payload={"artifact_digest": "e" * 64}), FIRST_REV),
        )
        for evidence, expected in cases:
            with self.subTest(expected=expected):
                action = deployment(expected or FIRST_REV)
                result = evaluate_plan(self.deploy(), action, {"test_report": evidence},
                                       session_id=SESSION, required_binding=expected)
                self.assertEqual(result.outcome, "UNKNOWN")
                self.assertEqual(result.checks[0].check.reason_codes, ("EVIDENCE_INVALID",))

    def test_native_coordinate_is_enforced_against_report_and_caller(self):
        plan = self.deploy()
        action = deployment(FIRST_REV)
        wrong_workspace = report(90, FIRST_REV, workspace_id="8" * 32)
        wrong_session = report(90, FIRST_REV)
        for session, selected, reason in (
            (SESSION, wrong_workspace, "EVIDENCE_INVALID"),
            ("foreign", wrong_session, "ACTION_CONTEXT_MISMATCH"),
        ):
            with self.subTest(reason=reason):
                result = evaluate_plan(plan, action, {"test_report": selected}, session_id=session,
                                       required_binding=FIRST_REV)
                self.assertEqual((result.outcome, outcomes(result)), ("UNKNOWN", ("UNKNOWN",) * 3))
                self.assertEqual(result.checks[0].check.reason_codes, (reason,))

    def test_bound_report_without_proven_pass_cannot_authorize_by_coverage_alone(self):
        plan = self.deploy()
        for status in ("FAIL", None, True):
            with self.subTest(status=status):
                selected = report(100, FIRST_REV, payload={"result": status})
                result = evaluate_plan(plan, deployment(FIRST_REV), {"test_report": selected}, session_id=SESSION,
                                       required_binding=FIRST_REV)
                self.assertEqual((result.outcome, outcomes(result)), ("UNKNOWN", ("UNKNOWN",) * 3))
                self.assertEqual(result.checks[0].check.reason_codes, ("REPORT_PASS_UNPROVEN",))

    def test_new_pack_version_changes_threshold_selected_by_versioned_ref(self):
        pack = changed_pack(self.devops, "rules/coverage-min.json", version=2,
                            params={"minimum": 90, "unit": "percent"})
        newer = self.deploy(pack, (*DEPLOY[:2], ("coverage_min", 2)))
        for percent, expected in ((88, "FAIL"), (92, "PASS"), (85, "FAIL"), (89, "FAIL"), (90, "PASS")):
            with self.subTest(percent=percent):
                result = evaluate_plan(newer, deployment(FIRST_REV), {"test_report": report(percent, FIRST_REV)},
                                       session_id=SESSION, required_binding=FIRST_REV)
                self.assertEqual(result.outcome, expected)
                self.assertEqual((result.checks[2].rule_id, result.checks[2].version,
                                  result.checks[2].check.required_value), ("coverage_min", 2, 90))

    def test_claimed_approvers_cannot_exercise_distinct_approvals_without_native_witnesses(self):
        pack = compare_purchase(
            self.compras, "distinct_approvals", {"approvals": {"source": "action", "field": "approvals"}},
            {"minimum": 2, "roles": ["approver"]},
            {"approvals": {"type": "array", "items": {"type": "string"}, "maxItems": 4}},
        )
        result = evaluate_plan(self.compra(pack, (*BUY[:2], ("quote_total", 2))),
                               {"supplier_id": "fixture-supplier", "approvals": ["one", "two"]},
                               {"quote": quote()}, session_id=SESSION)
        self.assertEqual((result.outcome, outcomes(result)), ("UNKNOWN", ("PASS", "PASS", "UNKNOWN")))
        self.assertEqual(result.checks[2].check.reason_codes, ("OPERATOR_UNAVAILABLE",))

    def test_valid_at_uses_owner_cut_and_strict_half_open_intervals(self):
        fields = {name: {"type": "string", "format": "utc_datetime"} for name in ("valid_from", "valid_to")}
        inputs = {name: {"source": "action", "field": name} for name in fields}
        pack = compare_purchase(self.compras, "valid_at", inputs, {}, fields)
        plan = self.compra(pack, (*BUY[:2], ("quote_total", 2)))
        cases = (
            (NOW, END, "PASS", ()), (START, NOW, "FAIL", ("OUTSIDE_VALIDITY",)),
            (END, "2026-11-22T12:03:00Z", "FAIL", ("OUTSIDE_VALIDITY",)),
            (NOW, NOW, "UNKNOWN", ("INVALID_VALIDITY_WINDOW",)),
            (END, START, "UNKNOWN", ("INVALID_VALIDITY_WINDOW",)),
            (NOW, None, "UNKNOWN", ("INPUT_INVALID",)),
            ("2026-11-22T12:01:00", END, "UNKNOWN", ("INPUT_INVALID",)),
        )
        for start, end, expected, reason in cases:
            with self.subTest(start=start, end=end):
                called = []
                result = evaluate_plan(plan, {"supplier_id": "fixture-supplier",
                                             "valid_from": start, "valid_to": end, "effective_at": START},
                                       {"quote": quote()}, session_id=SESSION,
                                       on_predicate_call=lambda: called.append(True))
                check = result.checks[2].check
                self.assertEqual((result.outcome, check.outcome, check.reason_codes), (expected, expected, reason))
                self.assertEqual(len(called), 2 if reason == ("INPUT_INVALID",) else 3)
                if expected != "UNKNOWN":
                    self.assertEqual((check.observed_value, check.required_value), (NOW, (start, end)))

    def test_state_in_uses_exact_typed_strings_and_versions(self):
        pack = compare_purchase(
            self.compras, "state_in", {"observed": {"source": "action", "field": "state"}},
            {"allowed": ["OPEN", "PENDING"]}, {"state": {"type": "string"}},
        )
        plan = self.compra(pack, (*BUY[:2], ("quote_total", 2)))
        for state, expected, reason in (
            ("OPEN", "PASS", ()), ("open", "FAIL", ("STATE_NOT_ALLOWED",)),
            ("CLOSED", "FAIL", ("STATE_NOT_ALLOWED",)),
            (True, "UNKNOWN", ("INPUT_INVALID",)), ("", "UNKNOWN", ("INPUT_INVALID",)),
        ):
            with self.subTest(state=state):
                result = evaluate_plan(plan, {"supplier_id": "fixture-supplier", "state": state},
                                       {"quote": quote()}, session_id=SESSION)
                self.assertEqual((result.outcome, result.checks[2].check.reason_codes), (expected, reason))

    def test_required_dependency_needs_exact_resolved_source_not_raw_action_field(self):
        for location, expected, reason in (
            ({"source": "evidence", "type": "quote", "field": "supplier_id"}, "PASS", ()),
            ({"source": "action", "field": "supplier_id"}, "UNKNOWN", ("DEPENDENCY_UNPROVEN",)),
        ):
            with self.subTest(location=location):
                pack = compare_purchase(self.compras, "required_dependency", {"value": location}, {})
                plan = self.compra(pack, (*BUY[:2], ("quote_total", 2)))
                result = evaluate_plan(plan, {"supplier_id": "fixture-supplier"}, {"quote": quote()},
                                       session_id=SESSION)
                check = result.checks[2].check
                refs = (Ref("SourceVersion", "fixture-quote-v1"),) if expected == "PASS" else ()
                self.assertEqual((result.outcome, check.reason_codes, check.input_refs), (expected, reason, refs))

    def test_only_corroborated_native_observed_drift_is_a_proved_failure(self):
        version = report(99, FIRST_REV).version
        ref = Ref("SourceVersion", version.source_version_id)
        publish = EvidenceEvent("fixture-publish", "PUBLISH_SOURCE", ref, "fixture-publisher",
                                utc_time(START), utc_time(START), 1, {})
        event = ReviewedEvent(publish, "AUTHORIZED", "AUTHORITY_VALID", "fixture-authority")
        required = replace(FIRST_REV, artifact_sha256="f" * 64)
        resolution = select_source(version.source_id, SCOPE, "TEST_REPORT", (version,), (event,),
                                   utc_time(NOW), required_binding=required)
        self.assertEqual((resolution.status, resolution.reasons), ("MISSING", ("DRIFT_BINDING_MISMATCH",)))
        cases = (
            (resolution, version, "FAIL", "DRIFT_BINDING_MISMATCH"),
            (resolution, None, "UNKNOWN", "DRIFT_WITNESS_UNVERIFIED"),
            (replace(resolution, exclusions=()), version, "UNKNOWN", "DRIFT_WITNESS_UNVERIFIED"),
            (replace(resolution, authority_version_ids=()), version, "UNKNOWN", "DRIFT_WITNESS_UNVERIFIED"),
            (replace(resolution, event_ids=()), version, "UNKNOWN", "DRIFT_WITNESS_UNVERIFIED"),
            (resolution, replace(version, raw_content="{}"), "UNKNOWN", "DRIFT_WITNESS_UNVERIFIED"),
            (resolution, report(99, FIRST_REV, workspace_id="8" * 32).version, "UNKNOWN", "DRIFT_WITNESS_UNVERIFIED"),
            (replace(resolution, observed_bindings=(replace(resolution.observed_bindings[0],
                                                           content_hash="0" * 64),)),
             version, "UNKNOWN", "DRIFT_WITNESS_UNVERIFIED"),
        )
        for selected, witness, expected, reason in cases:
            with self.subTest(selected=selected, witness=witness):
                evaluation = evaluate_plan(self.deploy(), deployment(required),
                                           {"test_report": SelectedEvidence(selected, witness)},
                                           session_id=SESSION, required_binding=required)
                check = evaluation.checks[0].check
                self.assertEqual((evaluation.outcome, outcomes(evaluation)), (expected, (expected, "UNKNOWN", "UNKNOWN")))
                self.assertEqual(check.reason_codes, (reason,))
                if expected == "FAIL":
                    self.assertEqual(check.input_refs, (ref,))
                    self.assertEqual(dict(check.observed_value)["artifact_sha256"], FIRST_REV.artifact_sha256)
                    self.assertEqual(dict(check.required_value)["artifact_sha256"], required.artifact_sha256)

    def test_claimed_drift_without_an_exact_required_binding_stays_unknown(self):
        selected = report(99, FIRST_REV)
        resolution = replace(selected.resolution, status="MISSING", selected_version_id=None, candidate_ids=(),
                             reasons=("DRIFT_BINDING_MISMATCH",), required_binding=None)
        result = evaluate_plan(self.deploy(), deployment(FIRST_REV),
                               {"test_report": replace(selected, resolution=resolution)}, session_id=SESSION)
        self.assertEqual(result.outcome, "UNKNOWN")
        self.assertEqual(result.checks[0].check.reason_codes, ("DRIFT_WITNESS_UNVERIFIED",))

    def test_sum_products_matches_declared_quote_total_and_rejects_overflow(self):
        pack = changed_pack(
            self.compras, "rules/quote-total.json", version=2,
            operator={"id": "sum_products_int", "version": 1},
            inputs={"items": {"source": "evidence", "type": "quote", "field": "lines"},
                    "total": {"source": "action", "field": "amount_cents"}},
            params={"quantity_field": "quantity", "unit_price_field": "unit_price_cents", "unit": "usd_cents"},
        )
        plan = self.compra(pack, (*BUY[:2], ("quote_total", 2)))
        maximum = 2**63 - 1
        cases = (
            (((3, 7000), (2, 9500)), 40000, "PASS", 40000, ()),
            (((3, 7000), (2, 9500)), 40001, "FAIL", 40000, ("TOTAL_MISMATCH",)),
            (((1, maximum),), maximum, "PASS", maximum, ()),
            (((2, maximum),), maximum, "UNKNOWN", None, ("ARITHMETIC_RANGE",)),
            (((1, maximum), (1, 1)), maximum, "UNKNOWN", None, ("ARITHMETIC_RANGE",)),
        )
        for amounts, total, expected, observed, codes in cases:
            lines = [{"line_id": str(line_id), "description": "Fixture", "quantity": quantity,
                      "unit_price_cents": unit_price} for line_id, (quantity, unit_price) in enumerate(amounts)]
            with self.subTest(amounts=amounts, total=total):
                result = evaluate_plan(plan, {"supplier_id": "fixture-supplier", "amount_cents": total},
                                       {"quote": quote(lines=lines, amount_cents=total)}, session_id=SESSION)
                arithmetic = result.checks[2].check
                self.assertEqual((result.outcome, outcomes(result)), (expected, ("PASS", "PASS", expected)))
                self.assertEqual((arithmetic.observed_value, arithmetic.required_value), (observed, total))
                self.assertEqual(arithmetic.reason_codes, codes)
                self.assertEqual(arithmetic.input_refs, (Ref("SourceVersion", "fixture-quote-v1"),))

    def test_strict_integer_boundary_is_exact_in_declared_usd_cents(self):
        pack = changed_pack(
            self.compras, "rules/quote-total.json", version=2, operator={"id": "gt_int", "version": 1},
            inputs={"observed": {"source": "action", "field": "amount_cents"}},
            params={"threshold": 40000, "unit": "usd_cents"},
        )
        plan = self.compra(pack, (*BUY[:2], ("quote_total", 2)))
        for cents, expected in ((40000, "FAIL"), (40001, "PASS"), ("40001", "UNKNOWN"), (2**63, "UNKNOWN")):
            with self.subTest(cents=cents):
                result = evaluate_plan(plan, {"supplier_id": "fixture-supplier", "amount_cents": cents},
                                       {"quote": quote()}, session_id=SESSION)
                self.assertEqual(result.checks[2].check.outcome, expected)


if __name__ == "__main__":
    unittest.main()
