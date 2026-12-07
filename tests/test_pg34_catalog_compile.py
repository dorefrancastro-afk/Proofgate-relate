"""Compile both policy plans at a cut selected by the actual native owner."""

from dataclasses import asdict, replace
from hashlib import sha256
import json
import unittest

from proofgate.catalog import SessionCatalog
from proofgate.commands import ResultStatus
from proofgate.coordinator import _SessionRuntime
from proofgate_evaluation.declarative import CompiledPlan, SelectedEvidence, evaluate_plan
from proofgate_graph.commands import PublishBoundSourceVersion
from proofgate_graph.context import ChangeEvent, _record_event
from proofgate_graph.history import History, Ref
from proofgate_graph.source_binding import EvidenceBinding, EvidenceOrigin
from proofgate_graph.versioned import VersionedStore
from proofgate_resolution.model import ResolveBoundSource
from proofgate_resolution.resolution import Resolution
from proofgate_resolution.storage import EvidenceReader
from proofgate_packs.catalog import CompileCatalogPlan

import test_pg33_catalog as fixture
import test_pg34_declarative as compiler_fixture


class NativePlanCompilationTests(unittest.TestCase):
    def setUp(self):
        case = fixture.PackCatalogTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        self.case = case

    def test_published_packs_compile_at_exact_owner_cut_without_writes(self):
        case = self.case
        with case.worker() as owner:
            events = {
                pack.pack_id: case.activation(owner, pack, None, fixture.T0)
                for pack in (case.purchase, case.deploy)
            }
        before = fixture.observe_catalog(case.info.store_path)
        with case.worker() as owner:
            for pack, action_type, environment in (
                (case.purchase, "purchase_order", None),
                (case.deploy, "deploy_application", "production"),
            ):
                with self.subTest(pack=pack.pack_id):
                    command = CompileCatalogPlan(pack.pack_id, fixture.SCOPE, action_type, environment)
                    plan = case.success(case.submit(owner, command, actor=fixture.REVIEWER,
                                                    operation="COMPILE_POLICY"))
                    self.assertIsInstance(plan, CompiledPlan)
                    self.assertEqual((plan.pack_id, plan.pack_version, plan.pack_digest),
                                     (pack.pack_id, pack.version, pack.digest))
                    self.assertEqual(plan.scope_revision, events[pack.pack_id]["event_id"])
                    self.assertEqual((plan.workspace_id, plan.session_id),
                                     (owner.session.workspace_id, owner.session.session_id))
                    self.assertEqual(plan.scope_id, fixture.SCOPE)
                    self.assertEqual(plan.knowledge_cutoff_sequence, 5)
                    self.assertEqual(len(plan.rules), 3)
        self.assertEqual(fixture.observe_catalog(case.info.store_path), before)

    def test_unknown_cut_or_wrong_scope_cannot_produce_plan(self):
        case = self.case
        with case.worker() as owner:
            case.activation(owner, case.deploy, None, fixture.T0)
        before = fixture.observe_catalog(case.info.store_path)
        with case.worker() as owner:
            for command, scopes, operation, code in (
                (CompileCatalogPlan(case.deploy.pack_id, fixture.SCOPE, "deploy_application", "production", 3),
                 frozenset({fixture.SCOPE}), "COMPILE_POLICY", "CATALOG_NOT_ACTIVE"),
                (CompileCatalogPlan(case.deploy.pack_id, fixture.SCOPE, "deploy_application"),
                 frozenset({fixture.SCOPE}), "COMPILE_POLICY", "SELECTOR_INPUT_UNAVAILABLE"),
                (CompileCatalogPlan(case.deploy.pack_id, fixture.SCOPE, "deploy_application", "production"),
                 frozenset({"OTHER"}), "COMPILE_POLICY", "UNAUTHORIZED"),
                (CompileCatalogPlan(case.deploy.pack_id, fixture.SCOPE, "deploy_application", "production"),
                 frozenset({fixture.SCOPE}), "RESOLVE_CATALOG", "UNAUTHORIZED"),
            ):
                with self.subTest(code=code, operation=operation):
                    result = case.submit(owner, command, actor=fixture.REVIEWER,
                                         scopes=scopes, operation=operation)
                    self.assertEqual((result.status, result.code), (ResultStatus.REJECTED, code))
        self.assertEqual(fixture.observe_catalog(case.info.store_path), before)


    def test_authorized_coverage_change_applies_only_after_effective_cut_in_prod(self):
        case = self.case
        newer = compiler_fixture.changed_pack(
            case.deploy, "rules/coverage-min.json", version=2, params={"minimum": 90, "unit": "percent"},
        )
        command = CompileCatalogPlan(case.deploy.pack_id, fixture.SCOPE, "deploy_application", "production")

        def compile_plan(owner, payload=command):
            return case.success(case.submit(owner, payload, actor=fixture.REVIEWER,
                                            operation="COMPILE_POLICY"))

        with case.worker() as owner:
            first = case.activation(owner, case.deploy, None, fixture.T0)
            denied = case.submit(owner, fixture.ActivatePack(newer, fixture.SCOPE, 1, fixture.T1),
                                 actor=fixture.SOURCE_ONLY)
            self.assertEqual((denied.status, denied.code), (ResultStatus.REJECTED, "UNAUTHORIZED"))
            self.assertEqual(compile_plan(owner).pack_version, 1)
            future = case.activation(owner, newer, 1, fixture.T1, status="SCHEDULED")
        before = fixture.observe_catalog(case.info.store_path)
        with case.worker() as owner:
            prior = compile_plan(owner)
            self.assertEqual((prior.pack_version, prior.scope_revision), (1, first["event_id"]))
            case.time = fixture.T1
            active = compile_plan(owner)
            self.assertEqual((active.pack_version, active.scope_revision), (2, future["event_id"]))
            historical = compile_plan(
                owner, CompileCatalogPlan(case.deploy.pack_id, fixture.SCOPE, "deploy_application", "production",
                                          first["recorded_sequence"]),
            )
            staging = compile_plan(
                owner, CompileCatalogPlan(case.deploy.pack_id, fixture.SCOPE, "deploy_application", "staging"),
            )
            coverage_name = "coverage_min"
            for plan, threshold, expected_version in ((prior, 80, 1), (historical, 80, 1), (active, 90, 2)):
                (rule,) = (rule for rule in plan.rules if rule.rule_id == coverage_name)
                self.assertEqual((json.loads(rule.parameters)["minimum"], rule.version),
                                 (threshold, expected_version))
            self.assertEqual(staging.rejected_selectors, ((coverage_name, 2, "ENVIRONMENT_MISMATCH"),))
            self.assertTrue(all(rule.rule_id != coverage_name for rule in staging.rules))
        self.assertEqual(fixture.observe_catalog(case.info.store_path), before)
        self.assertEqual(tuple(event["target_version"] for event in before["activations"]), (1, 2))
        self.assertEqual(tuple(before["counts"][name] for name in
                               ("Action", "Decision", "ExecutionReceipt", "SimulatedExecution", "ExecutionKey")),
                         (0,) * 5)


    def test_native_published_binding_contradiction_is_fail_but_absence_is_unknown(self):
        case = self.case
        original = compiler_fixture.FIRST_REV
        different = replace(original, artifact_sha256="e" * 64)
        with case.worker() as owner:
            case.activation(owner, case.deploy, None, fixture.T0)
        with SessionCatalog(case.directory) as lease:
            runtime = _SessionRuntime(lease, VersionedStore)
            runtime.open()
            try:
                self._publish_bound_report(runtime, original)
                self._publish_bound_report(runtime, original, source_id="fixture-ci-failed", result="FAIL")
                reader = EvidenceReader(runtime.store)
                cut = reader.cutoff()
                resolver = Resolution(reader, case.time, cut, case.anchors, historical=True)
                results = {}
                for label, expected, source in (
                    ("matching", original, "fixture-ci"),
                    ("different", different, "fixture-ci"),
                    ("failed-report", original, "fixture-ci-failed"),
                    ("absent", different, "fixture-missing-ci"),
                ):
                    request = ResolveBoundSource(source, fixture.SCOPE, "TEST_REPORT", expected)
                    (requirement,) = resolver.run(request).requirements
                    resolution = requirement.resolution
                    witness = resolution.observed_bindings[0].version_id if resolution.observed_bindings else None
                    results[label] = (expected, SelectedEvidence(resolution, reader.version(witness) if witness else None))
            finally:
                runtime.close()
        before = fixture.observe_catalog(case.info.store_path)
        with case.worker() as owner:
            command = CompileCatalogPlan(case.deploy.pack_id, fixture.SCOPE, "deploy_application", "production")
            plan = case.success(case.submit(owner, command, actor=fixture.REVIEWER, operation="COMPILE_POLICY"))
        self.assertEqual(plan.knowledge_cutoff_sequence, cut)
        self.assertEqual(plan.effective_at, fixture.START)
        for label, expected_state in (("matching", "PASS"), ("different", "FAIL"),
                                      ("failed-report", "FAIL"), ("absent", "UNKNOWN")):
            with self.subTest(source=label):
                revision, selected = results[label]
                result = evaluate_plan(plan, compiler_fixture.deployment(revision), {"test_report": selected},
                                       session_id=plan.session_id, required_binding=revision)
                self.assertEqual(result.outcome, expected_state)
                if label == "different":
                    failed = next(item.check for item in result.checks if item.check.outcome == "FAIL")
                    self.assertIn("DRIFT_BINDING_MISMATCH", failed.reason_codes)
                    self.assertIn(Ref("SourceVersion", "fixture-ci-report"), failed.input_refs)
                if label == "failed-report":
                    failed = next(item.check for item in result.checks if item.check.outcome == "FAIL")
                    self.assertEqual(failed.reason_codes, ("TEST_REPORT_FAILED",))
                    self.assertEqual(failed.input_refs, (Ref("SourceVersion", "fixture-ci-failed-report"),))
        self.assertEqual(fixture.observe_catalog(case.info.store_path), before)

    def _publish_bound_report(self, runtime, revision, *, source_id="fixture-ci", result="PASS"):
        origin = EvidenceOrigin("fictional_fixture", "fixture/pg34-report", fixture.START, "6" * 64)
        report = compiler_fixture.deployment(revision) | {
            "report_id": source_id, "coverage_pct": 92, "result": result,
        }
        raw = fixture.canonical({"revision": asdict(revision), "origin": asdict(origin), "payload": report})
        digest = sha256(raw).hexdigest()
        info = self.case.info
        binding = EvidenceBinding(info.workspace_id, info.session_id, fixture.SCOPE, revision, origin, digest)
        source = PublishBoundSourceVersion(
            source_id, f"{source_id}-report", raw.decode(), digest, "TEST_REPORT", fixture.SCOPE,
            fixture.START, None, origin.method, evidence_binding=binding,
        )
        native = runtime.store
        sequence = EvidenceReader(native).cutoff() + 1
        native.publish_source_version(source)
        _record_event(History(native), ChangeEvent(
            f"pg34-{source_id}-publication", "PUBLISH_SOURCE", Ref("SourceVersion", source.source_version_id),
            fixture.ANCHOR_ACTOR, fixture.START, fixture.START, sequence,
            fixture.canonical({"authority_version_id": fixture.ANCHOR_ID}).decode(),
        ))
