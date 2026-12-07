"""Hermetic PG-12 component tests. No native event or permission is created."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from proofgate.catalog import SessionCatalog
from proofgate.commands import CommandRejected
from proofgate.coordinator import SessionInfo
from proofgate.session_read import _read_current_session
from proofgate_evaluation.pack_decisions import _read_proof
from proofgate_evaluation.persistence import _decode_edges
from proofgate_graph.history import Ref
from proofgate_graph.validation import utc_time
from proofgate_graph.versioned import VersionedCatalog
from proofgate_impact import source_impact
from proofgate_impact.pack_impact import PackImpactLimits, PackImpactReport, PackImpactRequest, _decision, _decision_proof
from proofgate_provenance.pack_routes import read_pack_route_ref
from proofgate_provenance.routes import RouteEdge
from proofgate_resolution.model import EvidenceEvent, ReviewedEvent
from proofgate_resolution.work_unit import WorkCut
from test_pg33_discovery_inventory import FIXTURE, _CatalogReadStore, _REPORT, _REPORT_SHA, _STORE, _STORE_SHA


AT = datetime(2026, 11, 22, 12, tzinfo=timezone.utc)
CUT = WorkCut(AT, 4)
SOURCE = "fixture-doc-review"
WORKSPACE, SESSION, SCOPE = "fixture-workspace", "fixture-session", "DOCUMENTS"
VERSION_1, VERSION_2 = (Ref("SourceVersion", f"{SOURCE}-v{number}") for number in (1, 2))


def inventory_row(ref):
    raw = '{"sample":"fictional"}'
    return {"version": {"session_id": SESSION, "source_id": SOURCE, "source_version_id": ref.id,
                        "kind": "DOCUMENT_REVIEW", "origin": "fictional_fixture", "scope_id": SCOPE,
                        "raw_content": raw, "content_hash": sha256(raw.encode()).hexdigest()}}


def edge_row(ref, label):
    return {"version_id": ref.id, "labels": [label], "session_id": SESSION, "source_id": SOURCE,
            "owner_workspace": None}


def published(ref, number):
    event = EvidenceEvent(f"fixture-publication-{number}", "PUBLISH_SOURCE", ref, "fixture-actor",
                          AT, AT, number, {}, SCOPE)
    return ReviewedEvent(event, "AUTHORIZED", "hermetic input")


class InventoryReader:
    _context = {"session": SESSION, "workspace": WORKSPACE}

    def __init__(self):
        refs = VERSION_1, VERSION_2
        self.responses = {
            source_impact._SOURCE_VERSION_INVENTORY: [inventory_row(ref) for ref in refs],
            source_impact._SOURCE_VERSION_LINKS: [edge_row(ref, "SourceVersion") for ref in refs],
            source_impact._SOURCE_VERSION_OWNERS: [edge_row(ref, "Source") for ref in refs],
            source_impact._SOURCE_PREFIX: [{"workspace_id": WORKSPACE, "recorded_at": AT.isoformat().replace("+00:00", "Z")}],
        }

    def _execute(self, statement, *, probe, source=None, cutoff=None):
        if statement == source_impact._SOURCE_PREFIX:
            if cutoff != CUT.recorded_sequence:
                raise AssertionError("unexpected cutoff")
        elif source != SOURCE:
            raise AssertionError("unexpected source")
        return self.responses[statement][:probe]


class LogicalSourceProjectionTests(unittest.TestCase):
    def setUp(self):
        self.reader = InventoryReader()
        self.review = [published(VERSION_1, 1), published(VERSION_2, 3)]
        self.resolution = patch.object(source_impact, "Resolution",
                                       return_value=SimpleNamespace(events=self.review))
        self.mock_resolution = self.enterContext(self.resolution)

    def inventory(self, limits=PackImpactLimits()):
        return source_impact._logical_source_inventory(self.reader, None, CUT, (), SCOPE, SOURCE, limits)

    def test_inventory_binds_exact_owned_and_published_versions(self):
        result = self.inventory()
        self.assertEqual([item[0] for item in result], [VERSION_1, VERSION_2])
        self.assertEqual([item[2] for item in result], ["fixture-publication-1", "fixture-publication-3"])
        self.mock_resolution.assert_called_once_with(None, AT, 4, (), historical=True)

    def test_absent_or_foreign_ownership_and_extra_links_abstain(self):
        links = self.reader.responses[source_impact._SOURCE_VERSION_LINKS]
        for replacement in (
            links[:1],
            [links[0], links[1] | {"source_id": "foreign"}],
            [*links, edge_row(Ref("SourceVersion", "extra"), "SourceVersion")],
        ):
            with self.subTest(replacement=replacement):
                self.reader.responses[source_impact._SOURCE_VERSION_LINKS] = replacement
                with self.assertRaisesRegex(CommandRejected, "LOGICAL_SOURCE_INVENTORY_UNPROVEN"):
                    self.inventory()
        self.reader.responses[source_impact._SOURCE_VERSION_LINKS] = links
        self.reader.responses[source_impact._SOURCE_VERSION_OWNERS].append(edge_row(VERSION_1, "Source"))
        with self.assertRaisesRegex(CommandRejected, "LOGICAL_SOURCE_INVENTORY_UNPROVEN"):
            self.inventory()

    def test_inventory_truncation_or_foreign_scope_abstains(self):
        with self.assertRaisesRegex(CommandRejected, "LOGICAL_SOURCE_INVENTORY_TRUNCATED"):
            self.inventory(PackImpactLimits(max_nodes=2))
        rows = self.reader.responses[source_impact._SOURCE_VERSION_INVENTORY]
        rows[0]["version"]["scope_id"] = "OTHER_SCOPE"
        with self.assertRaisesRegex(CommandRejected, "LOGICAL_SOURCE_SCOPE_UNPROVEN"):
            self.inventory()

    def test_unpublished_too_early_or_unreviewed_document_version_abstains(self):
        second = self.review[1]
        cases = (
            [self.review[0]],
            [self.review[0], replace(second, verdict="DENIED")],
            [self.review[0], replace(second, event=replace(second.event, recorded_sequence=5))],
            [self.review[0], replace(second, event=replace(second.event, effective_at=AT + timedelta(seconds=1)))],
            [self.review[0], replace(second, event=replace(second.event, recorded_at=AT + timedelta(seconds=1)))],
        )
        for events in cases:
            with self.subTest(events=events):
                self.mock_resolution.return_value = SimpleNamespace(events=events)
                with self.assertRaisesRegex(CommandRejected, "LOGICAL_SOURCE_PUBLICATION_UNPROVEN"):
                    self.inventory()

    def test_prefix_cannot_use_records_from_another_workspace_or_after_the_instant(self):
        for workspace, recorded in (
            ("elsewhere", AT),
            (WORKSPACE, AT + timedelta(seconds=1)),
        ):
            self.reader.responses[source_impact._SOURCE_PREFIX] = [
                {"workspace_id": workspace, "recorded_at": recorded.isoformat().replace("+00:00", "Z")},
            ]
            with self.assertRaisesRegex(CommandRejected, "LOGICAL_SOURCE_PREFIX_UNPROVEN"):
                self.inventory()
        self.mock_resolution.assert_not_called()

    def test_only_corroborated_paths_are_shown_and_independence_stays_empty(self):
        # These are in-memory inputs at the reporting stage. No admitted
        # command, authority, native revocation or graph mutation is simulated.
        names = ("v1", "v2", "outside", "terminal")
        rows = [{"action": {"action_id": name, "state": "CANCELLED" if name == "terminal" else "VALIDATED"}}
                for name in names]
        def action(catalog, name, scope):
            return SimpleNamespace(action_id=name, revision_id=name, pack_id="fixture_document",
                                   payload_hash="sample", state=rows[names.index(name)]["action"]["state"])

        def path(name, target):
            root, decision = Ref("Action", name), Ref("Decision", name + "-decision")
            return (RouteEdge(root, "VERIFIED_BY", decision), RouteEdge(decision, "DEPENDS_ON", target))

        first, second = path("v1", VERSION_1), path("v2", VERSION_2)
        proofs = {"v1": (first,), "v2": (path("v2", VERSION_1),), "outside": ()}
        def saved(catalog, reader, cut, anchors, request, row, action, targets, limits, **kwargs):
            self.assertEqual(targets, {VERSION_1, VERSION_2})
            observed = proofs[action.action_id]
            return {"evaluation_contract_sha256": "sample"}, observed, set(), observed[0] if observed else ()

        request = PackImpactRequest("reference", SCOPE, "fixture_document", CUT, change_kind="SOURCE_REVOCATION")
        summary = PackImpactReport("reference", WORKSPACE, SESSION, (SCOPE,))
        change = SimpleNamespace(target=Ref("Source", SOURCE))
        inventory = ((VERSION_1, "digest1", "publication1"), (VERSION_2, "digest2", "publication2"))
        catalog = SimpleNamespace(_execute=lambda *args, **kwargs: rows)
        with (patch.object(source_impact, "_reverse", return_value=first + second),
              patch.object(source_impact, "read_action", side_effect=action),
              patch.object(source_impact, "_proof", side_effect=saved)):
            report = source_impact._report(catalog, None, CUT, (), request, summary, change,
                                           PackImpactLimits(), inventory)
            stale_request = replace(request, expected_watermark="0" * 64)
            stale = source_impact._report(catalog, None, CUT, (), stale_request, summary, change,
                                          PackImpactLimits(), inventory)
        self.assertIn("STALE_UNIVERSE_WATERMARK", stale.limitations)
        self.assertEqual((stale.native_source_candidates, stale.full_candidates, stale.native_source_paths),
                         ((), (), ()))
        self.assertEqual(stale.independent_ids, ())
        self.assertEqual(report.native_source_candidates, ("v1",))
        self.assertEqual(report.full_candidates, ("v1", "v2"))
        self.assertEqual(report.native_source_paths, (("v1", first),))
        self.assertEqual(report.terminal_ids, ("terminal",))
        self.assertEqual(set(report.uncertain_ids), {"v1", "v2", "outside"})
        self.assertEqual((report.coverage_status, report.independent_ids), ("INCOMPLETE", ()))
        self.assertIn("SOURCE_PATH_SHADOW_DIVERGENCE", report.limitations)

    def test_multi_root_reverse_charges_one_budget_for_both_versions(self):
        left, right = Ref("CheckResult", "fixture-left"), Ref("CheckResult", "fixture-right")
        edges = {
            VERSION_1: (RouteEdge(left, "DEPENDS_ON", VERSION_1),),
            VERSION_2: (RouteEdge(right, "DEPENDS_ON", VERSION_2),),
        }

        basis = source_impact._InverseBasis(depth=1, checks={left.id, right.id})

        def parents(catalog, scope, child, remaining, current):
            self.assertIs(current, basis)
            result = edges.get(child, ())
            if len(result) > remaining:
                raise CommandRejected("ROUTE_TRUNCATED")
            return result

        with patch.object(source_impact, "_parents", side_effect=parents):
            result = source_impact._reverse(None, SCOPE, (VERSION_1, VERSION_2), PackImpactLimits(), basis, logical=True)
            self.assertEqual(set(result), {edge for group in edges.values() for edge in group})
            limited = PackImpactLimits(max_edges=3)
            with self.assertRaisesRegex(CommandRejected, "ROUTE_TRUNCATED"):
                source_impact._reverse(None, SCOPE, (VERSION_1, VERSION_2), limited, basis, logical=True)

    def test_reverse_checks_the_longest_path_when_a_merge_is_reached_early(self):
        shared, intermediate = Ref("CheckResult", "shared"), Ref("CheckResult", "intermediate")
        decision, action = Ref("Decision", "current"), Ref("Action", "subject")
        graph = (
            RouteEdge(shared, "DEPENDS_ON", VERSION_1),
            RouteEdge(intermediate, "DEPENDS_ON", VERSION_1),
            RouteEdge(shared, "DEPENDS_ON", intermediate),
            RouteEdge(decision, "DEPENDS_ON", shared),
            RouteEdge(action, "VERIFIED_BY", decision),
        )

        def parents(_catalog, _scope, child, _remaining, _basis):
            return tuple(edge for edge in graph if edge.target == child)

        with patch.object(source_impact, "_parents", side_effect=parents):
            exact = source_impact._InverseBasis(depth=4, checks={shared.id, intermediate.id},
                                               decisions={decision.id})
            self.assertEqual(set(source_impact._reverse(None, SCOPE, (VERSION_1,), PackImpactLimits(), exact)),
                             set(graph))
            with self.assertRaisesRegex(CommandRejected, "ROUTE_DEPTH_EXCEEDED"):
                source_impact._reverse(None, SCOPE, (VERSION_1,), PackImpactLimits(), replace(exact, depth=3))

        def cyclic(_catalog, _scope, child, _remaining, _basis):
            cycle = RouteEdge(intermediate, "DEPENDS_ON", shared)
            return tuple(edge for edge in (*graph, cycle) if edge.target == child)

        with patch.object(source_impact, "_parents", side_effect=cyclic):
            with self.assertRaisesRegex(CommandRejected, "ROUTE_CYCLE"):
                source_impact._reverse(None, SCOPE, (VERSION_1,), PackImpactLimits(), exact)

    def test_unproved_pending_action_does_not_supply_a_reverse_bound(self):
        catalog = SimpleNamespace(_execute=lambda *args, **kwargs: [{"action": {"action_id": "a", "state": "VALIDATED"}}])
        request = PackImpactRequest("reference", SCOPE, "fixture_document", CUT, change_kind="SOURCE_REVOCATION")
        summary = PackImpactReport("reference", WORKSPACE, SESSION, (SCOPE,))
        action = SimpleNamespace(action_id="a", revision_id="a-v1", payload_hash="sample",
                                 pack_id="fixture_document", state="VALIDATED")
        change = SimpleNamespace(target=VERSION_1)
        with (patch.object(source_impact, "read_action", return_value=action),
              patch.object(source_impact, "_proof", side_effect=CommandRejected("DECISION_MISSING")),
              patch.object(source_impact, "_parents") as parents):
            result = source_impact._report(catalog, None, CUT, (), request, summary, change, PackImpactLimits(), ())
        parents.assert_not_called()
        self.assertEqual((result.coverage_status, result.independent_ids, result.uncertain_ids),
                         ("INCOMPLETE", (), ("a",)))
        self.assertEqual(result.limitations, ("DECISION_MISSING",))

    def test_display_path_budget_does_not_hide_a_corroborated_candidate(self):
        paths = {
            name: (RouteEdge(Ref("Action", name), "VERIFIED_BY", Ref("Decision", name)),
                   RouteEdge(Ref("Decision", name), "DEPENDS_ON", VERSION_1))
            for name in ("first", "second")
        }
        rows = [{"action": {"action_id": name, "state": "VALIDATED"}} for name in paths]
        catalog = SimpleNamespace(_execute=lambda *args, **kwargs: rows)
        request = PackImpactRequest("reference", SCOPE, "fixture_document", CUT, change_kind="SOURCE_REVOCATION")
        summary = PackImpactReport("reference", WORKSPACE, SESSION, (SCOPE,))
        change = SimpleNamespace(target=Ref("Source", SOURCE))
        inventory = ((VERSION_1, "digest1", "publication1"),)

        def action(_catalog, name, _scope):
            return SimpleNamespace(action_id=name, revision_id=name, payload_hash="sample",
                                   pack_id="fixture_document", state="VALIDATED")

        def proof(_catalog, _reader, _cut, _anchors, _request, _row, action, _targets, _limits, **kwargs):
            path = paths[action.action_id]
            return {"evaluation_contract_sha256": "sample"}, (path,), set(), path

        inverse = paths["first"] + paths["second"]
        with (patch.object(source_impact, "_reverse", return_value=inverse) as reverse,
              patch.object(source_impact, "read_action", side_effect=action),
              patch.object(source_impact, "_proof", side_effect=proof)):
            limited = source_impact._report(catalog, None, CUT, (), request, summary, change,
                                            PackImpactLimits(max_paths=1), inventory)
            full = source_impact._report(catalog, None, CUT, (), request, summary, change,
                                         PackImpactLimits(max_paths=2), inventory)
            stale = source_impact._report(catalog, None, CUT, (), replace(request, expected_watermark="0" * 64),
                                          summary, change, PackImpactLimits(max_paths=1), inventory)
            basis = reverse.call_args.args[-1]
            self.assertEqual((basis.depth, basis.decisions), (2, {"first", "second"}))

        self.assertEqual(limited.native_source_candidates, ("first", "second"))
        self.assertEqual(limited.native_source_candidates, full.native_source_candidates)
        self.assertEqual(limited.native_source_paths, (("first", paths["first"]),))
        self.assertEqual(len(full.native_source_paths), 2)
        self.assertEqual(limited.universe_digest, full.universe_digest)
        self.assertEqual((limited.coverage_status, limited.independent_ids), ("INCOMPLETE", ()))
        self.assertIn("PATH_EXPLANATION_TRUNCATED", limited.limitations)
        self.assertNotIn("SOURCE_PATH_SHADOW_DIVERGENCE", limited.limitations)
        self.assertEqual((stale.native_source_candidates, stale.native_source_paths), ((), ()))


@unittest.skipUnless(FIXTURE, "sealed documentary catalog fixture not provisioned")
class NativeReverseSourceTests(unittest.TestCase):
    def test_reverse_uses_only_the_current_corroborated_subject_in_the_fixture(self):
        root = Path(FIXTURE).resolve()
        store_path, report_path = root / _STORE, root / "reports" / _REPORT

        def assert_pin(path, digest):
            self.assertEqual(sha256(path.read_bytes()).hexdigest(), digest)

        for path, digest in ((store_path, _STORE_SHA), (report_path, _REPORT_SHA)):
            assert_pin(path, digest)
            self.addCleanup(assert_pin, path, digest)
        report = json.loads(report_path.read_bytes())
        self.assertEqual(report["evidence_origin"], "fictional_fixture")
        session = SessionInfo(report["session_id"], store_path, "full", 1, report["workspace_id"])
        scope = report["scope_id"]
        current = report["targeted_verification"]["A2_with_support"]
        action = Ref("Action", current["action_id"])
        decision = Ref("Decision", current["decision_id"])
        cut = WorkCut(utc_time(current["effective_at"]), current["knowledge_cutoff_sequence"])
        authority = Ref("SourceVersion", "pg16-fixture-fixture-document-author-v1")
        limits = PackImpactLimits()

        with SessionCatalog(root)._read_existing_lease() as lease:
            with _read_current_session(lease, session) as (native, binding):
                catalog = VersionedCatalog(_CatalogReadStore(session.session_id, native), binding.workspace_id)
                row = read_pack_route_ref(catalog, action, expected_scope=scope)
                saved = _decision(catalog, row, scope, cut)
                self.assertEqual(saved["decision_id"], decision.id)
                self.assertEqual(_decision_proof(catalog, saved, scope, limits), set())
                basis = source_impact._InverseBasis()
                basis.include(action.id, _decode_edges(_read_proof(saved)["expected"]))
                self.assertEqual(basis.decisions, {decision.id})
                parents = source_impact._parents(catalog, scope, authority, limits.max_edges, basis)
                self.assertEqual({edge.source for edge in parents if edge.source.label == "Decision"}, {decision})
                reverse = source_impact._reverse(catalog, scope, (Ref("SourceVersion", "fixture-document-review-v2"),),
                                                 limits, basis)
                self.assertIn(RouteEdge(action, "VERIFIED_BY", decision), reverse)
                self.assertTrue(any(edge.source.label == "CheckResult" for edge in reverse))
                self.assertEqual(source_impact._parents(catalog, "UNUSED_SCOPE", authority, limits.max_edges, basis), ())


if __name__ == "__main__":
    unittest.main()
