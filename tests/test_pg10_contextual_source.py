"""AT11: a published contextual brochure change stays outside a native decision plan."""

from contextlib import contextmanager
from dataclasses import replace
from hashlib import sha256
import json
import unittest

import relate

from proofgate.coordinator import Lifecycle
from proofgate_execution.changes import PublishChange
from proofgate_execution.coordinator import ExecutionCoordinator
from proofgate_graph import GraphCoordinator, PublishSourceVersion
from proofgate_graph.context import AgentRun
from proofgate_graph.versioned import VersionedStore
from proofgate_packs.catalog import ActivatePack, CatalogCoordinator
from proofgate_proposals.pack_intake import ProposePackAction
from proofgate_provenance import CaptureToolRead
from proofgate_provenance.coordinator import ProvenanceCoordinator

import test_pg11_document_core as fixture


SOURCE = "at11-fictional-context-brochure"
V1, V2 = (f"{SOURCE}-v{n}" for n in (1, 2))
RUN = "at11-offline-fixture-run"
PUBLISHER = "publisher"
PUBLISH_GRANT = "at11-brochure-publication-grant"
READ_IDS = ("at11-context-read-first", "at11-context-read-second")
LEDGER = ("ExecutionKey", "ExecutionReceipt", "SimulatedExecution")


def brochure(version, message, previous=None):
    content = fixture.canonical({"summary": message})
    return PublishSourceVersion(SOURCE, version, content.decode(), sha256(content).hexdigest(),
                                "BROCHURE", fixture.SCOPE, fixture.START, None,
                                "fictional_fixture", previous)


def endpoints(edge, decision_id, checks):
    def identity(ref):
        if ref.label == "CheckResult":
            return (ref.label, checks[ref.id])
        if ref.label == "Decision" and ref.id == decision_id:
            return (ref.label, "decision-under-test")
        return (ref.label, ref.id)

    return (identity(edge.source), edge.relation, identity(edge.target))


def reads_at_reopen(native):
    return native.execute(
        "MATCH (t:ToolRead)-[:IN_RUN]->(a:AgentRun), (t)-[:READ]->(s:SourceVersion) "
        "WHERE a.run_id=$run RETURN t.read_id AS read, t.tool AS tool, s.source_version_id AS version "
        "ORDER BY t.read_id", {"run": RUN},
    ).data()


class ContextualBrochureNativeTests(unittest.TestCase):
    @contextmanager
    def owner(self, service):
        try:
            self.assertEqual(service.state, Lifecycle.READY, service.startup_error)
            yield service
        finally:
            service.shutdown()

    def prepare(self, case, first, second):
        publisher = fixture.authority(PUBLISH_GRANT, PUBLISH_GRANT + "-v1", PUBLISHER, fixture.SCOPE,
                                      ["PUBLISH_SOURCE"])
        author = fixture.authority(fixture.AUTHOR_GRANT, fixture.AUTHOR_GRANT + "-v1", fixture.AUTHOR,
                                   fixture.SCOPE, ["PROPOSE", "VERIFY"])
        reviewer = fixture.authority(fixture.REVIEW_GRANT, fixture.REVIEW_GRANT + "-v1", fixture.REVIEWER,
                                     fixture.SCOPE, ["APPROVE"])
        raw = fixture.canonical(json.loads(reviewer.raw_content) |
                                {"principal_type": "human", "roles": ["approver"]})
        reviewer = replace(reviewer, raw_content=raw.decode(), content_hash=sha256(raw).hexdigest(),
                           origin="fictional_fixture")
        case._write_inputs(publisher, author, reviewer, case.evidence(0), stamp=fixture.START)
        with self.owner(GraphCoordinator.start(case.settings.config, store_factory=VersionedStore)) as worker:
            for draft in (first, second):
                case.submit(worker, draft, "DRAFT_SOURCE", PUBLISHER)
            case.submit(worker, AgentRun(RUN, "replay"), "RECORD_AGENT_RUN", "agent")

    def publish(self, case, identity):
        service = ExecutionCoordinator.start_fixture(
            case.settings.config, clock=case.settings.clock, anchors=case.settings.anchors,
            authority_sources=((PUBLISHER, PUBLISH_GRANT),), store_factory=VersionedStore,
        )
        with self.owner(service) as worker:
            return case.submit(worker, PublishChange(identity), "PUBLISH_SOURCE", PUBLISHER)

    def capture(self, case, read_id, version, content_sha):
        service = ProvenanceCoordinator.start_fixture(
            case.settings.config, clock=case.settings.clock, anchors=case.settings.anchors,
            store_factory=VersionedStore,
        )
        with self.owner(service) as worker:
            command = CaptureToolRead(read_id, RUN, "read_context", SOURCE, fixture.SCOPE)
            result = case.submit(worker, command, "READ_CONTEXT", "agent")
        self.assertEqual((result.outcome, result.durable, result.returned_source_version_ids),
                         ("RETURNED", True, (version,)))
        self.assertEqual(tuple(row.content_hash for row in result.returned_versions), (content_sha,))

    def expect_decision_routes(self, native, before, after):
        rules = native.execute(
            "MATCH (d:Decision)-[:DEPENDS_ON]->(c:CheckResult) "
            "RETURN d.decision_id AS decision, c.check_id AS check, c.rule_id AS rule",
        ).data()
        groups = []
        for decision in (before, after):
            checks = {row["check"]: row["rule"] for row in rules if row["decision"] == decision.decision_id}
            self.assertEqual(set(checks.values()), {"exact_document_review", "reviewer_intent"})
            route = decision.coverage
            self.assertTrue(route.complete, route.limitations)
            self.assertEqual(route.expected_edges, route.observed_edges)
            self.assertTrue(route.validated_paths)
            verification_grants = {edge.target.id for edge in route.observed_edges
                                   if edge.source.label == "Decision" and edge.source.id == decision.decision_id
                                   and edge.relation == "DEPENDS_ON" and edge.target.label == "SourceVersion"}
            self.assertEqual(verification_grants, {fixture.AUTHOR_GRANT + "-v1", fixture.ANCHOR_ID})
            for edge in route.observed_edges:
                self.assertNotEqual(edge.relation, "READ")
                for ref in (edge.source, edge.target):
                    if ref.label == "Decision":
                        self.assertEqual(ref.id, decision.decision_id)
                    self.assertNotEqual(ref.label, "ToolRead")
                    self.assertNotIn(ref.id, {V1, V2, SOURCE})
            groups.append((
                {endpoints(edge, decision.decision_id, checks) for edge in route.observed_edges},
                {tuple(endpoints(edge, decision.decision_id, checks) for edge in path)
                 for path in route.validated_paths},
            ))
        self.assertEqual(groups[0], groups[1])

    def test_agent_context_read_and_brochure_publication_leave_document_decision_unchanged(self):
        case = fixture.DocumentCoreTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        first = brochure(V1, "A fictional contextual notice")
        second = brochure(V2, "A different fictional contextual notice", V1)
        self.assertNotEqual(first.content_hash, second.content_hash)
        self.prepare(case, first, second)

        self.publish(case, V1)
        self.capture(case, READ_IDS[0], V1, first.content_hash)
        with self.owner(CatalogCoordinator.start(case.settings)) as worker:
            case.submit(worker, ActivatePack(fixture.document_pack(), fixture.SCOPE, None),
                        "PUBLISH_PACK", fixture.PUBLISHER)
            action = case.submit(worker, ProposePackAction(fixture.PACK, fixture.SCOPE, fixture.ACTION,
                                                           fixture._draft(0)), "PROPOSE")
            case._approve(worker, action)
            before = case._verify(worker, action)

        published = self.publish(case, V2)
        self.assertEqual(json.loads(published["details"])["authority_version_id"], PUBLISH_GRANT + "-v1")
        self.capture(case, READ_IDS[1], V2, second.content_hash)
        with self.owner(CatalogCoordinator.start(case.settings)) as worker:
            after = case._verify(worker, action)

        self.assertEqual((before.status, after.status), ("VALIDATED", "VALIDATED"))
        self.assertEqual(before.checks, after.checks)
        self.assertEqual({value["outcome"] for value in after.checks}, {"PASS"})
        self.assertEqual((before.obligations, after.obligations), ((), ()))
        self.assertEqual((before.revision_id, before.payload_hash, before.effective_at),
                         (after.revision_id, after.payload_hash, after.effective_at))
        self.assertLess(before.knowledge_cutoff_sequence, published["recorded_sequence"])
        self.assertEqual(after.knowledge_cutoff_sequence, published["recorded_sequence"])

        store_path = case.info.store_path
        checksum = sha256(store_path.read_bytes()).hexdigest()
        with relate.connect(str(store_path), read_only=True) as native:
            self.assertEqual(reads_at_reopen(native),
                             [{"read": read, "tool": "read_context", "version": version}
                              for read, version in zip(READ_IDS, (V1, V2), strict=True)])
            changes = native.execute(
                "MATCH (e:ChangeEvent)-[:TARGETS]->(s:SourceVersion) "
                "WHERE e.recorded_sequence>$before AND e.recorded_sequence<=$after "
                "RETURN e.event_type AS kind, s.source_version_id AS version",
                {"before": before.knowledge_cutoff_sequence, "after": after.knowledge_cutoff_sequence},
            ).data()
            self.assertEqual(changes, [{"kind": "PUBLISH_SOURCE", "version": V2}])
            dependencies = native.execute(
                "MATCH (n)-[r:DEPENDS_ON]->(s:SourceVersion) "
                "WHERE s.source_version_id=$first OR s.source_version_id=$second RETURN count(r) AS n",
                {"first": V1, "second": V2},
            ).data()
            self.assertEqual(dependencies, [{"n": 0}])
            self.expect_decision_routes(native, before, after)
            for label in LEDGER:
                self.assertEqual(native.execute(f"MATCH (n:{label}) RETURN count(n) AS n").data(), [{"n": 0}])
        self.assertEqual(sha256(store_path.read_bytes()).hexdigest(), checksum)
