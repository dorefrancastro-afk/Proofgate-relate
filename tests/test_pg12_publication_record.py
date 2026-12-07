"""The prepared report contract uses inert vectors, independently of native acceptance."""

from dataclasses import replace
import json
import unittest

from proofgate_evaluation.pack_decisions import _digest, _json
from proofgate_evidence.integrity import EvidenceError
from proofgate_graph.history import Ref
from proofgate_impact.pack_impact import PackImpactReport
from proofgate_impact.publication_record import (
    PublicationCensusRow, PublicationIndex, PublicationIndexEntry, PublicationRecordPosition,
    prepare_publication_record, publication_universe_digest, verify_publication_record,
)
from proofgate_provenance.routes import RouteEdge


def example_report():
    rows = (
        PublicationCensusRow("action-a", "revision-a", 1, "a" * 64, "VALIDATED", "decision-a"),
        PublicationCensusRow("action-b", "revision-b", 2, "b" * 64, "CANCELLED", None),
    )
    report = PackImpactReport(
        "published-change", "document-workspace", "document-session", ("DOCUMENTS",),
        publication_digest="c" * 64, effective_at="2026-11-22T12:00:01Z", cutoff=14,
        pack_id="document-pack", source_version_id="document-v2", action_count=2,
        uncertain_ids=("action-a",), terminal_ids=("action-b",), publication_candidate_hints=("action-a",),
        publication_provenance_sha256="d" * 64, publication_census=rows, native_queries=23,
        publication_target_path=(RouteEdge(
            Ref("ChangeEvent", "published-change"), "TARGETS", Ref("SourceVersion", "document-v2"),
        ),), limitations=("SOURCE_PUBLICATION_INDEPENDENCE_UNPROVEN", "SOURCE_PUBLICATION_INVERSE_UNPROVEN"),
    )
    return replace(report, universe_digest=publication_universe_digest(report, rows))


def index_pin(index):
    rows = [(row.action_id, row.revision_id, row.decision_id, row.requirements_sha256) for row in index.entries]
    return _digest(_json(["proofgate.impact.v2.index.1", index.census_sha256, index.catalog_sha256,
                          index.sequence, rows]))


class PublicationRecordContractTests(unittest.TestCase):
    def test_exact_census_without_index_or_journal(self):
        report = example_report()
        record = prepare_publication_record(report)
        data = json.loads(record.data)
        self.assertEqual(data["analyzed_cut"], {"effective_at": report.effective_at, "knowledge_cutoff_sequence": 14})
        self.assertEqual((data["coverage"], data["index_watermark"], data["independent_ids"]),
                         ("INCOMPLETE", None, []))
        self.assertEqual(data["journal_position"], {"report_id": None, "recorded_sequence": None})
        self.assertIn("IMPACT_INDEX_UNMATERIALIZED", data["limitations"])
        self.assertEqual(verify_publication_record(record.data, record.sha256, report), record)
        changed = replace(report, publication_census=(
            replace(report.publication_census[0], decision_id="later-decision"), report.publication_census[1],
        ))
        self.assertEqual(publication_universe_digest(changed, changed.publication_census), report.universe_digest)
        with self.assertRaisesRegex(EvidenceError, "PUBLICATION_RECORD_HASH_MISMATCH"):
            verify_publication_record(record.data, record.sha256, changed)

    def test_no_census_for_truncation_duplicates_ambiguous_type_or_wrong_partition(self):
        report = example_report()
        first, last = report.publication_census
        for item in (
            replace(report, publication_census=None),
            replace(report, limitations=("ACTION_SCAN_TRUNCATED",)),
            replace(report, publication_census=(first, first)),
            replace(report, publication_census=(last, first)),
            replace(report, publication_census=(replace(first, revision=True), last)),
            replace(report, uncertain_ids=("action-b",), terminal_ids=("action-a",)),
            replace(report, independent_ids=("action-a",)),
            replace(report, publication_candidate_hints=("action-b",)),
            replace(report, cutoff=15),
        ):
            with self.subTest(item=item), self.assertRaises(EvidenceError):
                prepare_publication_record(item)

    def test_census_does_not_accept_shared_revisions_or_decisions_even_with_matching_digest(self):
        report = example_report()
        first, last = report.publication_census
        for label, rows in (
            ("shared_revision", (first, replace(last, revision_id=first.revision_id))),
            ("shared_decision", (first, replace(last, decision_id=first.decision_id))),
        ):
            with self.subTest(label=label), self.assertRaisesRegex(EvidenceError, "PUBLICATION_CENSUS_MISMATCH"):
                prepare_publication_record(replace(
                    report, publication_census=rows, universe_digest=publication_universe_digest(report, rows),
                ))

    def test_missing_decision_is_only_permitted_for_proposed_or_cancelled_actions(self):
        report = example_report()
        first, last = report.publication_census
        for state in ("VALIDATED", "REVIEW_REQUIRED", "BLOCKED", "EXECUTED"):
            with self.subTest(state=state), self.assertRaisesRegex(EvidenceError, "PUBLICATION_CENSUS_MISMATCH"):
                rows = (replace(first, state=state, decision_id=None), last)
                candidate = replace(
                    report, publication_census=rows, universe_digest=publication_universe_digest(report, rows),
                )
                if state == "EXECUTED":
                    candidate = replace(candidate, uncertain_ids=(), terminal_ids=("action-a", "action-b"),
                                        publication_candidate_hints=())
                prepare_publication_record(candidate)

        rows = (replace(first, state="PROPOSED", decision_id=None), last)
        candidate = replace(report, publication_census=rows,
                            universe_digest=publication_universe_digest(report, rows))
        prepared = prepare_publication_record(candidate)
        data = json.loads(prepared.data)
        self.assertEqual((data["coverage"], data["index_watermark"], data["independent_ids"]),
                         ("INCOMPLETE", None, []))

    def test_index_requires_exact_membership_cut_catalog_and_independent_pin(self):
        report = example_report()
        census_sha256 = json.loads(prepare_publication_record(report).data)["universe"]["census_sha256"]
        catalog = "e" * 64
        index = PublicationIndex(census_sha256, catalog, 14, (
            PublicationIndexEntry("action-a", "revision-a", "decision-a", "1" * 64),
            PublicationIndexEntry("action-b", "revision-b", None, "2" * 64),
        ))
        pin = index_pin(index)
        prepared = prepare_publication_record(report, index=index, index_pin=pin, catalog_sha256=catalog)
        data = json.loads(prepared.data)
        self.assertEqual(data["index_watermark"], {"sequence": 14, "catalog_sha256": catalog,
                                                  "manifest_sha256": pin})
        self.assertEqual((data["coverage"], data["independent_ids"]), ("INCOMPLETE", []))
        first, terminal = index.entries
        checks = (
            (index, None, catalog, "PUBLICATION_INDEX_EVIDENCE_MISSING"),
            (index, pin, None, "PUBLICATION_INDEX_EVIDENCE_MISSING"),
            (index, "0" * 64, catalog, "PUBLICATION_INDEX_HASH_MISMATCH"),
            (replace(index, catalog_sha256="3" * 64), None, catalog, "PUBLICATION_INDEX_CATALOG_MISMATCH"),
            (replace(index, sequence=15), None, catalog, "PUBLICATION_INDEX_CUT_MISMATCH"),
            (replace(index, entries=(first,)), None, catalog, "PUBLICATION_INDEX_MEMBERSHIP_MISMATCH"),
            (replace(index, entries=(replace(first, decision_id="decision-other"), terminal)),
             None, catalog, "PUBLICATION_INDEX_MEMBERSHIP_MISMATCH"),
        )
        for override, expected, trusted_catalog, reason in checks:
            observed_pin = index_pin(override) if override != index else expected
            with self.subTest(reason=reason), self.assertRaisesRegex(EvidenceError, reason):
                prepare_publication_record(report, index=override, index_pin=observed_pin,
                                           catalog_sha256=trusted_catalog)

    def test_recording_position_is_separate_and_binds_the_analyzed_report(self):
        report = example_report()
        prepared = prepare_publication_record(report)
        position = PublicationRecordPosition("receipt-report", 17, prepared.analyzed_report_sha256)
        recorded = prepare_publication_record(report, position=position)
        data = json.loads(recorded.data)
        self.assertEqual(data["analyzed_cut"]["knowledge_cutoff_sequence"], 14)
        self.assertEqual(data["journal_position"], {"report_id": "receipt-report", "recorded_sequence": 17})
        self.assertEqual(recorded.analyzed_report_sha256, prepared.analyzed_report_sha256)
        self.assertNotEqual(recorded.sha256, prepared.sha256)
        for bad in (replace(position, recorded_sequence=14), replace(position, recorded_sequence=True),
                    replace(position, analyzed_report_sha256="0" * 64)):
            with self.subTest(bad=bad), self.assertRaises(EvidenceError):
                prepare_publication_record(report, position=bad)
