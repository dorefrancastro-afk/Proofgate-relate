"""Exercise private VERIFY capture and historical comparison in memory."""

from contextlib import ExitStack
from copy import deepcopy
from dataclasses import asdict, replace
from hashlib import sha256
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from proofgate_evaluation.declarative import SelectedEvidence
from proofgate_evaluation.pack_preparation import EvidenceSelectionRequest, _select_evidence
from proofgate_evaluation.pack_temporal_evidence import _capture_temporal_evidence, _selector_chain_diagnostics
from proofgate_evaluation.pack_rule_coverage import VerifyRuleCoverage
from proofgate_evaluation.pack_witness import CapturedVerifyChecks, OriginalCheckAnchor, OriginalCheckWitness
from proofgate_revalidation.pack_original_verify import _match_capture, _selector_chain_reviews
from proofgate_graph.commands import SourceVersionRecord
from proofgate_graph.history import Ref
from proofgate_graph.validation import utc_time
from proofgate_provenance.pack_contract import EvidenceCut, PackCoveragePlan
from proofgate_resolution.model import ResolveSource, SourceResolution
from proofgate_resolution.work_unit import WorkCut


AT = "2026-11-22T12:00:00Z"
ENDS = {"review": "2026-11-22T13:00:00Z", "registry": "2026-11-22T12:30:00Z",
        "index": "2026-11-22T12:15:00Z"}


def selection(name, content):
    raw = json.dumps(content)
    version = SourceVersionRecord(
        f"fixture-{name}", f"fixture-{name}-v1", raw, sha256(raw.encode()).hexdigest(), name.upper(),
        "DOCS", AT, ENDS[name], "fictional_fixture", session_id="session",
    )
    return SelectedEvidence(
        SourceResolution(version.source_id, "RESOLVED", version.source_version_id, (version.source_version_id,)),
        version,
    )


class SelectorChainCaptureTests(unittest.TestCase):
    def setUp(self):
        self.observed = {
            "review": selection("review", {}),
            "registry": selection("registry", {"child": "fixture-review"}),
            "index": selection("index", {"child": "fixture-registry"}),
        }
        parents = {"review": "registry", "registry": "index"}
        action = SimpleNamespace(workspace_id="workspace", session_id="session", scope_id="DOCS")
        plan = SimpleNamespace(**vars(action), effective_at=AT, knowledge_cutoff_sequence=9, scope_revision="fixture-scope",
                               evidence_origins=tuple((name, ("fictional_fixture",)) for name in ENDS))
        self.prepared = SimpleNamespace(
            action=action, plan=plan, cut=WorkCut(utc_time(AT), 9),
            approval_snapshot=None, approval_grants=(), evidence=tuple(self.observed.items()),
            evaluation=SimpleNamespace(checks=()),
            evidence_requests=tuple(
                EvidenceSelectionRequest(name, ResolveSource(row.version.source_id, "DOCS", row.version.kind),
                                         parents.get(name)) for name, row in self.observed.items()
            ),
            selector_links=(("registry", "index", "child"), ("review", "registry", "child")),
        )
        self.temporal = {
            "version": 2, "reuse_evidence": "INCOMPLETE", "reason": None,
            "cut": vars(action) | {"effective_at": AT, "knowledge_cutoff_sequence": 9},
            "decision": {"label": "Decision", "id": "fixture-original"},
            "verify_authority_version_id": "fixture-authority-v1",
            "sources": [{
                "evidence_type": row.evidence_type, "request": asdict(row.request),
                "parent_evidence_type": row.parent_evidence_type,
                "bounds": {
                    **vars(action), "cut": {"effective_at": AT, "recorded_sequence": 9},
                    "source_version_id": self.observed[row.evidence_type].version.source_version_id,
                    "authority_version_id": "fixture-authority-v1", "status": "BOUNDED_AT_CUT",
                    "source_status": "RESOLVED", "authority_status": "RESOLVED", "reuse_evidence": "INCOMPLETE",
                    "recheck_at": ENDS[row.evidence_type],
                },
                "reason": "SELECTOR_DEPENDENCY_HORIZON_UNPROVEN" if row.parent_evidence_type else None,
            } for row in self.prepared.evidence_requests],
        }

    def capture(self):
        original = json.dumps(self.temporal, sort_keys=True)
        diagnostic = _selector_chain_diagnostics(self.prepared, self.temporal)
        self.assertEqual(json.dumps(self.temporal, sort_keys=True), original)
        self.assertEqual(diagnostic["reuse_evidence"], "INCOMPLETE")
        return {row["evidence_type"]: row for row in diagnostic["chains"]}

    def test_earliest_bound_includes_transitive_parent(self):
        result = self.capture()["review"]
        self.assertEqual((result["status"], result["observed_recheck_at"]), ("OBSERVED_CHAIN_BOUND", ENDS["index"]))
        self.assertEqual([item["source_version_id"] for item in result["sources"]],
                         ["fixture-review-v1", "fixture-registry-v1", "fixture-index-v1"])
        self.assertNotIn("fixture-review", [item.get("raw_content") for item in result["sources"]])

    def test_missing_or_ambiguous_observation_withholds_entire_chain(self):
        original = self.temporal["sources"]
        index = original[-1]
        proof = index["bounds"]
        for rows in (original[:-1], [*original, index], [
            *original[:-1], index | {"bounds": proof | {"cut": proof["cut"] | {"recorded_sequence": 8}}},
        ], [*original[:-1], index | {"bounds": proof | {"authority_version_id": "other-grant"}}],
            [*original[:-1], index | {"bounds": proof | {"recheck_at": AT}}],
        ):
            with self.subTest(rows=len(rows), last=rows[-1]["bounds"]):
                self.temporal["sources"] = rows
                result = self.capture()["review"]
                self.assertEqual((result["status"], result["observed_recheck_at"], result["sources"]),
                                 ("INCOMPLETE", None, []))

    def test_capture_observes_transitive_ancestors_without_changing_canonical_proof(self):
        first, *ancestors = self.temporal["sources"]
        self.temporal["sources"] = [first]
        original = deepcopy(self.temporal)
        store = object()
        with patch("proofgate_evaluation.pack_temporal_evidence._compose_temporal_evidence",
                   return_value=self.temporal), patch(
            "proofgate_evaluation.pack_temporal_evidence.EvidenceReader",
        ) as build_reader, patch(
            "proofgate_evaluation.pack_temporal_evidence._source_observation", side_effect=ancestors,
        ) as observe:
            canonical, diagnostic = _capture_temporal_evidence(
                SimpleNamespace(_store=store), self.prepared, None, None, None, object(), "author",
            )
        self.assertEqual(canonical, original)
        self.assertEqual(diagnostic["version"], 2)
        self.assertEqual(diagnostic["reuse_evidence"], "INCOMPLETE")
        build_reader.assert_called_once_with(store)
        self.assertEqual([call.args[2].evidence_type for call in observe.call_args_list], ["registry", "index"])
        review = next(row for row in diagnostic["chains"] if row["evidence_type"] == "review")
        self.assertEqual((review["status"], review["observed_recheck_at"]), ("OBSERVED_CHAIN_BOUND", ENDS["index"]))

    def test_parent_field_must_match_the_selected_logical_source(self):
        broken = selection("registry", {"child": "different-document"})
        self.prepared.evidence = tuple((name, broken if name == "registry" else row)
                                       for name, row in self.observed.items())
        result = self.capture()["review"]
        self.assertEqual((result["status"], result["observed_recheck_at"]), ("INCOMPLETE", None))

    def test_declared_links_are_carried_from_the_existing_selector(self):
        selectors = {
            "review": {"mode": "EVIDENCE_SOURCE", "evidence_type": "registry", "field": "child"},
            "registry": {"mode": "EVIDENCE_SOURCE", "evidence_type": "index", "field": "child"},
            "index": {"mode": "SCOPE_SOURCE", "sources": {"DOCS": "fixture-index"}},
        }
        manifest = {"evidence_types": {name: {"schema": name, "scopes": ["DOCS"]} for name in selectors}}
        pack = SimpleNamespace(manifest=manifest, digest="fixture-pack",
                               documents={name: {"selection": selector} for name, selector in selectors.items()})
        self.prepared.plan.rules = (SimpleNamespace(inputs=(SimpleNamespace(evidence_type="review"),)),)
        requests, links = [], []

        def observed(reader, resolution, request):
            return self.observed[request.kind.lower()]

        with patch("proofgate_evaluation.pack_preparation._resolved_selection", side_effect=observed):
            selected = _select_evidence(None, None, {}, self.prepared.plan, pack, (), None,
                                        requests=requests, selector_links=links)
        self.assertEqual(tuple(requests), tuple(sorted(self.prepared.evidence_requests, key=lambda row: row.evidence_type)))
        self.assertEqual(tuple(links), self.prepared.selector_links)
        self.assertEqual(selected, self.observed)

    def test_foreign_original_cut_and_missing_selection_remain_incomplete(self):
        original = self.temporal["cut"]
        self.temporal["cut"] = original | {"knowledge_cutoff_sequence": 10}
        self.assertEqual(self.capture()["review"]["status"], "INCOMPLETE")
        self.temporal["cut"] = original
        self.prepared.evidence_requests = self.prepared.evidence_requests[1:]
        self.assertEqual(self.capture()["review"]["status"], "INCOMPLETE")

    def test_direct_source_proof_does_not_get_a_chain_diagnostic(self):
        self.prepared.selector_links = ()
        with patch("proofgate_evaluation.pack_temporal_evidence._compose_temporal_evidence",
                   return_value=self.temporal):
            canonical, diagnostic = _capture_temporal_evidence(None, self.prepared, None, None, None, None, "author")
        self.assertEqual(canonical, self.temporal)
        self.assertIsNone(diagnostic)

    def sealed_diagnostic(self):
        # Independently specify the ordered chain and the earliest bound in this fixture.
        chains = []
        for leaf, path in (("registry", ("registry", "index")),
                           ("review", ("review", "registry", "index"))):
            chains.append({
                "evidence_type": leaf, "status": "OBSERVED_CHAIN_BOUND",
                "observed_recheck_at": ENDS["index"], "reason": None,
                "sources": [{
                    "evidence_type": name, "source_version_id": self.observed[name].version.source_version_id,
                    "content_sha256": self.observed[name].version.content_hash, "observed_recheck_at": ENDS[name],
                } for name in path],
            })
        return {"version": 1, "cut": self.temporal["cut"], "decision": self.temporal["decision"],
                "reuse_evidence": "INCOMPLETE", "chains": chains}

    def historical_read(self, proof_fields, at=AT):
        """Exercise the existing private reader; stand in for its verified native reads."""
        original = self.prepared.cut
        current = replace(original, effective_at=utc_time(at), recorded_sequence=10)
        self.prepared.plan.rules = ()
        historical = VerifyRuleCoverage()
        temporal = self.temporal | {"rules": []}
        proof = {
            "verify_check_observation": asdict(CapturedVerifyChecks((), ())),
            "verify_rule_coverage": asdict(historical), "verify_temporal_evidence": temporal,
            **proof_fields,
        }

        def historical_coverage(*args, evidence_requests=None, selector_links=None, coverage_version=1):
            self.assertEqual(coverage_version, 1)
            evidence_requests.extend(self.prepared.evidence_requests)
            if selector_links is not None:
                selector_links.extend(self.prepared.selector_links)
            return PackCoveragePlan(), {}, dict(self.prepared.evidence), None, ()

        with ExitStack() as mocked:
            module = "proofgate_revalidation.pack_original_verify."
            for name, result in {
                "_proof_at_cut": (proof, original),
                "_historical_plan": (self.prepared.action, self.prepared.plan),
                "_historical_verify_grant": ((), None),
                "_verified_check_rows": (),
                "_verify_routes": None,
                "_native_grant_digests": (),
                "_rule_coverage_for_plan": historical,
                "_compose_temporal_evidence": temporal,
            }.items():
                mocked.enter_context(patch(module + name, return_value=result))
            resolve = mocked.enter_context(patch(module + "_historical_coverage", side_effect=historical_coverage))
            observation = _match_capture(
                None, None, {"decision_id": "fixture-original", "effective_at": AT,
                             "evaluation_principal_id": "author"},
                current, (), SimpleNamespace(max_nodes=100),
            )
        resolve.assert_called_once()
        return observation

    def test_historical_bound_is_due_at_the_original_exclusive_end(self):
        fields = {"verify_selector_chain_diagnostics": self.sealed_diagnostic()}
        for at, state in (("2026-11-22T12:14:59Z", "BEFORE_OBSERVED_BOUND"),
                          (ENDS["index"], "RECHECK_DUE"), ("2026-11-22T12:15:01Z", "RECHECK_DUE")):
            with self.subTest(at=at):
                read = self.historical_read(fields, at)
                self.assertEqual((read.status, read.selector_chain_status, read.decision_id, read.cut),
                                 ("MATCHED_INCOMPLETE", "MATCHED", "fixture-original", self.prepared.cut))
                self.assertEqual([(row.evidence_type, row.status, row.recheck_at) for row in read.selector_chains],
                                 [(name, state, ENDS["index"]) for name in ("registry", "review")])

    def test_legacy_absence_and_discrepant_sealed_sections_withhold_the_bound(self):
        self.assertEqual(self.historical_read({}).selector_chain_status, "MISSING")
        expected = self.sealed_diagnostic()
        foreign_order = deepcopy(expected)
        foreign_order["chains"][0]["sources"].reverse()
        wrong_digest = deepcopy(expected)
        wrong_digest["chains"][1]["sources"][2]["content_sha256"] = "0" * 64
        for altered in (
            None, expected | {"version": True}, expected | {"reuse_evidence": "COMPLETE"}, foreign_order, wrong_digest,
            expected | {"decision": expected["decision"] | {"id": "different"}},
            expected | {"cut": expected["cut"] | {"knowledge_cutoff_sequence": 8}},
        ):
            with self.subTest(altered=altered):
                read = self.historical_read({"verify_selector_chain_diagnostics": altered})
                self.assertEqual((read.selector_chain_status, read.selector_chains), ("UNPROVEN", ()))

    def test_expanded_history_withholds_discordant_digests_or_versions(self):
        expected = self.sealed_diagnostic() | {"version": 2}
        corrupted = deepcopy(expected)
        corrupted["chains"][1]["sources"][-1]["content_sha256"] = "0" * 64
        catalog, context = object(), object()
        with patch("proofgate_revalidation.pack_original_verify._observe_selector_ancestors",
                   return_value=expected) as observe:
            for saved in (
                corrupted, expected | {"version": True}, expected | {"version": 3},
            ):
                with self.subTest(version=saved["version"]):
                    self.assertEqual(_selector_chain_reviews(
                        {"verify_selector_chain_diagnostics": saved}, self.prepared, self.temporal, (),
                        self.prepared.cut, catalog=catalog, context=context,
                    ), ("UNPROVEN", ()))
        observe.assert_called_once_with(catalog, self.prepared, self.temporal, context)

    def test_matched_incomplete_chain_has_no_bound(self):
        self.temporal["sources"] = self.temporal["sources"][:-1]
        expected = self.sealed_diagnostic()
        for row in expected["chains"]:
            row.update(status="INCOMPLETE", observed_recheck_at=None, sources=[], reason="SELECTOR_CHAIN_UNPROVEN")
        read = self.historical_read({"verify_selector_chain_diagnostics": expected}, ENDS["index"])
        self.assertEqual(read.selector_chain_status, "MATCHED")
        self.assertEqual([(row.status, row.recheck_at, row.reason) for row in read.selector_chains],
                         [("INCOMPLETE", None, "SELECTOR_CHAIN_UNPROVEN")] * 2)

    def test_original_rule_binding_only_covers_its_direct_historical_input(self):
        self.prepared.plan.rules = (SimpleNamespace(rule_id="historical-rule", version=1, rule_sha256="a" * 64),)
        self.prepared.plan.pack_digest = "b" * 64
        cut = EvidenceCut(**self.temporal["cut"])
        anchor = OriginalCheckAnchor(cut, Ref("Decision", "fixture-original"), Ref("CheckResult", "c" * 64), "d" * 64)
        rows = [dict(evidence_types=["review"], coverage_sha256="e" * 64)]
        proof = {"verify_selector_chain_diagnostics": self.sealed_diagnostic()}
        status, reviews = _selector_chain_reviews(
            proof, self.prepared, self.temporal | {"rules": rows}, (OriginalCheckWitness(anchor),), self.prepared.cut,
        )
        self.assertEqual(status, "MATCHED")
        registry, review = reviews
        self.assertEqual(registry.rule_bindings, ())
        (bound,) = review.rule_bindings
        self.assertEqual((bound.anchor, bound.rule_id, bound.rule_version, bound.rule_sha256,
                          bound.coverage_sha256, bound.pack_digest),
                         (anchor, "historical-rule", 1, "a" * 64, "e" * 64, "b" * 64))
