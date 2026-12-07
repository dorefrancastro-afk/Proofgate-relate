"""Read the scoped history of an existing fictional v1 store without reopening it for writes."""

from datetime import datetime
from hashlib import sha256
import json
import os
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase, skipUnless
from unittest.mock import patch

from proofgate import api_reads
from proofgate.api_protocol import ApiRequest, ApiSettings
from proofgate.api_reads import read_operation
from proofgate.api_responses import ActionEvidence
from proofgate.commands import CommandRejected
from proofgate.replay_inspect import _ReadOnlyStore, _with_owner
from proofgate.replay_seed import load_fixture
from proofgate_evaluation.model import EvaluationResult
from proofgate_graph.repository import GraphStore
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import owner_cut


_FIXTURE = os.environ.get("PROOFGATE_PG19_RETAINED_V1_RECEIPT")
_SESSION = "ecc3218bcb3646c389a177bdf345e0d9"
_ACTION = "b678bc06333254ebb04205e63d237211"
_INSPECTION_SHA = "88964d50662006c304d0782fd5add6d88faaf3a1d8fa90fbabd854221d454edf"


class _ReadOnlySources(_ReadOnlyStore):
    _version_params = GraphStore._version_params
    _find_version = GraphStore._find_version


def _read(history, request, clock):
    bundle = load_fixture()
    scopes = frozenset(row["scope_id"] for row in bundle.base["scope_registries"])
    settings = ApiSettings(bundle, bundle.anchors, dict(bundle.authority_sources), lambda: clock,
                           {"max_nodes": 2000, "max_edges": 6000}, scopes)
    reader = EvidenceReader(_ReadOnlySources(history.session_id, history._store.connection))
    reader.history = history
    cut = owner_cut(reader, settings.clock)
    return {"body": read_operation(reader, request, settings, cut.effective_at, cut.recorded_sequence)}


@skipUnless(_FIXTURE, "retained fictional v1 store not available")
class NativeDecisionHistoryTests(TestCase):
    def setUp(self):
        root = Path(_FIXTURE).resolve()
        self.data = root / "policy"
        raw = (root / "inspect.json").read_bytes()
        self.assertEqual(sha256(raw).hexdigest(), _INSPECTION_SHA)
        self.recorded = json.loads(raw)
        self.clock = datetime.fromisoformat(self.recorded["decisions"][-1]["decision"]["effective_at"])
        before = self.fingerprints()
        self.addCleanup(lambda: self.assertEqual(before, self.fingerprints()))

    def fingerprints(self):
        return {path: sha256(path.read_bytes()).hexdigest() for path in self.data.rglob("*") if path.is_file()}

    def read(self, operation="GET_EVIDENCE", scope="OPERACIONES"):
        request = ApiRequest(operation, "reviewer", frozenset({scope}), _ACTION, None,
                             _SESSION, "fixture-pg19-history")
        return _with_owner(self.data, _SESSION, _read, request, self.clock)["body"]

    def test_evidence_projects_prior_original_decisions_without_changing_the_current_read(self):
        evidence = self.read()
        detail = self.read("GET_ACTION")
        self.assertNotIn("history", detail)
        self.assertEqual(evidence["current_decision_id"], detail["current_decision_id"])
        self.assertEqual(evidence["decision"]["status"], detail["decision"]["status"])
        history = evidence["history"]
        self.assertEqual(history["status"], "RECORDED")
        self.assertEqual(ActionEvidence.model_validate(evidence).history.model_dump(), history)
        self.assertEqual(
            [(entry["decision_id"], entry["decision_sequence"], entry["status"],
              entry["effective_at"], entry["knowledge_cutoff_sequence"]) for entry in history["entries"]],
            [(item["decision_id"], item["decision_sequence"], item["status"],
              item["effective_at"], str(item["knowledge_cutoff_sequence"]))
             for item in (record["decision"] for record in self.recorded["decisions"][:-1])],
        )
        self.assertTrue(all((entry["action_id"], entry["scope_id"], entry["session_id"])
                            == (_ACTION, "OPERACIONES", _SESSION) for entry in history["entries"]))

    def test_another_granted_scope_cannot_read_this_actions_history(self):
        with self.assertRaisesRegex(CommandRejected, "REFERENCE_MISSING"):
            self.read(scope="SERVICIOS")

    def test_a_historical_read_error_does_not_change_the_current_decision(self):
        expected = self.read()
        read_original = api_reads.read_evaluation

        def interrupted(history, row, budgets):
            if row["decision_sequence"] == 1:
                raise CommandRejected("EVIDENCE_INTEGRITY")
            return read_original(history, row, budgets)

        with patch.object(api_reads, "read_evaluation", side_effect=interrupted):
            response = self.read()
        history = response.pop("history")
        original = expected.pop("history")
        self.assertEqual(response, expected)
        self.assertEqual(history, {"status": "PARTIAL", "entries": original["entries"][1:]})


class BoundedDecisionHistoryTests(TestCase):
    def test_only_latest_prior_rows_are_read_and_the_original_cuts_order_the_display(self):
        # The 12th decision was recorded after the 11th, at an earlier effective time.
        rows = [{"session_id": _SESSION, "decision_sequence": ordinal} for ordinal in range(1, 14)]
        reader = SimpleNamespace(session_id=_SESSION)

        def observed(_history, row, _budgets):
            ordinal = row["decision_sequence"]
            original = SimpleNamespace(session_id=_SESSION, action_id=_ACTION, action_revision=1,
                payload_hash="a" * 64, decision_id=f"fixture-decision-{ordinal}", decision_sequence=ordinal,
                effective_at="2026-11-22T12:00:00.000001Z" if ordinal == 12 else "2026-11-22T12:00:00.000002Z",
                knowledge_cutoff_sequence=ordinal, status="VALIDATED",
                scope_revision_ids=(), dependencies=(), evaluation_authority_refs=())
            coverage = SimpleNamespace(complete=False, durable=True, validated_paths=())
            return EvaluationResult(original, (), coverage, (), ())

        with patch.object(api_reads, "read_evaluation", side_effect=observed) as read:
            result = api_reads._prior_decisions(reader, None, rows, {}, "OPERACIONES")
        self.assertEqual([call.args[1]["decision_sequence"] for call in read.call_args_list], list(range(3, 13)))
        self.assertEqual(result["status"], "PARTIAL")
        self.assertEqual([entry["decision_sequence"] for entry in result["entries"]], [12, *range(3, 12)])
        self.assertTrue(all(entry["status"] == "VALIDATED" for entry in result["entries"]))

    def test_absent_history_has_no_verified_entries(self):
        with patch.object(api_reads, "read_evaluation") as read:
            result = api_reads._prior_decisions(SimpleNamespace(session_id=_SESSION), None, [], {}, "OPERACIONES")
        read.assert_not_called()
        self.assertEqual(result, {"status": "UNAVAILABLE", "entries": []})
