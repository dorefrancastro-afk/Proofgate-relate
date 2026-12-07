"""Observe the original valid_at input from a closed fictional document VERIFY."""

from dataclasses import replace
from datetime import timedelta
from hashlib import sha256
import json
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import relate

from proofgate.catalog import SessionCatalog
from proofgate.commands import CommandRejected
from proofgate.coordinator import _SessionRuntime
from proofgate_graph.versioned import VersionedStore
from proofgate_impact.pack_impact import PackImpactLimits
from proofgate_packs import validate_pack
from proofgate_packs.catalog import ActivatePack, CatalogCoordinator
from proofgate_proposals.pack_actions import read_action
from proofgate_proposals.pack_intake import ProposePackAction
from proofgate_revalidation.pack_original_verify import _inspect_prior_verify
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import WorkCut

import test_pg11_document_core as document
import test_pg12_pack_impact as fixtures


_RULE = "document_review_validity"
_END = "2026-11-22T12:10:00Z"
_T0 = document.START


def _pack(template):
    files = dict(template.files)
    manifest = template.manifest
    schema_name = "evidence/review.schema.json"
    schema = json.loads(files[schema_name])
    fields = ("valid_from", "valid_to")
    for field in fields:
        schema["payload"]["properties"][field] = {"type": "string", "format": "utc_datetime"}
        schema["payload"]["required"].append(field)
    files[schema_name] = document.canonical(schema)
    path = "rules/validity.json"
    files[path] = document.canonical({
        "rule_id": _RULE, "version": 1, "requires": [],
        "selector": {"action_type": document.ACTION, "scopes": [document.SCOPE]},
        "operator": {"id": "valid_at", "version": 1}, "params": {},
        "inputs": {name: {"source": "evidence", "type": "document_review", "field": name} for name in fields},
    })
    manifest["rules"].append(path)
    manifest["files"] = {name: sha256(data).hexdigest() for name, data in files.items()}
    return validate_pack(document.seal_manifest(manifest), files)


class OriginalValidityTests(unittest.TestCase):
    def setUp(self):
        fixture = fixtures.NativeDocumentImpactTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.case, self.pack = fixture.case, _pack(fixture.pack)

    def _verify(self, *, original_at=document.T0, start=_T0, end=_END):
        case = self.case
        evidence = case.evidence(1)
        payload = json.loads(evidence.raw_content) | {"valid_from": start, "valid_to": end}
        raw = document.canonical(payload)
        case._write_inputs(replace(evidence, raw_content=raw.decode(), content_hash=sha256(raw).hexdigest()),
                           stamp=document.START)
        case.instant = original_at
        owner = CatalogCoordinator.start(case.settings)
        try:
            case.submit(owner, ActivatePack(self.pack, document.SCOPE, None), "PUBLISH_PACK", document.PUBLISHER)
            self.action = case.submit(owner, ProposePackAction(document.PACK, document.SCOPE, document.ACTION,
                                                              document._draft(1)), "PROPOSE")
            case._approve(owner, self.action)
            return case._verify(owner, self.action)
        finally:
            owner.shutdown()

    def _prior(self, instant):
        case = self.case
        # The owner's writable connection can change physical housekeeping
        # bytes on reopen. Run its existing read transaction on an exact copy.
        with TemporaryDirectory(dir=case.root.parent, prefix="validity-reference-") as directory:
            root = Path(directory) / "workspace"
            copytree(case.root, root)
            origin = case.info.store_path
            copy = root / origin.relative_to(case.root)
            self.assertEqual(sha256(copy.read_bytes()).digest(), sha256(origin.read_bytes()).digest())
            with SessionCatalog(root) as lease:
                runtime = _SessionRuntime(lease, VersionedStore)
                info = runtime.open()
                try:
                    reader = EvidenceReader(runtime.store)
                    catalog = runtime.store.versioned_catalog(info.workspace_id)
                    with runtime.store._read_transaction():
                        action = read_action(catalog, self.action.action_id, self.action.scope_id)
                        return _inspect_prior_verify(catalog, reader, action, WorkCut(instant, reader.cutoff()),
                                                     case.settings.anchors, PackImpactLimits())
                finally:
                    runtime.close()

    def _native(self, decision_id):
        path = self.case.info.store_path
        with relate.connect(str(path), read_only=True) as native:
            return native.execute(
                "MATCH (d:Decision {decision_id:$decision})-[:DEPENDS_ON]->"
                "(c:CheckResult {rule_id:$rule}) RETURN properties(d) AS decision, properties(c) AS check",
                {"decision": decision_id, "rule": _RULE},
            ).data()

    def test_reads_the_original_exclusive_end_without_recapturing_verify(self):
        saved = self._verify()
        self.assertEqual(saved.status, "VALIDATED")
        original = self._native(saved.decision_id)
        (native,) = original
        before = sha256(self.case.info.store_path.read_bytes()).hexdigest()
        prior = self._prior(document.T0)
        (bound,) = prior.validity_bounds
        self.assertEqual((bound.status, bound.valid_until, bound.reason), ("OBSERVED_INPUT_BOUND", _END, None))
        self.assertEqual(bound.anchor.decision.id, saved.decision_id)
        self.assertEqual(bound.anchor.check.id, native["check"]["check_id"])
        self.assertEqual(bound.anchor.row_sha256, sha256(document.canonical(native["check"])).hexdigest())
        self.assertEqual(bound.anchor.cut.knowledge_cutoff_sequence, saved.knowledge_cutoff_sequence)
        self.assertEqual(bound.rule_sha256, native["check"]["rule_sha256"])
        self.assertEqual(bound.source.reference.id, document.VERSIONS[1])
        self.assertEqual(prior.status, "MATCHED_INCOMPLETE")
        self.assertIsNone(next(row for row in prior.temporal_rules if row.rule_id == _RULE).recheck_at)
        for instant in (document.T1, document.T1 + timedelta(seconds=1)):
            self.assertEqual(self._prior(instant).validity_bounds, (bound,))
        self.assertEqual(sha256(self.case.info.store_path.read_bytes()).hexdigest(), before)
        self.assertEqual(self._native(saved.decision_id), original)

    def test_verify_at_exclusive_end_never_yields_a_pass_bound(self):
        saved = self._verify(original_at=document.T1)
        self.assertEqual(saved.status, "BLOCKED")
        original = self._native(saved.decision_id)
        self.assertEqual(original[0]["check"]["outcome"], "FAIL")
        (bound,) = self._prior(document.T1).validity_bounds
        self.assertEqual((bound.status, bound.valid_until), ("INCOMPLETE", None))
        self.assertEqual(self._native(saved.decision_id), original)

    def test_invalid_window_remains_incomplete(self):
        saved = self._verify(start=_END, end=_T0)
        self.assertEqual(saved.status, "REVIEW_REQUIRED")
        original = self._native(saved.decision_id)
        self.assertEqual(original[0]["check"]["outcome"], "UNKNOWN")
        (bound,) = self._prior(document.T0).validity_bounds
        self.assertEqual((bound.status, bound.valid_until, bound.source), ("INCOMPLETE", None, None))
        self.assertEqual(self._native(saved.decision_id), original)

    def test_missing_or_different_input_body_does_not_extend_the_bound(self):
        from proofgate_evidence.v2_history import _verified_check_rows

        saved = self._verify()
        original = self._native(saved.decision_id)
        for body in ({"required_value": None}, {"required_value": [_T0, "2026-11-22T13:00:00Z"]},
                     {"input_refs": [{"label": "SourceVersion", "id": "another-document-version"}]}):
            with self.subTest(body=body):
                def altered(*args):
                    for row in _verified_check_rows(*args):
                        yield replace(row, body=row.body | body) if row.observation.rule_id == _RULE else row

                with patch("proofgate_revalidation.pack_original_verify._verified_check_rows", side_effect=altered):
                    (bound,) = self._prior(document.T0).validity_bounds
                self.assertEqual((bound.status, bound.valid_until, bound.source), ("INCOMPLETE", None, None))
        self.assertEqual(self._native(saved.decision_id), original)

    def test_wrong_native_cut_is_rejected_without_updating_the_fixture(self):
        from proofgate_evidence.v2_history import read_pack_route_ref

        saved = self._verify()
        original = self._native(saved.decision_id)

        def mismatched_cut(catalog, ref, *, expected_scope):
            row = read_pack_route_ref(catalog, ref, expected_scope=expected_scope)
            if ref.label == "CheckResult" and row["rule_id"] == _RULE:
                return row | {"knowledge_cutoff_sequence": row["knowledge_cutoff_sequence"] + 1}
            return row

        with patch("proofgate_evidence.v2_history.read_pack_route_ref", side_effect=mismatched_cut):
            with self.assertRaisesRegex(CommandRejected, "PRIOR_VERIFY_INTEGRITY"):
                self._prior(document.T0)
        self.assertEqual(self._native(saved.decision_id), original)
