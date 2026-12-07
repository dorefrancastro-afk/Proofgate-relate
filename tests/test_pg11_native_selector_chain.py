"""Exercise selector-only ancestors through the native fictional VERIFY owner."""

from dataclasses import replace
from hashlib import sha256
import json
import unittest

import relate

from proofgate_graph.commands import PublishSourceVersion
from proofgate_packs import validate_pack
from proofgate_packs.catalog import ActivatePack, CatalogCoordinator
from proofgate_proposals.pack_intake import ProposePackAction

import test_pg11_document_core as document


INDEX_SOURCE = "fixture-chain-index"
REGISTRY_SOURCE = "fixture-chain-registry"
REVIEW_SOURCE = "fixture-chain-review"
INDEX_ID = INDEX_SOURCE + "-v1"
REGISTRY_ID = REGISTRY_SOURCE + "-v1"
REVIEW_ID = REVIEW_SOURCE + "-v1"
INDEX_END = "2026-11-22T12:10:00Z"
REGISTRY_END = "2026-11-22T12:20:00Z"
REVIEW_END = "2026-11-22T12:30:00Z"


def _linked(parent, field):
    return {"mode": "EVIDENCE_SOURCE", "evidence_type": parent, "field": field}


def _parent_schema(kind, child_field, selector):
    return {
        "schema_id": f"fixture.{kind}.v1", "schema_version": 1,
        "resource_key": ["document_id"], "bindings": [child_field],
        "origins": ["fictional_fixture"],
        "payload": document._shape({"document_id": {"type": "string"}, child_field: {"type": "string"}}),
        "selection": selector,
    }


def selector_chain_pack():
    template = document.document_pack()
    manifest, files = template.manifest, dict(template.files)
    manifest["rules"].remove("rules/approval.json")
    del files["rules/approval.json"]
    review_schema = json.loads(files["evidence/review.schema.json"])
    review_schema["selection"] = _linked("document_registry", "review_source_id")
    files["evidence/review.schema.json"] = document.canonical(review_schema)
    sources = {
        "document_registry": _parent_schema(
            "document_registry", "review_source_id", _linked("document_index", "registry_source_id"),
        ),
        "document_index": _parent_schema(
            "document_index", "registry_source_id", {"mode": "SCOPE_SOURCE", "sources": {document.SCOPE: INDEX_SOURCE}},
        ),
    }
    for name, schema in sources.items():
        path = f"evidence/{name}.schema.json"
        files[path] = document.canonical(schema)
        manifest["evidence_types"][name] = {"schema": path, "scopes": [document.SCOPE]}
    manifest["files"] = {name: sha256(raw).hexdigest() for name, raw in files.items()}
    return validate_pack(document.seal_manifest(manifest), files)


def _source(logical_id, version_id, kind, child_field, child_id, end):
    raw = document.canonical({"document_id": "fixture-project-notice", child_field: child_id})
    return PublishSourceVersion(logical_id, version_id, raw.decode(), sha256(raw).hexdigest(),
                                kind, document.SCOPE, document.START, end, "fictional_fixture")


def selector_chain_sources(*, include_index=True, index_end=INDEX_END):
    review = replace(document.DocumentCoreTests.evidence(1), source_id=REVIEW_SOURCE,
                     source_version_id=REVIEW_ID, valid_to=REVIEW_END, supersedes=None)
    registry = _source(REGISTRY_SOURCE, REGISTRY_ID, "DOCUMENT_REGISTRY", "review_source_id",
                       REVIEW_SOURCE, REGISTRY_END)
    index = _source(INDEX_SOURCE, INDEX_ID, "DOCUMENT_INDEX", "registry_source_id",
                    REGISTRY_SOURCE, index_end)
    return (review, registry, index) if include_index else (review, registry)


def run_selector_chain_verify(testcase, *, include_index=True, index_end=INDEX_END, pack=None,
                              operations=("PROPOSE", "VERIFY")):
    case = document.DocumentCoreTests()
    testcase.addCleanup(case.doCleanups)
    case.setUp()
    author = document.authority(document.AUTHOR_GRANT, document.AUTHOR_GRANT + "-v1", document.AUTHOR,
                                document.SCOPE, list(operations))
    case._write_inputs(author, *selector_chain_sources(include_index=include_index, index_end=index_end),
                       stamp=document.START)
    owner = CatalogCoordinator.start(case.settings)
    try:
        case.submit(owner, ActivatePack(pack or selector_chain_pack(), document.SCOPE, None),
                    "PUBLISH_PACK", document.PUBLISHER)
        action = case.submit(owner, ProposePackAction(document.PACK, document.SCOPE, document.ACTION,
                                                     document._draft(1)), "PROPOSE")
        return case, action, case._verify(owner, action)
    finally:
        owner.shutdown()


class NativeSelectorChainTests(unittest.TestCase):
    def _read_proof(self, case, action, verify):
        path = case.info.store_path
        before = sha256(path.read_bytes()).digest()
        with relate.connect(str(path), read_only=True) as connection:
            (row,) = connection.execute(
                "MATCH (a:Action {workspace_id:$workspace,session_id:$session,scope_id:$scope,action_id:$action})"
                "-[:VERIFIED_BY]->(d:Decision {workspace_id:$workspace,session_id:$session,scope_id:$scope,"
                "decision_id:$decision}) "
                "RETURN properties(d) AS record, a.current_decision_id AS current",
                {"workspace": case.info.workspace_id, "session": case.info.session_id, "scope": document.SCOPE,
                 "action": action.action_id, "decision": verify.decision_id},
            ).data()
            record = row["record"]
            self.assertEqual(row["current"], verify.decision_id)
            self.assertEqual((record["evaluation_operation"], record["evaluation_principal_id"], record["revision_id"]),
                             ("VERIFY", document.AUTHOR, action.revision_id))
            for label in ("Approval", "ExecutionKey", "ExecutionReceipt", "SimulatedExecution"):
                self.assertEqual(connection.execute(f"MATCH (n:{label}) RETURN count(n) AS total").data(),
                                 [{"total": 0}])
        self.assertEqual(sha256(path.read_bytes()).digest(), before)
        raw = record["evaluation_contract_json"]
        self.assertEqual(sha256(raw.encode()).hexdigest(), record["evaluation_contract_sha256"])
        return json.loads(raw)

    def test_selector_only_ancestors_bound_the_original_native_chain(self):
        case, action, saved = run_selector_chain_verify(self)
        self.assertEqual(saved.status, "VALIDATED")
        proof = self._read_proof(case, action, saved)
        temporal = proof["verify_temporal_evidence"]
        self.assertEqual((temporal["version"], temporal["reason"], temporal["reuse_evidence"]),
                         (2, None, "INCOMPLETE"))
        (direct,) = temporal["sources"]
        self.assertEqual(direct["evidence_type"], "document_review")
        self.assertEqual(direct["bounds"]["recheck_at"], REVIEW_END)

        diagnostic = proof["verify_selector_chain_diagnostics"]
        self.assertEqual((diagnostic["version"], diagnostic["reuse_evidence"]), (2, "INCOMPLETE"))
        self.assertEqual(diagnostic["cut"], temporal["cut"])
        self.assertEqual(diagnostic["decision"], {"label": "Decision", "id": saved.decision_id})
        expected_sources = [
            {"evidence_type": name, "source_version_id": source.source_version_id,
             "content_sha256": source.content_hash, "observed_recheck_at": source.valid_to}
            for name, source in zip(("document_review", "document_registry", "document_index"),
                                    selector_chain_sources(), strict=True)
        ]
        registry, review = diagnostic["chains"]
        for chain, name, sources in (
            (review, "document_review", expected_sources),
            (registry, "document_registry", expected_sources[1:]),
        ):
            self.assertEqual(chain["evidence_type"], name)
            self.assertEqual((chain["status"], chain["observed_recheck_at"], chain["reason"]),
                             ("OBSERVED_CHAIN_BOUND", INDEX_END, None))
            self.assertEqual(chain["sources"], sources)

    def test_missing_selector_only_root_yields_no_bound_or_partial_path(self):
        case, action, saved = run_selector_chain_verify(self, include_index=False)
        self.assertEqual(saved.status, "REVIEW_REQUIRED")
        diagnostic = self._read_proof(case, action, saved)["verify_selector_chain_diagnostics"]
        self.assertEqual((diagnostic["version"], diagnostic["reuse_evidence"]), (1, "INCOMPLETE"))
        self._assert_incomplete_chains(diagnostic)

    def test_resolved_ancestor_without_finite_bound_yields_no_partial_bound(self):
        case, action, saved = run_selector_chain_verify(self, index_end=None)
        self.assertEqual(saved.status, "VALIDATED")
        diagnostic = self._read_proof(case, action, saved)["verify_selector_chain_diagnostics"]
        self.assertEqual((diagnostic["version"], diagnostic["reuse_evidence"]), (2, "INCOMPLETE"))
        self._assert_incomplete_chains(diagnostic)

    def _assert_incomplete_chains(self, diagnostic):
        self.assertEqual([chain["evidence_type"] for chain in diagnostic["chains"]],
                         ["document_registry", "document_review"])
        for chain in diagnostic["chains"]:
            self.assertEqual((chain["status"], chain["observed_recheck_at"], chain["sources"]),
                             ("INCOMPLETE", None, []))
