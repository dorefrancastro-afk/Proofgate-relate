"""A versioned document exercises the common native verifier with declarative configuration."""

from dataclasses import replace
from datetime import timedelta
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4

import relate

from proofgate.api_protocol import TrustedContext
from proofgate.catalog import SessionCatalog
from proofgate.commands import CommandEnvelope, ResultStatus
from proofgate.coordinator import CoordinatorConfig, Lifecycle, _SessionRuntime
from proofgate_approvals.pack_ledger import ApprovePackAction
from proofgate_evaluation.pack_preparation import _selector_contracts
from proofgate_graph.commands import PublishSourceVersion
from proofgate_graph.context import ChangeEvent, _record_event
from proofgate_graph.history import History, Ref
from proofgate_graph.versioned import VersionedStore
from proofgate_packs import validate_pack
from proofgate_packs.catalog import ActivatePack, CatalogCoordinator, CatalogSettings, VerifyPackAction
from proofgate_packs.registry import SIMULATION_ADAPTERS
from proofgate_proposals.pack_intake import ProposePackAction, ReplacePackAction
from proofgate_resolution.storage import EvidenceReader

from test_pg33_catalog import (
    ANCHOR_ACTOR, ANCHOR_ID, PUBLISHER, PUBLISH_GRANT, SCOPE, START, T0, T1,
    authority, canonical, seal_manifest, seed_workspace,
)


ACTION = "verify_publication"
PACK = "fixture_document"
AUTHOR = "fictional-document-author"
REVIEWER = "fictional-document-reviewer"
AUTHOR_GRANT = "fixture-document-authority"
REVIEW_GRANT = "fixture-review-authority"
SOURCE = "fixture-document-review"
DIGESTS = (sha256(b"fictional document v1").hexdigest(), sha256(b"fictional document v2").hexdigest())
VERSIONS = ("fixture-document-review-v1", "fixture-document-review-v2")


def _shape(fields):
    return {"type": "object", "additionalProperties": False,
            "properties": fields, "required": sorted(fields)}


def document_pack(*, evidence_type="document_review", selector=True, adapter="verification_only"):
    string = {"type": "string"}
    digest = {"type": "string", "format": "sha256"}
    version_field = "quote_version_id" if evidence_type == "quote" else "review_version_id"
    action = {"schema_id": "fixture.document-action.v1", "schema_version": 1,
              "resource_key": ["document_id"], "material_fields": ["document_digest", version_field],
              "payload": _shape({"document_id": string, "document_digest": digest, version_field: string})}
    evidence = {"schema_id": "fixture.document-review.v1", "schema_version": 1,
                "resource_key": ["document_id"], "bindings": ["reviewed_digest"], "origins": ["fictional_fixture"],
                "payload": _shape({"document_id": string, "reviewed_digest": digest})}
    if selector:
        evidence["selection"] = {"mode": "ACTION_VERSION", "field": version_field}
    criteria = {"selector": {"action_type": ACTION, "scopes": [SCOPE]}, "version": 1, "requires": []}
    rules = {
        "rules/exact.json": criteria | {"rule_id": "exact_document_review",
            "operator": {"id": "binding_matches", "version": 1}, "params": {}, "inputs": {
                "observed": {"source": "evidence", "type": evidence_type, "field": "reviewed_digest"},
                "required": {"source": "action", "field": "document_digest"},
            }},
        "rules/approval.json": criteria | {"rule_id": "reviewer_intent",
            "operator": {"id": "distinct_approvals", "version": 1}, "params": {"minimum": 1, "roles": ["approver"]},
            "inputs": {"approvals": {"source": "native_approvals"}}},
    }
    roles = {
        "approver": {"scopes": [SCOPE], "operations": ["APPROVE", "REVOKE_APPROVAL"]},
        "operator": {"scopes": [SCOPE], "operations": ["PROPOSE", "VERIFY"]},
        "publisher": {"scopes": [SCOPE], "operations": ["PUBLISH_PACK", "PUBLISH_SOURCE"]},
    }
    documents = {"actions/document.schema.json": action, "evidence/review.schema.json": evidence,
                 "authority.json": {"scopes": [SCOPE], "roles": roles}, **rules}
    files = {path: canonical(data) for path, data in documents.items()}
    manifest = {"pack_id": PACK, "version": 1, "schema_version": 1, "operator_registry_version": 1,
                "core_contract_range": {"min": 1, "max_exclusive": 2}, "authority": "authority.json",
                "action_types": {ACTION: {"schema": "actions/document.schema.json", "scopes": [SCOPE],
                                          "adapter": {"id": adapter, "version": 1}}},
                "evidence_types": {evidence_type: {"schema": "evidence/review.schema.json", "scopes": [SCOPE]}},
                "rules": sorted(rules), "manifest_sha256": None,
                "files": {path: sha256(blob).hexdigest() for path, blob in files.items()}}
    return validate_pack(seal_manifest(manifest), files)


def _draft(index):
    return canonical({"document_id": "fixture-project-notice", "document_digest": DIGESTS[index],
                      "review_version_id": VERSIONS[index]})


class DocumentCoreTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="pg11-document-"))) / "workspace"
        self.info, anchors = seed_workspace(self.root)
        self.instant = T0
        self.settings = CatalogSettings(CoordinatorConfig(self.root), lambda: self.instant, {
            (PUBLISHER, SCOPE): PUBLISH_GRANT, (AUTHOR, SCOPE): AUTHOR_GRANT, (REVIEWER, SCOPE): REVIEW_GRANT,
        }, anchors)

    def _write_inputs(self, *versions, stamp):
        with SessionCatalog(self.root) as lease:
            worker = _SessionRuntime(lease, VersionedStore)
            worker.open()
            try:
                store = worker.store
                for version in versions:
                    store.publish_source_version(version)
                    _record_event(History(store), ChangeEvent(
                        f"fixture-publication-{version.source_version_id}", "PUBLISH_SOURCE",
                        Ref("SourceVersion", version.source_version_id), ANCHOR_ACTOR, stamp, stamp,
                        EvidenceReader(store).cutoff() + 1,
                        canonical({"authority_version_id": ANCHOR_ID}).decode(),
                    ))
            finally:
                worker.close()

    @staticmethod
    def evidence(index, *, digest=None):
        body = canonical({"document_id": "fixture-project-notice", "reviewed_digest": digest or DIGESTS[index]})
        return PublishSourceVersion(SOURCE, VERSIONS[index], body.decode(), sha256(body).hexdigest(),
                                    "DOCUMENT_REVIEW", SCOPE, START, None, "fictional_fixture",
                                    VERSIONS[index - 1] if index else None)

    def submit(self, owner, command, operation, actor=AUTHOR, *, reject=None):
        info = owner.session
        context = TrustedContext(info.workspace_id, info.session_id, actor, frozenset({SCOPE}), operation)
        output = owner.submit(CommandEnvelope(uuid4().hex, info.session_id, command), context).result(timeout=15)
        if reject:
            self.assertEqual((output.status, output.code), (ResultStatus.REJECTED, reject))
        else:
            self.assertEqual(output.status, ResultStatus.SUCCEEDED, output.code)
            return output.value

    def _verify(self, owner, action):
        command = VerifyPackAction(action.action_id, action.action_revision, action.payload_hash, SCOPE)
        return self.submit(owner, command, "VERIFY")

    def _approve(self, owner, action):
        command = ApprovePackAction(action.action_id, action.action_revision, action.payload_hash, SCOPE)
        return self.submit(owner, command, "APPROVE", REVIEWER)

    def _assert_verify_witness(self, native, result, action):
        params = {"id": result.decision_id}
        (row,) = native.execute(
            "MATCH (d:Decision {decision_id:$id}) RETURN properties(d) AS record", params,
        ).data()
        record = row["record"]
        raw = record["evaluation_contract_json"]
        self.assertEqual(sha256(raw.encode()).hexdigest(), record["evaluation_contract_sha256"])
        proof = json.loads(raw)
        capture = proof["verify_check_observation"]
        self.assertEqual((capture["version"], capture["reuse_evidence"]), (1, "INCOMPLETE"))
        if not result.coverage.complete:
            self.assertEqual((capture["reason"], capture["checks"], capture["verify_authority"]),
                             ("ORIGINAL_VERIFY_UNPROVEN", [], []))
            return
        self.assertIsNone(capture["reason"])
        rows = native.execute(
            "MATCH (d:Decision {decision_id:$id})-[:DEPENDS_ON]->(c:CheckResult) RETURN properties(c) AS record",
            params,
        ).data()
        checks = {row["record"]["check_id"]: row["record"] for row in rows}
        self.assertEqual(set(checks), {item["anchor"]["check"]["id"] for item in capture["checks"]})
        self.assertEqual(len(checks), len(capture["checks"]))
        for item in capture["checks"]:
            anchor = item["anchor"]
            check = checks[anchor["check"]["id"]]
            self.assertEqual(anchor, {
                "cut": {"workspace_id": action.workspace_id, "session_id": action.session_id, "scope_id": SCOPE,
                        "effective_at": result.effective_at, "knowledge_cutoff_sequence": result.knowledge_cutoff_sequence},
                "decision": {"id": result.decision_id, "label": "Decision"},
                "check": {"id": check["check_id"], "label": "CheckResult"},
                "row_sha256": sha256(canonical(check)).hexdigest(),
            })
            self.assertEqual((check["revision_id"], check["payload_hash"]), (action.revision_id, action.payload_hash))
            self.assertEqual(item["reason"], {
                "exact_document_review": "OWNER_MATERIAL_MISSING",
                "reviewer_intent": "CHECK_REQUIRES_FRESH_EVALUATION",
            }[check["rule_id"]])
            self.assertIsNone(item["fingerprint"])
            self.assertIsNone(item["horizon_evidence_sha256"])
            self.assertIsNone(item["coverage_contract_sha256"])

        authorities = native.execute(
            "MATCH (d:Decision {decision_id:$id})-[:DEPENDS_ON]->(s:SourceVersion) "
            "WHERE s.kind='AUTHORITY' RETURN s.source_version_id AS id, s.content_hash AS digest, s.raw_content AS content",
            params,
        ).data()
        self.assertIn(AUTHOR_GRANT + "-v1", {authority["id"] for authority in authorities})
        self.assertEqual(capture["verify_authority"], [
            {"reference": {"label": "SourceVersion", "id": authority["id"]},
             "sha256": sha256(authority["content"].encode()).hexdigest()}
            for authority in sorted(authorities, key=lambda row: row["id"])
        ])
        return raw

    def test_evidence_name_does_not_inherit_purchase_selection(self):
        pack = document_pack(evidence_type="quote", selector=False, adapter="simulated_deployment")
        self.assertEqual(_selector_contracts(pack, SCOPE), {})

    def test_document_revision_uses_exact_review_and_approval_and_persists_history(self):
        reviewer = authority(REVIEW_GRANT, REVIEW_GRANT + "-v1", REVIEWER, SCOPE,
                             ["APPROVE", "REVOKE_APPROVAL"])
        reviewed = replace(reviewer, origin="fictional_fixture")
        data = json.loads(reviewed.raw_content) | {"principal_type": "human", "roles": ["approver"]}
        encoded = canonical(data)
        reviewed = replace(reviewed, raw_content=encoded.decode(), content_hash=sha256(encoded).hexdigest())
        author = authority(AUTHOR_GRANT, AUTHOR_GRANT + "-v1", AUTHOR, SCOPE, ["PROPOSE", "REPLACE", "VERIFY"])
        self._write_inputs(author, reviewed, self.evidence(0), stamp=START)

        pack = document_pack()
        registered = pack.manifest["action_types"][ACTION]["adapter"]
        self.assertNotIn((registered["id"], registered["version"]), SIMULATION_ADAPTERS)
        owner = CatalogCoordinator.start(self.settings)
        try:
            self.assertEqual(owner.state, Lifecycle.READY)
            self.submit(owner, ActivatePack(pack, SCOPE, None), "PUBLISH_PACK", PUBLISHER)
            first = self.submit(owner, ProposePackAction(PACK, SCOPE, ACTION, _draft(0)), "PROPOSE")
            first_approval = self._approve(owner, first)
            original = self._verify(owner, first)
            self.assertEqual(original.status, "VALIDATED", original)
            changed = ReplacePackAction(first.action_id, SCOPE, first.action_revision, first.payload_hash, _draft(1))
            second = self.submit(owner, changed, "REPLACE")
            self.assertNotEqual(first.payload_hash, second.payload_hash)
            self.assertEqual((second.action_revision, second.logical_proposal_id), (2, first.logical_proposal_id))
            stale = ApprovePackAction(second.action_id, second.action_revision, first.payload_hash, SCOPE)
            self.submit(owner, stale, "APPROVE", REVIEWER, reject="PAYLOAD_CHANGED")
            missing_both = self._verify(owner, second)
            self.assertEqual(missing_both.status, "BLOCKED")
            self.assertIn("APPROVAL_REQUIRED", {o["code"] for o in missing_both.obligations})
            second_approval = self._approve(owner, second)
            missing_source = self._verify(owner, second)
            self.assertEqual(missing_source.status, "REVIEW_REQUIRED")
            self.assertIn("EVIDENCE_REQUIRED", {o["code"] for o in missing_source.obligations})
        finally:
            owner.shutdown()

        self.instant = T1
        self._write_inputs(self.evidence(1), stamp=T1.isoformat().replace("+00:00", "Z"))
        owner = CatalogCoordinator.start(self.settings)
        try:
            info = owner.session
            command = VerifyPackAction(second.action_id, second.action_revision, second.payload_hash, SCOPE)
            envelope = CommandEnvelope(uuid4().hex, info.session_id, command)
            context = TrustedContext(info.workspace_id, info.session_id, AUTHOR, frozenset({SCOPE}), "VERIFY")
            response = owner.submit(envelope, context).result(timeout=15)
            self.assertEqual(response.status, ResultStatus.SUCCEEDED, response)
            current = response.value
            self.assertEqual(current.status, "VALIDATED", current)
            self.assertGreater(current.knowledge_cutoff_sequence, missing_source.knowledge_cutoff_sequence)
        finally:
            owner.shutdown()

        with relate.connect(str(self.info.store_path), read_only=True) as reopened:
            saved = self._assert_verify_witness(reopened, current, second)

        self.instant += timedelta(seconds=1)
        owner = CatalogCoordinator.start(self.settings)
        try:
            retry = owner.submit(envelope, context).result(timeout=15)
            self.assertEqual(retry.status, ResultStatus.SUCCEEDED, retry)
            self.assertTrue(retry.value.replayed)
            self.assertEqual(retry.value.effective_at, current.effective_at)
        finally:
            owner.shutdown()

        with relate.connect(str(self.info.store_path), read_only=True) as reopened:
            self.assertEqual(self._assert_verify_witness(reopened, current, second), saved)
            self._assert_verify_witness(reopened, original, first)
            self._assert_verify_witness(reopened, missing_source, second)
            approval_paths = reopened.execute(
                "MATCH (i:Approval)-[:APPROVES]->(r:ActionRevision) "
                "RETURN i.approval_id AS approval, r.revision_id AS revision"
            ).data()
            self.assertEqual({(row["approval"], row["revision"]) for row in approval_paths},
                             {(first_approval["approval_id"], first.revision_id),
                              (second_approval["approval_id"], second.revision_id)})
            decisions = reopened.execute("MATCH (d:Decision) RETURN d.decision_id AS id, d.status AS status").data()
            self.assertEqual({row["id"]: row["status"] for row in decisions},
                             {value.decision_id: value.status for value in
                              (original, missing_both, missing_source, current)})
            sources = reopened.execute(
                "MATCH (d:Decision)-[:DEPENDS_ON]->(c:CheckResult)-[:DEPENDS_ON]->(s:SourceVersion) "
                "WHERE d.decision_id=$id AND s.kind='DOCUMENT_REVIEW' RETURN s.source_version_id AS version",
                {"id": current.decision_id},
            ).data()
            self.assertEqual(sources, [{"version": VERSIONS[1]}])
            for label in ("ExecutionKey", "ExecutionReceipt", "SimulatedExecution"):
                self.assertEqual(reopened.execute(f"MATCH (n:{label}) RETURN count(n) AS n").data(), [{"n": 0}])


if __name__ == "__main__":
    unittest.main()
