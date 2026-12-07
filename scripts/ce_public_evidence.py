"""Replay the two native jury case studies using immutable, offline public evidence."""

import argparse
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from shutil import copyfile
from urllib.request import urlopen
from uuid import uuid4

import relate

import test_pg11_document_core as document
import test_pg35_devops_fixture as devops
from proofgate.api_protocol import TrustedContext
from proofgate.commands import CommandEnvelope, ResultStatus
from proofgate_execution.pack_writer import ExecutePackAction
from proofgate_packs.catalog import CatalogCoordinator, VerifyPackAction
from proofgate_evaluation.pack_preparation import BoundEvidenceSource
from proofgate_graph import EvidenceOrigin

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "docs/competitive/public-data/python-devguide"
ARTIFACTS = ROOT / "tests/fixtures/ce_devops"
ROWS = (
    ("production-39", "runtime-3.9", 1, "review-prod39", 93),
    ("production-313", "runtime-3.13", 2, "review-prod313", 93),
    ("staging-39", "runtime-3.9", 4, "review-staging39", 93),
)
STATUS = {"bugfix": True, "security": True, "end-of-life": False}
SOURCE_PATH = (
    "MATCH (d:Decision {decision_id:$id})-[:DEPENDS_ON]->(c:CheckResult)-[:DEPENDS_ON]->(s:SourceVersion) "
    "WHERE c.rule_id='security_approved' AND s.kind='SECURITY_REVIEW' "
    "RETURN s.source_version_id AS version, s.raw_content AS raw"
)


def read_snapshot(folder, manifest):
    raw = (folder / manifest["file"]).read_bytes()
    if sha256(raw).hexdigest() != manifest["sha256"]:
        raise ValueError("Upstream snapshot SHA-256 differs from manifest")
    return json.loads(raw)


def verify_upstream(snapshots):
    """Verify immutable bodies, the host's commit assertions and direct ancestry."""
    for meta in snapshots:
        sha = meta["commit"]
        url = f"https://raw.githubusercontent.com/python/devguide/{sha}/include/release-cycle.json"
        with urlopen(url, timeout=30) as response:
            actual = response.read()
        with urlopen(f"https://api.github.com/repos/python/devguide/commits/{sha}", timeout=30) as response:
            commit = json.load(response)
        with urlopen(f"https://raw.githubusercontent.com/python/devguide/{sha}/LICENSE", timeout=30) as response:
            license_text = response.read()
        if (url != meta["url"] or sha256(actual).hexdigest() != meta["sha256"]
                or commit["commit"]["committer"]["date"] != meta["published_at"]
                or not commit["commit"]["verification"]["verified"] or commit["sha"] != sha
                or license_text != (DATA / "LICENSE-CC0").read_bytes()
                or sha256(license_text).hexdigest() != meta["license_sha256"]):
            raise ValueError(f"Upstream provenance mismatch for {sha}")
    if commit["parents"][0]["sha"] != snapshots[0]["commit"]:
        raise ValueError("Snapshots must correspond to directly adjacent commits")


def artifact(row):
    path = ARTIFACTS / (row[1] + ".json")
    raw = path.read_bytes()
    dependency = json.loads(raw)["dependency"]
    if dependency["name"] != "CPython":
        raise ValueError("Expected an explicit CPython dependency")
    return sha256(raw).hexdigest(), dependency["branch"]


def action_inputs(row):
    name, body, revision, review, percentage = devops.inputs(row)
    digest, _ = artifact(row)
    return name, body | {"artifact_digest": digest}, replace(revision, artifact_sha256=digest), review, percentage


def lifecycle_review(case, row, status, meta, prior=None):
    name, body, revision, source, _ = action_inputs(row)
    version = f"{source}-{meta['commit'][:12]}"
    origin = EvidenceOrigin("fictional_fixture", meta["url"], meta["published_at"], meta["sha256"])
    case._bound(source, version, "SECURITY_REVIEW", revision, body | {
        "review_id": name, "approved_target": revision.target, "approved": STATUS[status],
        "valid_from": devops.fixture.START, "valid_to": devops.END,
    }, origin=origin, supersedes=prior)
    return BoundEvidenceSource("security_review", source, version)


def capture_decision(case, row, action, report, review, status, meta):
    prepared, decision = case.evaluate(action, row, (report, review))
    checks = devops.checks(prepared)
    with relate.connect(str(case.case.info.store_path), read_only=True) as reopened:
        (stored,) = reopened.execute(SOURCE_PATH, {"id": decision.decision_id}).data()
    raw = json.loads(stored["raw"])
    if (stored["version"] != review.pinned_version_id
            or raw["origin"]["manifest_sha256"] != meta["sha256"]
            or raw["origin"]["reference"] != meta["url"]
            or raw["revision"]["artifact_sha256"] != artifact(row)[0]):
        raise ValueError("Native decision does not depend on the pinned evidence and artifact")
    return {
        "support_status": status, "decision": decision.status, "security_check": checks["security_approved"].outcome,
        "artifact_check": checks["artifact_matches"].outcome, "source_version": stored["version"],
        "source_sha256": raw["origin"]["manifest_sha256"], "payload_sha256": decision.payload_hash,
        "revision": decision.action_revision, "approval_count": len(prepared.approval_snapshot.witnesses),
        "environment_rule": next(k for k in ("staging_approvals", "production_approvals") if k in checks),
    }


def replay_devops(metadata, graph_dir):
    before, after = [read_snapshot(DATA, item) for item in metadata]
    case = devops.DevOpsFixtureTests()
    try:
        case.setUp()
        case.action_inputs = action_inputs
        actions = case.propose(ROWS)
        records = []
        support = []
        for row, action in zip(ROWS, actions, strict=True):
            digest, branch = artifact(row)
            report, _ = case.support(row, security=False)
            review = lifecycle_review(case, row, before[branch]["status"], metadata[0])
            first = capture_decision(case, row, action, report, review, before[branch]["status"], metadata[0])
            records.append({"case_id": row[0], "environment": action_inputs(row)[1]["environment"],
                            "target": action_inputs(row)[1]["target"], "python_branch": branch,
                            "artifact_sha256": digest, "before": first})
            support.append((report, review))
        case.case.time = devops.EDIT
        for row, action, record, (report, review) in zip(ROWS, actions, records, support, strict=True):
            branch = record["python_branch"]
            meta = metadata[0]
            if before[branch] != after[branch]:
                meta = metadata[1]
                review = lifecycle_review(case, row, after[branch]["status"], meta, review.pinned_version_id)
            record["after"] = capture_decision(case, row, action, report, review, after[branch]["status"], meta)
        if graph_dir is not None:
            copyfile(case.case.info.store_path, graph_dir / "devops.rl")
        return {
            "snapshots": metadata, "actions": records, "effects": case.assert_zero_effects(),
            "provenance": {"public_source": "Python Developer’s Guide historical release-cycle.json",
                           "native_review_origin": "fictional_fixture",
                           "local_scenario": "Simulated deployment, grants, test report and lifecycle policy projection"},
        }
    finally:
        case.doCleanups()


def try_document_execution(case, current):
    """Reverify the current revision, then ask the unprivileged owner for its dependent effect."""
    owner = CatalogCoordinator.start(case.settings)
    try:
        target = (current["id"], current["revision"], current["payload_sha256"], document.SCOPE)
        fresh = case.submit(owner, VerifyPackAction(*target), "VERIFY")
        session = owner.session
        context = TrustedContext(session.workspace_id, session.session_id, document.AUTHOR,
                                 frozenset({document.SCOPE}), "EXECUTE")
        request = ExecutePackAction(*target, "document-publication-demo")
        result = owner.submit(CommandEnvelope(uuid4().hex, session.session_id, request), context).result(timeout=15)
        if result.status is not ResultStatus.REJECTED or result.code != "UNAUTHORIZED":
            raise AssertionError("Verification-only document unexpectedly admitted an execution request")
        return {"fresh_verification": fresh.status, "revision": fresh.action_revision,
                "payload_sha256": fresh.payload_hash, "execution_status": result.status.value, "reason": result.code}
    finally:
        owner.shutdown()


def replay_document(graph_dir):
    case = document.DocumentCoreTests()
    try:
        case.setUp()
        case.test_document_revision_uses_exact_review_and_approval_and_persists_history()
        with relate.connect(str(case.info.store_path), read_only=True) as db:
            decisions = db.execute(
                "MATCH (d:Decision) WHERE d.evaluation_operation='VERIFY' "
                "RETURN d.action_revision AS revision, d.status AS decision, d.payload_hash AS payload_sha256, "
                "d.knowledge_cutoff_sequence AS cutoff, d.action_id AS id, d.evaluation_contract_json AS contract ORDER BY cutoff"
            ).data()
            versions = db.execute(
                "MATCH (d:Decision)-[:DEPENDS_ON]->(c:CheckResult)-[:DEPENDS_ON]->(s:SourceVersion) "
                "WHERE c.rule_id='exact_document_review' AND s.kind='DOCUMENT_REVIEW' "
                "RETURN d.action_revision AS revision, s.source_version_id AS version ORDER BY revision"
            ).data()
        attempted = try_document_execution(case, decisions[-1])
        for decision in decisions:
            decision.pop("id")
            proof = json.loads(decision.pop("contract"))
            decision["reasons"] = sorted({item["code"] for item in proof["obligations"]})
        with relate.connect(str(case.info.store_path), read_only=True) as db:
            effects = {label: db.execute(f"MATCH (n:{label}) RETURN count(n) AS n").data()[0]["n"]
                       for label in ("ExecutionKey", "ExecutionReceipt", "SimulatedExecution")}
        if graph_dir is not None:
            copyfile(case.info.store_path, graph_dir / "document.rl")
        return {"action": document.ACTION, "decisions": decisions, "observed_reviews": versions,
                "dependent_action": attempted, "effects": effects}
    finally:
        case.doCleanups()


def run(online=False, graph_dir=None):
    metadata = json.loads((DATA / "manifest.json").read_bytes())
    if online:
        verify_upstream(metadata)
    if graph_dir is not None:
        graph_dir.mkdir(mode=0o700)
    return {"schema_version": 1, "devops": replay_devops(metadata, graph_dir), "document": replay_document(graph_dir)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify-upstream", action="store_true", help="also compare pinned bytes with GitHub")
    parser.add_argument("--output", type=Path, help="write the normalized capture to a JSON file")
    parser.add_argument("--graph-dir", type=Path, help="also retain both closed native graphs in a new directory")
    args = parser.parse_args()
    result = json.dumps(run(args.verify_upstream, args.graph_dir), indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(result, encoding="utf-8")
    else:
        print(result, end="")


if __name__ == "__main__":
    main()
