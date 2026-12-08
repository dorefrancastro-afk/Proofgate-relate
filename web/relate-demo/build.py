"""Build the static browser distribution from the versioned fictional inputs."""
from hashlib import sha256
from pathlib import Path
from shutil import copy2, copytree
import json
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parents[1] / "app/src"))
from proofgate import fc_transitive

FIXTURE = ROOT.parents[1] / "pg03/fixtures"
PACKAGE = ROOT / "node_modules/@relate/relate-wasm"
ASSETS = ("index.html", "style.css", "app.js", "rules.js", "graph.js", "worker.js", "jury.js",
          "domain-lab.js", "domain-worker.js", "domain-graph.js", "dependency-graph.js")
REPORTS = {
    "final-domain-effects.json": "results/final-domain-effects.json",
    "equivalent-engines.json": "data/equivalent-engines.json",
    "native-retry.json": "results/jury-agent.json",
    "purchase-ledger.json": "data/graph-ledger.json",
    "native-cases.json": "results/native-cases.json",
    "architecture-summary.json": "data/architecture-summary.json",
}


def encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def project():
    path = "base/taller-norte.json"
    raw = (FIXTURE / path).read_bytes()
    manifest = json.loads((FIXTURE / "manifest.json").read_text())
    record = next(row for row in manifest["files"] if row["path"] == path)
    if record["sha256"] != sha256(raw).hexdigest():
        raise ValueError("Fictional fixture digest changed")
    base = json.loads(raw)
    if base["fictional"] is not True:
        raise ValueError("The browser demo accepts only fictional inputs")
    scenario = next(row for row in base["sessions"] if row["session_id"] == "certificate-revocation")
    policies = next(row for row in base["sessions"] if row["session_id"] == "policy-change")
    (policy_event,) = policies["events"]
    source_ids = {*scenario["initial_source_version_ids"], policy_event["source_version_id"]}
    sources = [row for row in base["sources"] if row["source_version_id"] in source_ids
               and (row["kind"] != "AUTHORITY" or row["data"]["actor_id"] in
                    {"agent", "approver_a", "approver_b"})]
    initial = source_ids.intersection(scenario["initial_source_version_ids"])
    initial = [row["source_version_id"] for row in sources if row["source_version_id"] in initial]
    return {
        "version": "r3-1", "fictional": True, "fixture_sha256": record["sha256"],
        "time": base["clock"]["t0"], "proposals": scenario["proposals"],
        "approvals": scenario["approvals"], "sources": sources, "policy_v2": policy_event["source_version_id"],
        "initial_source_versions": initial, "checks": base["required_checks"],
    }



def dependency_inputs():
    manifest = fc_transitive.metadata()
    advisory = fc_transitive.advisory()
    boundary = next(entry for entry in advisory["vulnerabilities"] if entry["first_patched_version"].startswith("5."))
    artifacts = []
    for artifact in fc_transitive.ARTIFACTS:
        source = manifest["snapshots"][artifact]
        artifacts.append({"id": artifact, "source": source, "packages": [
            {"path": path, "name": package.name, "version": package.version, "requires": package.requires}
            for path, package in fc_transitive.runtime(artifact).items()
        ]})
    return {"artifacts": artifacts, "advisory": manifest["advisory"], "package": boundary["package"],
            "range": boundary["range"], "affected": sorted(fc_transitive.affected_versions())}


def interactive_inputs(reports):
    native = json.loads((reports / REPORTS["native-cases.json"]).read_bytes())
    devops = native["devops"]
    versions = {}
    for snapshot in devops["snapshots"]:
        raw = (reports / "public-data/python-devguide" / snapshot["file"]).read_bytes()
        if sha256(raw).hexdigest() != snapshot["sha256"]:
            raise ValueError("Lifecycle snapshot differs from native case")
        versions[snapshot["label"]] = (json.loads(raw), snapshot["sha256"])
    deployments = []
    for action in devops["actions"]:
        branch = action["python_branch"]
        raw = (ROOT.parents[1] / f"tests/fixtures/ce_devops/runtime-{branch}.json").read_bytes()
        artifact = sha256(raw).hexdigest()
        if artifact != action["artifact_sha256"] or json.loads(raw)["dependency"]["branch"] != branch:
            raise ValueError("Artifact dependency or digest differs from native case")
        support = {cut: {"value": snapshot[branch]["status"], "digest": digest}
                   for cut, (snapshot, digest) in versions.items()}
        if any(support[cut]["value"] != action[cut]["support_status"] for cut in versions):
            raise ValueError("Lifecycle decision input differs from native case")
        deployments.append({"id": action["case_id"], "label": f"Python {branch} · {action['environment']}",
                            "branch": branch, "artifact": artifact, "support": support})
    documents = []
    observed = native["document"]
    for review in observed["observed_reviews"]:
        revision = review["revision"]
        digest = sha256(f"fictional document v{revision}".encode()).hexdigest()
        payload = {"document_id": "fixture-project-notice", "document_digest": digest,
                   "review_version_id": review["version"]}
        envelope = {"action_type": "verify_publication", "schema_id": "fixture.document-action.v1",
                    "schema_version": 1, "payload": payload}
        bound = sha256(encode(envelope).encode()).hexdigest()
        rows = [d for d in observed["decisions"] if d["revision"] == revision]
        if not rows or any(row["payload_sha256"] != bound for row in rows):
            raise ValueError("Document revision differs from native proposal")
        documents.append({"id": f"v{revision}", "label": f"Notice revision {revision}", "digest": digest,
                          "payload": bound, "review": review["version"]})
    return {"devops": deployments, "document": documents, "transitive": dependency_inputs()}


def build():
    version = json.loads((PACKAGE / "package.json").read_text())
    if (version["name"], version["version"], version["license"]) != ("@relate/relate-wasm", "1.5.0", "Apache-2.0"):
        raise ValueError("Unexpected Relate WebAssembly package")
    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    for name in ASSETS:
        copy2(ROOT / "src" / name, dist / name)
    reports = ROOT.parents[1] / "docs/competitive"
    ledger = json.loads((reports / REPORTS["purchase-ledger.json"]).read_text())
    graph = ROOT.parents[1] / "docs/jury/taller-norte.rl"
    if ledger["sha256"] != sha256(graph.read_bytes()).hexdigest():
        raise ValueError("Native ledger observations belong to a different graph")
    for name, source in REPORTS.items():
        copy2(reports / source, dist / name)
    (dist / "case-inputs.json").write_text(encode(interactive_inputs(reports)) + "\n")
    engine = dist / "relate"
    engine.mkdir(exist_ok=True)
    for name in ("relate.js", "relate_bg.wasm"):
        copy2(PACKAGE / name, engine / name)
    copytree(PACKAGE / "snippets", engine / "snippets", dirs_exist_ok=True)
    copy2(ROOT / "RELATE-LICENSE.txt", dist / "RELATE-LICENSE.txt")
    (dist / "inputs.json").write_text(encode(project()) + "\n", encoding="utf-8")
    names = {*ASSETS, *REPORTS, "inputs.json", "case-inputs.json", "RELATE-LICENSE.txt", "relate/relate.js", "relate/relate_bg.wasm",
             "relate/snippets/relate-wasm-a53e75858bb6d8c3/js/opfs.js"}
    actual = {file.relative_to(dist).as_posix() for file in dist.rglob("*") if file.is_file()}
    if actual - names - {"SHA256SUMS"} or names - actual:
        raise ValueError("Distribution paths differ from the allowlist")
    (dist / "SHA256SUMS").write_text("".join(
        f"{sha256((dist / name).read_bytes()).hexdigest()}  {name}\n" for name in sorted(names)
    ))
    print(f"Built {len(names)} static resources with Relate WebAssembly 1.5.0")


if __name__ == "__main__":
    build()
