"""Replay a pinned public dependency event through Relate and the local gate."""
from argparse import ArgumentParser
from collections import deque
from hashlib import sha256
import json
from pathlib import Path
from subprocess import run as subprocess_run
import sys
from urllib.request import urlopen

import relate

from proofgate import fc_transitive as policy


ROOT = Path(__file__).resolve().parents[1]
ORIGINAL = "checkout-v4.2.2"
REPLACEMENT = "checkout-v4.3.0"
INDEPENDENT = "checkout-v4.1.0"
SELECT = """MATCH (root:RuntimeComponent {lock_path:''})-[:REQUIRES*1..16]->(target:RuntimeComponent)
WHERE target.name = $name AND target.version IN $affected
RETURN DISTINCT root.artifact AS artifact ORDER BY artifact"""
EDGES = """MATCH (a:RuntimeComponent {artifact:$artifact})-[:REQUIRES]->(b:RuntimeComponent)
RETURN a.id AS parent, b.id AS child, b.name AS name, b.version AS version ORDER BY name, child"""


def upstream():
    """Compare original bytes and advisory facts with their first-party endpoints."""
    manifest = policy.metadata()
    for artifact_id, source in manifest["snapshots"].items():
        with urlopen(source["url"], timeout=20) as response:
            if response.read() != policy.snapshot(artifact_id):
                raise ValueError(f"Upstream lock source differs for {artifact_id}")
        ref = source["reference"]
        with urlopen(f"https://api.github.com/repos/actions/checkout/commits/{ref}", timeout=20) as response:
            original = json.load(response)
        if (original["sha"] != ref or not original["commit"]["verification"]["verified"]
                or original["commit"]["committer"]["date"] != source["published_at"]):
            raise ValueError(f"Upstream commit metadata differs for {artifact_id}")
    pinned = policy.advisory()
    with urlopen(manifest["advisory"]["api_url"], timeout=20) as response:
        original = json.load(response)
    normalized = {key: original[key] for key in pinned if key != "vulnerabilities"}
    normalized["vulnerabilities"] = [
        {"package": item["package"]["name"], "range": item["vulnerable_version_range"],
         "first_patched_version": item["first_patched_version"]}
        for item in original["vulnerabilities"]
        if item["package"]["ecosystem"] == "npm" and item["package"]["name"] == policy.PACKAGE
    ]
    if normalized != pinned:
        raise ValueError("Upstream advisory metadata changed; retain and adjudicate a new snapshot")


def _key(artifact, path):
    return f"{artifact}:{path}"


def build_graph(path):
    if path.exists():
        raise ValueError("The dependency graph must be a new local file")
    with relate.connect(str(path)) as db:
        db.execute("CREATE CONSTRAINT runtime_id FOR (n:RuntimeComponent) REQUIRE n.id IS UNIQUE")
        db.execute("CREATE CONSTRAINT advisory_id FOR (n:PublishedAdvisory) REQUIRE n.id IS UNIQUE")
        db.autocommit = False
        for artifact in policy.ARTIFACTS:
            closure = policy.runtime(artifact)
            pin = policy.source_binding(artifact, False)["sha256"]
            for lock_path, item in closure.items():
                db.execute("CREATE (:RuntimeComponent {id:$id, artifact:$artifact, lock_path:$lock_path, "
                           "name:$name, version:$version, source_sha256:$pin})",
                           {"id": _key(artifact, lock_path), "artifact": artifact, "lock_path": lock_path,
                            "name": item.name, "version": item.version, "pin": pin})
            for parent, item in closure.items():
                for child in item.requires:
                    db.execute("MATCH (a:RuntimeComponent {id:$a}), (b:RuntimeComponent {id:$b}) CREATE (a)-[:REQUIRES]->(b)",
                               {"a": _key(artifact, parent), "b": _key(artifact, child)})
        source = policy.metadata()["advisory"]
        db.execute("CREATE (:PublishedAdvisory {id:$id,source_sha256:$hash,published_at:$at})",
                   {"id": source["reference"], "hash": source["sha256"], "at": source["published_at"]})
        db.execute("MATCH (p:RuntimeComponent), (a:PublishedAdvisory {id:$id}) "
                   "WHERE p.name=$name AND p.version IN $affected CREATE (p)-[:EVIDENCED_BY]->(a)",
                   {"id": source["reference"], "name": policy.PACKAGE, "affected": sorted(policy.affected_versions())})
        db.commit()


def causal_path(db, artifact, want_affected):
    rows = db.execute(EDGES, {"artifact": artifact}).data()
    children = {}
    for edge in rows:
        children.setdefault(edge["parent"], []).append(edge)
    affected = policy.affected_versions()
    root = policy.runtime(artifact)[""]
    todo = deque([(_key(artifact, ""), [f"{root.name}@{root.version}"])])
    visited = set()
    while todo:
        path, label_chain = todo.popleft()
        if path in visited:
            continue
        visited.add(path)
        for edge in children.get(path, []):
            next_chain = [*label_chain, f'{edge["name"]}@{edge["version"]}']
            if edge["name"] == policy.PACKAGE and (edge["version"] in affected) == want_affected:
                return next_chain
            todo.append((edge["child"], next_chain))
    return []


def inspect(path):
    params = {"name": policy.PACKAGE, "affected": sorted(policy.affected_versions())}
    before = sha256(path.read_bytes()).hexdigest()
    with relate.connect(str(path), read_only=True) as db:
        impacted = [item["artifact"] for item in db.execute(SELECT, params).data()]
        native = db.execute("MATCH (p:RuntimeComponent)-[:EVIDENCED_BY]->(a:PublishedAdvisory) "
                            "RETURN a.id AS advisory,a.source_sha256 AS source_sha256,p.version AS affected_version").data()
        paths = {item: causal_path(db, item, item in impacted) for item in policy.ARTIFACTS}
        counts = {label: db.execute(query).data()[0]["count"] for label, query in {
            "packages": "MATCH (p:RuntimeComponent) RETURN count(p) AS count",
            "runtime_edges": "MATCH (:RuntimeComponent)-[r:REQUIRES]->(:RuntimeComponent) RETURN count(r) AS count",
        }.items()}
    if before != sha256(path.read_bytes()).hexdigest():
        raise ValueError("Read-only graph inspection changed the store")
    if impacted != [ORIGINAL] or paths[INDEPENDENT] or not all(paths[item] for item in (ORIGINAL, REPLACEMENT)):
        raise ValueError("Relate dependency selection differs from the fixed review oracle")
    if set(impacted) != {item for item in policy.ARTIFACTS if not policy.dependency_review(item, True)}:
        raise ValueError("Graph and gateway disagree about the public dependency")
    return {"affected": impacted, "paths": paths, "advisory_edges": native, "counts": counts,
            "query": SELECT, "parameters": params, "graph_sha256": before}


def native_gate(root, affected):
    def run(artifact, action, status, *options):
        process = subprocess_run([sys.executable, "-B", "-m", "scripts.fc_domain_demo", action,
                                  str((root / artifact).resolve()), "devops", *options], cwd=ROOT,
                                 capture_output=True, text=True)
        if process.returncode:
            raise ValueError(f"{artifact} {action}: {process.stdout.strip()} {process.stderr.strip()}")
        result = json.loads(process.stdout)
        if result["status"] != status:
            raise ValueError(f"{artifact} {action}: expected {status}, observed {result}")
        return result

    root.mkdir(mode=0o700)
    records = {}
    for artifact in (ORIGINAL, INDEPENDENT):
        proposal = run(artifact, "init", "PROPOSED", "--artifact-id", artifact)
        records[artifact] = {"proposal": proposal, "before": run(artifact, "verify", "VALIDATED")}
    for artifact in affected:
        record = records[artifact]
        record["advisory"] = run(artifact, "change", "UPDATED", "--state", "invalid")
        expected = ("--expected-payload", record["proposal"]["payload_sha256"])
        record["execution"] = run(artifact, "execute", "BLOCKED", *expected)
        record["restart_read"] = run(artifact, "recover", "ABSENT", *expected)
        if list((root / artifact / "release").iterdir()):
            raise ValueError("The affected artifact produced a local release")

    replacement = run(REPLACEMENT, "init", "PROPOSED", "--artifact-id", REPLACEMENT, "--advisory-published")
    records[REPLACEMENT] = {"proposal": replacement,
                            "after_advisory": run(REPLACEMENT, "verify", "VALIDATED")}
    for artifact in (INDEPENDENT, REPLACEMENT):
        record = records[artifact]
        expected = ("--expected-payload", record["proposal"]["payload_sha256"])
        record["execution"] = run(artifact, "execute", "CREATED", *expected)
        record["retry"] = run(artifact, "execute", "EXISTING", *expected)
        record["restart_read"] = run(artifact, "recover", "EXISTING", *expected)
        receipt = record["execution"]["receipt"]
        if receipt != record["retry"]["receipt"] or receipt != record["restart_read"]["receipt"]:
            raise ValueError("A retry or restart returned a different receipt")
        (published,) = (root / artifact / "release").iterdir()
        if (published / receipt["file"]).read_bytes() != policy.snapshot(artifact):
            raise ValueError("Released bytes differ from the pinned public artifact")
    return records


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new private result directory")
    parser.add_argument("--verify-upstream", action="store_true")
    parser.add_argument("--with-gateway", action="store_true")
    args = parser.parse_args()
    if args.verify_upstream:
        upstream()
    args.output.mkdir(mode=0o700)
    graph = args.output / "dependencies.rl"
    build_graph(graph)
    report = inspect(graph)
    report["public_sources"] = policy.metadata()
    report["first_party_refetch_verified"] = args.verify_upstream
    if args.with_gateway:
        report["native_gate"] = native_gate(args.output / "effects", report["affected"])
    (args.output / "transitive.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
