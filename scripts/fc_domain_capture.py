"""Measure the three domain demonstrations in new private workspaces."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

import relate

ROOT = Path(__file__).resolve().parents[1]


def cli(*argv):
    raw = subprocess.check_output([sys.executable, "-B", *map(str, argv)], cwd=ROOT)
    return json.loads(raw)


def local_domain(root, domain):
    steps = []
    expected = ("PROPOSED", "VALIDATED", "UPDATED", "BLOCKED", "ABSENT", "UPDATED", "CREATED", "EXISTING", "EXISTING")
    plan = (("init",), ("verify",), ("change", "--state", "invalid"), ("execute",), ("recover",),
            ("change", "--state", "valid"), ("execute",), ("execute",), ("recover",))
    for (op, *options), status in zip(plan, expected, strict=True):
        reply = cli("scripts/fc_domain_demo.py", op, root, domain, *options)
        if reply["status"] != status:
            raise ValueError(f"{domain} {op}: expected {status}, observed {reply}")
        steps.append({"operation": op, "options": options, **reply})
    receipt = steps[-1]["receipt"]
    if any(step["receipt"] != receipt for step in steps[-3:]):
        raise ValueError("Receipt changed across retries")
    (folder,) = (root / "release").iterdir()
    content = (folder / receipt["file"]).read_bytes()
    if sha256(content).hexdigest() != receipt["artifact_sha256"]:
        raise ValueError("Published bytes differ from the authorized artifact")
    (graph,) = (root / "native").glob("*.rl")
    with relate.connect(str(graph), read_only=True) as db:
        rows = db.execute(
            "MATCH (r:JuryLocalReceipt)-[:AUTHORIZED_BY]->(p:JuryPublicationAuthorization)-[:DEPENDS_ON]->(d:Decision) "
            "RETURN r.receipt_id AS receipt,d.status AS decision,d.decision_id AS id").data()
    if rows != [{"receipt": receipt["receipt_id"], "decision": "VALIDATED", "id": receipt["decision_id"]}]:
        raise ValueError("Corroborated native receipt path is missing or ambiguous")
    return {"steps": steps, "effect_count": 1, "receipt_count": len(rows), "observed_receipt_paths": rows,
            "filename": receipt["file"], "published_bytes": len(content), "artifact_sha256": sha256(content).hexdigest()}


def purchase(root):
    base = ("-m", "proofgate.jury_agent", "--mode", "offline", "--fixture-approval")
    normal = cli(*base, "--data-dir", root / "purchase")
    revoked = cli(*base, "--data-dir", root / "purchase-revoked", "--change-before-execution", "revoke-certificate")
    if normal["outcomes"] != ["CREATED", "EXISTING", "EXISTING"] or revoked["status"] != "held":
        raise ValueError("Existing purchase fixture did not enforce expected outcomes")
    return {"mode": normal["mode"], "steps": normal["outcomes"], "receipt": normal["recovered_receipt"],
            "effect_count": normal["ledger"]["effect_count"], "receipt_count": normal["ledger"]["receipt_count"],
            "revocation": {"version": revoked["revoked_version_id"], "status": revoked["status"],
                           "ledger": revoked["ledger"]}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="new private directory")
    args = parser.parse_args()
    args.root.mkdir(mode=0o700)
    domains = {domain: local_domain(args.root / domain, domain) for domain in ("devops", "document")}
    domains["purchase"] = purchase(args.root)
    report = {"schema_version": 1, "domains": domains}
    (args.root / "final-domain-effects.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
