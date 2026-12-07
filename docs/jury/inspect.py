"""Read the saved Taller Norte replay through native Relate without writing to it."""

from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path

import relate


QUERIES = {
    "orders": (
        "MATCH (a:Action)-[:EXECUTES]->(p:PurchaseProposal) "
        "RETURN p.order_id AS order_id, a.state AS state ORDER BY order_id"
    ),
    "decisions": (
        "MATCH (p:PurchaseProposal)<-[:EXECUTES]-(a:Action)-[:VERIFIED_BY]->(d:Decision) "
        "RETURN p.order_id AS order_id, d.decision_sequence AS sequence, d.status AS status, "
        "d.coverage_status AS coverage, d.reason_codes_json AS reasons ORDER BY order_id, sequence"
    ),
    "replacements": (
        "MATCH (new:SourceVersion)-[:SUPERSEDES]->(old:SourceVersion) "
        "RETURN old.source_version_id AS replaced, new.source_version_id AS replacement ORDER BY replacement"
    ),
    "source_origins": (
        "MATCH (s:SourceVersion) RETURN DISTINCT s.origin AS origin ORDER BY origin"
    ),
    "receipt_counts": (
        "MATCH (p:PurchaseProposal)<-[:EXECUTES]-(a:Action)-[:HAS_RECEIPT]->(r:ExecutionReceipt) "
        "RETURN p.order_id AS order_id, count(r) AS total ORDER BY order_id"
    ),
    "simulated_effects": "MATCH (e:SimulatedExecution) RETURN count(e) AS total",
}


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("graph", nargs="?", type=Path, default=Path(__file__).with_name("taller-norte.rl"))
    graph = parser.parse_args().graph.resolve(strict=True)
    if not graph.is_file():
        parser.error("graph must be an existing Relate file")

    fingerprint = sha256(graph.read_bytes()).hexdigest()
    with relate.connect(str(graph), read_only=True) as connection:
        observations = {name: connection.execute(query).data() for name, query in QUERIES.items()}
        receipts = connection.execute(
            "MATCH (r:ExecutionReceipt) RETURN r.receipt_id AS receipt_id ORDER BY receipt_id"
        ).data()
    if sha256(graph.read_bytes()).hexdigest() != fingerprint:
        raise SystemExit("Relate file changed during the read-only inspection")
    print(json.dumps({"sha256": fingerprint, "observations": observations, "receipts": receipts}, indent=2))


if __name__ == "__main__":
    main()
