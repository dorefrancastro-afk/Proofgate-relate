"""Read a saved Taller Norte graph through native Relate in read-only mode."""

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
        "d.coverage_status AS coverage, d.reason_codes_json AS reasons, "
        "d.knowledge_cutoff_sequence AS cutoff ORDER BY order_id, sequence"
    ),
    "current_decisions": (
        "MATCH (p:PurchaseProposal)<-[:EXECUTES]-(a:Action)-[:VERIFIED_BY]->(d:Decision) "
        "WHERE d.decision_id=a.current_decision_id "
        "RETURN p.order_id AS order_id, d.decision_sequence AS sequence, d.knowledge_cutoff_sequence AS cutoff "
        "ORDER BY order_id"
    ),
    "changes": (
        "MATCH (e:ChangeEvent)-[:TARGETS]->(s:SourceVersion) "
        "WHERE (e.event_type='REVOKE_SOURCE' AND s.source_version_id='certificate-supplier-a-v1') "
        "OR (e.event_type='PUBLISH_SOURCE' AND s.source_version_id IN "
        "['policy-operations-v2', 'certificate-supplier-a-v2']) "
        "RETURN e.event_type AS event, s.source_version_id AS source, e.recorded_sequence AS sequence, "
        "e.details AS details ORDER BY sequence"
    ),
    "oc101_checks": (
        "MATCH (p:PurchaseProposal)<-[:EXECUTES]-(a:Action)-[:VERIFIED_BY]->(d:Decision)-[:DEPENDS_ON]->(c:CheckResult) "
        "WHERE p.order_id='OC101' AND d.decision_id=a.current_decision_id "
        "AND c.rule_id IN ['certificate', 'policy', 'distinct_approvals'] "
        "RETURN c.rule_id AS rule, c.outcome AS outcome, c.observed_json AS observed, c.required_json AS required "
        "ORDER BY rule"
    ),
    "oc101_sources": (
        "MATCH (p:PurchaseProposal)<-[:EXECUTES]-(a:Action)-[:VERIFIED_BY]->(d:Decision)"
        "-[:DEPENDS_ON]->(c:CheckResult)-[:DEPENDS_ON]->(s:SourceVersion) "
        "WHERE p.order_id='OC101' AND d.decision_id=a.current_decision_id AND c.rule_id IN ['certificate', 'policy'] "
        "RETURN DISTINCT c.rule_id AS rule, s.source_version_id AS source ORDER BY rule, source"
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


def inspect_graph(graph):
    graph = graph.resolve(strict=True)
    fingerprint = sha256(graph.read_bytes()).hexdigest()
    with relate.connect(str(graph), read_only=True) as connection:
        observations = {name: connection.execute(query).data() for name, query in QUERIES.items()}
        receipts = connection.execute(
            "MATCH (r:ExecutionReceipt) RETURN r.receipt_id AS receipt_id ORDER BY receipt_id"
        ).data()
    if sha256(graph.read_bytes()).hexdigest() != fingerprint:
        raise SystemExit("Relate file changed during the read-only inspection")
    return {"sha256": fingerprint, "observations": observations, "receipts": receipts}


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("graph", nargs="?", type=Path, default=Path(__file__).with_name("taller-norte.rl"))
    graph = parser.parse_args().graph
    if not graph.is_file():
        parser.error("graph must be an existing Relate file")
    print(json.dumps(inspect_graph(graph), indent=2))


if __name__ == "__main__":
    main()
