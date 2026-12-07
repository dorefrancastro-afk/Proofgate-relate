# What the graph contributes

An Operations purchase can depend on a quote, a policy, a supplier certificate and a set of approvals. The evaluator records the exact versions it used at a decision's knowledge cutoff. When a source changes, the graph answers two separate questions. Which actions depended on that version? Can the saved paths still account for every required check?

| Question for a judge | Reproducible observation |
|---|---|
| Who shared Alfa V1? | OC101 and OC104. Both had to be revisited after revocation. OC102 and OC103 remained independent. The relational reference also discovered the same two through its index. |
| Who depended on Operations policy V1? | OC101, OC102 and OC104. OC103 used Services policy, so the Operations change preserved its decision. Selection means an action needs another look, even if its outcome remains valid. |
| Can a single action change policy versions? | The web-sequence graph preserves OC101's V1 and V2 decisions. With policy V2, USD 450 exceeds the USD 400 threshold and needs two distinct approvals. After renewal its certificate passes while one approval remains missing. |
| Can someone reconstruct the older decision? | The ledger scenario preserves the revoked Alfa V1 decision for OC101 and one OC102 receipt. The separate web-sequence graph has Alfa V2 in OC101's current decision and zero receipts. |
| Can a judge change a threshold safely? | The browser copies a selected cut into a separate memory database and checks the persistent head's fingerprint afterward. In the missing-edge regression the copy gives incomplete coverage, returns no proven independents and leaves the original revision intact. |

## Inspect the lineage

From the repository root, run these in the locked native environment.

```sh
python docs/jury/inspect.py docs/jury/taller-norte-web.rl
python docs/jury/inspect.py docs/jury/taller-norte.rl
```

This read-only query traverses the historical OC101 decisions in either file, without restricting the result to the current head. The web-sequence results contain the old and replacement certificate and policy versions.

```cypher
MATCH (p:PurchaseProposal)<-[:EXECUTES]-(a:Action)-[:VERIFIED_BY]->(d:Decision)
      -[:DEPENDS_ON]->(c:CheckResult)-[:DEPENDS_ON]->(s:SourceVersion)
WHERE p.order_id='OC101' AND c.rule_id IN ['policy','certificate']
RETURN DISTINCT d.decision_sequence AS decision, d.status AS status,
       c.rule_id AS rule, s.source_version_id AS version
ORDER BY decision, rule, version
```

The browser's impact query starts at an exact version and traverses stored dependency edges backwards. The worker compares the returned paths with current decision witnesses and only identifies independent actions after checking coverage. The native assessment additionally accounts for scope, publications, activation boundaries and uncertain coverage. These are executable mechanisms. [Browser traversal](../../web/relate-demo/src/graph.js) · [Native impact queries](../../app/src/proofgate_impact/queries.py) · [Persisted graph observations](data/graph-web.json) · [Ledger observations](data/graph-ledger.json) · [Isolated-hypothesis regression](../../web/relate-demo/tests/engine.test.mjs)

## Equivalent control without a graph

The SQLite arm stores source versions, an indexed version-to-order dependency table, immutable decision projections and a unique action-bound effect. Its transaction evaluates the same purchase predicates at commit. Under the measured workload it found every expected dependent and matched every expected final effect. Its normalized rows and lookup index support efficient reconstruction for this fixed purchase shape. ProofGate additionally exposes the actual paths from action to decision, check and version, and records which check justified each link. More complex paths in the SQL control would require additional relations or a recursive query. Cost and selection consequences are measured separately. [SQLite implementation](../../app/src/proofgate_benchmark/competitive_sql.py) · [Four-arm results](BENCHMARK_RESULTS.md) · [Scale results](PERFORMANCE_REPORT.md)
