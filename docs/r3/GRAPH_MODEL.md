# Relate browser graph model

- `AgentRun` identifies the fictional proposal replay.
- `Action` holds a canonical request, revision and content hash. `SourceVersion` and `Approval` hold evidence, including scope policy, authority, supplier, quote and certificate records.
- `Decision` has `DEPENDS_ON` links through `CheckResult` to the exact evidence keys. `Action` links to historical decisions through `VERIFIED_BY`.
- `Cut` is the commit record. It records the effective time, sequence, event, active source IDs, revoked IDs and the decisions current at that point.

The worker reads the active fact set from Relate. Before changing evidence it executes the reverse Cypher lookup and compares its results with the persisted decision witnesses. Coverage gaps prevent the next cut from becoming eligible. Earlier decisions stay addressable after replacement. Impact lookup returns the Cypher and its bound parameters.

```cypher
MATCH (v:Entry {key:$source})<-[:DEPENDS_ON*1..2]-(d:Decision)<-[:VERIFIED_BY]-(a:Action)
WHERE d.key IN $decisions
RETURN DISTINCT a.key AS action, d.key AS decision LIMIT $limit
```

The tested WASM API rejects transaction blocks. A worker first writes new records under fresh IDs and verifies the resulting paths, then executes a single cut-marker statement. Interrupted staging records cannot become the active cut. Web Locks enforce one writer per OPFS graph. A persisted graph that fails to open leaves the prior data in place and shows a retry option. Versioned names and an origin-local pointer separate browser sessions.

Hypotheses replay a specified cut in a second Relate memory database and compare the origin fingerprint before and after. The Python reference creates native isolated stores and uses the existing typed evaluators. No binary interchange between WASM and Python is assumed.
