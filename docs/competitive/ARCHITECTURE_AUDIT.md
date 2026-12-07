# Architecture and consistency review

## Decision and effect boundaries

| Boundary | Implementation and operating limit |
| --- | --- |
| Proposal | The agent supplies a typed purchase. The server owns the authenticated context, session, scope, revision and allowed operation. Model text carries no grant. [Tool contracts](../../app/src/proofgate_agent/contracts.py) · [Native agent owner](../../app/src/proofgate_agent/native.py) |
| Evidence | The native planner uses a knowledge cutoff, versioned source resolutions, authority witnesses and bounded route coverage. Revalidation records a new decision and retains its predecessors. [Evaluation planner](../../app/src/proofgate_evaluation/planning.py) · [Coverage and source checks](../../app/src/proofgate_evaluation/rules.py) |
| Purchase execution | A single owner queue admits typed commands. The execution coordinator requires an authorized operator, computes an owner cut and runs the effect inside a history transaction. The service validates the current revision, payload hash, authority and ledger binding. It re-evaluates before a new simulated effect. Recovery reads the receipt. Integrity errors yield an unknown outcome. [Coordinator](../../app/src/proofgate_execution/coordinator.py) · [Service](../../app/src/proofgate_execution/service.py) · [Ledger](../../app/src/proofgate_execution/ledger.py) |
| Versioned packs | Pack execution uses a separate contract. Its writer requires a writable owner transaction, current proofs and an isolated release context. The legacy purchase receipt cannot be reused for a pack action. [Pack writer](../../app/src/proofgate_execution/pack_writer.py) · [Reconciliation](../../app/src/proofgate_execution/pack_ledger.py) |
| Web decision lab | A worker serializes messages and takes an exclusive Web Lock for the OPFS database. The active cut is published by a final Cypher statement after entries and edges have been checked. An interruption can leave unreachable entries. Reopen follows published cuts. Simulations use separate in-memory databases. The browser has no external effect adapter. [Worker](../../web/relate-demo/src/worker.js) · [Graph queries and cut publication](../../web/relate-demo/src/graph.js) · [Crash/retry tests](../../web/relate-demo/tests/engine.test.mjs) |
| Persisted jury evidence | The ledger replay contains one OC102 receipt/effect. The web-equivalent replay contains zero, and its renewed OC101 remains held for a second approval. They represent different event sequences. Both closed native graph hashes verified before and after read-only inspection. [Reopen and query](../jury/README.md) |

## Findings and dispositions

| Severity | Finding | Disposition |
| --- | --- | --- |
| Medium, corrected | At the input revision, the browser accepted an otherwise matching source or approver grant with an explicit scope belonging to a different purchase area. The verification rule tested the operation without checking that the grant named the verifying actor. The shipped fixture uses global grants, so its original results concealed both discrepancies. | Source resolution now checks scope, approvals count only grants covering the purchase, and the verifier checks the actor. Seven failing cases passed after the change. A positive in-scope grant and the six existing engine tests also passed. [Rules](../../web/relate-demo/src/rules.js) · [Scope regression](../../web/relate-demo/tests/scope.test.mjs) |
| Medium, deployment boundary | The browser stores its graph in the user's origin. A person with access to that browser or source tree controls its storage. Native and web records use different identities and publication mechanisms. | Use the web application for inspecting the fictional decision sequence. Use the native owner and its authenticated execution path for receipt claims. Product-wide parity would require additional input classes and authorization tests. |
| Low, persistence | The WASM API lacks a multi-statement transaction here. A failed write before the commit marker can consume storage until the database is retired. | The restored reader ignores uncommitted entries and the regression replays the interrupted operation. Disk-space reclamation for abandoned writes is outside the demonstrated scope. |
| Low, maintenance | The input revision has high-complexity contract/validation functions and repeated forms. The largest measured cyclomatic complexity is 50 in the benchmark trial-record binder; the v2 API projector measures 39. Dryer found eight similar Python pairs at a threshold of 0.80, including duplicate route projections and short field validators. | Keep independently versioned contracts separate unless an observable defect or divergent behavior justifies consolidation. The annotated pack payload boundary killed all 12 measured mutants with its focused ten-test suite. No severity was inferred from the metric alone. |

## Audit method and reproducible checks

The initial source was `7fc1f88175234509671f042419b8722bf55d40a0`. Graphify 0.9.115 ran in local code-only mode on a clean clone. It indexed 490 code files and produced 7,544 nodes and 30,296 edges. It skipped twelve documents and seventeen unclassified files. Its search for the execution coordinator and effect path was checked against the source files linked above. Graphify extraction can infer edges, and its coverage omits runtime dispatch and binary graph contents. An AST review parsed all 364 Python files. It found no unreferenced private top-level function or class in application sources under a conservative whole-tree name, attribute, import and string lookup. Unreachable branches and dynamic dispatch require separate review.

Crapper measured Python/JavaScript complexity. Coverage was collected separately for the pack payload boundary and the maximum CRAP score there was 3.0. Dryer analyzed Python application code. Mutator ran in an isolated source copy. All three tools and their source revisions are recorded in the [security audit](SECURITY_AUDIT.md).

From the repository root, with the native environment and Chromium prerequisites in the [jury guide](../jury/README.md), run:

```sh
(cd web/relate-demo && npm ci --ignore-scripts && npm test)
bash scripts/r3-verify.sh /tmp/proofgate-fresh-qualification
```

The qualification script requires a fresh checkout and a new evidence directory. It compares independently generated native and browser observations with the checked-in expectations. The published rows support equivalence on the named scenarios.
