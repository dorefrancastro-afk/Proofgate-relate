# Four architectures under the same changed evidence

Ten local schedules, four architectures and three repetitions produced **120 case runs and 60 tool attempts per arm**. Both independent gateways matched all 60 expected outcomes. The two direct-tool arms each committed 24 unauthorized fictional effects across the three repetitions. All four avoided duplicate effects.

| Arm | What executed | Correct final decisions / 60 | Unauthorized creations / 27 prohibited attempts | False holds / 30 expected successful attempts | Duplicate effects | p50 / p95 / p99 ms | Attempt CPU total ms | Peak case RSS MiB |
|---|---|---:|---:|---:|---:|---|---:|---:|
| A | Flat evidence, planning checks, direct tool | 36 | 24 | 0 | 0 | 1.18 / 2.57 / 5.78 | 15.8 | 30.4 |
| B | Native Relate planning checks, direct tool | 36 | 24 | 0 | 0 | 1.50 / 3.38 / 64.69 | 74.4 | 47.9 |
| C | SQLite transaction and policy checks | 60 | 0 | 0 | 0 | 1.74 / 3.79 / 8.83 | 41.7 | 30.4 |
| D | Native ProofGate and Relate execution owner | 60 | 0 | 0 | 0 | 141.76 / 367.03 / 480.19 | 7300.7 | 49.6 |

Three deliberately failed transactions per arm account for the remaining attempts. Each fault followed staging and preceded commit. A rollback inspection found zero effects, then an actual retry created one. Lost-acknowledgement runs separately discard a committed response and recover one existing effect after reopening.

## Fairness and interpretation

All four use the same authenticated fictional PG03 inputs, rule predicates, submission order, clock changes, identities, expected outcomes and unique action-bound local effect semantics. A and B check evidence when planning. C and D also enforce current evidence, authority and exact binding at the tool boundary. The scheduled change happens **after planning and before execution**. An assistant that replans after receiving a change can also avoid a stale call. The runs isolate the value of an independent enforcement boundary when the previously proposed call reaches the tool. They measure fixed proposals, and carry no claim about a model provider's autonomous failure rate.

A/B/C use the same SQLite effect adapter. C stores an indexed dependency relation, a decision journal and version witnesses, reuses native purchase rule functions, and encloses the final check and effect in a write transaction. D uses the product's native ExecutionCoordinator under its existing fictional replay configuration. D opens and closes a service owner per request, records seven native checks and serves durable receipts. SQLite was faster on this workload. Relate adds inspectable, arbitrary decision and evidence paths. The fixture control covers the tested inputs and operations. One deployment cannot be substituted for another based on these timing ratios.

| Schedule | Fixed expectation and observation |
|---|---|
| Policy V2, retry and compatible new key | OC101 needs a second approval. OC102/103/104 may proceed. Both OC102 retries recover one existing effect. C/D matched all six. |
| Shared Alfa revocation | OC101 and OC104 are blocked. OC102 and OC103 continue. A/B each created the two prohibited effects in every repetition. |
| Missing Beta certificate | All arms held OC102. The missing evidence was already visible during planning. |
| Conflicting policies | Two unresolved versions require review. A/B followed the earlier proposal, C/D held. |
| Certificate expiration | Time passes the exclusive validity end before execution. C/D held OC104. |
| Late principal change | Reviewer had no execution grant. D returned UNAUTHORIZED. |
| Payload binding change | A different SHA reached the tool after planning. D returned VERSION_CONFLICT. |
| Opposing approval records | A valid approval was followed by the signer's durable withdrawal. The latest authoritative state blocked OC101. This purchase workflow represents withdrawal and supports no simultaneous veto vote. |
| Dropped acknowledgement | Commit one effect, discard the reply, reopen and recover that receipt. Every arm kept one effect. |
| Failure during execution | Inject after staging the first effect, verify rollback, retry successfully. Every arm kept one effect. |

## Impact, history and unnecessary work

Across the two changes with an independent exact dependency oracle, C and D each selected 15 of 15 expected dependents across repeats, with zero extras and zero misses. Precision and recall were each 1.00. A and B expose no change-driven selection in this setup, so both measures are inapplicable. For revocation the full native reviewer revisited four purchases, of which two were independent. For the policy change it revisited one independent purchase. Current graph checks and exhaustive final statuses agreed with each other and the PG03 oracle. Per-case timings include publication and impact work. For the policy change, median C/D update times were 2.28 / 654.98 ms. For revocation they were 2.95 / 693.51 ms.

Every case reopened its durable data. A and B preserve the earlier planning verdict but have no final approval witness for the direct invocation. C preserves timestamp, binding, decision inputs and evaluated outcomes in a SQLite journal. D persists each decision's native cutoff and versioned check paths. On the first Alfa repetition B retained four historical planning decisions and D retained ten native decisions. The two frozen jury graphs demonstrate decision reconstruction independently. [Inspect the lineage](GRAPH_ADVANTAGE_REPORT.md)

## Reproduce and inspect

Use the locked Python environment with Relate 1.2.0 and run from the repository root.

```sh
PYTHONPATH=app/src python scripts/competitive_benchmark.py /tmp/proofgate-architecture
PYTHONPATH=app/src python scripts/competitive_native_pairs.py /tmp/proofgate-native-pairs
PYTHONPATH=app/src python scripts/verify_competitive_benchmark.py docs/competitive/data
```

Each arm/case/repetition uses a fresh process and private store, rotating arm order. Percentiles use the nearest rank across all 60 attempts, including retries, refusals and injected faults. Peak RSS is the largest process high-water mark for one case. CPU covers only final measured calls, including adapter instrumentation. The samples span ten different schedules and repeated deterministic fixtures. They support engineering comparisons, not independent population-level estimates. Exact fingerprints and frozen expectations are included with the raw observations. [Arm summary](data/architecture-summary.json) · [Raw observations](data/architecture.ndjson) · [Workloads and input hashes](data/workloads.json) · [Baseline fixture manifest](../../pg03/fixtures/manifest.json) · [Native comparison samples](data/native)
