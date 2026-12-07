# Measured graph size and revalidation cost

The largest generated persistent Relate graph contained **100,000 nodes, 99,990 edges and 49,995 actions**. Changing one shared evidence record selected 5,000 actions. Applying the selection produced exactly the same decision map as full reevaluation in every repetition. At that size, median query plus predicate time was **19.43 ms selective and 204.08 ms full**.

## Generated dependency projection

Each action has a decision linked to one of ten shared evidence groups. The published generator fixes amounts, thresholds, grouping and one revocation. Read-only Cypher returns real rows from a saved and reopened native Relate file. Both arms run the same pure threshold/validity predicate and replace the corresponding entries in the previous decision map. The timed interval includes query execution, row materialization and predicate evaluation. Map copying and cross-arm assertions run outside it. The single-action authorization column measures that projected predicate on one matching path. The complete authorization owner has a separate measurement below.

| Nodes | Affected / all actions | Selective query ms | Full query ms | Selective revalidation ms | Full revalidation ms | Single action ms | File MiB | Peak RSS MiB | Reopen ms | First read ms |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 100 | 5 / 45 | 0.102 | 0.209 | 0.103 | 0.217 | 0.149 | 0.055 | 33.4 | 0.670 | 0.351 |
| 1,000 | 50 / 495 | 0.388 | 2.264 | 0.394 | 2.337 | 0.187 | 0.223 | 35.2 | 3.577 | 0.426 |
| 10,000 | 500 / 4,995 | 1.798 | 16.922 | 1.848 | 17.841 | 0.191 | 1.973 | 55.3 | 18.540 | 0.596 |
| 100,000 | 5,000 / 49,995 | 18.659 | 195.201 | 19.432 | 204.083 | 0.462 | 19.824 | 229.5 | 169.888 | 0.689 |

Each size used a fresh process, one warmup pair and seven measured pairs with alternating order. The file includes a range index on the action identifier. The reopen measurement includes a new read-only connection, followed by a separately timed first read verifying the change. File contents were hashed before and after the read-only workload. Peak RSS includes construction and Python result materialization. These are generated load fixtures, independent from the public-data scenarios. Concurrent tasks shared the machine. Linux x86-64, AMD EPYC 9V74, four-core cgroup CPU quota, 16 GiB memory limit, CPython 3.12 and native Relate 1.2.0.

## Measured bottleneck

A point authorization without a property index scanned enough candidate actions to take 61.69 ms at 100,000 nodes. Reversing traversal orientation alone did not consistently help. Adding an action-ID range index reduced the same action-anchored point read and predicate to 0.46 ms. The optimized fixture still checks that exhaustive and selective decisions agree. The native ProofGate schema already declares constraints and indexes for exact identities. This experiment corrects the load harness and identifies an index required by this projected access pattern. [Unindexed run](data/scale-unindexed.json) · [Indexed run, exact queries and hashes](data/scale.json) · [Native schema](../../app/src/proofgate_graph/schema.py)

## Full native purchase pipeline

A separate native end-to-end run generated the PG03 stores through the product services, published real fixture changes, computed the affected set, reviewed it, rechecked at execution and reopened receipts. All ten case/strategy pairs matched their independently fixed oracle, including required reasons, rule outcomes, receipts and effect counts.

| Change | Native full / selective predicates recalculated | Independent purchases unnecessarily revisited, full / selective | Full review ms | Selective impact + review ms |
|---|---:|---:|---:|---:|
| Operations policy V2 | 28 / 26 | 1 / 0 | 652.6 | 934.1 |
| Shared Alfa revocation | 28 / 22 | 2 / 0 | 418.2 | 939.7 |

The small native selective run used fewer checks and **more elapsed time**. Impact discovery, path verification, proof of independence and durable reporting outweighed the saved checks for these four actions. These single native phase samples show the direction for those runs. The separate repeated four-arm study measured complete native command latency, including authority, final re-evaluation, transactions, ledger inspection and owner startup/teardown. [Native raw samples](data/native) · [Gateway p50, p95, p99](BENCHMARK_RESULTS.md)

## Reproduce and evaluate regression

```sh
PYTHONPATH=app/src python scripts/competitive_scale.py /tmp/proofgate-scale.json
PYTHONPATH=app/src python scripts/competitive_scale.py /tmp/proofgate-scale-unindexed.json --without-index
PYTHONPATH=app/src python scripts/competitive_native_pairs.py /tmp/proofgate-native-pairs
```

For the jury workstation class, the local engineering targets are exact map equality, zero extra reevaluations and a lower median selective time than full traversal at 10,000 and 100,000 nodes under the same ~10% fanout. Investigate a 100,000-node point authorization that rises above 5 ms or a selective/full median ratio above 0.5 on repeated comparable runs. Those thresholds leave headroom over the observed baseline while catching the missing-index and full-scan regressions demonstrated here. Production percentiles, concurrent throughput, crash recovery SLA and a 100,000-node full purchase gateway workload require separate experiments.
