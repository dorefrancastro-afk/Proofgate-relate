# Native gateway latency and receipt recovery

The earlier median of 141.76 ms measured individual ProofGate attempts with a freshly opened execution owner per request. The 1.74 ms SQLite median used a standing connection and a smaller evidence and receipt contract. Opening and closing the owner explains part of that difference. On the native path, rebuilding evidence topology, executing Cypher and writing the decision proof also consume measurable time. The measurements below isolate those costs on a fixed schedule. [Original four-arm benchmark](../competitive/BENCHMARK_RESULTS.md) · [Raw nanoseconds, counts and receipts](results/gateway-profile.json)

## Experimental contract

Each trial seeds a new native Relate file from the authenticated fictional PG03 purchase fixture. It issues six commands in order. OC102 obtains a receipt, a retry returns the same receipt, an agent attempts execution and is denied, a publisher revokes Alfa, OC101 is held with `CERTIFICATE_REVOKED`, and a newly opened owner recovers the original OC102 receipt. A separate read-only open checks for exactly one effect and one receipt.

The **per-command** policy opens and closes the native owner six times. The **bounded** policy holds one owner across the first five commands and reopens it for recovery. Each command still enters a separate transaction and supplies its own principal. Both policies use the ordinary worker and gateway already exercised by the [native CLI](../../app/src/proofgate/a1_purchases_cli.py).

Seven uninstrumented paired rounds alternated the order of the four variants. Each trial used a new subprocess. The timers exclude fixture creation, final independent ledger inspection and JSON serialization. One separate diagnostic round recorded nested spans. A second diagnostic round also timed trusted-context admission. All 36 trials satisfied the same outcome assertions. This fixture accepts trusted in-process identities. External login or network authentication was outside the experiment.

## Before and after

Values are medians in milliseconds for the six-command schedule. Each column is computed independently. “Harness” measures the in-schedule time outside the owner lifecycle and send calls. The total covers open, send and close. It excludes the harness.

| Native implementation | Owner policy | Open | Submit and wait | Close | Harness | Total |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Reference | Per command | 74.94 | 330.21 | 70.81 | 0.438 | 475.62 |
| Reference | Bounded | 26.35 | 285.42 | 21.35 | 0.384 | 330.45 |
| Candidate | Per command | 71.05 | 284.06 | 70.50 | 0.394 | 433.67 |
| Candidate | Bounded | 25.86 | 313.38 | 26.21 | 0.413 | 359.75 |

The product change reduced per-command-owner schedule time by 8.8%. Combining it with bounded owner reuse reduced time by 24.4% against the original per-command-owner baseline. The reference bounded-owner median was faster than the candidate bounded-owner median in this run. The cold schedule ranges overlapped and the host was shared. The repeatable improvement across owner policies was **94 fewer native query executions** with identical decision and receipt outcomes. The SQLite result remains specific to its original workload and guarantees.

## Where the time went

These are inclusive spans in milliseconds from the separate diagnostic pass using per-command owners. A query may be inside evidence resolution or persistence. Adding nested spans double counts work. Receipt recovery includes validation of the stored decision and recording access to the receipt.

| Phase | Reference | Candidate |
| --- | ---: | ---: |
| Trusted-context admission, six calls | 0.036 | 0.037 |
| Current operator grant, four calls | 59.71 | 57.10 |
| Native Cypher execution | 277.62 | 242.17 |
| Event topology reconstruction | 111.70 | 82.46 |
| Requirement resolution | 18.74 | 6.46 |
| Rule evaluation, including approvals | 44.85 | 28.99 |
| Persist decision, checks and proof | 86.53 | 79.18 |
| Existing effect lookup | 14.53 | 14.79 |
| Create one simulated receipt and effect | 12.49 | 14.32 |
| Verify existing receipt on retry and recovery | 39.44 | 38.18 |
| Transaction commits, five calls | 7.14 | 7.65 |

The initial profile showed that a newly accepted purchase reconstructed four event lists for two distinct knowledge cutoffs. The correction retains the validated event topology for each distinct cutoff **inside one execution command**. Grants, decision results, receipts and connection handles are never cached by this change. Publication commands still read and mutate through their original path. Each following execution gets a new reader, even on a continuously open owner. Trace counts fell from 11 to 7 topology loads and from 993 to 899 Cypher calls. The number of grant checks, commits and receipts stayed fixed. [Execution coordinator](../../app/src/proofgate_execution/coordinator.py) · [Regression covering revocation, principal and recovery](../../tests/test_gateway_evidence_snapshot.py)

## Reproduce

Run from a clean candidate checkout using Linux x86-64, CPython 3.12 and a filesystem that supports the exclusive store lease. The raw result pins both coordinator files by SHA-256. Timing is hardware- and load-dependent.

```bash
run=$(mktemp -d)
git clone --quiet --no-local . "$run/reference"
git -C "$run/reference" checkout --quiet --detach ee531d34a2c1eeaff2047643fcc92d3bd4824c2a
python3.12 -m venv "$run/venv"
"$run/venv/bin/pip" install --require-hashes --only-binary=:all: --no-deps -r docs/a1-close/requirements.txt
PYTHONPATH=app/src "$run/venv/bin/python" -B scripts/profile_gateway.py \
  --reference "$run/reference" --candidate "$PWD" --rounds 7 --output "$run/gateway-profile.json"
PYTHONPATH=app/src "$run/venv/bin/python" -B -m unittest discover -s tests -p test_gateway_evidence_snapshot.py
```
