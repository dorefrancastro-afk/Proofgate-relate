# Controlled local effects in three domains

A fresh native run produced one purchase registration, one promoted artifact and one published document. Each had exactly one durable receipt. Replaying the request and reopening the workspace returned the same receipt in each case. Withdrawing the local artifact review held the promotion. Replacing the document held publication until a review and approval matched the new revision. A separate purchase run revoked its supporting certificate and recorded zero effects. [Measured results](../competitive/results/final-domain-effects.json)

| Domain | Authority and evidence | Observable outcome |
| --- | --- | --- |
| Purchase | Existing purchase policy, supplier certificate and content-bound fictional approval | A simulated purchase is recorded in the existing native ledger. Its native receipt survives a restart. |
| DevOps | The staging pack checks exact commit, target, environment, SHA-256, CI coverage, rollback plan, local security review and engineering approval. The baseline reads pinned public CPython lifecycle evidence. | The owner promotes the exact authorized local bytes to `artifact.json`. Withdrawing the review blocks the same payload before publication. |
| Document | The common evaluator selects the specific review version named by the proposal and checks the document digest and revision-bound approval. | Edition 2 cannot use edition 1’s approval. After the reviewer supplies matching evidence and a fresh approval, the owner publishes the exact bytes as `document.txt`. |

## Reproduce

Use Linux, CPython 3.12 and the repository’s pinned native dependencies. From the repository root, run the complete capture in a new private workspace. Each domain operation runs in a fresh Python process.

```bash
work=$(mktemp -d)
python3.12 -m venv "$work/venv"
py="$work/venv/bin/python"
"$py" -m pip --isolated install --require-hashes --only-binary=:all: --no-deps -r docs/a1-close/requirements.txt
export PYTHONPATH=app/src:tests:.
"$py" scripts/fc_domain_capture.py "$work/capture"
"$py" -m unittest -v test_fc_domain_publication
```

The capture retains the JSON report, the local effects, the native graphs and the receipts under `$work/capture`. The oracle verifies the expected decisions, identical receipts across retries, exact published SHA-256 and the native receipt-to-decision path. A fresh run produces its own workspace, timestamps and receipt identifiers. [Capture](../../scripts/fc_domain_capture.py) · [Regression tests](../../tests/test_fc_domain_publication.py)

For an interactive run, choose `domain=document` or `domain=devops`. The same commands reach both capabilities.

```bash
domain=document
sandbox="$work/interactive-$domain"
"$py" scripts/fc_domain_demo.py init "$sandbox" "$domain"
"$py" scripts/fc_domain_demo.py verify "$sandbox" "$domain"
"$py" scripts/fc_domain_demo.py change "$sandbox" "$domain" --state invalid
"$py" scripts/fc_domain_demo.py execute "$sandbox" "$domain"
"$py" scripts/fc_domain_demo.py recover "$sandbox" "$domain"
"$py" scripts/fc_domain_demo.py change "$sandbox" "$domain" --state valid
"$py" scripts/fc_domain_demo.py execute "$sandbox" "$domain"
"$py" scripts/fc_domain_demo.py execute "$sandbox" "$domain"
"$py" scripts/fc_domain_demo.py recover "$sandbox" "$domain"
```

Use `--expected-payload SHA256` on `execute` to pin a caller’s earlier observation. A different payload returns `PAYLOAD_CHANGED`. Inspect the printed `effect_id` under `release/<effect_id>/`. That directory contains the authorized bytes and `receipt.json`. A blocked attempt has no corresponding release directory. The independent FC-06 replay uses the same native owner with authentic, version-pinned lockfile bytes. [Transitive evidence](FC06_TRANSITIVE_EVIDENCE.md)

## Commit and recovery boundary

The existing production command registry and the existing purchase gateway retain their original behavior. DevOps and documents use a separate, explicitly local publishing capability rooted in a newly created owner-only directory. The case harness seeds fictional actors and approvals. The owner resolves scoped `VERIFY` and `EXECUTE` grants, requires the exact pinned pack, and runs the common policy/evidence/approval evaluator at a fresh native cut. The declarative document fixture’s production adapter remains verification-only. [Local owner](../../scripts/fc_domain_demo.py) · [Case setup](../../scripts/fc_domain_context.py)

The owner holds the directory lock and native catalog lease through the effect. It commits a local authorization linked to the native decision, checks current cut and expiry, stages the content with its receipt, and atomically renames their directory into place. It fsyncs both files and directories. The pack ledger’s existing key-binding and identity functions bind retry keys to the operator, workspace, session, action, revision and payload. The authority window lasts 24 hours from fixture initialization. A publication ticket is valid for up to 30 seconds within that window. [Filesystem commit and corroboration](../../app/src/proofgate_execution/local_publication.py) · [Shared key and effect identities](../../app/src/proofgate_execution/pack_ledger.py)

If an interruption happens before publication, retry performs fresh verification. If it happens after publication, recovery corroborates the file hash, expected path, exact persisted decision and original receipt, then restores the graph receipt index. A conflicting key, altered content, relocated bundle or missing indexed effect fails closed. The tests cover three concurrent executions, loss of the response, interruption before publication and a direct writer call without proven authorization.

A jury member can inspect the native trace in either domain graph under `native/*.rl`.

```cypher
MATCH (r:JuryLocalReceipt)-[:AUTHORIZED_BY]->(p:JuryPublicationAuthorization)
      -[:DEPENDS_ON]->(d:Decision)-[:DEPENDS_ON]->(c:CheckResult)
RETURN r.receipt_id AS receipt, d.status AS decision, c.rule_id AS rule, c.outcome AS outcome
ORDER BY rule
```

The guarantee covers local cooperating owners on a filesystem supporting exclusive advisory locks, atomic directory rename and directory fsync. The operating-system account that owns the files is trusted. The harness accepts only its fixed local targets. It uses no deployment credentials, package installation, document distributor or external publication endpoint. A hard process crash before rename may leave a hidden preparation directory; recovery considers only corroborated, canonical release directories.
