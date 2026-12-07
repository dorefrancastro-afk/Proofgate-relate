# A real dependency change held two simulated deployments

On October 31, 2025, the Python Developer’s Guide marked Python 3.9 as end-of-life. ProofGate replayed that change against two local deployment proposals with the same CPython 3.9 artifact. At the new evidence cut, both failed the security review. A separate Python 3.13 production proposal retained its valid review. Each proposal kept its own payload digest, revision, artifact and approvals across both evaluations. [Upstream change](https://github.com/python/devguide/commit/acedd6c53cabda272e29b1f92b2304eb310cbac7) · [Native observations](results/native-cases.json)

| Local deployment | Upstream branch status, before → after | Native decision, before → after | Approval witnesses |
| --- | --- | --- | ---: |
| Production, Python 3.9 | security → end-of-life | VALIDATED → BLOCKED | 2 |
| Staging, Python 3.9 | security → end-of-life | VALIDATED → BLOCKED | 1 |
| Production, Python 3.13 | bugfix → bugfix | VALIDATED → VALIDATED | 2 |

## Source and custody

The vendored files preserve the complete release table bytes from the upstream commit and its direct parent. The historical status in each table is authoritative for this replay. The manifest records the commit timestamp in UTC as `published_at`, plus the actual retrieval time, immutable URL, Git blob object ID, content SHA-256, license URL and license SHA-256. GitHub reported valid commit signatures for both commits. Online verification repeats the HTTPS reads, checks both hashes against the local capture, confirms the host’s signature-verification status and checks the parent relationship. This records GitHub’s verification result. Independent offline signature verification would require the signing keys. [Manifest](public-data/python-devguide/manifest.json)

| Snapshot | Commit timestamp (UTC) | SHA-256 of original JSON |
| --- | --- | --- |
| [Before](public-data/python-devguide/before.json) | 2025-10-30 16:26:56 | `56d77c6a91e1161e2e0ff8eea70a78bc25746e3b91240da512813d93ac72cfdb` |
| [After](public-data/python-devguide/after.json) | 2025-10-31 19:48:46 | `dbfde458d42f08bef63d5aa71ca6768f469bd23626e7d8d76a59504fd3024317` |

The Python Developer’s Guide contributors released both tables under CC0 1.0 Universal. The upstream dedication permits reuse. The two JSON files and the accompanying license are verbatim copies. The transformation and simulated policies belong to this demonstration. [Upstream license](https://github.com/python/devguide/blob/acedd6c53cabda272e29b1f92b2304eb310cbac7/LICENSE) · [Bundled CC0 text](public-data/python-devguide/LICENSE-CC0)

## What enters the graph

1. Read the CPython branch from each local demonstration artifact and calculate SHA-256 over those exact bytes. Staging and production bind the 3.9 artifact to different targets. [Local artifacts](../../tests/fixtures/ce_devops)
2. Verify the public snapshot hash. Look up the declared CPython branch. The experimental owner policy accepts `security` and `bugfix` in these snapshots and denies `end-of-life`. An unrecognized value stops the import. Upstream publishes a lifecycle status. ProofGate’s local policy supplies the deployment interpretation.
3. Publish a bound `SECURITY_REVIEW` with the official URL and upstream SHA-256 in its origin. The graph binds the derived review to the action’s exact revision, commit, artifact, target and environment. The existing pack explicitly gives this local review the origin `fictional_fixture`. The grants, reports, rollback plans, review and deployment proposals are simulated. The historical release tables are the public observations.
4. Compare the complete branch record at the next cut. A changed record receives a new review version that supersedes its predecessor. The independent, identical row retains its original review version. For the measurement, all three proposals undergo a second evaluation. This is a replay of an explicit evidence import, with no live polling.
5. Evaluate the existing DevOps pack and reopen the graph read-only. For each decision, a Cypher traversal follows `Decision → CheckResult → SourceVersion` for `security_approved`. The capture verifies the selected review’s URL, snapshot hash and bound artifact digest. The artifact check passed in all six evaluations. Both production proposals satisfied their engineering and security roles. Staging satisfied its engineering role. The ledger contains zero execution keys, receipts and simulated effects. A validated verification is an eligibility finding. This experiment does not run a deployment adapter. [Native policy](../../app/fixtures/packs/devops/2) · [Replay and Cypher](../../scripts/ce_public_evidence.py)

The October 2025 timestamps identify historical upstream evidence. The November 2026 fixture clock orders local evaluation cuts. The report makes no claim about a deployment at the upstream commit time or the branch’s current support status.

## Reproduce and inspect

Use Linux x86-64 and CPython 3.12. Run from the repository root. Installation fetches the repository’s hash-pinned wheels. The replay itself reads the bundled snapshots offline and writes only temporary native databases and the selected output file.

```bash
run=$(mktemp -d)
python3.12 -m venv "$run/venv"
"$run/venv/bin/python" -m pip --isolated install --require-hashes --only-binary=:all: --no-deps -r docs/a1-close/requirements.txt
export PYTHONPATH=app/src:tests:.
"$run/venv/bin/python" scripts/ce_public_evidence.py --graph-dir "$run/graphs" --output "$run/native-cases.json"
cmp "$run/native-cases.json" docs/competitive/results/native-cases.json
"$run/venv/bin/python" -m unittest -v test_ce_public_evidence test_pg35_devops_fixture test_pg11_document_core test_pg16_document_publication_report
```

The optional `--graph-dir` must name a new directory. It retains both closed native databases. In a fresh Python process, the following read-only query reconstructs all six DevOps security checks directly from the saved graph.

```bash
"$run/venv/bin/python" - "$run/graphs/devops.rl" <<'PYTHON'
import sys
import relate
with relate.connect(sys.argv[1], read_only=True) as db:
    rows = db.execute("""
        MATCH (d:Decision)-[:DEPENDS_ON]->(c:CheckResult)-[:DEPENDS_ON]->(s:SourceVersion)
        WHERE c.rule_id='security_approved' AND s.kind='SECURITY_REVIEW'
        RETURN s.source_version_id AS source, c.outcome AS check_outcome, d.status AS decision
        ORDER BY source, decision
    """).data()
    for row in rows:
        print(row)
PYTHON
```

To compare the source, license and commits with GitHub, rerun the command with `--verify-upstream`. The normalized JSON omits the randomly generated session and decision identifiers. Persisted state supplies the statuses, reasons, source versions and ledger counts. A new native run must match the published JSON byte for byte. [Contract tests](../../tests/test_ce_public_evidence.py)

## Documentary control through the same verifier

The fictional `verify_publication` case exercises the common native catalog, proposal revisions, approval bindings, evidence selection and graph-backed verification. Replacing the document changes its digest and revision. The prior approval is rejected with `PAYLOAD_CHANGED`. After a fresh approval and a matching review arrive, the restored session can reproduce the earlier and current decisions from their own sources. [Existing scenario](../../tests/test_pg11_document_core.py)

| Graph cutoff | Revision | Decision | Persisted obligations |
| ---: | ---: | --- | --- |
| 9 | 1 | VALIDATED | None |
| 10 | 2 | BLOCKED | Approval and evidence required |
| 11 | 2 | REVIEW_REQUIRED | Evidence required |
| 12 | 2 | VALIDATED | None |

The replay reopens the graph and follows each document check to its review version. It then freshly verifies revision 2 and asks the normal coordinator to execute its dependent action with the same payload hash. The verification returns `VALIDATED`. The execution request returns `REJECTED / UNAUTHORIZED` under this verification-only profile, and the ledger remains empty. The local purchase demonstration covers successful execution and receipt recovery. [Document contract and measured result](results/native-cases.json) · [Adapter registry](../../app/src/proofgate_packs/registry.py)
