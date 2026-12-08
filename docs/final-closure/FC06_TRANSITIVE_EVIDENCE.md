# FC-06 · Public transitive dependency evidence

The browser lab and the native replay use the locked runtime dependencies of three actions/checkout commits and the affected range of one GitHub advisory. In DevOps, open **Trace a public transitive dependency** and select **Apply advisory**. The Relate WASM view shows which release the Cypher query selects, the locked paths, and each source's SHA-256. The native run uses a standalone Relate file, reopens it read-only to derive impact and causal paths, and can exercise the local gateway. [Browser walkthrough](INTERACTIVE_DEMO.md) · [Source manifest](public-data/checkout/manifest.json)

| Pinned package | Resolved path relevant to the advisory | Local result |
| --- | --- | --- |
| checkout 4.2.2 | actions/checkout 4.2.2 → @actions/core 1.10.1 → @actions/http-client 2.2.1 → undici 5.28.4 | Eligible before the advisory. Execution with the same proposal after publication revalidates and blocks. Reopening finds zero release files and zero receipts. |
| checkout 4.1.0 | Its locked runtime closure includes no undici. | The impact query schedules no evidence update for this action. Its own gateway preflight can proceed under its exact existing approval. The local copy and one receipt survive a retry and restart. |
| checkout 4.3.0 | actions/checkout 4.3.0 → @actions/core 1.10.1 → @actions/http-client 2.2.1 → undici 5.29.0 | A fresh proposal and approval under the published advisory create one local copy. Retry and restart return the original receipt. |

The range for the demo's 5.x line is below 5.29.0. The fixed oracle selects exactly checkout 4.2.2. Other advisories, package code, development and peer-only trees, platform behavior and upstream distribution integrity are outside the experiment. The case uses the current pinned advisory projection and models its publication date as the historical cut. It does not reconstruct the complete advisory database as of 2025 or claim any release is secure. Locally approved promotion copies the verified original lockfile bytes into a private directory. It does not install packages, build upstream code or deploy an external system. [Official advisory](https://github.com/advisories/GHSA-cxrh-j4jr-qwg3)

From a clean checkout after the native installation in the README:

```bash
export PYTHONPATH="$PWD:$PWD/app/src:$PWD/tests"
"$RUN_ROOT/native/venv/bin/python" -B scripts/fc_dependency_evidence.py \
  --verify-upstream --with-gateway "$RUN_ROOT/transitive"
```

The script refetches raw bytes by commit SHA, checks GitHub's commit verification status and timestamp, and compares the pinned advisory projection with the first-party API. Omit `--verify-upstream` for an offline replay with the same pinned data. `transitive.json` includes parameters, exact selected IDs, paths, source hashes and structured native outcomes. Use the native Relate wheel to open `dependencies.rl` read-only and run the reported query:

```cypher
MATCH (root:RuntimeComponent {lock_path:''})-[:REQUIRES*1..16]->(target:RuntimeComponent)
WHERE target.name = $name AND target.version IN $affected
RETURN DISTINCT root.artifact AS artifact ORDER BY artifact
```

Set `name` to `undici` and `affected` to `["5.28.4"]`. The fixed traversal depth covers the pinned closure. A second read-only query verifies the direct evidentiary link.

```cypher
MATCH (p:RuntimeComponent)-[:EVIDENCED_BY]->(a:PublishedAdvisory)
RETURN p.name, p.version, a.id, a.source_sha256
```

[Corroboration tests](../../tests/test_fc_transitive.py) · [Licenses and attribution](../../NOTICE.md)
