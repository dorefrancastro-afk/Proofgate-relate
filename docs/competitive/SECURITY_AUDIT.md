# Security and dependency audit

## Baseline evidence

The audit started with the four commits reachable from the non-shallow private candidate clone at `7fc1f88175234509671f042419b8722bf55d40a0`. It covered 520 tracked paths, including the two closed jury databases. The audit workspace, scanners and downloaded dependencies were outside the scanned tree.

| Control | Scope and result |
| --- | --- |
| Gitleaks 8.30.0 | Scanned the candidate directory and `git --all` history, with secrets fully redacted and no custom allowlist. Both reported the same two generic-key pattern matches in the benchmark and a unit test. Each is a fixed input to local execution idempotency, with no service credential semantics. No genuine secret was identified. [Benchmark fixture](../../app/src/proofgate_benchmark/cases.py) · [Gateway test](../../tests/test_pg14_pack_execution.py) |
| Trivy 0.76.2 | Scanned the clean checkout with `vuln,misconfig,secret` and all severities. It identified 14 packages in the hash-pinned pip lock and one in the npm lock, and reported zero known vulnerabilities and zero secret findings. It recognized zero configuration targets. There is no Dockerfile, Terraform or workflow in this input. Deployment-specific headers, IAM, ingress and provider configurations need to be assessed in the actual deployment. |
| Static/source review | Parsed tracked Python files; reviewed application-level authorization, query construction, cut publication, recovery, browser worker operations and shared-state ownership. The scope/identity defect and storage limits are described in the [architecture audit](ARCHITECTURE_AUDIT.md). |
| Git and binary inventory | Four reachable commits use one noreply identity for both author and committer. The extension/path review found the two expected jury databases and no tracked key archive or external video. Each database passed its fingerprint and read-only observation check. Git secret scanning operates on textual diffs. A binary graph was additionally inspected through its typed jury queries, which cover the documented observations. |
| Dependencies and licenses | All 14 Python name/version pairs match across both locks, against installed metadata. The hashed wheel lock supplies a SHA-256 on every entry. The native engine is Relate 1.2.0 and the browser lock pins Relate WASM 1.5.0 with npm integrity. The first-party grant is MIT OR Apache-2.0. Third-party terms and external audiovisual rights are separate. [Lock](../../docs/a1-close/requirements.txt) · [Browser lock](../../web/relate-demo/package-lock.json) · [Notices](../../NOTICE.md) |

## Candidate graph and publication review

Each of the three distributed databases was opened through Relate in read-only mode, all node and relationship properties were exported to a private directory, and the exports were screened with Gitleaks. The files had the same SHA-256 before and after inspection.

| Relate database | Nodes | Relationships | Gitleaks result on exported properties |
| --- | ---: | ---: | --- |
| `docs/jury/taller-norte.rl` | 159 | 327 | Two generic-key matches on `ExecutionKey.key_hash` |
| `docs/jury/taller-norte-web.rl` | 169 | 378 | Zero |
| `docs/competitive/results/jury-agent.rl` | 117 | 157 | One generic-key match on `ExecutionKey.key_hash` |

All three values are one-way idempotency fingerprints written by the ledger. The jury agent store matches the SHA-256 in its shipped report. Its new proposal reached a single simulated effect after a fictional approval. Private property exports and redacted scanner reports remain outside the published source. [Key derivation](../../app/src/proofgate_execution/ledger.py) · [Agent receipt evidence](results/jury-agent.json)

The input repository's historical `app/source.sha256` differs from current bytes for 49 of its 118 listed paths. The same 49 paths already differed at the input revision. Use the release Git tree and fresh distribution manifest to verify this candidate.

## Scanner provenance and coverage

The Gitleaks release archive was checked against its published checksum list and its extracted executable against the installed executable. The Trivy executable matched the release installation receipt. The official package was Trivy 0.76.2, SHA-256 `bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf`. The baseline used Trivy database v2 updated 2026-12-06 18:54 UTC and checks bundle `sha256:a55ef4122a1683407bb0f85cbfa95b5b4622376292463b908f71230ae1534b02`. [Trivy release](https://github.com/aquasecurity/trivy/releases/tag/v0.76.2) · [Gitleaks release](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.0)

Graphify's installed distribution reported `graphifyy==0.9.115` and its upstream repository. The installed distribution's 103 Python files matched their recorded hashes. UncleBob tool checkout files matched their respective tracked source trees. This release tree has no `scripts/codex_tools.py`; the verified CLI ran directly with a local AST backend and an external private output directory. UncleBob analysis used the installed tools from their individual Git checkouts. [Graphify release](https://github.com/Graphify-Labs/graphify/releases/tag/v0.9.115) · [ub-mode](https://github.com/unclebob/ub-mode/tree/3da62bf3fcfd2034de41f30d920d2739e566171f) · [Crapper](https://github.com/unclebob/crapper/tree/fdd0c01387e4211c74b23c2cdd11c06d90883838) · [Dryer](https://github.com/unclebob/dryer/tree/ad371d460854b937039410d2c3889a4da94a753a) · [Mutator](https://github.com/unclebob/mutator/tree/264dc965fa79b60942018143e7e323b517635a69)

To repeat the scanners, use a clean clone with the intended publication refs and a current Trivy database. Keep redacted output outside the repository. Gitleaks returns a findings status for the two adjudicated fixtures. Review new matches independently before release.

```sh
audit_dir=$(mktemp -d)
gitleaks dir --redact=100 --report-format json --report-path "$audit_dir/tree.json" .
gitleaks git --redact=100 --log-opts=--all --report-format json --report-path "$audit_dir/history.json" .
trivy fs --scanners vuln,misconfig,secret --list-all-pkgs --format json \
  --output "$audit_dir/trivy.json" .
(cd docs/jury && sha256sum -c SHA256SUMS)
```

Library CVE coverage depends on advisory data, lockfile support and database age. The material delivered to a browser also includes upstream WASM and its JavaScript loader. Identifying CVEs in the internal Rust dependency set compiled into that artifact requires upstream build metadata.
