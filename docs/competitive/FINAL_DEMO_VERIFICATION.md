# ProofGate demo verification

The release work started from public `main` at `8b2be50c2e0e0e6fe3b52652a42cc18df95f989b`. The optional R4 material was unavailable in the workspace and public repository, so verification and implementation use the public checkout.

## Source inventory and behavior

| Capability | Public baseline | Verification source |
| --- | --- | --- |
| Purchasing lab | Four fictional proposals, a prediction, certificate renewal, decision history, and isolated hypotheses. Relate WebAssembly evaluates the current cut and follows real relationships through parameterized Cypher. | [Browser source](../../web/relate-demo/src/graph.js) · [Purchasing browser suite](../../web/relate-demo/tests/browser_suite.py) · [Graph model](../r3/GRAPH_MODEL.md) |
| Purchasing outcome | Renewing Alfa makes OC104 eligible for $380. OC101 still needs a second approval under policy V2 and holds $450. The decisions for OC102 and OC103 stay independent of the renewal. | [Browser scenario](../r3/USE_CASE.md) · [Native and browser parity comparator](../../web/relate-demo/tests/verificar_116.py) |
| Browser storage | Purchasing uses OPFS where available and can reopen the same history in the same origin and browser profile. The lab exposes the memory fallback and can start a new scenario. | [Purchasing worker](../../web/relate-demo/src/worker.js) · [Browser persistence and isolation checks](../../web/relate-demo/tests/browser_suite.py) |
| DevOps runtime lifecycle | A live Relate WASM graph follows the CPython lifecycle publication to dependent proposals. The Python 3.9 proposal changes and the independent Python 3.13 proposal keeps its decision. | [Domain graph](../../web/relate-demo/src/domain-graph.js) · [Browser domain suite](../../web/relate-demo/tests/domain_browser.py) · [Public lifecycle data](REAL_DATA_PROVENANCE.md) |
| DevOps transitive dependency | The public baseline already includes a native replay with pinned upstream lock data and one published advisory. The replay follows three dependency edges to undici and selects checkout 4.2.2. | [Transitive case and provenance](../final-closure/FC06_TRANSITIVE_EVIDENCE.md) · [Native transitive runner](../../scripts/fc_dependency_evidence.py) |
| Documents lab | Separate approval and review bindings move revision 2 from on hold, to review required, to eligible. The live graph retains the decision history for the exercise. | [Domain graph](../../web/relate-demo/src/domain-graph.js) · [Browser domain suite](../../web/relate-demo/tests/domain_browser.py) |
| Native execution and recovery | Embedded Relate records a fictional purchase or an authorized private local file copy. Retry and reopen recover the existing receipt. The browser shows recorded results separately from live eligibility decisions. | [Native replay](../../scripts/a1-purchases.sh) · [Native receipt assertions](../../web/relate-demo/tests/domain_artifacts.py) · [Published observations](results/final-domain-effects.json) |
| Architecture comparison | The four-arm controlled benchmark compares stale planning-time authorization with a gateway that checks again before effects. The paired engine study separately compares indexed SQLite and Relate selection. | [Architecture method and results](BENCHMARK_RESULTS.md) · [Raw attempts](data/architecture.ndjson) · [Paired engine study](EQUIVALENT_ENGINE_BENCHMARK.md) |
| Static distribution | A build projects verified fixture data and allowlists the static files required to run. Relative modules, workers, and WASM are exercisable at a hosted subpath. | [Distribution build](../../web/relate-demo/build.py) · [Browser suite](../../web/relate-demo/tests/browser_suite.py) |

## Release checks

| Area | Observed result |
| --- | --- |
| Python regression | The isolated `unittest` run collected 992 tests. 929 passed, 63 skipped, and the runner exited successfully. The skips comprise 54 cases requiring retained inputs or instruments and nine cases requiring the protected Bubblewrap runtime. |
| Node | All 19 tests passed, including dependency traversal on Relate WASM, evidence labels, and invalid WASM response handling. |
| Chromium purchasing | The purchasing suite completed 116 order observations and exercised static root and subpath, persistent restart, layout, error handling, and scenario isolation. |
| Chromium release viewports | All five passed at 1920×1080, 1440×900, 1366×768, 1280×720, and 390×844 on the local `/Proofgate-relate/` subpath. Each verified the two affected decisions, the two unchanged independent orders, the responsible policy and certificate, two parameterized Cypher queries, OPFS reload and browser restart, an explicit scenario reset, and WASM delivery. |
| Chromium domains | Six checks passed across desktop and mobile, covering the DevOps runtime lifecycle, DevOps transitive dependency, and Documents. The transitive lab uses a live Relate Cypher query that selected only checkout 4.2.2. |
| Python and WASM parity | All 116 fixed observations and 24 supplementary observations matched across the engines. The supplementary observations each recorded zero effects and zero receipts. |
| Browser quality and artifacts | All 13 browser quality checks passed. The recorded-artifact checks matched the displayed benchmark cells and native receipt records to their source data. |

## Architecture evidence

The checked-in verifier reconciled **120 case runs** and **four measured Relate sizes**. The four architectures each received 60 fixed attempts, including 27 prohibited attempts. [Verifier](../../scripts/verify_competitive_benchmark.py) · [Recorded summary](data/architecture-summary.json)

| Architecture | Simulated effects outside policy / 27 prohibited attempts | Correct outcomes / 60 attempts |
| --- | ---: | ---: |
| Flat evidence + direct execution | 24 | 36 |
| Relate + direct execution | 24 | 36 |
| SQLite + gateway | 0 | 60 |
| ProofGate + Relate | 0 | 60 |

Indexed SQLite was faster in the recorded paired study. Both engines selected 12,497 affected actions out of 99,970 in its largest measured workload. The four-arm benchmark uses fixed fictional proposals and supports no estimate of live model failure rates. [Paired engine methodology](EQUIVALENT_ENGINE_BENCHMARK.md) · [Four-arm methodology](BENCHMARK_RESULTS.md)

## Native replay results

The three-domain capture produced one local effect and one receipt per domain. Each successful operation returned `CREATED`, `EXISTING` on retry, then `EXISTING` after restart. For DevOps and Documents, the earlier stale proposal was blocked and a restart confirmed the absence of its effect. [Three-domain runner](../../scripts/fc_domain_capture.py) · [Effect contract](../final-closure/FC02_LOCAL_EFFECTS.md)

The pinned transitive replay loaded 107 package nodes and 157 dependency edges. Its Cypher traversal selected only checkout 4.2.2. The gateway blocked that exact lock after the advisory and restart found no receipt. Checkout 4.1.0 and a freshly approved checkout 4.3.0 each created one local effect with the same receipt on retry and restart. This run used the pinned public sources in the repository. [Transitive traversal, advisory and upstream source manifest](../final-closure/FC06_TRANSITIVE_EVIDENCE.md)

## Security and code quality

| Check | Observed result |
| --- | --- |
| Trivy 0.76.2 | The official GHCR vulnerability database and checks bundle loaded. Trivy identified 14 Python packages and one npm package in the source and reported zero vulnerabilities, misconfigurations or secrets. The site scan reported zero secrets. Trivy identified zero infrastructure-as-code files in its scope, so the separate `actionlint` result covers the workflow syntax. |
| Gitleaks 8.30.1 | Local Git history and candidate-source scans returned 40 generic pattern matches. Review classified them as fictional identifiers or public digests. Six distribution matches were public receipt SHA-256 fingerprints. Review identified zero credentials. |
| Graphify 0.9.115 | Local syntax extraction detected 590 code files across the candidate. The graph held 8,526 nodes and 32,624 edges, of which 29,380 were extracted and 3,244 inferred. |
| Test-first behavior check | A browser assertion for the required opening question failed on the baseline, then passed after the update. The purchasing UI reuses the existing decision journal and impact query. |
| Crapper 0.1.0 | The new dependency graph constructor, snapshot, and query scored 3.0, 5.0, and 6.0, respectively. DOM handlers rely on browser-test coverage outside this Node measurement. |
| Dryer 0.1.0 | At similarity 0.80, the Python source and build script had the same nine matching pairs on the candidate and public baseline. This release analyzes Python and skips JavaScript. |
| Mutator 0.1.0 | Focused tests for labels, invalid WASM responses, and equal publication timestamps raised the dependency-graph result from 10/16 to 16/16 mutants killed. The final graph run had zero survivors and zero uncovered mutants. |

## Reproduce the checks

Build and run the Node suite from `web/relate-demo` using Node 22 or newer and Python 3.12.

```sh
npm ci --ignore-scripts --no-audit --no-fund
npm run build
npm test
(cd dist && sha256sum --check SHA256SUMS)
```

From the repository root, run the native purchasing simulation, the stored benchmark verifier, and the pinned native transitive case. The native simulation prepares a Python 3.12 virtual environment using the repository's hashed wheel requirements.

```sh
RUN_ROOT=$(mktemp -d)
bash scripts/a1-purchases.sh "$RUN_ROOT/native"
export PYTHONPATH="$PWD:$PWD/app/src:$PWD/tests"
"$RUN_ROOT/native/venv/bin/python" -B scripts/verify_competitive_benchmark.py docs/competitive/data
"$RUN_ROOT/native/venv/bin/python" -B scripts/fc_domain_capture.py "$RUN_ROOT/domains"
"$RUN_ROOT/native/venv/bin/python" -B scripts/fc_dependency_evidence.py --with-gateway "$RUN_ROOT/transitive"
```

The repository's R3 qualification documents the isolated Python regression command, Chromium purchasing suite, and comparison of 116 fixed and 24 supplementary order observations. The closure guide adds browser domain and recorded-artifact checks. [R3 qualification](../../scripts/r3-verify.sh) · [Closure qualification](../../scripts/fc-verify.sh)

After the static build, run the release viewport suite from the repository root with Chromium and Playwright installed. Each viewport runs through the purchasing scenario at a hosted subpath and checks the HTML, workers, and WASM from that same origin.

```sh
OUT=$(mktemp -d)
CHROMIUM=$(command -v chromium) python3 -B web/relate-demo/tests/purchase_viewports.py "$OUT/viewports"
```

## GitHub Pages

The [public demo](https://dorefrancastro-afk.github.io/Proofgate-relate/) was verified on December 8, 2026 in Chromium without signing in. The [Pages workflow](../../.github/workflows/pages.yml) deployed [`0617681`](https://github.com/dorefrancastro-afk/Proofgate-relate/commit/0617681df64c0705db168f224d489f8093735eb1) after GitHub Actions was enabled as the publishing source. The [successful run](https://github.com/dorefrancastro-afk/Proofgate-relate/actions/runs/48143299817) passed all 19 Node tests and checked the SHA-256 digests of 23 static resources, including both workers and the Relate WASM binary.

| Public browser check | Observed result |
| --- | --- |
| [Purchasing](https://dorefrancastro-afk.github.io/Proofgate-relate/) | Renewing Alfa made OC104 eligible for USD 380. OC101 remained on hold for USD 450 pending a second approval. OC102 and OC103 stayed eligible. The impact query for `certificate-supplier-a-v2` returned only OC101 and OC104. |
| Persistence and restart | Reloading restored the T3 decisions from OPFS. **Restart renewal challenge** opened a new graph with all four prediction choices. |
| [DevOps](https://dorefrancastro-afk.github.io/Proofgate-relate/?case=devops) | Applying the pinned advisory selected only `actions/checkout 4.2.2`. Its dependency paths reached `undici 5.28.4`. Versions 4.1.0 and 4.3.0 remained eligible under this check. |
| [Documents](https://dorefrancastro-afk.github.io/Proofgate-relate/?case=document) | Revision 2 was on hold with revision 1 evidence. Binding approval to revision 2 changed the decision to review required. Publishing the matching review made it eligible. |

These checks exercise browser decisions. The native execution and receipt results above come from separate local runs.

## Verification limits

- Historical coverage depends on the original sealed fixtures. The separate protected demonstration requires an enforced Bubblewrap and AppArmor environment. Those omissions affect the original custody and protected-execution claims described in the individual test classification. [Historical and kernel prerequisites](../final-closure/FC05_PREREQUISITES.md) · [Per-test classification](../final-closure/FC05_OMISSIONS.tsv)
- Live model inference is outside this verification. The checked-in offline and mocked HTTP paths use the deterministic fictional purchasing workflow. [Agent integration report](AGENT_INTEGRATION_REPORT.md)
- Persistent browser state depends on the origin, profile, and browser storage support. The DevOps and Documents exercises store decisions in isolated in-memory graphs for the current exercise. [Browser behavior](../final-closure/INTERACTIVE_DEMO.md)
