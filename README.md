# ProofGate — Verify the evidence before an AI agent acts.

A graph-connected agent can find relevant facts and decide what to do. ProofGate adds an independent execution gate. The agent proposes an action, and ProofGate checks its exact revision against current evidence, policy and approvals. When evidence changes, Cypher traces which decisions depend on it. Missing or contradictory evidence stops execution for review. In the native simulation, retries recover one durable receipt for the same effect.

[![Watch the official ProofGate demo on YouTube](https://i.ytimg.com/vi/lCtSYDWLaCM/hqdefault.jpg)](https://youtu.be/lCtSYDWLaCM)

[Watch on YouTube](https://youtu.be/lCtSYDWLaCM) · [Try the browser walkthrough](#run-the-browser-lab) · [Inspect the saved Relate graphs](docs/jury/README.md)

## What Relate does

The R3.1 browser lab runs **Relate WebAssembly 1.5.0** in a worker. It stores decisions and evidence relationships in the browser's Origin Private File System (OPFS). Parameterized Cypher follows dependencies from an exact evidence version back to affected checks, decisions, and actions. The worker corroborates those paths before advancing the active cut. Hypotheses use a separate, in-memory Relate graph.

Python uses **Relate 1.2.0** as an embedded, persistent single-file database. Its transaction owner binds a decision to an action revision, current authority, evidence and scope. The simulated execution path records a decision and one effect and receipt. A retry recovers the existing receipt once the durable outcome is corroborated. A graph alone can answer what is connected. The application uses those relationships and an explicit execution contract to decide whether an action may proceed.

```mermaid
flowchart LR
    A[Agent or fixture proposes an action] --> R[Revision and payload hash]
    S[Versioned policy, approval and evidence] --> G[(Embedded Relate)]
    R --> G
    G --> D[Decision with a recorded evidence cut]
    S --> Q[Inverse Cypher impact lookup]
    Q --> G
    D --> V[Browser review and isolated hypotheses]
    D --> E[Native execution gate]
    E --> L[Simulated effect and durable receipt]
```

[Graph model and Cypher](docs/r3/GRAPH_MODEL.md) · [Browser behavior](docs/r3/UI_QUALITY.md)

## Run the browser lab

Use Chromium, Node.js 22 LTS or later with npm, and Python 3.12. From the repository root:

```bash
cd web/relate-demo
npm ci --ignore-scripts --no-audit --no-fund
npm run build
python3 -m http.server 8000 --bind 127.0.0.1 --directory dist
```

Open `http://127.0.0.1:8000/` in Chromium. The build fetches the integrity-pinned WASM package from npm. The lab serves all assets locally and needs no API keys, paid services, or original private repository. Use the same origin and browser profile when reopening the graph. If OPFS is unavailable, the storage indicator reports the in-memory fallback.

1. Predict how much renewing the shared Alfa certificate will release. The four fictional orders include USD 830 on hold.
2. Reveal the renewal. OC104 becomes eligible for USD 380. OC101 stays on hold for USD 450 because it still needs another approval. OC102 stays eligible.
3. Open an order's evidence path or run the source lookup to see the Cypher and the selected evidence version. Select an earlier cut to compare the causes.
4. Try missing evidence, conflicting evidence or a removed dependency in an isolated copy. Check that the review decision leaves the original graph intact.
5. Reload and reopen the same scenario. Use **New scenario** to start an independent graph.

[Step-by-step scenario](docs/r3/USE_CASE.md)

## Saved purchasing evidence

The web challenge publishes Operations policy V2 and renews Alfa for both affected orders. V2 requires two independent approvals above $400.00. At the final cut, OC101 has a valid certificate and one of the two approvals required for its $450.00 purchase. OC104 becomes eligible at $380.00. The ledger replay keeps policy V1 and revalidates only OC104 after publishing Alfa V2. OC101's recorded decision still refers to revoked Alfa V1. The native ledger replay tests one simulated effect, idempotent retry and recovery of the same OC102 receipt.

| Saved scenario | OC101 final decision | OC104 final decision | Simulated effects | Receipts |
| --- | --- | --- | --- | --- |
| [Web challenge](docs/jury/taller-norte-web.rl) | `BLOCKED · APPROVAL_REQUIRED` | `VALIDATED` | 0 | 0 |
| [Ledger replay](docs/jury/taller-norte.rl) | `BLOCKED · CERTIFICATE_REVOKED` | `VALIDATED` | 1 | 1 |

[Open, query and reproduce both graphs](docs/jury/README.md)

## Run the native reference

Use Linux x86-64, CPython 3.12 with `venv`, Git, Bash and GNU coreutils. From the repository root:

```bash
RUN_ROOT=$(mktemp -d)
bash scripts/a1-purchases.sh "$RUN_ROOT/native"
```

The command installs 14 SHA‑256-pinned wheels from PyPI and runs the ledger replay. Inspect `native/milestone.json`, `native/SHA256SUMS` and the persistent `native/data/*.rl` file. The [jury graph guide](docs/jury/README.md) includes both scenarios, read-only Cypher queries and restart checks. The optional native Decision Center serves interactive and frozen read views on loopback:

```bash
bash scripts/a1-decision-center.sh "$RUN_ROOT/decision-center"
```

The separate protected execution demonstration uses the same fictional purchase domain. It requires an unprivileged Ubuntu 24.04 x86-64 environment with Bubblewrap and its AppArmor profile in enforce mode. Its existing time-bound release ends on December 18, 2026 at 08:00 UTC. The browser lab and native replay remain available independently.

## Verify the result

The qualification uses the browser lab and an independent native reference to compare the 116 specified order observations and 24 supplementary observations. It also exercises saved cuts, evidence substitution, browser persistence, and the included Python and JavaScript regressions.

From a clean checkout on Linux, install the same prerequisites as above and install Playwright into an isolated test environment:

```bash
VERIFY_ROOT=$(mktemp -d)
python3.12 -m venv "$VERIFY_ROOT/venv"
"$VERIFY_ROOT/venv/bin/python" -m pip install playwright==1.58.0
PATH="$VERIFY_ROOT/venv/bin:$PATH" CHROMIUM="$(command -v chromium)" \
  bash scripts/r3-verify.sh "$VERIFY_ROOT/evidence"
```

The script records the Git SHA, native replay, browser observations, parity results, regression logs, screenshots and distribution checksums in the evidence directory. Some historical tests require independently retained fixtures or the enforced Linux sandbox and report explicit skips. The candidate includes the tests that exercise its offline runtime and public reproduction paths.

## Implemented use cases

| Use case | Decision and evidence | Try it |
| --- | --- | --- |
| Purchasing | The browser shows how a revoked supplier certificate affects only its dependent orders. A replacement lets OC104 proceed while OC101 still needs an approval. The separate native replay demonstrates blocking, one simulated effect, and receipt recovery. | [Browser scenario](docs/r3/USE_CASE.md) · [Native graph](docs/jury/README.md) |
| DevOps verification | The native pack checks the exact artifact, target, configuration and approvals. Revoking a shared security review holds the deployments that depend on it. A deployment with independent evidence stays eligible. Staging and production have different requirements. | [Native fixture tests](tests/test_pg35_devops_fixture.py) |
| Documentary verification | The native record preserves which document version and checks supported an earlier decision. When a replacement changes the active evidence, the earlier decision and its evidence can still be inspected. | [Historical selector tests](tests/test_pg16_historical_selector_routes.py) · [Publication tests](tests/test_pg16_document_publication_report.py) |

**Future examples.** Access provisioning and compliance review could apply the same evidence and policy pattern. The candidate implements the three scenarios above as fictional browser or native fixtures.

## Scope and credits

The browser runs a deterministic replay with fictional data. Its eligibility results do not create purchases, effects or receipts. The native fixture and protected simulation use local Relate stores and simulated effects. This candidate has no procurement, payment, ERP, identity provider or live LLM integration. A lost browser profile may remove its local OPFS state.

ProofGate was created by DoreCastro. Relate by Neo4j supplies both embedded graph engines. OpenAI Codex assisted implementation, documentation and verification.

## License

Copyright (c) 2026 DoreCastro. ProofGate's first-party code, documentation, and fictional demonstration data are available under `MIT OR Apache-2.0`. You may choose either license. [MIT License](LICENSE-MIT) · [Apache License 2.0](LICENSE-APACHE)

Third-party components retain their respective licenses and notices. Externally hosted audiovisual material is outside the scope of the grant. [License scope](LICENSE) · [Third-party notices](NOTICE.md)
