# ProofGate — Verify the evidence before an AI agent acts.

**AI proposes. ProofGate verifies. Only authorized actions proceed.**

A graph-connected agent can retrieve evidence and propose a purchase. ProofGate verifies the exact action revision against current policy, authority and approvals before the local gateway can record an effect. When evidence changes, Cypher traces the decisions it supports, so affected orders can be rechecked while independent orders continue. The native simulation recovers the same durable receipt on retry.

[Try the browser lab](#run-the-browser-lab) · [Run the local execution replay](#run-the-native-reference) · [Explore the saved Relate graphs](docs/jury/README.md) · [Reproduce the competition evidence](docs/competitive/REPRODUCIBILITY_REPORT.md)

[Watch the R3.1 purchasing walkthrough](https://youtu.be/lCtSYDWLaCM)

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

Choose **Purchasing** for a live WASM decision. The **DevOps** and **Documents** selections show repeatable native runs with their source paths and revision history. **Compare architectures** shows the observed cost and outcomes of four local execution designs. **Inspect a receipt** opens the saved native ledger's OC102 receipt. [Jury lab guide](docs/competitive/JURY_LAB.md)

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

The jury agent exercise creates a new fictional proposal. Its default run stops while approval is missing and a direct call with the agent role is denied. The separately configured fixture approver lets the controlled gateway record one effect and recover that receipt on retry.

```bash
PYTHONPATH="$PWD/app/src" "$RUN_ROOT/native/venv/bin/python" -B -m proofgate.jury_agent \
  --mode offline --data-dir "$RUN_ROOT/proposed"
PYTHONPATH="$PWD/app/src" "$RUN_ROOT/native/venv/bin/python" -B -m proofgate.jury_agent \
  --mode offline --fixture-approval --data-dir "$RUN_ROOT/approved"
```

These examples use a deterministic proposer and require no credentials. See the implementation and verification status of configured model providers in the [agent integration report](docs/competitive/AGENT_INTEGRATION_REPORT.md).

## Verify the result

The qualification compares the browser lab and the independent native reference across 116 specified and 24 supplementary order observations. It also exercises saved cuts, evidence substitution, browser persistence, the local execution gate, the three evidence cases, and the controlled benchmark.

From a clean checkout on Linux, install the same prerequisites as above and install Playwright into an isolated test environment:

```bash
VERIFY_ROOT=$(mktemp -d)
python3.12 -m venv "$VERIFY_ROOT/venv"
"$VERIFY_ROOT/venv/bin/python" -m pip install playwright==1.58.0
PATH="$VERIFY_ROOT/venv/bin:$PATH" CHROMIUM="$(command -v chromium)" \
  bash scripts/ce-verify.sh "$VERIFY_ROOT/evidence"
```

The script records the Git SHA, native replay, browser observations, parity results, regression logs, screenshots and distribution checksums in the evidence directory. Some historical tests require independently retained fixtures or the enforced Linux sandbox and report explicit skips. The candidate includes the tests that exercise its offline runtime and public reproduction paths.

## Implemented use cases

| Use case | Decision and evidence | Try it |
| --- | --- | --- |
| Purchasing | The browser shows how a revoked supplier certificate affects only its dependent orders. A replacement lets OC104 proceed while OC101 still needs an approval. The separate native replay demonstrates blocking, one simulated effect, and receipt recovery. | [Browser scenario](docs/r3/USE_CASE.md) · [Native graph](docs/jury/README.md) |
| DevOps verification | The local replay uses CPython's published lifecycle data. The same experimental policy reevaluates the exact simulated deployment revision when Python 3.9 reaches end of life. A production action with independent Python 3.13 evidence can continue. | [Source provenance and replay](docs/competitive/REAL_DATA_PROVENANCE.md) |
| Documentary verification | The native record preserves the document version, exact proposal revision and checks behind each decision. A replacement review can change the current outcome while the historical decision stays inspectable. The documentary pack reports verification outcomes. | [Historical selector tests](tests/test_pg16_historical_selector_routes.py) · [Publication tests](tests/test_pg16_document_publication_report.py) |

**Future examples.** Access provisioning and compliance review could apply the same evidence and policy pattern. The candidate implements the three scenarios above as fictional browser or native fixtures.

## Scope and credits

The browser runs a deterministic replay with fictional data. Its eligibility results do not create purchases, effects or receipts. The native fixture and protected simulation use local Relate stores and simulated effects. External procurement, payment, ERP and identity systems are outside the demo. The model adapter is configurable. Live model inference has not been demonstrated for this release. A lost browser profile may remove its local OPFS state.

ProofGate was created by DoreCastro. Relate by Neo4j supplies both embedded graph engines. OpenAI Codex assisted implementation, documentation and verification.

## License

Copyright (c) 2026 DoreCastro. ProofGate's first-party code, documentation, and fictional demonstration data are available under `MIT OR Apache-2.0`. You may choose either license. [MIT License](LICENSE-MIT) · [Apache License 2.0](LICENSE-APACHE)

Third-party components retain their respective licenses and notices. Externally hosted audiovisual material is outside the scope of the grant. [License scope](LICENSE) · [Third-party notices](NOTICE.md)
