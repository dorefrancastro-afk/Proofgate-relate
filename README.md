# ProofGate — Verify the evidence before an AI agent acts.

**AI proposes. ProofGate verifies. Only authorized actions proceed.**

A stale approval can let an agent act on revoked evidence. ProofGate checks the exact proposal, current authority, policy and supporting evidence before its local gateway records a purchase or publishes a demo file. Relate traces a changed source to the decisions that need review. The gateway retains an affected action while an independent action can proceed and recover its original receipt after a retry or restart.

[Try the browser lab](#run-the-browser-lab) · [Run the three native cases](#run-the-native-reference) · [Explore the saved Relate graphs](docs/jury/README.md) · [Inspect the candidate evidence](docs/final-closure/README.md)

[Watch the original R3.1 purchasing walkthrough](https://youtu.be/lCtSYDWLaCM). The 60-second film in the private candidate package shows the offline demonstration, the interactive DevOps and Documents labs, native receipt recovery and the paired benchmark. The HTTP mock can be run separately using the steps below.

## What Relate does

The R3.1 browser lab runs **Relate WebAssembly 1.5.0** in a worker. It stores decisions and evidence relationships in the browser's Origin Private File System (OPFS). Parameterized Cypher follows dependencies from an exact evidence version back to affected checks, decisions, and actions. The worker corroborates those paths before advancing the active cut. Hypotheses use a separate, in-memory Relate graph.

Python uses **Relate 1.2.0** as an embedded, persistent single-file database. Its transaction owner verifies the revision, authority, evidence and scope. Purchases record one fictional ledger effect. DevOps and Documents publish the exact authorized bytes into private local directories. A retry corroborates the stored authorization and recovers the existing receipt. In the paired benchmark, SQLite returned the same results and had lower latency. The Relate query expresses the typed path from a changed source to eligible actions directly in Cypher. [Equivalent-engine benchmark](docs/competitive/EQUIVALENT_ENGINE_BENCHMARK.md)

```mermaid
flowchart LR
    A[Agent or fixture proposes an action] --> R[Revision and payload hash]
    S[Versioned policy, approval and evidence] --> G[(Embedded Relate)]
    R --> G
    G --> D[Decision with a recorded evidence cut]
    S --> Q[Inverse Cypher impact lookup]
    Q --> G
    D --> V[WASM review and isolated hypotheses]
    D --> E[Native gate revalidates before effect]
    E --> L[Local ledger entry or file publication]
    L --> P[Durable receipt and restart recovery]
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

Choose **Purchasing**, **DevOps** or **Documents** to create a proposal, change evidence and inspect the resulting causal path. DevOps and Documents use isolated, in-memory Relate WASM graphs. Their separate native records show file publication and receipt recovery. **Compare equivalent engines** presents the paired indexed SQLite and Relate benchmark. **Inspect a receipt** opens the saved native ledger's OC102 receipt. [Jury lab guide](docs/competitive/JURY_LAB.md) · [Interactive checks](docs/final-closure/INTERACTIVE_DEMO.md)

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

The purchasing agent has three explicit modes. `offline` uses a deterministic proposer. `mock` serves versioned Chat Completions responses on loopback and sends them through the same HTTP adapter and tool-call parser as the real provider. Both modes run without a credential or a paid service. In either case the proposal enters the native gateway, which checks evidence, policy and approval, records the local effect when authorized and recovers the stored receipt on retry. The mock supplies only the model's responses. The separate `--fixture-approval` flag supplies approval for the fictional order.

To try the HTTP path with one valid proposal, start with the native environment created above.

```bash
PYTHONPATH="$PWD/app/src" "$RUN_ROOT/native/venv/bin/python" -B -m proofgate.jury_agent \
  --mode mock --mock-scenario valid --fixture-approval --data-dir "$RUN_ROOT/mock-valid"
```

For all ten purchasing scenarios, give the acceptance script a new directory. Its `acceptance.json` links the provider and tool interactions to the observed proposal, decision, effect and receipt. The scenarios include missing approval, evidence revoked between proposal and execution, unauthorized direct execution, payload changes, retries and an independent order.

```bash
PYTHONPATH="$PWD/app/src:$PWD" "$RUN_ROOT/native/venv/bin/python" -B \
  scripts/jury_mock_acceptance.py "$RUN_ROOT/mock-suite"
```

`provider` uses a real tool-capable model selected with `--model`. The hosted OpenAI path reads `OPENAI_API_KEY` from the operator's environment and may incur a charge. A local compatible model can use a loopback port. Each mode is selected explicitly. The film and the HTTP mock provide evidence for the credential-free routes. Real model inference has a separate qualification status. [Provider setup and limits](docs/competitive/AGENT_INTEGRATION_REPORT.md#run)

To run all three native domains and inspect fresh persistent outcomes:

```bash
export PYTHONPATH="$PWD:$PWD/app/src:$PWD/tests"
"$RUN_ROOT/native/venv/bin/python" -B scripts/fc_domain_capture.py "$RUN_ROOT/domains"
"$RUN_ROOT/native/venv/bin/python" -B scripts/fc_dependency_evidence.py \
  --with-gateway "$RUN_ROOT/transitive"
```

The report `final-domain-effects.json` records each outcome and recovered receipt. `transitive.json` identifies the affected upstream lockfile and gives its causal path and persistent native outcome. [Public dependency evidence](docs/final-closure/FC06_TRANSITIVE_EVIDENCE.md) · [Agent verification status](docs/final-closure/FC01_AGENT.md)

## Verify the result

The qualification compares the browser lab and the independent native reference across 116 specified and 24 supplementary order observations. It also exercises saved cuts, evidence substitution, browser persistence, the local execution gate, the three evidence cases, and the controlled benchmark.

From a clean checkout on Linux, install the same prerequisites as above and install Playwright into an isolated test environment:

```bash
VERIFY_ROOT=$(mktemp -d)
python3.12 -m venv "$VERIFY_ROOT/venv"
"$VERIFY_ROOT/venv/bin/python" -m pip install playwright==1.58.0
PATH="$VERIFY_ROOT/venv/bin:$PATH" CHROMIUM="$(command -v chromium)" \
  bash scripts/fc-verify.sh "$VERIFY_ROOT/evidence"
```

The script records the Git SHA, native replays, browser observations, parity results, regression logs, screenshots and distribution checksums. Historical tests that require independently retained fixtures or the enforced Linux sandbox report explicit skips when those prerequisites are unavailable. [Individual test classification](docs/final-closure/FC05_OMISSIONS.tsv)

## Implemented use cases

| Use case | Decision and evidence | Try it |
| --- | --- | --- |
| Purchasing | The browser shows how a revoked supplier certificate affects only its dependent orders. A replacement lets OC104 proceed while OC101 still needs an approval. The separate native replay demonstrates blocking, one simulated effect, and receipt recovery. | [Browser scenario](docs/r3/USE_CASE.md) · [Native graph](docs/jury/README.md) |
| DevOps | The CPython replay rechecks a deployment proposal when its runtime reaches end of life. A separate dependency case follows an official advisory through a locked transitive dependency. The native local promoter publishes approved bytes and retains a stale proposal with invalid evidence. | [CPython replay](docs/competitive/REAL_DATA_PROVENANCE.md) · [Transitive case](docs/final-closure/FC06_TRANSITIVE_EVIDENCE.md) |
| Documents | Replacing a document revision invalidates the earlier approval. A current review and approval authorize a local copy of the exact document bytes. The decision and recovered receipt remain inspectable in Relate. | [Interactive trace](docs/final-closure/INTERACTIVE_DEMO.md) · [Native replay](#run-the-native-reference) |

**Future examples.** Access provisioning and compliance review could apply the same evidence and policy pattern. The candidate implements the three scenarios above as fictional browser or native fixtures.

## Scope and credits

The static browser runs fictional proposals and shows decisions and links. Native local effects come from a separate Python command and private workspace. The demo covers no external procurement, production deployment, payment or identity system. The mock contract applies to the purchasing proposer. DevOps and Documents exercise native evidence checks and file publication independently. Live model inference remains unverified. A lost browser profile may remove the purchasing case's OPFS state.

ProofGate was created by DoreCastro. Relate by Neo4j supplies both embedded graph engines. OpenAI Codex assisted implementation, documentation and verification.

## License

Copyright (c) 2026 DoreCastro. ProofGate's first-party code, documentation, and fictional demonstration data are available under `MIT OR Apache-2.0`. You may choose either license. [MIT License](LICENSE-MIT) · [Apache License 2.0](LICENSE-APACHE)

Third-party components retain their respective licenses and notices. Externally hosted audiovisual material is outside the scope of the grant. [License scope](LICENSE) · [Third-party notices](NOTICE.md)
