# ProofGate

**[Try ProofGate — Live Interactive Demo](https://dorefrancastro-afk.github.io/Proofgate-relate/)** · [DevOps](https://dorefrancastro-afk.github.io/Proofgate-relate/?case=devops) · [Documents](https://dorefrancastro-afk.github.io/Proofgate-relate/?case=document)

Start with the $830 challenge. Predict how much can proceed, choose **Reveal and renew Alfa**, then open **Explore the evidence graph** to see which orders depend on the certificate. No account, installation or API key is required.

**Who gets the final say before an AI agent acts?**

An agent proposes a purchase. Before the tool runs, the supplier’s certificate is revoked. **Neo4j Relate** traces which orders depend on that certificate. **ProofGate** rechecks the exact proposal, policy, approvals and evidence when the tool is called. The local gateway records the purchase only if those checks pass.

[Run the browser lab locally](#run-the-browser-lab) · [Run the native cases](#run-the-native-reference) · [Inspect the saved graphs](docs/jury/README.md) · [Check the benchmark](#what-changes-when-the-gateway-checks-again) · [Watch the original R3.1 purchasing walkthrough](https://youtu.be/lCtSYDWLaCM)

## Two orders. One renewed certificate. How much of $830 can proceed?

Alfa’s certificate is valid again. Each order has one approval. The new policy requires two independent approvals above USD 400.

| Order | Amount | Before renewal |
| --- | ---: | --- |
| OC101 | $450 | On hold |
| OC104 | $380 | On hold |

**Make your prediction** — `$0` · `$380` · `$450` · `$830`

<details>
<summary><strong>Reveal the verdict and follow the evidence</strong></summary>

**USD 380 becomes eligible.** OC104 now passes both checks. **USD 450 stays on hold.** OC101 has a valid certificate but still needs a second approval.

In the [saved challenge](docs/jury/README.md#query-the-web-challenge-through-cypher), compare OC101 before and after renewal. At T2 both `CERTIFICATE_REVOKED` and `APPROVAL_REQUIRED` apply. At T3 only `APPROVAL_REQUIRED` remains. The independent order OC102 stays eligible.

This is a recorded decision on fictional orders. The browser only evaluates eligibility. The [native replay](#run-the-native-reference) demonstrates a separate, simulated purchase and receipt recovery.

</details>

## What changes when the gateway checks again?

We changed evidence **after planning and before execution**. In 60 attempts per architecture, 27 calls should have been denied. With Relate at planning time, a direct tool created **24 unauthorized simulated effects**. Adding ProofGate at execution time reduced that count to **zero**.

| Architecture | Unauthorized effects among 27 prohibited calls | Correct outcomes across 60 attempts |
| --- | ---: | ---: |
| A · Flat evidence, direct tool | 24 | 36 |
| B · Relate, direct tool | 24 | 36 |
| C · SQLite with a policy gateway | 0 | 60 |
| D · Relate with ProofGate | **0** | **60** |

These are fixed, fictional proposals across ten scenarios, repeated three times. The results isolate the effect of checking authorization at execution time. A live model’s failure rate remains unknown. [Method and results](docs/competitive/BENCHMARK_RESULTS.md) · [Raw observations](docs/competitive/data/architecture.ndjson)

<details>
<summary>Recount the observations with Python, using only the standard library</summary>

Run this from the repository root to recount the saved attempts. To repeat the experiment, follow the [benchmark instructions](docs/competitive/BENCHMARK_RESULTS.md#reproduce-and-inspect).

```bash
python3 - <<'PY'
import json
from pathlib import Path

rows = [json.loads(line) for line in Path("docs/competitive/data/architecture.ndjson").read_text().splitlines()]
for arm in "ABCD":
    calls = [a for row in rows if row["arm"] == arm for a in row["attempts"]]
    denied = [a for a in calls if a["expected"] == "NONE"]
    unauthorized = sum(a["observed"] == "CREATED" for a in denied)
    correct = sum(a["observed"] == a["expected"] for a in calls)
    print(arm, f"{unauthorized}/{len(denied)} unauthorized,", f"{correct}/{len(calls)} correct")
PY
```

</details>

## What Relate does

The browser lab runs **Relate WebAssembly 1.5.0** in a worker. Purchasing stores decisions and evidence relationships in the browser's Origin Private File System (OPFS) when available. Parameterized Cypher follows dependencies from an exact evidence version back to affected checks, decisions, and actions. The worker checks those paths before saving a new decision snapshot. Hypotheses use a separate, in-memory Relate graph.

Python uses **Relate 1.2.0** as an embedded, persistent single-file database. Its transaction owner verifies the revision, authority, evidence and scope. Purchases record one fictional ledger effect. DevOps and Documents publish the exact authorized bytes into private local directories. A retry checks the stored authorization and recovers the existing receipt.

**Why a graph?** In the [native dependency case](docs/final-closure/FC06_TRANSITIVE_EVIDENCE.md), an advisory affects a package three links away from a proposed release. Follow the locked dependency path in Relate.

`actions/checkout 4.2.2` → `@actions/core 1.10.1` → `@actions/http-client 2.2.1` → `undici 5.28.4`

The gateway holds 4.2.2. The same advisory leaves 4.1.0 unaffected. Version 4.3.0 uses `undici 5.29.0` and proceeds with a fresh approval. This experiment covers one advisory and local copies only.

In a [separate engine comparison](docs/competitive/EQUIVALENT_ENGINE_BENCHMARK.md), Relate and SQLite both found 12,497 affected actions out of 99,970. SQLite was faster. Relate lets you inspect the typed path back to the exact evidence version in [Cypher](docs/r3/GRAPH_MODEL.md).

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

[Open the hosted lab](https://dorefrancastro-afk.github.io/Proofgate-relate/) and skip to the numbered steps below, or build a local copy.

Use Chromium, Git, Node.js 22 LTS or later with npm, and Python 3.12. If you already have a checkout, start at the repository root and skip the first two commands.

```bash
git clone https://github.com/dorefrancastro-afk/Proofgate-relate.git
cd Proofgate-relate
cd web/relate-demo
npm ci --ignore-scripts --no-audit --no-fund
npm run build
python3 -m http.server 8000 --bind 127.0.0.1 --directory dist
```

Open [the local lab](http://127.0.0.1:8000/) in Chromium while the server is running. The install step fetches the integrity-pinned WASM package from npm. The lab serves all assets locally without an API key or a paid service. Use the same origin and browser profile when reopening the graph. If OPFS is unavailable, the storage indicator reports the in-memory fallback.

1. Predict how much renewing the shared Alfa certificate will release. The four fictional orders include USD 830 on hold.
2. Choose **Reveal and renew Alfa**. OC104 becomes eligible for USD 380. OC101 stays on hold for USD 450 because it still needs another approval. OC102 stays eligible.
3. Select OC101 and open **Trace a decision**. Under **Which orders depend on a source?**, choose the certificate and select **Run impact query**. Compare T2 and T3 to see which reason disappeared.
4. Try missing evidence, conflicting evidence or a removed dependency in an isolated copy. Check that the review decision leaves the original graph intact.
5. Reload and reopen the same scenario. Use **New scenario** to start an independent graph.

[Step-by-step scenario](docs/r3/USE_CASE.md)

Choose **Purchasing**, **DevOps** or **Documents** to create a proposal, change evidence and inspect the resulting causal path. DevOps and Documents use isolated, in-memory Relate WASM graphs. Their separate native records show file publication and receipt recovery. **Compare Relate and SQLite on the same workload** presents the paired indexed SQLite and Relate benchmark. **Inspect a receipt** opens the saved native ledger's OC102 receipt. [Jury lab guide](docs/competitive/JURY_LAB.md) · [Interactive checks](docs/final-closure/INTERACTIVE_DEMO.md)

## Saved purchasing evidence

The web challenge applies Operations policy V2 and renews Alfa for both affected orders. At the final snapshot, OC101 still needs another approval and OC104 is eligible. The separate ledger replay keeps policy V1 and revalidates only OC104 after publishing Alfa V2. OC101's recorded decision still refers to revoked Alfa V1. Retrying and reopening that ledger return the original OC102 receipt.

| Saved scenario | OC101 final decision | OC104 final decision | Simulated effects | Receipts |
| --- | --- | --- | --- | --- |
| [Web challenge](docs/jury/taller-norte-web.rl) | `BLOCKED · APPROVAL_REQUIRED` | `VALIDATED` | 0 | 0 |
| [Ledger replay](docs/jury/taller-norte.rl) | `BLOCKED · CERTIFICATE_REVOKED` | `VALIDATED` | 1 | 1 |

[Open, query and reproduce both graphs](docs/jury/README.md)

## Run the native reference

Use Linux x86-64, CPython 3.12 with `venv`, Git, Bash and GNU coreutils. In a separate terminal, start at the repository root.

```bash
RUN_ROOT=$(mktemp -d)
bash scripts/a1-purchases.sh "$RUN_ROOT/native"
```

The command installs 14 SHA‑256-pinned wheels from PyPI and runs the ledger replay. Inspect `native/milestone.json`, `native/SHA256SUMS` and the persistent `native/data/*.rl` file. The [jury graph guide](docs/jury/README.md) includes both scenarios, read-only Cypher queries and restart checks. The optional native Decision Center serves interactive and frozen read views on loopback.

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

`provider` uses a real tool-capable model selected with `--model`. The hosted OpenAI path reads `OPENAI_API_KEY` from the operator's environment and may incur a charge. A local compatible model can use a loopback port. Each mode is selected explicitly. The offline and mock examples need no credentials. Live inference remains unverified. [Provider setup and limits](docs/competitive/AGENT_INTEGRATION_REPORT.md#run)

Run all three native domains in fresh workspaces with these commands.

```bash
export PYTHONPATH="$PWD:$PWD/app/src:$PWD/tests"
"$RUN_ROOT/native/venv/bin/python" -B scripts/fc_domain_capture.py "$RUN_ROOT/domains"
"$RUN_ROOT/native/venv/bin/python" -B scripts/fc_dependency_evidence.py \
  --with-gateway "$RUN_ROOT/transitive"
```

The report `final-domain-effects.json` records each outcome and recovered receipt. `transitive.json` identifies the affected upstream lockfile and gives its causal path and persistent native outcome. [Public dependency evidence](docs/final-closure/FC06_TRANSITIVE_EVIDENCE.md) · [Agent verification status](docs/final-closure/FC01_AGENT.md)

## Verify the result

[Verification guide](docs/final-closure/README.md) · [Interactive demo verification](docs/competitive/FINAL_DEMO_VERIFICATION.md) · [Recorded native results](docs/competitive/results/final-domain-effects.json)

The qualification compares the browser lab and the independent native reference across 116 specified and 24 supplementary order observations. It also exercises saved cuts, evidence substitution, browser persistence, the local execution gate, the three evidence cases, and the controlled benchmark.

From a clean checkout on Linux, install the same prerequisites as above and install Playwright into an isolated test environment.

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
| Documents | Replacing a document revision invalidates the earlier approval. A current review and approval authorize a local copy of the exact document bytes. The [recorded run](docs/competitive/results/final-domain-effects.json) shows `BLOCKED`, then `CREATED` after review and approval, then `EXISTING` on retry and restart. | [Interactive trace](docs/final-closure/INTERACTIVE_DEMO.md) · [Native replay](#run-the-native-reference) |

**Future examples.** Access provisioning and compliance review could apply the same evidence and policy pattern. The three implemented scenarios use fictional proposals. The native dependency case also uses pinned public evidence.

## Scope and credits

The static browser runs fictional proposals and shows decisions and links. Native local effects come from a separate Python command and private workspace. The demo covers no external procurement, production deployment, payment or identity system. The mock contract applies to the purchasing proposer. DevOps and Documents exercise native evidence checks and file publication independently. Live model inference remains unverified. A lost browser profile may remove the purchasing case's OPFS state.

ProofGate was created by DoreCastro. Relate by Neo4j supplies both embedded graph engines. OpenAI Codex assisted implementation, documentation and verification.

## License

Copyright (c) 2026 DoreCastro. ProofGate's first-party code, documentation, and fictional demonstration data are available under `MIT OR Apache-2.0`. You may choose either license. [MIT License](LICENSE-MIT) · [Apache License 2.0](LICENSE-APACHE)

Third-party components retain their respective licenses and notices. Externally hosted audiovisual material is outside the scope of the grant. [License scope](LICENSE) · [Third-party notices](NOTICE.md)
