# Reproduce the ProofGate candidate

The browser lab runs verified static files and needs no model credentials. Install the build dependencies once with the browser guide or serve the packaged `dist` directory over HTTP. Keep the same browser profile and origin when reopening an OPFS graph. [Browser instructions](../../README.md#run-the-browser-lab) · [Saved graphs and queries](../jury/README.md)

## Run the independent verification

Use a clean checkout on Linux x86-64 with Bash, Git, CPython 3.12 with `venv`, Node.js 22+ with npm, GNU `sha256sum` and Chromium. The first installation fetches integrity-pinned npm and Python dependencies from public registries. Keep the output bundle outside the checkout.

```bash
CHECK=$(mktemp -d)
python3.12 -m venv "$CHECK/browser-tools"
"$CHECK/browser-tools/bin/python" -m pip install playwright==1.58.0
PATH="$CHECK/browser-tools/bin:$PATH" CHROMIUM="$(command -v chromium)" \
  bash scripts/ce-verify.sh "$CHECK/evidence"
```

The runner records the checked-out commit, rebuilds the static distribution, runs Browser and Python qualification, compares 116 prepared and 24 supplementary observations, replays the held and simulated authorized actions, refreshes both native case captures, and runs the controlled comparison and generated graph performance measurements. The runner checks that the saved purchase graph hashes, case results and export hashes agree with their contracts. Output includes JSON, NDJSON, logs and the static distribution.

## Read the evidence

| Question | Source |
| --- | --- |
| Why do OC101 and OC104 need review after an Alfa change while OC102 and OC103 can continue? | [Purchase graph history and Cypher](../jury/README.md) |
| What actually ran at the gateway? | [Local enforcement and receipt exercise](ENFORCEMENT_VERIFICATION.md) |
| Where did the real DevOps input come from? | [CPython lifecycle versions and transforms](REAL_DATA_PROVENANCE.md) |
| What advantages and costs did the comparison measure? | [Controlled architecture benchmark](BENCHMARK_RESULTS.md) · [Generated graph performance](PERFORMANCE_REPORT.md) |
| What limits affect the rerun? | [Provider status](AGENT_INTEGRATION_REPORT.md) · [Security audit](SECURITY_AUDIT.md) |

Session and receipt IDs are created anew on an independent run. The integrity manifests pin the supplied files. Reproduction checks exact outcomes and evidenced transitions. Latency and resource measurements are observations of each run and depend on the hardware. The protected historical Bubblewrap tests and other independently retained fixtures report explicit skips when their prerequisites are unavailable. The jury runner starts the offline agent only and records a real local simulated effect under the fixture approval control.
