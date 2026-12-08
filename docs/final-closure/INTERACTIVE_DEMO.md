# Try the three decision labs

Open the static lab over HTTP or HTTPS. The same distribution serves all three cases from a subdirectory. Every operation stays in the browser until you explicitly run the separate native CLI. Browser proposals create eligibility decisions and evidence relationships in local Relate. [Build and startup](../../README.md) · [Recorded domain verification](../competitive/results/native-cases.json)

| Case | Hands-on inspection | What to look for |
| --- | --- | --- |
| Purchasing | Propose OC101, renew Alfa, then propose OC104. Open a decision rule and inspect a prior timeline cut. | One certificate change releases OC104. OC101 still needs an independent approval. |
| DevOps | Choose DevOps and **Start interactive case**. Propose Python 3.9 production and Python 3.13 production. Apply **Use the EOL publication**. Expand **Trace evidence and decision history**. | The scoped browser check binds the artifact digest and runtime support. Relate selects the dependent 3.9 proposal. The 3.13 decision keeps its original cut. Restore the earlier publication to try the opposite hypothesis. |
| DevOps dependency | Expand **Trace a public transitive dependency** and select **Apply advisory**. Open each release and inspect its locked paths and the impact query. | Relate WASM holds checkout 4.2.2 because it reaches undici 5.28.4. Checkout 4.1.0 has no path to undici, and the later 4.3.0 resolves to 5.29.0. |
| Documents | Start the case, propose revision 2, bind the local approval to revision 2 and then publish the revision 2 review. | The proposal moves from on hold to review required to eligible. Each decision leads to exact review and approval bindings. Its eligibility never produces a native receipt. |

The DevOps and Documents controls use independent in-memory graphs. Switching case starts a fresh exercise. The purchasing lab can reopen its OPFS history across browser restarts. Build-time checks bind the CPython support schedules, artifact bytes and document revision envelopes to the native dataset. The dependency walkthrough reads the hash-pinned lockfiles and advisory projection. Its impact query covers that specific advisory. [Input projection](../../web/relate-demo/build.py) · [Public dependency case](FC06_TRANSITIVE_EVIDENCE.md)

**Compare architectures with and without ProofGate** covers stale authorization in four designs. **Compare Relate and SQLite on the same workload** shows the corresponding paired query measurements for the selected graph size. The latter exposes the affected action count and the selection SHA-256 so a reviewer can compare the displayed rows to the recorded run. [Four-arm benchmark](../competitive/data/architecture-summary.json) · [Equivalent-engine results](../competitive/data/equivalent-engines.json)

**Follow an authorized purchase through retry and recovery** displays the separately recorded native purchase approval, simulated effect and recovered receipt. The **Native execution and recovery** section in each domain provides local CLI commands for a fresh workspace. That native process can write a sandboxed artifact. Clicking the controls in the static page never invokes it. [Native purchase run](../competitive/results/jury-agent.json) · [Native domain CLI](../../scripts/fc_domain_demo.py)

From a checkout with the static distribution built and Playwright/Chromium installed, run the following. The first command verifies the live decisions and captures screenshots at 390 and 1280 CSS pixels, including the dependency case. The second checks displayed benchmark cells and native receipt IDs against the source artifacts. The third runs axe-core across the three cases including expanded live causal traces. [Browser observations](results/domain-browser.json) · [Accessibility results](results/domain-accessibility.json) · [Native receipts and measured cells](results/domain-displays.json) · [Axe-core setup](../competitive/JURY_LAB.md#browser-checks)

```sh
OUT=$(mktemp -d)
python -B web/relate-demo/tests/domain_browser.py "$OUT/browser"
python -B web/relate-demo/tests/domain_artifacts.py "$OUT/displays.json"
python -B web/relate-demo/tests/accessibility.py "$AXE_SCRIPT" "$OUT/accessibility.json"
```
