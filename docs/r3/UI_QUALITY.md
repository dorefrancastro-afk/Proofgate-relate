# R3.1 browser quality checks

The browser app reads decisions through the same Relate WebAssembly worker and Cypher queries as R3. These changes govern which controls can start an operation, how results identify their inputs, and which saved graph a tab reopens.

| Check | Observable contract |
|---|---|
| Rapid threshold edit | The result names the submitted amount. On T0, USD 379.99 holds OC104 for a second approval and the next request for USD 380.00 makes OC104 eligible in the hypothesis. |
| Pending graph operation | Timeline and action controls pause until the operation settles. Keyboard focus returns to the timeline after a successful navigation. |
| Reveal feedback | The prediction result belongs to the renewal revision. Returning to that revision in the same session restores the feedback. The heading reports the selected cut's totals when viewing history or after another event. |
| Reopened challenge | The Alfa challenge requires its revocation and policy V2. Both event orders reopen at USD 830 on hold. Publishing V2 and revoking Beta reopens with USD 700 on hold and no Alfa challenge. |
| Historical comparison | The comparison shows state changes and identifies causes added or resolved, including an unchanged hold. |
| Source lookup | The result names the queried evidence version and cut. |
| Independent tabs | Each tab can reopen its own OPFS graph after a reload. A second writer for the same graph receives a retry message. |
| Failed load or invalid preview | A WASM load can be retried. Fixing an invalid threshold works from the same historical cut. |
| Combined real-engine changes | The 12 event orders that revoke Alfa before renewing it preserve the same final decisions after including Beta and policy V2. Historical decisions remain inspectable. |

Run the complete qualification from a clean checkout.

```sh
bash scripts/r3-verify.sh NEW_EVIDENCE_DIRECTORY
```

The script runs the original 116 observations in each engine, the supplementary observations, Node tests against Relate WASM, Chromium through Playwright and the Python regressions. The browser quality results are in `ui-quality.json`. The separate historical Ubuntu execution keeps its original SHA and evidence.
