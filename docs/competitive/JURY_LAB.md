# ProofGate jury lab

Serve the supplied static distribution over HTTP or HTTPS. Select **Purchasing**, **DevOps** or **Documents** to use the embedded Relate WASM graphs. All three work without an account, an API key or a server with execution privileges. [Build and startup](../../README.md) · [Final candidate reproduction](../final-closure/README.md)

| Case | What to do | What to check |
| --- | --- | --- |
| Purchasing | Predict the effect of renewing Alfa, then reveal the renewal and inspect OC101 and OC104. | The web cut requires another approval for OC101, while OC104 becomes eligible and independent OC102 retains its previous decision. Reopen the scenario to confirm persisted state. |
| DevOps | Use **Start interactive case**. Propose the Python 3.9 and 3.13 production actions, apply the official 3.9 lifecycle publication and inspect the dependency trace. | The active 3.9 decision becomes a hold. The 3.13 proposal keeps its previous outcome. The separate native example shows an exact local promotion and a recovered receipt. |
| Documents | Start the interactive case and propose publication. Bind an approval to revision 2 and publish its review. | No current review blocks revision 2. The current review and exact revision approval make the WASM proposal eligible. A separate native run publishes the file in a private directory and recovers the original receipt. |

**Compare equivalent engines** lets you inspect measurements and the selection checksum at each scale. **Compare architectures** retains the original four-arm comparison as historical evidence. **Inspect a receipt** opens OC102 from the separate saved ledger. The ledger replay deliberately retains policy V1 and rechecks only OC104 after renewal, so OC101's last decision there still cites the revoked V1 certificate. [Equivalent engines](EQUIVALENT_ENGINE_BENCHMARK.md) · [Read-only graph inspection](../jury/README.md)

## Browser checks

The interactive DevOps and Documents graphs are local browser hypotheses. Running the native capture requires a separate Python process and a fresh private directory. The browser displays labeled records from that process. [Interactive verification](../final-closure/INTERACTIVE_DEMO.md) · [Native replay](../../README.md#run-the-native-reference) · [Public transitive case](../final-closure/FC06_TRANSITIVE_EVIDENCE.md)

To repeat the axe-core test, use the browser test environment from the clean qualification guide. Only the test harness loads this dependency. From the repository root:

```sh
AUDIT=$(mktemp -d)
npm pack axe-core@4.11.0 --ignore-scripts --pack-destination "$AUDIT"
(cd "$AUDIT" && echo '39bed7d72308f6d620789c169d699bfd7e8da80f65b545821a6b2215c3e83107  axe-core-4.11.0.tgz' | sha256sum -c -)
tar -xOf "$AUDIT/axe-core-4.11.0.tgz" package/axe.min.js > "$AUDIT/axe.min.js"
python3 -B web/relate-demo/tests/accessibility.py "$AUDIT/axe.min.js" "$AUDIT/accessibility.json"
```
