# Inspect the decision lab

Open the supplied static distribution over HTTP or HTTPS. Picking **Purchasing** starts a local Relate WebAssembly worker. **DevOps** and **Documents** open native Python run records bundled with the distribution. All three work without an account or API key. [Build and startup](../../README.md) · [Clean reproduction](REPRODUCIBILITY_REPORT.md)

| In the case selector | Try this | What to check |
| --- | --- | --- |
| Purchasing | Select OC101 and choose **Propose OC101**. Renew Alfa, then select OC104 and propose it. Expand a rule under **Decision and dependencies**. | At T2, the certificate and second approval hold OC101. At T3, renewal releases OC104 for eligibility while OC101 still needs approval. The selected order, graph cut and bound proposal hash appear together. The browser creates zero effects and receipts. |
| DevOps | Open **Inspect artifact and source paths**. Compare Python 3.9 staging, 3.9 production, and 3.13 production. | The upstream lifecycle change withdraws 3.9 support. Production and staging use different approval rules. The unaffected 3.13 proposal retains eligibility. Each expanded target identifies the artifact digest and exact source versions. |
| Documents | Expand **Inspect revision-bound reviews** and read the dependent publication result. | At cuts 9–12, the native graph records eligibility, a hold, required review and eligibility. The native coordinator rejects the dependent execution request as unauthorized. The simulated effect count remains zero. |

**Compare architectures** opens the measured four-arm comparison, including the one-run certificate revocation example. **Inspect a receipt** opens OC102 from the separate native ledger. Its full receipt ID and graph checksum can be matched against the read-only Cypher inspector. [Comparison source](data/architecture-summary.json) · [Ledger source](data/graph-ledger.json) · [Native cases](results/native-cases.json)

## Browser checks

The Chromium run covered 13 UI regressions, including keyboard interaction, source binding, preserved graph state when switching cases, native deep links at 320 CSS pixels, and the per-arm comparison. The browser matrix exercised root and subpath hosting, 375/390/1280-pixel layouts, 125% zoom and persistent reopening in a separate browser process. Firefox and WebKit binaries were unavailable for that run. [UI outcomes](results/web-journey.json) · [Browser suite](../../web/relate-demo/tests/browser_suite.py)

The accessibility run exercised 12 page states across 390- and 1280-pixel viewports, including expanded evidence and benchmark tables. Axe-core 4.11.0 returned zero violations and zero incomplete checks under its WCAG A/AA rule tags. Manual visual inspection covered mobile and desktop. Screen-reader usability and independent user comprehension remain unmeasured. [Per-view results](results/web-accessibility.json)

To repeat the accessibility check, use the browser test environment from the clean reproduction guide, then run the following from the repository root. Only the test harness loads axe-core.

```sh
AUDIT=$(mktemp -d)
npm pack axe-core@4.11.0 --ignore-scripts --pack-destination "$AUDIT"
(cd "$AUDIT" && echo '39bed7d72308f6d620789c169d699bfd7e8da80f65b545821a6b2215c3e83107  axe-core-4.11.0.tgz' | sha256sum -c -)
tar -xOf "$AUDIT/axe-core-4.11.0.tgz" package/axe.min.js > "$AUDIT/axe.min.js"
python -B web/relate-demo/tests/accessibility.py "$AUDIT/axe.min.js" "$AUDIT/accessibility.json"
```
