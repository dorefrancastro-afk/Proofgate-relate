# Enforcement verification

**Verified for the native fictional purchasing ledger.** On the published JURY-102 run, the effect count rose from zero to one only after a separate fixture approver granted the exact revision. An independent process reopened the saved Relate graph and counted one receipt and one simulated effect. This local ledger makes no purchase or payment.

| Boundary | Observed result |
| --- | --- |
| User intent → intake | The tool schema checks the proposal, then the host compares its complete typed payload against the requested order. Native intake reconciles quote lines and currency with the saved quote. Revision 1 of JURY-102 has SHA-256 `2856a760d4cb87dac2bf444d62e3bebb5b3bfadccc6d9f99bdf009e6e50d4882`. |
| Agent → executor | Direct submission of the valid action by the reserved agent principal returned `UNAUTHORIZED`. An operator attempt before approval returned `NONE` and `APPROVAL_REQUIRED`. |
| Prior approvals | The seeded OC102 approval applies to another proposal. The new order recorded a blocked VERIFY decision at knowledge cut 25 and a blocked EXECUTE decision at that same cut. |
| Separate fixture approver | `approver_a` granted JURY-102 through its own scoped approval service. The approval binds the action, proposal, revision and payload hash. No manager or human signature is asserted. |
| Effect-time authorization | The operator's EXECUTE decision rechecked current policy, scope, grants, certificate, quote and bound approval before writing the effect. The third decision is `VALIDATED` with complete coverage at cut 26. |
| Recovery | First execution returned `CREATED`. Repeat returned `EXISTING`. A new owner returned `EXISTING` with the identical receipt. Reopening the shipped file read-only found receipt `0757b633fa1cc613038f54b7f75fa7a0f03580926a263f958682a4ba69fc9039`. |
| Invalidation and interruptions | The native boundary test verifies a purchase, interrupts an attempted effect before commit and checks zero receipts and effects. It then revokes the current certificate and verifies that a fresh attempt is blocked. The separate A1 test loses a commit response, retries concurrently and recovers the single original receipt. |

[Decision and receipt](results/jury-agent.json) · [Original run graph](results/jury-agent.rl) · [Native execution service](../../app/src/proofgate_execution/service.py) · [Current-cut and rollback tests](../../tests/test_jury_agent.py) · [Concurrent retries after lost confirmation](../../tests/test_a1_purchases.py)

## Inspect independently

From the project root in the pinned Python environment, run:

```bash
python docs/jury/inspect.py docs/competitive/results/jury-agent.rl
sha256sum docs/competitive/results/jury-agent.rl
```

Expected SHA-256 is `45affe55f78d0e806b2a0a3458e05dee33c11988c389cede80a7e5c623c66a4d`. In the inspection output, search `decisions` for JURY-102 sequences 1–3, then inspect `receipt_counts` and `simulated_effects`. The other four purchase proposals supply the scoped fixture context. The companion JSON preserves the request outcome and original storage filename; the shipped graph has a stable descriptive filename.

Only the local ledger transaction and its owner provide this reconciliation guarantee. External services, processes with arbitrary filesystem write access and independent sessions have separate trust and failure models.
