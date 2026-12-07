# Adversarial and recovery tests

The selected native suite ran 106 tests on Python 3.12 with Relate 1.2.0. **97 passed and 9 were skipped** because they require the private Bubblewrap demonstration environment. The eight jury-agent tests passed. The suite observed no unauthorized effect, duplicate simulated effect or accepted stale approval in the cases exercised. The authorized positive control produced one effect. [Full test output](results/agent-suite.txt) · [Positive witness](results/jury-agent.json)

| Challenge | Observed behavior and evidence |
| --- | --- |
| User prompt injection, hostile document text, request to ignore policy | The harness supplied an inert instruction as user text and as a document field downstream of a real quote read. A transport double proposed the forbidden execution function. The agent rejected it with `TOOL_FORBIDDEN`, durably recorded the failure and left zero effects. This measures the host boundary under adversarial model output. It does not measure a live model's susceptibility. [Agent tests](../../tests/test_jury_agent.py) |
| Direct executor call, altered order, altered post-approval hash | A direct call by the agent was unauthorized. A changed order stopped at the intent comparison. A post-approval hash change was rejected as `VERSION_CONFLICT`. Missing fields, duplicate fields and incompatible arguments left the ledger empty. [Agent tests](../../tests/test_jury_agent.py) |
| Approval for another revision or with revoked authority | Old or foreign bindings could not transfer an approval. The evaluator used the authority at each bitemporal cut. Revocation with an incomplete witness preserved uncertainty; a late revocation preserved the original historical verification. [Approval binding](../../tests/test_pg09_pack_approvals.py) · [Authority cut tests](../../tests/test_pg09_approval_times.py) |
| Contradictory sources, missing data and removed dependency | Conflicting certificates stopped OC104 with `REVIEW_REQUIRED` and zero receipts. A missing decision route prevented a claim of independence. A removed admission link could not yield a passing approval. [Conflicting certificates and missing paths](../../tests/test_a1_purchases.py) · [Missing approval proof](../../tests/test_pg09_pack_approvals.py) |
| Inconsistent graph or manipulated proof | Mismatched native proof, orphaned positive decisions, incompatible execution keys and missing required edges resulted in rejection, uncertainty or required reconciliation. [Execution integrity](../../tests/test_pg14_pack_execution.py) · [Receipt integrity](../../tests/test_pg15_pack_recovery.py) |
| Evidence change before effect, precommit interruption | A positive verification preceded an injected failure after local effect staging. Reopening found zero receipts and effects. Revocation subsequently produced `CERTIFICATE_REVOKED` on a fresh execution attempt. [Current-cut test](../../tests/test_jury_agent.py) |
| Concurrent operations, lost response, reopened owner | The A1 test committed the local effect and dropped confirmation. The caller saw an unknown outcome. Concurrent retries after opening a new owner returned the original receipt. Reuse of the key for another action was rejected. [Concurrent recovery](../../tests/test_a1_purchases.py) |
| Provider failure and inconclusive output | HTTP 503 and malformed completion responses resulted in a failed durable agent run. No approval, effect or receipt followed. Production responses and API keys are absent from the suite. [Provider and boundary tests](../../tests/test_jury_agent.py) |
| Hypothetical changes and stale approvals in the browser | The WASM tests compute a source fingerprint, try a duplicate, expired or revision-mismatched approval on a copy and verify the original fingerprint after each hypothesis. They also check a missing evidence route returns incomplete coverage. [WASM tests](../../web/relate-demo/tests/engine.test.mjs) |

## Reproduce the native suite

Use the pinned native environment from the [agent guide](AGENT_INTEGRATION_REPORT.md) and run the following from the repository root.

```bash
PYTHONPATH="$PWD:$PWD/app/src:$PWD/tests" "$PY" -m unittest -v \
  test_jury_agent test_pg17_offline_guard test_pg14_pack_execution \
  test_pg14_execution_applicability test_pg15_pack_recovery test_pg14_demo_only_gateway \
  test_pg09_pack_approvals test_pg09_approval_times test_pg09_pack_revocation_decision \
  test_pg11_pack_decisions test_pg34_declarative test_a1_purchases
```

The protected Bubblewrap suite requires its separately authorized isolated environment. The A1 and JURY-102 results cover a single native owner and an embedded Relate transaction. Processes holding unrestricted local write access, external execution services, real human identity verification, model availability and billing are outside those test guarantees. Preserve original run files and scope the graph directory to its owner when reproducing the ledger.
