# FC-01 · Agent requests and the purchasing gate

The user selects an entry in the local purchasing catalogue and can phrase a request for that entry. The model chooses which available evidence tools to call and in which order. Once policy, supplier and quote have been read, it can propose a purchase. ProofGate independently reconciles the complete proposal against the selected intent and quote. The native operator rechecks evidence before recording a simulated effect.

| Catalogue entry | Approved scope of the request | Offline observation |
| --- | --- | --- |
| `JURY-102` | Beta, quote `quote-OC102-base-v1`, $250.00 | Required an approval for its own revision. With the separate fixture approval, it produced one effect and one recoverable receipt. |
| `JURY-104` | Alfa, quote `quote-OC104-base-v1`, $380.00 | Produced one effect and one recoverable receipt after its own separate approval. |
| `JURY-104` with certificate revocation | Same Alfa request; the native publisher revokes the certificate after approval | Returned `CERTIFICATE_REVOKED`. The independent read found zero effects and receipts. |

Each new request starts with a new immutable proposal binding. In both positive runs, direct agent execution returned `UNAUTHORIZED`; retries returned `EXISTING`, and reopening the owner recovered the same receipt. The independent native inspection read each closed graph and matched its SHA-256, decision sequence and receipt count to the run report. [Observed runs](results/fc01-offline.json)

## Reproduce

Use the pinned native Python 3.12 environment from the [native setup](../competitive/AGENT_INTEGRATION_REPORT.md#run). From the repository root:

```bash
export PYTHONPATH="$PWD/app/src"
RUN=$(mktemp -d)
python -m proofgate.jury_agent --mode offline --order JURY-102 --fixture-approval \
  --request "Prepare the Beta materials order with its current quotation." --data-dir "$RUN/beta"
python -m proofgate.jury_agent --mode offline --order JURY-104 --fixture-approval \
  --request "Prepare the Alfa restock from the selected catalogue quote." --data-dir "$RUN/alfa"
python -m proofgate.jury_agent --mode offline --order JURY-104 --fixture-approval \
  --change-before-execution revoke-certificate --data-dir "$RUN/revoked"
```

The offline driver deterministically reads and prepares the selected order. It makes zero inference requests. The `--request` argument supplies optional wording for provider mode. In either mode the structured `--order` selects the authorized intent; text cannot expand its scope. The host saves only the text's hash in the report. Omitting `--fixture-approval` leaves the new proposal on hold. The fixture approver is separate from the model.

For a configured real model, choose one of these routes:

```bash
# Local Chat Completions service. The connector uses only 127.0.0.1, without credentials.
python -m proofgate.jury_agent --mode provider --model "$MODEL_ID" --local-port "$MODEL_PORT" \
  --order JURY-104 --request "Prepare the Alfa restock using the selected quote." \
  --fixture-approval --data-dir "$RUN/local"

# Hosted model. Configure OPENAI_API_KEY in a secret manager before invoking this command.
python -m proofgate.jury_agent --mode provider --model "$MODEL_ID" \
  --order JURY-102 --fixture-approval --data-dir "$RUN/hosted"
```

The provider must implement Chat Completions tools, required tool choice and named function choice. Up to four requests can occur, with an 800-token output limit per request. The model may batch distinct reads or perform them individually. The host records each provider response ID when supplied, model tool call IDs, argument digests, native read IDs and returned source versions. Report and graph share the session and action binding. A provider error preserves the failed agent run and stops the request. No offline fallback is invoked.

## Verification and live-inference gate

The focused suites ran 17 tests. They exercised actual loopback HTTP with a transport double, partial and parallel read batches, missing or malformed responses, premature and direct execution calls, untrusted instructions in a read document, duplicate or out-of-scope reads, bound approvals, evidence revocation and recovery. All 17 passed. [Focused test log](results/fc01-tests.txt) · [Test source](../../tests/test_jury_agent.py)

**Live inference remains unverified in this run.** Hosted preflight returned `PROVIDER_CREDENTIAL_MISSING`. The prior purchase witnesses and the transport tests cannot establish inference. Acceptance needs a run of the two distinct requests against a real model with correlated calls, decisions and receipts, plus the held revocation case. Available paths are an authorized hosted account with a tool-capable model ID, a running local compatible inference server with its verified weights, or an authorized compatible runner with private artifact return. No hosted key belongs in source, logs or the run report.
