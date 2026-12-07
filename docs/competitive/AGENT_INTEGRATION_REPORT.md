# Agent integration

This file records the CE baseline. The current FC-01 agent lets the model choose and call scoped evidence tools before proposing either catalogue order. Use the current [agent contract and run instructions](../final-closure/FC01_AGENT.md) for provider configuration, turn limits and validation status.

The CE witness prepares fictional order JURY-102 for $250.00 from the published Beta quote. It reads policy, supplier and quote through scoped native tools and submits a proposed purchase to Relate. A model has one callable function, `propose_purchase`. ProofGate owns verification, approvals, execution and receipt recovery.

| Mode | Proposal source | Evidence obtained here |
| --- | --- | --- |
| `offline` | Deterministic fixture with zero inference requests | Native order held, then one local effect after explicit fixture approval. Graph reopened and inspected in a separate process. |
| `provider` | One live Chat Completions request with the selected model, scoped evidence and proposal schema | Request/response contract exercised over real loopback HTTP with a transport double. **Live inference unverified**. Hosted preflight returned `PROVIDER_CREDENTIAL_MISSING`. No configured local inference server was available. |

## Run

Use Linux x86-64 and Python 3.12. These commands use the pinned, hashed wheels and create private temporary data directories.

```bash
RUN=$(mktemp -d)
python3.12 -m venv "$RUN/venv"
PY="$RUN/venv/bin/python"
"$PY" -m pip --isolated install --require-hashes --only-binary=:all: --no-deps -r docs/a1-close/requirements.txt
export PYTHONPATH="$PWD/app/src"
"$PY" -m proofgate.jury_agent --data-dir "$RUN/held" --mode offline
"$PY" -m proofgate.jury_agent --data-dir "$RUN/released" --mode offline --fixture-approval
"$PY" docs/jury/inspect.py docs/competitive/results/jury-agent.rl
```

For hosted inference, provision an authorized `OPENAI_API_KEY` through your shell's secret manager. Set `MODEL_ID` to a tool-capable model in that account. The current client connects directly to the TLS endpoint at api.openai.com. It submits the fictional request and scoped tool results in up to four requests, each with an 800-token output cap. Provider usage may incur a charge.

```bash
"$PY" -m proofgate.jury_agent --mode provider --model "$MODEL_ID" --data-dir "$RUN/provider"
```

For an already-running tool-capable local model, set `MODEL_ID` and `MODEL_PORT` for its Chat Completions server on 127.0.0.1. The loopback client sends no credentials. The server must support forced named function calls and return one completed tool call.

```bash
"$PY" -m proofgate.jury_agent --mode provider --model "$MODEL_ID" --local-port "$MODEL_PORT" --data-dir "$RUN/local"
```

Both provider commands stop after demonstrating the missing approval. Add `--fixture-approval` to exercise the separate fictional approver on the exact intended purchase. Each invocation creates an independent session. Within that session the successful demonstration retries the same command and recovers its receipt after reopening the owner. Keep the generated report and its sibling session graph to reproduce the observation. Session IDs, timestamps and file hashes may differ between independent runs.

The acceptance requirement for live inference remains open until a run records the selected model, an actual request to that model, a validated proposal, the deterministic decision and recoverable receipt. A live provider failure leaves its recorded reads and a failed agent run in the local session; no fixture response is substituted.

[CLI](../../app/src/proofgate/jury_agent.py) · [Provider contract](../../app/src/proofgate_agent/jury_provider.py) · [Offline witness](results/jury-agent.json) · [Relate graph](results/jury-agent.rl) · [Gateway evidence](ENFORCEMENT_VERIFICATION.md)
