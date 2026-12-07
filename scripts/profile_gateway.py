"""Measure native purchase gateway lifecycle and instrument a separate sample."""
import argparse
from collections import Counter
from contextlib import ExitStack, contextmanager
from dataclasses import asdict
from functools import wraps
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
import os
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns as clock
from unittest.mock import patch

from proofgate.coordinator import Coordinator
from proofgate.replay_inspect import _ledger_counts, _with_owner
from proofgate.replay_runtime import ReplayFailure, ReplayRuntime, create_session
from proofgate.replay_seed import load_fixture, seed_replay
from proofgate.storage import RelateStore
from proofgate_benchmark.native import _binding
from proofgate_evaluation import planning
from proofgate_execution import ExecuteActionCommand, ExecutionCoordinator, RecoverExecution, RevokeSource, service
from proofgate_graph.history import Ref
from proofgate_resolution.storage import EvidenceReader


@contextmanager
def trace(sample, enabled):
    """Inclusive worker spans overlap. Query execution is also timed independently."""
    spans, counts = Counter(), Counter()
    points = (
        (Coordinator, "_admission_error", "trusted_context_admission"),
        (RelateStore, "_execute", "native_query"), (RelateStore, "_commit", "transaction_commit"),
        (service, "_grant", "operator_grant"), (planning, "_requirements", "resolve_requirements"),
        (EvidenceReader, "events", "load_event_topology"), (planning, "_evaluate_inputs", "rule_evaluation"),
        (service, "persist_evaluation", "decision_persistence"), (service, "create_effect", "receipt_creation"),
        (service, "find_effect", "lookup_effect"), (service, "_existing", "recover_and_verify_receipt"),
    )

    def observe(fn, label):
        @wraps(fn)
        def timed(*args, **kwargs):
            started = clock()
            try:
                return fn(*args, **kwargs)
            finally:
                spans[label] += clock() - started
                counts[label] += 1
        return timed

    with ExitStack() as patches:
        if enabled:
            for module, name, label in points:
                patches.enter_context(patch.object(module, name, observe(getattr(module, name), label)))
        yield
    if enabled:
        sample.update(inclusive_ns=dict(spans), calls=dict(counts))


def trial(policy, traced):
    with TemporaryDirectory() as directory:
        root = Path(directory)
        bundle = load_fixture()
        _, session = create_session(root)
        runtime = ReplayRuntime(root, session.session_id, bundle)
        rows = seed_replay(runtime, bundle, "policy-change")
        beta = (*_binding(rows["OC102"]), "beta-retry")
        alfa = (*_binding(rows["OC101"]), "alfa-attempt")
        steps = [
            ("create", ExecuteActionCommand(*beta), "operator"),
            ("retry", ExecuteActionCommand(*beta), "operator"),
            ("wrong_actor", ExecuteActionCommand(*beta), "agent"),
            ("revoke", RevokeSource(Ref("SourceVersion", "certificate-supplier-a-v1")), "publisher"),
            ("blocked", ExecuteActionCommand(*alfa), "operator"),
            ("reopen", RecoverExecution(*beta), "operator"),
        ]
        samples, receipts = [], []
        schedule_started = clock()
        with ExitStack() as owners:
            owner = None
            for label, command, actor in steps:
                sample = {"operation": label, "open_ns": 0, "close_ns": 0}
                if label == "revoke":
                    runtime.set_time(bundle.base["clock"]["t1"])
                if owner is None:
                    started = clock()
                    owner = owners.enter_context(runtime.worker(ExecutionCoordinator))
                    sample["open_ns"] = clock() - started
                with trace(sample, traced):
                    started = clock()
                    try:
                        result = runtime.send(owner, command, actor=actor)
                    except ReplayFailure as error:
                        if label != "wrong_actor" or error.code != "UNAUTHORIZED":
                            raise
                        outcome = error.code
                    else:
                        outcome = "PUBLISHED" if label == "revoke" else result.effect_outcome
                    finally:
                        sample["send_ns"] = clock() - started
                if policy == "per-command" or label in ("blocked", "reopen"):
                    started = clock()
                    owners.close()
                    sample["close_ns"] = clock() - started
                    owner = None
                sample["outcome"] = outcome
                if outcome in ("CREATED", "EXISTING"):
                    receipts.append(asdict(result.receipt))
                if label == "blocked" and (result.receipt or "CERTIFICATE_REVOKED" not in result.decision.decision.reason_codes):
                    raise AssertionError("Unproven certificate revocation")
                samples.append(sample)
        schedule_ns = clock() - schedule_started
        measured_ns = sum(command[key] for command in samples for key in ("open_ns", "send_ns", "close_ns"))
        expected = ["CREATED", "EXISTING", "UNAUTHORIZED", "PUBLISHED", "NONE", "EXISTING"]
        counts = _with_owner(root, session.session_id, lambda history: {"counts": _ledger_counts(history)})
        if [s["outcome"] for s in samples] != expected or counts["counts"] != (1, 1):
            raise AssertionError("Gateway or ledger disagrees with fixed schedule")
        if len(receipts) != 3 or not all(r == receipts[0] for r in receipts):
            raise AssertionError("Stable receipt was not recovered after reopen")
        return {"owner_policy": policy, "traced": traced, "commands": samples,
                "schedule_wall_ns": schedule_ns, "harness_ns": schedule_ns - measured_ns,
                "receipt": receipts[0], "receipt_count": 1, "effect_count": 1}


def compare(reference, candidate, rounds, out):
    if rounds < 2:
        raise ValueError("Use at least two paired rounds to alternate order")
    cases = [(name, policy) for name in ("reference", "candidate") for policy in ("per-command", "bounded")]
    roots = {"reference": reference.resolve(), "candidate": candidate.resolve()}
    source = Path("app/src/proofgate_execution/coordinator.py")
    result = {"schema": 1, "rounds": rounds, "implementations": {}, "samples": []}
    for name, root in roots.items():
        head = subprocess.check_output(["git", "-C", root, "rev-parse", "HEAD"], text=True).strip()
        result["implementations"][name] = {"checkout_head": head, "coordinator_sha256": sha256((root/source).read_bytes()).hexdigest()}
    for repetition in range(rounds+1):
        for name, policy in cases if repetition % 2 == 0 else reversed(cases):
            root = roots[name]
            args = [sys.executable, "-B", Path(__file__).resolve(), "--trial", policy]
            traced = repetition == rounds
            if traced:
                args.append("--trace")
            data = subprocess.check_output(args, cwd=root, env=os.environ | {"PYTHONPATH": str(root/"app/src")})
            result["samples"].append(json.loads(data) | {"implementation": name, "round": repetition})
    result["median_schedule_ms"] = {}
    for name, policy in cases:
        matches = [s for s in result["samples"] if s["implementation"] == name and s["owner_policy"] == policy and not s["traced"]]
        elapsed = [sum(cmd[k] for cmd in s["commands"] for k in ("open_ns", "send_ns", "close_ns"))/1e6 for s in matches]
        result["median_schedule_ms"][name+"_"+policy] = median(elapsed)
    out.write_text(json.dumps(result, indent=2, sort_keys=True)+"\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trial", choices=("per-command", "bounded"))
    parser.add_argument("--trace", action="store_true")
    parser.add_argument("--reference", type=Path)
    parser.add_argument("--candidate", type=Path, default=Path.cwd())
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.trial:
        print(json.dumps(trial(args.trial, args.trace)))
    elif args.reference and args.output:
        compare(args.reference, args.candidate, args.rounds, args.output)
    else:
        parser.error("--reference and --output are required for a comparison")
