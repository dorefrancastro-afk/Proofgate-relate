"""Read a pinned documentary benchmark for the passive local board."""

from hashlib import sha256
import os
import re
from typing import Literal

from proofgate_evidence.integrity import EvidenceError, _directory, _read_leaf, decode_json, reject_sensitive

from .checks import STRATEGIES
from .v2_comparability import Count, Digest, GitIdentity, Identity, StrictRecord, Timestamp, prepare_comparable_inputs
from .v2_result_contract import ReviewedObservationPins, summarize_v2_observations, trial_rows_sha256


_DIGEST = re.compile(r"[a-f0-9]{64}")
_MAX_ROWS = 1024
_MAX_BLOBS = 4096
_MAX_BLOB_BYTES = 32 * 1024 * 1024
_NOT_MEASURED = "NOT_MEASURED"


class _BoardReview(StrictRecord):
    schema_version: Literal["proofgate.benchmark.board-review.v2.1"]
    run_id: Identity
    candidate_sha: GitIdentity
    tree_sha: GitIdentity
    lock_sha256: Digest
    input_manifest_sha256: Digest
    oracle_sha256: Digest
    raw_set_sha256: Digest
    effective_at: Timestamp
    knowledge_cutoff_sequence: Count


def _blobs(directory):
    descriptor = os.open("blobs", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
    try:
        result = {}
        remaining = _MAX_BLOB_BYTES
        with os.scandir(descriptor) as entries:
            for entry in entries:
                if len(result) >= _MAX_BLOBS or not _DIGEST.fullmatch(entry.name):
                    raise ValueError("INVALID_BENCHMARK_BOARD_BLOBS")
                raw = _read_leaf(descriptor, entry.name, max_bytes=remaining)
                remaining -= len(raw)
                result[entry.name] = raw
        return result
    finally:
        os.close(descriptor)


def _rate_fields(record):
    if record.get("status") == "N/A":
        return {"status": "N/A"}
    if record.get("denominator", 0) <= 0:
        return None
    return {"numerator": record["numerator"], "denominator": record["denominator"]}


def _cells_at_cut(summary, cut):
    blocks = {}
    for block in summary["blocks"]:
        for arm in block:
            pos = arm["coordinate"]
            if not pos["warmup"]:
                blocks.setdefault((pos["n_actions"], pos["n_affected"]), []).append(arm)
    cells = []
    for cell in summary["cells"]:
        if (cell["effective_at"], cell["knowledge_cutoff_sequence"]) != cut:
            continue
        coordinate = cell["n_actions"], cell["n_affected"]
        slots = [tuple(row for row in arm["observations"] if row.get("inputs_match") is True)
                 for arm in blocks.get(coordinate, ())]
        attempted = [slot for slot in slots
                     if any(row["state"] in ("MEASURED", "ERROR", "UNKNOWN") for row in slot)]
        if not attempted:
            continue
        arms = {}
        for strategy in STRATEGIES:
            cost = cell["final"]["arms"].get(strategy)
            arms[strategy] = {
                "agreement": _rate_fields(cell["final_agreement"]["arms"][strategy]),
                "improper_execution": _rate_fields(cell["improper_execution"]["arms"][strategy]),
                "total_wall_p95_ns": str(cost["phases"]["total"]["wall_ns"]["p95_ns"]) if cost else None,
            }
        cells.append({"n_actions": coordinate[0], "n_affected": coordinate[1],
                      "attempted_slots": len(attempted), "valid_slots": len(cell["final"]["repetitions"]) * len(STRATEGIES),
                      "failed_slots": sum(any(row["state"] in ("ERROR", "UNKNOWN") for row in slot)
                                          for slot in attempted),
                      "critical": any(row["critical_issues"] for slot in attempted for row in slot),
                      "arms": arms})
    return cells


def board_benchmark(path, *, review_sha256, candidate_sha, tree_sha, lock_sha256, fixture_sha256, view):
    """Verify caller-pinned documents and project matching cells without opening a store."""
    verification = view.get("verification", {})
    decision = verification.get("decision", {})
    cut = decision.get("effective_at"), decision.get("knowledge_cutoff_sequence")
    if (verification.get("observation") != "VERIFIED" or type(cut[1]) is not int
            or not _DIGEST.fullmatch(review_sha256)):
        return _NOT_MEASURED
    try:
        with _directory(path) as directory:
            raw = _read_leaf(directory, "review.json", max_bytes=8192)
            if sha256(raw).hexdigest() != review_sha256:
                return _NOT_MEASURED
            reject_sensitive(raw)
            review = _BoardReview.model_validate(decode_json(raw))
            if ((review.candidate_sha, review.tree_sha, review.lock_sha256) != (candidate_sha, tree_sha, lock_sha256)
                    or (review.effective_at, review.knowledge_cutoff_sequence) != cut):
                return _NOT_MEASURED
            manifest = _read_leaf(directory, "inputs.json")
            row_bytes = _read_leaf(directory, "observations.jsonl")
            if row_bytes.count(b"\n") > _MAX_ROWS or not row_bytes.endswith(b"\n"):
                return _NOT_MEASURED
            rows = tuple(row_bytes[:-1].split(b"\n"))
            if trial_rows_sha256(rows) != review.raw_set_sha256:
                return _NOT_MEASURED
            plan = prepare_comparable_inputs(manifest, expected_manifest_sha256=review.input_manifest_sha256,
                                             candidate_sha=candidate_sha, tree_sha=tree_sha, blobs=_blobs(directory))
        pins = plan.plan.pins
        if (pins.fixture_sha256, pins.oracle_sha256, pins.lock_sha256) != (
                fixture_sha256, review.oracle_sha256, lock_sha256):
            return _NOT_MEASURED
        summary = summarize_v2_observations(plan, rows, review=ReviewedObservationPins(
            review.input_manifest_sha256, review.oracle_sha256, review.raw_set_sha256,
        ))
        cells = _cells_at_cut(summary, cut) if summary["review_pins_match"] else []
        if not cells:
            return _NOT_MEASURED
    except (EvidenceError, OSError, ValueError, RecursionError):
        return _NOT_MEASURED
    return {"status": "DOCUMENTARY_OBSERVATIONS", "run_id": review.run_id, "effective_at": cut[0],
            "knowledge_cutoff_sequence": cut[1], "cells": cells}
