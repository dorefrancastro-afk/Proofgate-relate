"""Render native decisions as the common PG-18 decision envelope."""

from dataclasses import asdict
from hashlib import sha256
import json


def decision_envelope(result):
    coverage = result.coverage
    paths = [json.dumps([asdict(edge) for edge in path], sort_keys=True, separators=(",", ":"))
             for path in coverage.validated_paths]
    return asdict(result.decision) | {
        "status": result.status, "policy_versions": result.policy_versions,
        "scope_revisions": result.decision.scope_revision_ids, "evidence_version_ids": result.evidence_version_ids,
        "check_results": [asdict(check) for check in result.checks],
        "dependency_path_ids": sorted({sha256(path.encode("utf-8")).hexdigest() for path in paths}),
        "coverage_status": coverage.coverage_status,
    }
