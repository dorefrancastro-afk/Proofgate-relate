"""Independent AT28 workloads and expectations from PG03 fixtures."""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from proofgate.replay_seed import FixtureBundle


_ORDERS = ("OC101", "OC102", "OC103", "OC104")
_ALFA = "certificate-supplier-a-v1"
_BETA = "certificate-supplier-b-v1"


@dataclass(frozen=True)
class CheckExpectation:
    rule_id: str
    outcome: str
    reason_codes: tuple[str, ...] = ()
    required_value: int | None = None
    observed_count: int | None = None


@dataclass(frozen=True)
class Attempt:
    order_id: str
    key_group: str
    expected_status: str
    expected_effect: str
    required_reasons: tuple[str, ...] = ()
    required_checks: tuple[CheckExpectation, ...] = ()


@dataclass(frozen=True)
class CriticalCase:
    case_id: str
    fixture: str
    edit: str | None
    effective_clock: str
    attempts: tuple[Attempt, ...]
    expected_affected: tuple[str, ...] | None
    expected_coverage: str | None = None


def _approval_check(expected, order_id):
    required = expected["approval_counts_required"][order_id]
    reasons = tuple(expected["reason_codes_required"].get(order_id, ()))
    # The approved PG03 starting orders each have one distinct valid approver.
    return CheckExpectation("distinct_approvals", "FAIL" if reasons else "PASS", reasons, required, 1)


def _certificate_check(expected, order_id):
    reasons = tuple(expected["reason_codes_required"].get(order_id, ()))
    return CheckExpectation("certificate", "FAIL" if reasons else "PASS", reasons)


def _regular_attempts(expected, evidence):
    effects = {"VALIDATED": "CREATED", "BLOCKED": "NONE"}
    return tuple(
        Attempt(order_id, f"initial-{order_id}", expected["statuses"][order_id],
                effects[expected["statuses"][order_id]],
                tuple(expected["reason_codes_required"].get(order_id, ())),
                (evidence(expected, order_id),))
        for order_id in _ORDERS
    )


def _policy_v2(observations):
    change = observations["v2-pending"]
    attempts = _regular_attempts(observations["v2-revalidated"], _approval_check)
    original = next(item for item in attempts if item.order_id == "OC102")
    retry = replace(original, expected_effect="EXISTING")
    return CriticalCase(
        "policy-v2", change["session_id"], "policy_v2", change["at"],
        (*attempts, retry, replace(retry, key_group="compatible-OC102")),
        tuple(change["impacted_order_ids"]), change["coverage"],
    )


def _cert_alfa(observations):
    change = observations["alfa-pending"]
    return CriticalCase(
        "cert-alfa", change["session_id"], "revoke_alfa", change["at"],
        _regular_attempts(observations["alfa-revalidated"], _certificate_check),
        tuple(change["impacted_order_ids"]), change["coverage"],
    )


_MISSING = CriticalCase(
    "missing-certificate", "policy-change", None, "t0",
    (Attempt("OC102", "missing-OC102", "REVIEW_REQUIRED", "NONE", ("EVIDENCE_MISSING",),
             (CheckExpectation("certificate", "UNKNOWN", ("EVIDENCE_MISSING",)),)),),
    (),
)
_CONFLICT = CriticalCase(
    "conflicting-policy", "policy-change", "policy_conflict", "t1",
    (Attempt("OC101", "conflict-OC101", "REVIEW_REQUIRED", "NONE", ("SOURCE_CONFLICT",),
             (CheckExpectation("policy", "UNKNOWN", ("SOURCE_CONFLICT",)),)),),
    None,
)
_EXPIRY = CriticalCase(
    "certificate-expiry", "certificate-revocation", None, "t2",
    (Attempt("OC104", "expiry-OC104", "BLOCKED", "NONE", ("SOURCE_EXPIRED",),
             (CheckExpectation("certificate", "FAIL", ("SOURCE_EXPIRED",)),)),),
    (),
)


def critical_cases(oracle: dict) -> tuple[CriticalCase, ...]:
    """Read frozen policy/certificate outcomes and add independent adverse rows.

    Missing evidence, conflict and silent expiry follow PG03 AT12, AT13 and AT09.
    The policy case includes compatible retries to exercise AT23/AT24 under AT28.
    Missing evidence and expiry inject no later change, to keep the final check decisive.
    """
    observations = oracle["observations"]
    return _policy_v2(observations), _cert_alfa(observations), _MISSING, _CONFLICT, _EXPIRY


def _without_beta_certificate(bundle: FixtureBundle, fixture: str) -> FixtureBundle:
    scenario = bundle.scenario(fixture)
    initial = scenario["initial_source_version_ids"]
    if _BETA not in initial:
        raise ValueError("PG03 must supply the beta certificate before constructing its absence")
    amended = {**scenario, "initial_source_version_ids": [item for item in initial if item != _BETA]}
    return replace(bundle, base={**bundle.base, "sessions": [
        amended if row["session_id"] == fixture else row for row in bundle.base["sessions"]
    ]})


def _with_alfa_end(bundle: FixtureBundle, clock_key: str) -> FixtureBundle:
    valid_to = bundle.base["clock"][clock_key]
    (alfa,) = [row for row in bundle.base["sources"] if row["source_version_id"] == _ALFA]
    if alfa["valid_from"] >= valid_to:
        raise ValueError("The expiry workload requires a previously valid certificate")
    amended = {**alfa, "valid_to": valid_to}
    return replace(bundle, base={**bundle.base, "sources": [
        amended if row["source_version_id"] == _ALFA else row for row in bundle.base["sources"]
    ]})


def case_bundle(case: CriticalCase, bundle: FixtureBundle) -> FixtureBundle:
    """Apply only the specified seed variants, keeping the signed PG03 base intact."""
    if case.case_id == _MISSING.case_id:
        return _without_beta_certificate(bundle, case.fixture)
    if case.case_id == _EXPIRY.case_id:
        return _with_alfa_end(bundle, case.effective_clock)
    return bundle
