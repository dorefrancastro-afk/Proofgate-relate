"""Build fictitious, reproducible scope partitions from the authenticated PG03 fixture."""
from dataclasses import dataclass, replace
from hashlib import sha256
import json
from types import MappingProxyType

from proofgate.replay_seed import FixtureBundle, load_fixture
from proofgate_proposals import PurchaseInput
from proofgate_proposals.canonical import canonicalize_purchase

from .cases import Attempt, CheckExpectation, CriticalCase


DEFAULT_SEED = 20261122
SCALE_COUNTS = MappingProxyType({10: (1, 5, 10), 100: (5, 50, 100)})
_PROTOCOL = "proofgate.benchmark.selectivity.v1"
_FIXTURE = "policy-change"
_EFFECTIVE_CLOCK = "t1"


def _digest(value):
    text = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return sha256(text.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ScaleDataset:
    seed: int
    n_actions: int
    n_affected: int
    bundle: FixtureBundle
    case: CriticalCase

    @property
    def actual_selectivity_pct(self):
        return 100 * self.n_affected / self.n_actions

    @property
    def target_selectivity_pct(self):
        return (5, 50, 100)[SCALE_COUNTS[self.n_actions].index(self.n_affected)]

    @property
    def expected_affected(self):
        return self.case.expected_affected

    @property
    def expected_baseline(self):
        return {attempt.order_id: "VALIDATED" for attempt in self.case.attempts}

    @property
    def expected_final(self):
        return {attempt.order_id: attempt.expected_status for attempt in self.case.attempts}

    @property
    def expected_receipt_order_ids(self):
        return tuple(attempt.order_id for attempt in self.case.attempts if attempt.expected_effect == "CREATED")

    @property
    def dataset_document(self):
        scenario = self.bundle.scenario(self.case.fixture)
        base = self.bundle.base
        event, = scenario["events"]
        source_ids = {*scenario["initial_source_version_ids"], event["source_version_id"]}
        scope_ids = {*scenario["initial_scope_revision_ids"], event["scope_revision_id"]}
        return {
            "protocol": _PROTOCOL,
            "seed": self.seed,
            "fictional": base["fictional"],
            "fixture_version": self.bundle.version,
            "clock": base["clock"],
            "required_checks": base["required_checks"],
            "initial_source_version_ids": scenario["initial_source_version_ids"],
            "initial_scope_revision_ids": scenario["initial_scope_revision_ids"],
            "sources": [row for row in base["sources"] if row["source_version_id"] in source_ids],
            "scope_registries": [row for row in base["scope_registries"] if row["scope_revision_id"] in scope_ids],
            "proposals": scenario["proposals"],
            "approvals": scenario["approvals"],
        }

    @property
    def event_sequence_document(self):
        scenario = self.bundle.scenario(self.case.fixture)
        event, = scenario["events"]
        proposals = {row["payload"]["order_id"]: row for row in scenario["proposals"]}
        return {
            "protocol": _PROTOCOL,
            "event": event,
            "effective_at": self.bundle.base["clock"][self.case.effective_clock],
            "attempts": [_attempt_input(attempt, proposals[attempt.order_id]) for attempt in self.case.attempts],
        }

    @property
    def dataset_hash(self):
        return _digest(self.dataset_document)

    @property
    def event_sequence_hash(self):
        return _digest(self.event_sequence_document)


def _attempt_input(attempt, proposal):
    return {
        "command": "EXECUTE",
        "principal_id": "operator",
        "order_id": attempt.order_id,
        "action_id": proposal["action_id"],
        "action_revision": proposal["action_revision"],
        "payload_hash": proposal["payload_hash"],
        "key_group": attempt.key_group,
    }


def _template(scenario, order_id):
    proposal, = (row for row in scenario["proposals"] if row["payload"]["order_id"] == order_id)
    approval, = (row for row in scenario["approvals"] if row["proposal_id"] == proposal["proposal_id"])
    purchase = PurchaseInput.from_mapping({
        key: value for key, value in proposal["payload"].items() if key not in {"amount_cents", "schema_version"}
    })
    return proposal, approval, purchase


def _clone(order_id, template):
    source_proposal, source_approval, purchase = template
    canonical = canonicalize_purchase(replace(purchase, order_id=order_id))
    proposal_id = f"proposal-benchmark-{order_id}"
    proposal = {
        **source_proposal, "proposal_id": proposal_id, "action_id": f"action-benchmark-{order_id}",
        "payload": json.loads(canonical.canonical_payload), "payload_hash": canonical.payload_hash,
    }
    approval = {
        **source_approval, "approval_id": f"approval-benchmark-{order_id}", "proposal_id": proposal_id,
        "payload_hash": canonical.payload_hash,
    }
    return proposal, approval


def _expectation(order_id, affected):
    key = f"benchmark-{order_id}"
    if affected:
        reasons = ("APPROVAL_REQUIRED",)
        check = CheckExpectation("distinct_approvals", "FAIL", reasons, required_value=2, observed_count=1)
        return Attempt(order_id, key, "BLOCKED", "NONE", reasons, (check,))
    check = CheckExpectation("distinct_approvals", "PASS", required_value=1, observed_count=1)
    return Attempt(order_id, key, "VALIDATED", "CREATED", required_checks=(check,))


def scale_dataset(n_actions: int, n_affected: int, *, seed: int = DEFAULT_SEED) -> ScaleDataset:
    """Generate a valid matrix cell without reading any observed decision or graph result."""
    if type(n_actions) is not int or type(n_affected) is not int or n_affected not in SCALE_COUNTS.get(n_actions, ()):
        raise ValueError("Unknown PG22 size/selectivity combination")
    if type(seed) is not int or seed < 0:
        raise ValueError("PG22 seed must be a nonnegative integer")
    bundle = load_fixture()
    scenario = bundle.scenario(_FIXTURE)
    order_ids = tuple(f"BENCH-{index:03d}" for index in range(1, n_actions + 1))
    ranked = sorted(order_ids, key=lambda order: (_digest([_PROTOCOL, seed, order]), order))
    affected = frozenset(ranked[:n_affected])
    templates = {True: _template(scenario, "OC101"), False: _template(scenario, "OC103")}
    proposals, approvals = zip(*(_clone(order, templates[order in affected]) for order in order_ids))
    versioned = {**scenario, "proposals": list(proposals), "approvals": list(approvals)}
    native = replace(bundle, base={**bundle.base, "sessions": [versioned]})
    case = CriticalCase(
        f"scale-{n_actions}-{n_affected}", _FIXTURE, "policy_v2", _EFFECTIVE_CLOCK,
        tuple(_expectation(order, order in affected) for order in order_ids), tuple(sorted(affected)), "COMPLETE",
    )
    return ScaleDataset(seed, n_actions, n_affected, native, case)
