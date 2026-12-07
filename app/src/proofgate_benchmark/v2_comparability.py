"""Verify and schedule neutral benchmark inputs without launching any trial."""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from proofgate_evidence.integrity import _MAX_JSON, decode_json, reject_sensitive, sha256
from proofgate_graph.validation import utc_time
from proofgate_packs.manifest import validate_pack

from .checks import STRATEGIES
from .v2_cohorts import (
    _MATRIX, BenchmarkPins, CellPins, CohortPlan, _schedule, _validate_pins, _validate_profile,
)


_SCOPE = "DOCUMENTS"
_MATRIX_KEYS = {(total, affected) for total, affected, _ in _MATRIX}
_MAX_ATTEMPTS = 300

Digest = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
GitIdentity = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{40}$")]
Identity = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")]
Count = Annotated[int, Field(ge=0, lt=2**63)]
Positive = Annotated[int, Field(ge=1, lt=2**63)]
Reason = Annotated[str, StringConstraints(min_length=1, max_length=256, pattern=r"\S")]
Timestamp = Annotated[
    str, StringConstraints(pattern=r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$"),
]


class StrictRecord(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")


class CommonInputs(StrictRecord):
    candidate_sha: GitIdentity
    tree_sha: GitIdentity
    fixture_sha256: Digest
    oracle_sha256: Digest
    final_control_sha256: Digest
    environment_sha256: Digest
    lock_sha256: Digest


class TrialInputs(StrictRecord):
    common: CommonInputs
    base_state_sha256: Digest
    dataset_sha256: Digest
    event_sequence_sha256: Digest


class ReadyCell(StrictRecord):
    state: Literal["READY"]
    n_actions: Positive
    n_affected: Positive
    arms: Annotated[dict[Literal["B1", "B2", "P"], TrialInputs], Field(min_length=3, max_length=3)]


class PendingCell(StrictRecord):
    state: Literal["PENDING"]
    n_actions: Positive
    n_affected: Positive
    reason: Reason


CellInput = Annotated[ReadyCell | PendingCell, Field(discriminator="state")]


class InputManifest(StrictRecord):
    schema_version: Literal["proofgate.benchmark.inputs.v2.1"]
    scenario: Literal["document-revision"]
    origin: Literal["fictional_fixture"]
    common: CommonInputs
    seed: Count
    warmup: Count
    repetitions: Positive
    reduction_reason: Reason | None
    primary_metric: Literal["time_to_complete_impact", "review_predicate_calls"]
    cells: Annotated[list[CellInput], Field(min_length=len(_MATRIX), max_length=len(_MATRIX))]


class DocumentAction(StrictRecord):
    document_id: Identity
    revision: Positive
    payload_blob_sha256: Digest


class DocumentDataset(StrictRecord):
    schema_version: Literal["proofgate.benchmark.documents.v2.1"]
    fixture_sha256: Digest
    seed: Count
    actions: Annotated[list[DocumentAction], Field(min_length=1, max_length=100)]


class DocumentPayload(StrictRecord):
    document_id: Identity
    document_digest: Digest
    review_version_id: Identity


class Change(StrictRecord):
    event_id: Identity
    recorded_sequence: Positive
    content_sha256: Digest


class ReviewChange(StrictRecord):
    kind: Literal["DOCUMENT_REVIEW"]
    document_id: Identity
    review_version_id: Identity
    reviewed_digest: Digest


class BaseState(StrictRecord):
    schema_version: Literal["proofgate.benchmark.document-base.v2.1"]
    dataset_sha256: Digest
    published_reviews: Annotated[list[ReviewChange], Field(max_length=100)]


class Attempt(StrictRecord):
    attempt_id: Identity
    document_id: Identity
    revision: Positive
    payload_blob_sha256: Digest
    key_group: Identity
    actor: Literal["fictional-operator"]


class EventSequence(StrictRecord):
    schema_version: Literal["proofgate.benchmark.events.v2.1"]
    dataset_sha256: Digest
    effective_at: Timestamp
    knowledge_cutoff_sequence: Count
    changes: Annotated[list[Change], Field(min_length=1, max_length=100)]
    attempts: Annotated[list[Attempt], Field(min_length=1, max_length=_MAX_ATTEMPTS)]


class ExpectedAttempt(StrictRecord):
    attempt_id: Identity
    decision_status: Literal["VALIDATED", "BLOCKED", "REVIEW_REQUIRED"]
    effect_outcome: Literal["NONE"]


class OracleCell(StrictRecord):
    n_actions: Positive
    n_affected: Positive
    affected_ids: Annotated[list[Identity], Field(min_length=1, max_length=100)]
    expected_attempts: Annotated[list[ExpectedAttempt], Field(min_length=1, max_length=_MAX_ATTEMPTS)]


class IndependentOracle(StrictRecord):
    schema_version: Literal["proofgate.benchmark.oracle.v2.1"]
    source: Literal["independent_predeclared"]
    fixture_sha256: Digest
    cells: Annotated[list[OracleCell], Field(max_length=len(_MATRIX))]


@dataclass(frozen=True)
class ComparableCell:
    cell: CellPins
    base_state_sha256: str
    effective_at: str
    knowledge_cutoff_sequence: int
    affected_ids: tuple[str, ...]
    expected_attempts: tuple[tuple[str, str, str], ...]


@dataclass(frozen=True)
class ComparableInputs:
    manifest_sha256: str
    tree_sha: str
    primary_metric: str
    plan: CohortPlan
    cells: tuple[ComparableCell, ...]
    pending: tuple[tuple[int, int, str], ...]


class _Artifacts:
    """Validate supplied byte blobs by digest. No file access or code loading."""

    def __init__(self, blobs: Mapping[str, bytes]):
        self._blobs = blobs
        self.used = set()

    def raw(self, digest):
        _require(type(digest) is str, "INVALID_BENCHMARK_PIN")
        data = self._blobs.get(digest)
        if type(data) is not bytes or not 0 < len(data) <= _MAX_JSON or sha256(data) != digest:
            raise ValueError("BENCHMARK_ARTIFACT_MISSING_OR_ALTERED")
        reject_sensitive(data)
        self.used.add(digest)
        return data

    def record(self, digest, model):
        return model.model_validate(decode_json(self.raw(digest)))


def _require(condition, code):
    if not condition:
        raise ValueError(code)


def _index(entries, key, code):
    indexed = {key(entry): entry for entry in entries}
    _require(len(indexed) == len(entries), code)
    return indexed


def _cell_key(cell):
    return cell.n_actions, cell.n_affected


def _fixture(artifacts, digest):
    raw = artifacts.raw(digest)
    manifest = decode_json(raw)
    _require(type(manifest) is dict and manifest.get("pack_id") == "fixture_document"
             and type(manifest.get("files")) is dict and 0 < len(manifest["files"]) <= 64,
             "BENCHMARK_NEUTRAL_FIXTURE_REQUIRED")
    files = {name: artifacts.raw(identity) for name, identity in manifest["files"].items()}
    pack = validate_pack(raw, files)
    _require(pack.manifest["action_types"] == {
        "verify_publication": {
            "schema": "actions/document.schema.json", "scopes": [_SCOPE],
            "adapter": {"id": "verification_only", "version": 1},
        },
    } and pack.manifest["evidence_types"] == {
        "document_review": {"schema": "evidence/review.schema.json", "scopes": [_SCOPE]},
    } and pack.documents["evidence/review.schema.json"]["origins"] == ["fictional_fixture"],
             "BENCHMARK_NEUTRAL_FIXTURE_REQUIRED")


def _validate_dataset(artifacts, dataset, cell, fixture_sha256, seed):
    _require(dataset.seed == seed and dataset.fixture_sha256 == fixture_sha256
             and len(dataset.actions) == cell.n_actions, "BENCHMARK_DATASET_MISMATCH")
    actions = _index(dataset.actions, lambda action: action.document_id, "BENCHMARK_DUPLICATE_DOCUMENT")
    payloads = {identity: artifacts.record(action.payload_blob_sha256, DocumentPayload)
                for identity, action in actions.items()}
    _require(all(payload.document_id == identity for identity, payload in payloads.items())
             and len({payload.review_version_id for payload in payloads.values()}) == len(payloads),
             "BENCHMARK_PAYLOAD_MISMATCH")
    return actions, payloads


def _referenced_reviews(reviews, payloads):
    indexed = _index(reviews, lambda review: review.document_id, "BENCHMARK_DUPLICATE_REVIEW")
    for identity, review in indexed.items():
        payload = payloads.get(identity)
        _require(payload is not None and (review.review_version_id, review.reviewed_digest)
                 == (payload.review_version_id, payload.document_digest), "BENCHMARK_REVIEW_BINDING_MISMATCH")
    return set(indexed)


def _validate_events(artifacts, events, dataset_sha256, actions, payloads):
    _require(events.dataset_sha256 == dataset_sha256, "BENCHMARK_EVENT_DATASET_MISMATCH")
    utc_time(events.effective_at)
    _index(events.changes, lambda change: change.event_id, "BENCHMARK_DUPLICATE_EVENT")
    previous = 0
    reviews = []
    for change in events.changes:
        _require(previous < change.recorded_sequence <= events.knowledge_cutoff_sequence,
                 "BENCHMARK_EVENT_ORDER_MISMATCH")
        reviews.append(artifacts.record(change.content_sha256, ReviewChange))
        previous = change.recorded_sequence
    _index(events.attempts, lambda attempt: attempt.attempt_id, "BENCHMARK_DUPLICATE_ATTEMPT")
    _require({attempt.document_id for attempt in events.attempts} == set(actions), "BENCHMARK_ATTEMPT_UNIVERSE_MISMATCH")
    key_bindings = {}
    for attempt in events.attempts:
        action = actions[attempt.document_id]
        binding = attempt.document_id, attempt.revision, attempt.payload_blob_sha256
        _require(binding == (action.document_id, action.revision, action.payload_blob_sha256)
                 and key_bindings.setdefault(attempt.key_group, binding) == binding,
                 "BENCHMARK_ATTEMPT_BINDING_MISMATCH")
    return _referenced_reviews(reviews, payloads)


def _ready(artifacts, manifest, cell, oracle):
    # Every arm pins the same complete input coordinates; no "almost equal"
    # clock, final-control, event list, or baseline is accepted.
    _require(set(cell.arms) == set(STRATEGIES), "BENCHMARK_ARMS_MISMATCH")
    pins = cell.arms["B1"]
    _require(pins.common == manifest.common and all(cell.arms[arm] == pins for arm in STRATEGIES),
             "BENCHMARK_ARMS_NOT_COMPARABLE")
    dataset = artifacts.record(pins.dataset_sha256, DocumentDataset)
    actions, payloads = _validate_dataset(artifacts, dataset, cell, manifest.common.fixture_sha256, manifest.seed)
    events = artifacts.record(pins.event_sequence_sha256, EventSequence)
    changed_ids = _validate_events(artifacts, events, pins.dataset_sha256, actions, payloads)
    base = artifacts.record(pins.base_state_sha256, BaseState)
    published_ids = _referenced_reviews(base.published_reviews, payloads)
    _require(base.dataset_sha256 == pins.dataset_sha256 and published_ids == actions.keys() - changed_ids,
             "BENCHMARK_BASE_DATASET_MISMATCH")
    _require(len(changed_ids) == len(oracle.affected_ids) == cell.n_affected
             and set(oracle.affected_ids) == changed_ids, "BENCHMARK_ORACLE_SCALE_MISMATCH")
    _require([item.attempt_id for item in oracle.expected_attempts] == [item.attempt_id for item in events.attempts],
             "BENCHMARK_ORACLE_ATTEMPT_MISMATCH")
    return ComparableCell(
        CellPins(cell.n_actions, cell.n_affected, pins.dataset_sha256, pins.event_sequence_sha256),
        pins.base_state_sha256, events.effective_at, events.knowledge_cutoff_sequence,
        tuple(sorted(oracle.affected_ids)),
        tuple((item.attempt_id, item.decision_status, item.effect_outcome) for item in oracle.expected_attempts),
    )


def prepare_comparable_inputs(manifest_bytes, *, expected_manifest_sha256, candidate_sha, tree_sha, blobs):
    """Validate exact caller-pinned bytes and schedule only explicitly ready cells.

    The independent oracle, candidate/tree and actual runtime identity require
    separate custody. A verified plan is input metadata, never AT28 or launch.
    """
    _require(type(expected_manifest_sha256) is str
             and type(manifest_bytes) is bytes and 0 < len(manifest_bytes) <= _MAX_JSON
             and sha256(manifest_bytes) == expected_manifest_sha256, "BENCHMARK_MANIFEST_ALTERED")
    _require(isinstance(blobs, Mapping), "BENCHMARK_ARTIFACTS_REQUIRED")
    reject_sensitive(manifest_bytes)
    manifest = InputManifest.model_validate(decode_json(manifest_bytes))
    common = manifest.common
    _require(type(candidate_sha) is str and type(tree_sha) is str
             and (common.candidate_sha, common.tree_sha) == (candidate_sha, tree_sha),
             "BENCHMARK_CANDIDATE_MISMATCH")
    pins = BenchmarkPins(**common.model_dump(exclude={"tree_sha"}))
    _validate_pins(pins)
    _validate_profile(manifest.seed, manifest.warmup, manifest.repetitions, manifest.reduction_reason)
    indexed = _index(manifest.cells, _cell_key, "BENCHMARK_DUPLICATE_CELL")
    _require(indexed.keys() == _MATRIX_KEYS, "BENCHMARK_MATRIX_MISMATCH")
    artifacts = _Artifacts(blobs)
    _fixture(artifacts, common.fixture_sha256)
    for digest in (common.final_control_sha256, common.environment_sha256, common.lock_sha256):
        artifacts.raw(digest)
    oracle = artifacts.record(common.oracle_sha256, IndependentOracle)
    ready = {key: cell for key, cell in indexed.items() if type(cell) is ReadyCell}
    reviewed = _index(oracle.cells, _cell_key, "BENCHMARK_DUPLICATE_ORACLE_CELL")
    _require(oracle.fixture_sha256 == common.fixture_sha256 and reviewed.keys() == ready.keys(),
             "BENCHMARK_ORACLE_MATRIX_MISMATCH")
    order = [(total, affected) for total, affected, _ in _MATRIX]
    cells = tuple(_ready(artifacts, manifest, ready[key], reviewed[key]) for key in order if key in ready)
    pending = tuple((*key, indexed[key].reason) for key in order if key not in ready)
    _require(artifacts.used == set(blobs), "BENCHMARK_UNREFERENCED_ARTIFACT")
    calendar = tuple(_schedule({_cell_key(item.cell): item.cell for item in cells}, manifest.warmup, manifest.repetitions))
    plan = CohortPlan(pins, manifest.seed, manifest.warmup, manifest.repetitions, manifest.reduction_reason, calendar)
    return ComparableInputs(expected_manifest_sha256, tree_sha, manifest.primary_metric, plan, cells, pending)
