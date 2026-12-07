"""Verify local technical evidence bytes without granting admission.

The evidence and reviewer pins are supplied by the caller's separate custody
channel. Matching them is an integrity observation, not proof of anyone's
identity, authorization, or a native CI run.
"""

from dataclasses import asdict, dataclass
from hmac import compare_digest

from proofgate_evidence.integrity import EvidenceError, decode_json, identifier, sha256

from .pg35_custody import CustodyError, _MAX_ARCHIVE, _MAX_MEMBER, _bounded, _inventory
from .source_binding import _hex
from .validation import utc_time


LOCAL_FILES = (
    "source.tar", "checkout.json",
    "offline-command.txt", "offline.log", "offline-exit.txt",
    "loopback-command.txt", "loopback.log", "loopback-exit.txt",
    "trivy-summary.json",
)
_MANIFEST = "manifest.json"
_MANIFEST_FIELDS = ("version", "mode", "collector_id", "subject", "files")
_REVIEW_FIELDS = ("version", "method", "reviewer_id", "observed_at", "collector_id", "subject", "manifest_sha256")


@dataclass(frozen=True)
class LocalEvidenceSubject:
    commit_sha: str
    tree_sha: str
    lock_sha256: str
    artifact_sha256: str


@dataclass(frozen=True)
class LocalEvidencePin:
    subject: LocalEvidenceSubject
    collector_id: str
    manifest_sha256: str


@dataclass(frozen=True)
class LocalReviewPin:
    reviewer_id: str
    review_sha256: str


@dataclass(frozen=True)
class LocalEvidenceReview:
    subject: LocalEvidenceSubject
    manifest_sha256: str
    review_sha256: str | None

    @property
    def review_status(self):
        return "ABSENT" if self.review_sha256 is None else "PIN_MATCHED"

    @property
    def provenance(self):
        return "UNVERIFIED"

    @property
    def verdict(self):
        return "UNKNOWN"

    @property
    def admission(self):
        return "NOT_ELIGIBLE"


def _require(condition, code):
    if not condition:
        raise CustodyError(code)


def _expect(expected):
    code = "LOCAL_EVIDENCE_EXPECTATION_INVALID"
    _require(type(expected) is LocalEvidencePin and type(expected.subject) is LocalEvidenceSubject
             and identifier(expected.collector_id), code)
    subject = expected.subject
    try:
        for digest in (subject.commit_sha, subject.tree_sha):
            _hex(digest, 40)
        for digest in (subject.lock_sha256, subject.artifact_sha256, expected.manifest_sha256):
            _hex(digest, 64)
    except ValueError:
        raise CustodyError(code) from None


def _document(raw, fields, code):
    try:
        body = decode_json(raw.decode("utf-8"))
    except (EvidenceError, UnicodeError):
        raise CustodyError(code) from None
    _require(type(body) is dict and body.keys() == set(fields)
             and type(body["version"]) is int and body["version"] == 1, code)
    return body


def _snapshot(files):
    code = "LOCAL_EVIDENCE_INVENTORY_INVALID"
    _require(type(files) is dict, code)
    snapshot = files.copy()
    _require(snapshot.keys() == {_MANIFEST, *LOCAL_FILES}, code)
    _require(all(_bounded(raw, _MAX_ARCHIVE if name == "source.tar" else _MAX_MEMBER)
                 for name, raw in snapshot.items()), code)
    return snapshot


def _delivery(files, expected):
    manifest = files[_MANIFEST]
    observed = sha256(manifest)
    _require(compare_digest(observed, expected.manifest_sha256), "LOCAL_EVIDENCE_MANIFEST_PIN_MISMATCH")
    code = "LOCAL_EVIDENCE_DOCUMENT_INVALID"
    document = _document(manifest, _MANIFEST_FIELDS, code)
    _require(document["mode"] == "local-technical", code)
    _require((document["subject"], document["collector_id"]) == (asdict(expected.subject), expected.collector_id)
             and compare_digest(sha256(files["source.tar"]), expected.subject.artifact_sha256),
             "LOCAL_EVIDENCE_SUBJECT_MISMATCH")
    try:
        _inventory(document["files"], files, LOCAL_FILES)
    except CustodyError:
        raise CustodyError("LOCAL_EVIDENCE_FILE_PIN_MISMATCH") from None
    return observed


def _review_digest(raw, pin, expected):
    if raw is None and pin is None:
        return None
    code = "LOCAL_REVIEW_PIN_REQUIRED"
    _require(type(pin) is LocalReviewPin and identifier(pin.reviewer_id) and _bounded(raw, _MAX_MEMBER), code)
    try:
        _hex(pin.review_sha256, 64)
    except ValueError:
        raise CustodyError(code) from None
    _require(pin.reviewer_id != expected.collector_id, "LOCAL_REVIEW_SAME_ACTOR")
    observed = sha256(raw)
    _require(compare_digest(observed, pin.review_sha256), "LOCAL_REVIEW_PIN_MISMATCH")
    code = "LOCAL_REVIEW_DOCUMENT_INVALID"
    document = _document(raw, _REVIEW_FIELDS, code)
    _require(document["method"] == "local-byte-review", code)
    coordinates = (document["reviewer_id"], document["collector_id"],
                   document["manifest_sha256"], document["subject"])
    _require(coordinates == (pin.reviewer_id, expected.collector_id,
                             expected.manifest_sha256, asdict(expected.subject)),
             "LOCAL_REVIEW_SUBJECT_MISMATCH")
    try:
        utc_time(document["observed_at"])
    except (TypeError, ValueError):
        raise CustodyError("LOCAL_REVIEW_CLOCK_INVALID") from None
    return observed


def verify_local_evidence(files: dict[str, bytes], expected: LocalEvidencePin, *,
                          review: bytes | None = None, review_pin: LocalReviewPin | None = None) -> LocalEvidenceReview:
    """Match an exact local delivery and optional separate review byte pin.

    A reader validates the archived Git tree and technical reports separately.
    This function never infers those results, creates reviews or publishes
    evidence to a native store. Review pins cannot come from the delivery.
    """
    _expect(expected)
    manifest = _delivery(_snapshot(files), expected)
    digest = _review_digest(review, review_pin, expected)
    return LocalEvidenceReview(expected.subject, manifest, digest)
