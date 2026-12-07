"""Consume detached evidence in the owner's existing read snapshot."""
from dataclasses import asdict, dataclass

from proofgate_graph.commands import BoundSourceVersionRecord
from proofgate_graph.history import Ref
from proofgate_graph.pg35_authority import (
    AdmissionError, AdmissionPin, ManualTestOriginals, ManualTestPolicy, Publication,
    SplitTestOriginals, SplitTestPolicy, verify_admission,
)
from proofgate_graph.pg35_security_admission import (
    SecurityReviewOriginals, SecurityReviewPolicy, verify_security_admission,
)


@dataclass(frozen=True)
class EvidenceClaim:
    version_id: str
    detached: str
    manual_policy: ManualTestPolicy | SplitTestPolicy | None = None
    originals: ManualTestOriginals | SplitTestOriginals | None = None
    security_policy: SecurityReviewPolicy | None = None
    security_originals: SecurityReviewOriginals | None = None


@dataclass(frozen=True)
class OwnerEvidenceAdmissions:
    """Owner-held custody inputs. Clients and stored evidence cannot supply them."""

    workspace_id: str
    session_id: str
    scope_id: str
    pins: tuple[AdmissionPin, ...]
    claims: tuple[EvidenceClaim, ...]

    def verify(self, version, publications, *, at, cutoff):
        if type(version) is not BoundSourceVersionRecord or len(publications) != 1:
            return None
        binding = version.evidence_binding
        if (binding.workspace_id, binding.session_id, binding.scope_id) != (
            self.workspace_id, self.session_id, self.scope_id,
        ):
            return None
        reviewed, = publications
        event = reviewed.event
        if (reviewed.verdict != "AUTHORIZED" or reviewed.authority_content_hash is None
                or event.event_type != "PUBLISH_SOURCE" or event.target_scope != self.scope_id
                or event.target != Ref("SourceVersion", version.source_version_id)):
            return None
        if type(self.claims) is not tuple or any(type(entry) is not EvidenceClaim for entry in self.claims):
            return None
        matching = tuple(entry for entry in self.claims if entry.version_id == version.source_version_id)
        if len(matching) != 1:
            return None
        entry, = matching
        publication = Publication(event.event_id, event.actor_id, reviewed.authority_version_id,
                                  event.recorded_at, event.effective_at, event.recorded_sequence)
        record = {**asdict(version), "workspace_id": self.workspace_id}
        try:
            if version.kind == "TEST_REPORT" and entry.security_policy is None and entry.security_originals is None:
                return verify_admission(entry.detached, pins=self.pins, binding=binding, record=record,
                                        publication=publication, at=at, cutoff=cutoff,
                                        manual_policy=entry.manual_policy, originals=entry.originals)
            if version.kind == "SECURITY_REVIEW" and entry.manual_policy is None and entry.originals is None:
                return verify_security_admission(entry.detached, pins=self.pins, binding=binding, record=record,
                                                 publication=publication, at=at, cutoff=cutoff,
                                                 policy=entry.security_policy, originals=entry.security_originals)
        except AdmissionError:
            return None
        return None
