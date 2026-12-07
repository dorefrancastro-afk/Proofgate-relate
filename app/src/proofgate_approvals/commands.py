"""Mutation inputs that carry no caller-supplied actor, grant witness, or clock."""

from dataclasses import dataclass


PACK_APPROVAL_JOURNAL_SCHEMA = "proofgate.pack.approval.v1"


@dataclass(frozen=True)
class Approve:
    action_id: str
    proposal_id: str
    action_revision: int
    payload_hash: str
    valid_to: str | None = None


@dataclass(frozen=True)
class RevokeApproval:
    approval_id: str
    reason: str


@dataclass(frozen=True)
class RevokeAuthority:
    authority_version_id: str
    scope_id: str | None
    invalidate_prior_approvals: bool
    reason: str | None = None
