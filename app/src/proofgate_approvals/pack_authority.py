"""Derive the approval subject and role witnesses from immutable native records."""
from dataclasses import dataclass
import json

from proofgate.commands import CommandRejected
from proofgate_graph.commands import SourceVersionRecord
from proofgate_graph.source_binding import _reject_constant, _unique_keys
from proofgate_packs.registry import ROLE_OPERATIONS
from proofgate_proposals.operations import _digest, _json
from proofgate_proposals.pack_actions import PackAction, _canonical_body, read_action
from proofgate_resolution.model import ResolveAuthority
from proofgate_resolution.resolution import Resolution


APPROVE = "APPROVE"
REVOKE = "REVOKE_APPROVAL"
_TARGET_FIELDS = (
    "workspace_id", "session_id", "scope_id", "action_id", "revision_id", "action_revision",
    "payload_hash", "pack_id", "pack_version", "pack_digest",
)
_GRANT_FIELDS = {"actor_id", "operations", "principal_type", "roles"}


@dataclass(frozen=True)
class ApprovalSubject:
    action: PackAction
    role_policy: dict
    revision_binding: str

    def fields(self):
        return {name: getattr(self.action, name) for name in _TARGET_FIELDS} | {
            "revision_binding": self.revision_binding,
        }

    def roles_for(self, roles, operation):
        result = []
        for role in roles:
            setting = self.role_policy.get(role)
            if setting and self.action.scope_id in setting["scopes"] and operation in setting["operations"]:
                result.append(role)
        if not result:
            raise CommandRejected("UNAUTHORIZED")
        return tuple(sorted(result))


@dataclass(frozen=True)
class ApprovalGrant:
    version: SourceVersionRecord
    roles: tuple[str, ...]
    authority_ids: tuple[str, ...]
    event_ids: tuple[str, ...]


def bound_action(catalog, command):
    if type(command.action_revision) is not int or not 1 <= command.action_revision < 2**63:
        raise CommandRejected("INVALID_COMMAND")
    if not _digest(command.payload_hash):
        raise CommandRejected("INVALID_COMMAND")
    action = read_action(catalog, command.action_id, command.scope_id)
    if (action.action_revision, action.payload_hash) != (command.action_revision, command.payload_hash):
        raise CommandRejected("PAYLOAD_CHANGED")
    return action


def approval_subject(catalog, action):
    from proofgate_packs.catalog import _stored_pack

    if type(action) is not PackAction or read_action(catalog, action.action_id, action.scope_id) != action:
        raise CommandRejected("INTEGRITY_ERROR")
    pack = _stored_pack(catalog, {"pack_id": action.pack_id, "version": action.pack_version, "digest": action.pack_digest})
    if pack is None:
        raise CommandRejected("CATALOG_INTEGRITY")
    try:
        entry = pack.manifest["action_types"][action.action_type]
        schema = pack.documents[entry["schema"]]
        authority = pack.documents[pack.manifest["authority"]]
        body = _canonical_body(action)
        fields = set(schema["resource_key"]) | set(schema["material_fields"])
        revision_binding = _json({key: body[key] for key in fields if key in body})
    except (KeyError, TypeError, ValueError) as error:
        raise CommandRejected("CATALOG_INTEGRITY") from error
    if action.scope_id not in entry["scopes"]:
        raise CommandRejected("CATALOG_INTEGRITY")
    return ApprovalSubject(action, authority["roles"], revision_binding)


def _human_roles(version, actor, scope):
    try:
        data = json.loads(version.raw_content, object_pairs_hook=_unique_keys, parse_constant=_reject_constant)
        if not isinstance(data, dict) or set(data) != _GRANT_FIELDS:
            raise ValueError("Invalid typed grant")
        if (data["actor_id"], data["principal_type"], version.kind, version.scope_id, version.origin) != (
                actor, "human", "AUTHORITY", scope, "fictional_fixture"):
            raise ValueError("Invalid approval authority class")
        return _role_ids(data["roles"])
    except (TypeError, ValueError) as error:
        raise CommandRejected("UNAUTHORIZED") from error


def _role_ids(roles):
    if not isinstance(roles, list) or not roles:
        raise ValueError("Missing role identifiers")
    if any(type(role) is not str or role not in ROLE_OPERATIONS for role in roles):
        raise ValueError("Invalid role identifiers")
    if "agent" in roles or len(roles) != len(set(roles)):
        raise ValueError("Invalid role assignment")
    return tuple(roles)


def resolve_approval_grant(reader, subject, source_id, actor, operation, at, cutoff, anchors):
    scope = subject.action.scope_id
    resolution = Resolution(reader, at, cutoff, anchors, historical=True)
    result = resolution.authority(ResolveAuthority(source_id, actor, operation, scope))
    if result.status != "RESOLVED" or result.selected_version_id is None:
        raise CommandRejected("UNAUTHORIZED")
    version = reader.version(result.selected_version_id)
    if version is None:
        raise CommandRejected("INTEGRITY_ERROR")
    roles = subject.roles_for(_human_roles(version, actor, scope), operation)
    authorities = tuple(sorted({result.selected_version_id, *result.authority_version_ids}))
    return ApprovalGrant(version, roles, authorities, result.event_ids)
