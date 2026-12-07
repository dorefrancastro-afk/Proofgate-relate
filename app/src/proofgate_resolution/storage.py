"""Read the immutable PG-06 graph on the coordinator's Relate snapshot."""
import json

from proofgate.commands import CommandRejected
from proofgate_graph.context import _number, _text as nonempty
from proofgate_graph.history import History, Link, Ref
from proofgate_graph.procurement import proposal_ref
from proofgate_graph.validation import utc_time

from .model import EvidenceEvent, Requirement, ScopeRevision


_EVENT_TYPES = {
    "PUBLISH_SOURCE": {"SourceVersion", "ScopeRegistry"},
    "REVOKE_SOURCE": {"SourceVersion", "Source", "ScopeRegistry"},
    "REVOKE_AUTHORITY": {"SourceVersion", "Source"},
}
_DYNAMIC_KINDS = {"QUOTE": "QUOTE", "SUPPLIER": "SUPPLIER", "CERTIFICATE": "CERTIFICATE"}
_SOURCE_KINDS = {"POLICY", "QUOTE", "SUPPLIER", "CERTIFICATE", "AUTHORITY"}



def document(raw):
    decoded = json.loads(raw)
    if not isinstance(decoded, dict):
        raise ValueError("Expected structured evidence")
    return decoded


def _source_ids(data):
    if set(data) == {"kind", "source_id"}:
        return (nonempty(data["source_id"]),)
    if set(data) != {"kind", "source_ids"} or not isinstance(data["source_ids"], list):
        raise ValueError("Static rule requires explicit source identities")
    identities = tuple(nonempty(source) for source in data["source_ids"])
    if not identities or len(set(identities)) != len(identities):
        raise ValueError("Rule source identities must be nonempty and unique")
    return identities


def _requirement(rule_id, data):
    if not isinstance(data, dict) or data.get("kind") not in _SOURCE_KINDS:
        raise ValueError("Invalid rule's evidence kind")
    kind = data["kind"]
    if "binding" in data and data["binding"] != "SOURCE":
        binding = data["binding"]
        if _DYNAMIC_KINDS.get(binding) != kind or set(data) != {"kind", "binding"}:
            raise ValueError("Unknown or inconsistent dynamic binding")
        return Requirement(rule_id, kind, binding)
    sources = _source_ids({key: value for key, value in data.items() if key != "binding"})
    return Requirement(rule_id, kind, source_id=sources[0], alternative_source_ids=sources[1:])


def _rules(row):
    rules = json.loads(row["rules"])
    selector = document(row["selector"])
    if not isinstance(rules, list) or not rules:
        raise ValueError("Missing mandatory scope rules")
    identities = tuple(nonempty(rule) for rule in rules)
    if len(set(identities)) != len(identities):
        raise ValueError("Duplicate mandatory scope rules")
    requirements = selector.get("requirements")
    if not isinstance(requirements, dict) or set(identities) != requirements.keys():
        raise ValueError("Scope rules and selector differ")
    return tuple(_requirement(rule_id, requirements[rule_id]) for rule_id in identities)


def _action_binding(history, command):
    action_ref = Ref("Action", nonempty(command.action_id))
    action = history.require(action_ref)
    target = proposal_ref(action["proposal_id"], action["action_revision"])
    if history.links(action_ref, "EXECUTES") != (Link("EXECUTES", target),):
        raise CommandRejected("INTEGRITY_ERROR")
    proposal = history.require(target)
    binding = (command.action_revision, command.scope_id, action["payload_hash"])
    reference = (proposal["action_revision"], proposal["scope_id"], proposal["payload_hash"])
    if type(command.action_revision) is not int or action["action_revision"] != command.action_revision:
        raise CommandRejected("VERSION_CONFLICT")
    if binding != reference:
        raise CommandRejected("VERSION_CONFLICT")
    return proposal


class EvidenceReader:
    def __init__(self, store):
        self.store = store
        self.history = History(store)
        self._versions = {}

    def cutoff(self):
        row = self.history.query(
            "MATCH (e:ChangeEvent {session_id:$session}) "
            "RETURN coalesce(max(e.recorded_sequence), 0) AS sequence",
            {"session": self.history.session_id},
        )[0]
        return row["sequence"]

    def action(self, command):
        return _action_binding(self.history, command)

    def version(self, identity):
        if identity not in self._versions:
            self._versions[identity] = self.store._find_version(identity)
        return self._versions[identity]

    def _require_version(self, identity):
        version = self.version(identity)
        if version is None:
            raise ValueError("Missing version named by the event log")
        return version

    def versions(self, filters, known=None):
        rows = self.history.find("SourceVersion", filters)
        identities = (row["source_version_id"] for row in rows)
        return tuple(self._require_version(identity) for identity in identities if known is None or identity in known)

    def _scope_revision(self, row):
        rules = _rules(row)
        references = self.history.links(Ref("ScopeRegistry", row["scope_revision_id"]), "REQUIRES")
        linked = {edge.target.id for edge in references}
        expected = {
            source_id for rule in rules if rule.binding == "SOURCE"
            for source_id in (rule.source_id, *rule.alternative_source_ids)
        }
        if linked != expected:
            raise ValueError("Declared rule sources differ from scope evidence")
        return ScopeRevision(row["scope_revision_id"], row["scope_id"], rules)

    def scopes(self, scope_id, known):
        rows = self.history.find("ScopeRegistry", {"scope_id": nonempty(scope_id)})
        return tuple(self._scope_revision(row) for row in rows if row["scope_revision_id"] in known)

    def _target(self, identity, kind):
        links = self.history.links(Ref("ChangeEvent", identity), "TARGETS")
        if len(links) != 1 or links[0].target.label not in _EVENT_TYPES[kind]:
            raise ValueError("Unknown event topology")
        return links[0].target

    def _target_scope(self, target, kind, details):
        if target.label == "ScopeRegistry":
            return self.history.require(target)["scope_id"]
        if target.label == "Source":
            self.history.require(target)
            return None
        return self._version_scope(self._require_version(target.id), kind, details)

    def _version_scope(self, version, kind, details):
        if kind == "REVOKE_AUTHORITY" and version.kind != "AUTHORITY":
            raise ValueError("Authority revocation targets a non-authority version")
        if "scope_revision_id" in details:
            scope = self.history.require(Ref("ScopeRegistry", details["scope_revision_id"]))["scope_id"]
            if (kind, scope, version.kind) != ("PUBLISH_SOURCE", version.scope_id, "POLICY"):
                raise ValueError("Combined publication has incompatible scope evidence")
        return version.scope_id

    def _event(self, row):
        sequence = _number(row.get("recorded_sequence"))
        kind = row["event_type"]
        target = self._target(row["event_id"], kind)
        raw = document(row["details"])
        scope = self._target_scope(target, kind, raw)
        effective_at = utc_time(row["effective_at"])
        if kind == "PUBLISH_SOURCE" and target.label == "SourceVersion" and "scope_revision_id" in raw:
            if effective_at < utc_time(self._require_version(target.id).valid_from):
                raise ValueError("A combined scope publication precedes its policy validity")
        return EvidenceEvent(
            row["event_id"], kind, target, row["actor_id"], effective_at,
            utc_time(row["recorded_at"]), sequence, raw, scope,
        )

    def events(self, cutoff):
        rows = self.history.query(
            "MATCH (e:ChangeEvent {session_id:$session}) "
            "WHERE e.recorded_sequence <= $cutoff "
            "OR (e.recorded_sequence IS NULL AND e.event_type IN $event_types) "
            "RETURN properties(e) AS record ORDER BY e.recorded_sequence",
            {"session": self.history.session_id, "cutoff": cutoff, "event_types": sorted(_EVENT_TYPES)},
        )
        return tuple(
            self._event(row["record"]) for row in rows if row["record"]["event_type"] in _EVENT_TYPES
        )
