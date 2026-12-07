"""Load the authenticated fictional fixtures and import them through the native services."""

from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
from uuid import NAMESPACE_URL, uuid5

from proofgate_approvals import ApprovalCoordinator, Approve
from proofgate_execution import PublishChange, RevokeSource
from proofgate_graph import GraphCoordinator, PublishSourceVersion
from proofgate_graph.context import AgentRun, ChangeEvent, ScopeRegistry
from proofgate_graph.history import Ref
from proofgate_graph.procurement import Action
from proofgate_proposals import PurchaseInput
from proofgate_proposals.canonical import canonicalize_purchase
from proofgate_resolution import AuthorityAnchor


_MANIFEST_HASH = "3ed4ed62a63dafbdc696d39bf8f74653da4b8a4c8666b438117514edb8e79df2"
_BASE_PATH = "base/taller-norte.json"
_ORACLE_PATH = "expected/results.json"
_PATHS = (_BASE_PATH, "cases/protocols.json", _ORACLE_PATH)
_PUBLISHER = "publisher"


def _json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


@dataclass(frozen=True)
class FixtureBundle:
    base: dict
    oracle: dict
    version: str
    anchors: tuple[AuthorityAnchor, ...]
    authority_sources: tuple[tuple[str, str], ...]

    def scenario(self, name: str) -> dict:
        for scenario in self.base["sessions"]:
            if scenario["session_id"] == name:
                return scenario
        raise ValueError(f"Unknown PG-03 replay scenario: {name}")


def _fixture_directory():
    return Path(__file__).resolve().parents[3] / "pg03" / "fixtures"


def _verified_documents(root):
    raw_manifest = (root / "manifest.json").read_bytes()
    if sha256(raw_manifest).hexdigest() != _MANIFEST_HASH:
        raise ValueError("PG-03 fixture manifest SHA-256 does not match the verified snapshot")
    manifest = json.loads(raw_manifest)
    files = {entry["path"]: entry for entry in manifest["files"]}
    bundle = sha256()
    documents = {}
    for name in _PATHS:
        raw = (root / name).read_bytes()
        entry = files[name]
        if (len(raw), sha256(raw).hexdigest()) != (entry["bytes"], entry["sha256"]):
            raise ValueError(f"PG-03 fixture failed size or SHA-256 verification: {name}")
        bundle.update(name.encode("utf-8") + b"\0" + raw)
        documents[name] = json.loads(raw)
    if bundle.hexdigest() != manifest["bundle_sha256"]:
        raise ValueError("PG-03 fixture bundle SHA-256 does not match the verified snapshot")
    return documents, manifest["fixture_version"]


def _source(row, version, *, supersedes=None):
    content = _json(row["data"])
    return PublishSourceVersion(
        row["source_id"], row["source_version_id"], content,
        sha256(content.encode("utf-8")).hexdigest(), row["kind"], row["data"].get("scope_id"),
        row["valid_from"], row["valid_to"], f"fixture:PG03-v{version}", supersedes,
    )


def load_fixture() -> FixtureBundle:
    documents, version = _verified_documents(_fixture_directory())
    base, oracle = documents[_BASE_PATH], documents[_ORACLE_PATH]
    authorities = [source for source in base["sources"] if source["kind"] == "AUTHORITY"]
    subjects = tuple((source["data"]["actor_id"], source["source_id"]) for source in authorities)
    (authority,) = [row for row in authorities if row["data"]["actor_id"] == _PUBLISHER]
    publisher = _source(authority, version)
    anchors = (AuthorityAnchor(publisher.source_version_id, publisher.content_hash),)
    if base["fictional"] is not True:
        raise ValueError("PG-16 replay requires a fictional fixture")
    return FixtureBundle(base, oracle, version, anchors, subjects)


def _sources(bundle):
    return {row["source_version_id"]: row for row in bundle.base["sources"]}


def _scope(bundle, scope_revision_id, sources):
    prior = {}
    for row in bundle.base["scope_registries"]:
        scope_id = row["scope_id"]
        revision = prior.get(scope_id, 0) + 1
        prior[scope_id] = revision
        if row["scope_revision_id"] == scope_revision_id:
            policy = sources[row["policy_version_id"]]
            logical_id = policy["source_id"]
            requirements = _requirements(bundle, logical_id)
            scope = ScopeRegistry(
                scope_revision_id, scope_id, revision, _json(list(requirements)),
                _json({"requirements": requirements}), (logical_id,),
            )
            return scope, policy
    raise ValueError(f"Unknown PG-03 scope revision: {scope_revision_id}")


def _requirements(bundle, policy_id):
    # The evaluator derives distinct approval requirements from the selected policy.
    requirements = {"policy": {"source_id": policy_id, "kind": "POLICY"}}
    return {**requirements, **{
        rule: {"binding": rule.upper(), "kind": rule.upper()}
        for rule in bundle.base["required_checks"] if rule not in {"policy", "distinct_approvals"}
    }}


def _publish_initial(runtime, worker, anchor, target, at, sequence):
    event = ChangeEvent(
        f"fixture-publish-{target.label}-{target.id}", "PUBLISH_SOURCE", target,
        _PUBLISHER, at, at, sequence, _json({"authority_version_id": anchor}),
    )
    runtime.send(worker, event, actor=_PUBLISHER, setup=True)


def _seed_sources(runtime, worker, bundle, scenario):
    sources = _sources(bundle)
    (anchor,) = bundle.anchors
    anchor_id = anchor.version_id
    initial = scenario["initial_source_version_ids"]
    if anchor_id not in initial:
        raise ValueError("PG-03 fixture omitted the trusted publisher authority")
    ordered = [anchor_id, *(key for key in initial if key != anchor_id)]
    for sequence, identity in enumerate(ordered, 1):
        row = sources[identity]
        runtime.send(worker, _source(row, bundle.version), actor=_PUBLISHER, setup=True)
        _publish_initial(runtime, worker, anchor_id, Ref("SourceVersion", identity), row["valid_from"], sequence)
    for sequence, identity in enumerate(scenario["initial_scope_revision_ids"], len(ordered) + 1):
        scope, policy = _scope(bundle, identity, sources)
        runtime.send(worker, scope, actor=_PUBLISHER, setup=True)
        _publish_initial(runtime, worker, anchor_id, Ref("ScopeRegistry", identity),
                         policy["valid_from"], sequence)


def _replay_id(session_id, identity):
    return uuid5(NAMESPACE_URL, _json(["proofgate.replay.v1", session_id, identity])).hex


def _purchase(row):
    expected = row["payload"]
    purchase = PurchaseInput.from_mapping({
        key: value for key, value in expected.items() if key not in {"amount_cents", "schema_version"}
    })
    canonical = canonicalize_purchase(purchase)
    if canonical.payload_hash != row["payload_hash"] or json.loads(canonical.canonical_payload) != expected:
        raise ValueError("PG-03 saved purchase does not match its canonical payload and SHA-256")
    return purchase


def _import_proposal(runtime, worker, row, run_id):
    action_id = _replay_id(runtime.session_id, row["action_id"])
    proposal_id = _replay_id(runtime.session_id, row["proposal_id"])
    revision = row["action_revision"]
    proposal = _purchase(row).to_proposal(proposal_id, revision, run_id)
    persisted = runtime.send(worker, proposal, setup=True)
    action = runtime.send(worker, Action(action_id, proposal_id, revision), setup=True)
    if persisted["payload_hash"] != row["payload_hash"] or action["payload_hash"] != persisted["payload_hash"]:
        raise ValueError("Persisted replay action and proposal do not match the PG-03 payload")
    return {**persisted, **action}


def _seed_approvals(runtime, scenario, native):
    with runtime.worker(ApprovalCoordinator) as worker:
        for row in sorted(scenario["approvals"], key=lambda approval: approval["valid_from"]):
            action = native[row["proposal_id"]]
            fields = "action_revision", "payload_hash"
            if any(action[key] != row[key] for key in fields) or row["intent"] != "APPROVE":
                raise ValueError("PG-03 approval does not bind the exact saved proposal")
            runtime.set_time(row["valid_from"])
            result = runtime.send(worker, Approve(
                action["action_id"], action["proposal_id"], action["action_revision"],
                action["payload_hash"], row["valid_to"],
            ), actor=row["actor_id"], request_id=row["approval_id"])
            if (result["authority_version_id"], result["valid_from"]) != (
                row["authority_version_id"], row["valid_from"],
            ):
                raise ValueError("Persisted replay approval does not match the PG-03 grant and start time")


def seed_replay(runtime, bundle: FixtureBundle, scenario_name: str) -> dict:
    """Create the saved actions and their original approvals in the open session."""
    scenario = bundle.scenario(scenario_name)
    baseline = bundle.base["clock"]["t0"]
    runtime.set_time(baseline)
    with runtime.worker(GraphCoordinator) as worker:
        _seed_sources(runtime, worker, bundle, scenario)
        run_id = _replay_id(runtime.session_id, scenario_name)
        runtime.send(worker, AgentRun(run_id, "replay"), setup=True)
        native = {
            row["proposal_id"]: _import_proposal(runtime, worker, row, run_id)
            for row in scenario["proposals"]
        }
    try:
        _seed_approvals(runtime, scenario, native)
    finally:
        runtime.set_time(baseline)
    return {row["order_id"]: row for row in native.values()}


def stage_change(runtime, bundle: FixtureBundle, scenario_name: str):
    """Prepare a draft when required and return the actual command for the scenario event."""
    (event,) = bundle.scenario(scenario_name)["events"]
    version_id = event["source_version_id"]
    match event["command"]:
        case "PUBLISH_SOURCE":
            scope_revision_id = event["scope_revision_id"]
            sources = _sources(bundle)
            draft = _source(sources[version_id], bundle.version, supersedes=event["supersedes_version_id"])
            scope, _ = _scope(bundle, scope_revision_id, sources)
            with runtime.worker(GraphCoordinator) as worker:
                runtime.send(worker, draft, actor=_PUBLISHER, setup=True)
                runtime.send(worker, scope, actor=_PUBLISHER, setup=True)
            command = PublishChange(version_id, scope_revision_id)
        case "REVOKE_SOURCE":
            command = RevokeSource(Ref("SourceVersion", version_id))
        case _:
            raise ValueError("Unsupported PG-03 replay event")
    return command, event["effective_at"], event["principal_id"]
