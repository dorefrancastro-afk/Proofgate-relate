"""Seed and mutate fictional, owner-controlled inputs for two isolated native jury scenarios."""

from contextlib import contextmanager
from dataclasses import asdict, replace
from datetime import UTC, datetime, timedelta
import json
from uuid import uuid4

import test_pg11_document_core as doc
import test_pg11_pack_preparation as fixture
import test_pg35_devops_fixture as dev
from scripts import ce_public_evidence as public
from proofgate.api_protocol import TrustedContext
from proofgate.catalog import SessionCatalog
from proofgate.commands import CommandEnvelope, CommandRejected, ResultStatus
from proofgate.coordinator import CoordinatorConfig, _SessionRuntime
from proofgate_approvals.pack_ledger import ApprovePackAction
from proofgate_execution.local_publication import canonical, digest, owner_lock, _private_directory, _write, read_private
from proofgate_graph import EvidenceBinding, EvidenceOrigin, PublishBoundSourceVersion, RevisionBinding
from proofgate_graph.context import ChangeEvent, _record_event
from proofgate_graph.history import History, Ref
from proofgate_graph.versioned import VersionedStore
from proofgate_packs import load_pack
from proofgate_packs.catalog import ActivatePack, CatalogCoordinator, CatalogSettings
from proofgate_proposals.pack_actions import read_action
from proofgate_proposals.pack_intake import ProposePackAction, ReplacePackAction
from proofgate_resolution.model import AuthorityAnchor
from proofgate_resolution.storage import EvidenceReader
from test_pg08_intake import ACTOR, ACTOR_GRANT
from test_pg09_pack_approvals import _BUYER, _ENGINEER, _SECURITY, grant_id, seed_approvals
from test_pg33_catalog import ANCHOR_ACTOR, ANCHOR_ID, PUBLISHER, PUBLISH_GRANT, SCOPE, authority

OPERATOR = "fixture-local-publisher"
OP_GRANT = "fc-local-publish-grant"
DOC_SOURCE = "fc-local-document-review"
SEC_SOURCE = "fc-local-lifecycle-review"
TEST_SOURCE = "fc-local-artifact-tests"
ROLLBACK = "fc-local-rollback"
PACKS = {"devops": "devops", "document": doc.PACK}
FILES = {"devops": "artifact.json", "document": "document.txt"}
CPYTHON = "cpython-3.13"
ANCHORS = (AuthorityAnchor(ANCHOR_ID, authority("pg33-bootstrap", ANCHOR_ID, ANCHOR_ACTOR, None,
                                                ["PUBLISH_SOURCE"]).content_hash),)


def now():
    return datetime.now(UTC)


def stamp(value):
    return value.isoformat(timespec="microseconds").replace("+00:00", "Z")


def pack(domain):
    return load_pack(dev.PACKS / "2") if domain == "devops" else doc.document_pack()


@contextmanager
def native(root):
    _private_directory(root / "native")
    with SessionCatalog(root / "native") as lease:
        runtime = _SessionRuntime(lease, VersionedStore)
        info = runtime.open()
        try:
            yield runtime.store, runtime.store.versioned_catalog(info.workspace_id), info
        finally:
            runtime.close()


def settings(root):
    sources = {(PUBLISHER, SCOPE): PUBLISH_GRANT, (ACTOR, SCOPE): ACTOR_GRANT}
    sources.update({(actor, SCOPE): grant_id(actor) for actor in (_ENGINEER, _SECURITY, _BUYER)})
    return CatalogSettings(CoordinatorConfig(root / "native"), now, sources, ANCHORS)


def call(owner, cmd, actor, operation):
    session = owner.session
    ctx = TrustedContext(session.workspace_id, session.session_id, actor, frozenset({SCOPE}), operation)
    response = owner.submit(CommandEnvelope(uuid4().hex, session.session_id, cmd), ctx).result(timeout=30)
    if response.status != ResultStatus.SUCCEEDED:
        raise CommandRejected(response.code)
    return response.value


def publish(root, source):
    with native(root) as (store, _, _):
        store.publish_source_version(source)
        when = stamp(now())
        _record_event(History(store), ChangeEvent(
            "local-publish-" + source.source_version_id, "PUBLISH_SOURCE", Ref("SourceVersion", source.source_version_id),
            ANCHOR_ACTOR, when, when, EvidenceReader(store).cutoff() + 1,
            canonical({"authority_version_id": ANCHOR_ID}).decode(),
        ))


def latest(catalog, source):
    rows = catalog._execute(
        "MATCH (s:Source {session_id:$session,source_id:$source})-[:HAS_VERSION]->(v:SourceVersion) "
        "RETURN v.source_version_id AS id,v.sequence AS sequence,v.valid_to AS valid_to,v.raw_content AS raw "
        "ORDER BY sequence DESC LIMIT 1", source=source)
    return rows[0] if rows else None


def current(catalog, domain):
    rows = catalog._execute("MATCH (a:Action {session_id:$session})-[:EXECUTES]->(r:ActionRevision {pack_id:$pack}) "
                            "RETURN a.action_id AS id,a.action_revision AS revision "
                            "ORDER BY revision DESC LIMIT 2", pack=PACKS[domain])
    if not rows or (len(rows) > 1 and rows[0]["revision"] == rows[1]["revision"]):
        raise CommandRejected("AMBIGUOUS_CURRENT_ACTION")
    return read_action(catalog, rows[0]["id"], SCOPE)


def profile(root, domain):
    meta = json.loads(read_private(root / "profile.json"))
    if meta["domain"] != domain or meta["format"] != "proofgate-local-domain-v1":
        raise CommandRejected("WRONG_PROFILE")
    return meta


def doc_bytes(revision):
    return f"ProofGate local demonstration\nDocument edition {revision}\n".encode()


def dep_evidence(artifact_id, after):
    if artifact_id == CPYTHON:
        meta = json.loads((public.DATA / "manifest.json").read_bytes())[1]
        record = public.read_snapshot(public.DATA, meta)["3.13"]
        data = (public.ARTIFACTS / "runtime-3.13.json").read_bytes()
        if json.loads(data)["dependency"] != {"name": "CPython", "branch": "3.13"}:
            raise CommandRejected("DEPENDENCY_METADATA_MISMATCH")
        return data, record["status"] in ("bugfix", "security"), meta["url"], meta["sha256"]
    from proofgate import fc_transitive
    data = fc_transitive.snapshot(artifact_id)
    approved = fc_transitive.dependency_review(artifact_id, after)
    if type(approved) is not bool:
        raise CommandRejected("INVALID_DEPENDENCY_REVIEW")
    evidence = fc_transitive.source_binding(artifact_id, after)
    return data, approved, evidence["url"], evidence["sha256"]


def revision(body):
    return RevisionBinding("fc-local-artifact", "fixture/local-demo", body["target"], body["commit"], body["commit"],
                           body["artifact_digest"], body["artifact_digest"], body["config_revision"],
                           body["environment"])


def bound(root, source, kind, body, payload, valid_to, reference, source_hash, prior=None):
    with native(root) as (_, _, info):
        origin = EvidenceOrigin("fictional_fixture", reference, stamp(now()), source_hash)
        rev = revision(body)
        raw = canonical({"revision": asdict(rev), "origin": asdict(origin), "payload": payload})
        binding = EvidenceBinding(info.workspace_id, info.session_id, SCOPE, rev, origin, digest(raw))
    suffix = 1 if prior is None else prior["sequence"] + 1
    pub = PublishBoundSourceVersion(source, f"{source}-v{suffix}", raw.decode(), digest(raw), kind, SCOPE,
                                    stamp(now()), valid_to, origin.method, supersedes=prior and prior["id"],
                                    evidence_binding=binding)
    publish(root, pub)


def immutable_input(root, data):
    path = root / "inputs" / digest(data)
    _private_directory(path.parent)
    try:
        _write(path, data)
    except FileExistsError:
        if read_private(path) != data:
            raise CommandRejected("ARTIFACT_MISMATCH")


def dev_support(root, body, after=False, withdrawn=False):
    meta = profile(root, "devops")
    data, supported, reference, source_hash = dep_evidence(meta["artifact_id"], after)
    if body["artifact_digest"] != digest(data):
        raise CommandRejected("ARTIFACT_MISMATCH")
    with native(root) as (_, catalog, _):
        prior = latest(catalog, SEC_SOURCE)
    until = meta["valid_to"]
    if prior is None:
        bound(root, TEST_SOURCE, "TEST_REPORT", body, body | {"report_id": TEST_SOURCE, "result": "PASS",
              "coverage_pct": 95, "rollback_source_id": ROLLBACK}, until, "fixture/local-ci", digest(data))
        rollback = fixture.source(ROLLBACK, ROLLBACK + "-v1", "ROLLBACK_PLAN", {
            "plan_id": ROLLBACK, "target": body["target"], "environment": body["environment"],
            "valid_from": meta["created_at"], "valid_to": until})
        publish(root, replace(rollback, origin="fictional_fixture", valid_to=until))
    bound(root, SEC_SOURCE, "SECURITY_REVIEW", body, body | {
        "review_id": SEC_SOURCE, "approved_target": body["target"], "approved": supported and not withdrawn,
        "valid_from": meta["created_at"], "valid_to": until}, until, reference, source_hash, prior)


def document_review(root, body):
    with native(root) as (_, catalog, _):
        prior = latest(catalog, DOC_SOURCE)
    review = fixture.source(DOC_SOURCE, body["review_version_id"], "DOCUMENT_REVIEW",
                            {"document_id": body["document_id"], "reviewed_digest": body["document_digest"]})
    publish(root, replace(review, origin="fictional_fixture", supersedes=prior and prior["id"],
                          valid_from=stamp(now()), valid_to=profile(root, "document")["valid_to"]))


def proposal(root, domain, data, edition, previous=None):
    immutable_input(root, data)
    if domain == "devops":
        body = {"target": "fixture/local-artifact/staging", "commit": digest(data)[:40],
                "artifact_digest": digest(data), "config_revision": "fc-local-only-v1", "environment": "staging"}
        kind = "deploy_application"
    else:
        body = {"document_id": "fc-jury-local-notice", "document_digest": digest(data),
                "review_version_id": f"{DOC_SOURCE}-v{edition}"}
        kind = doc.ACTION
    owner = CatalogCoordinator.start(settings(root))
    try:
        if previous is None:
            call(owner, ActivatePack(pack(domain), SCOPE, None), PUBLISHER, "PUBLISH_PACK")
            cmd = ProposePackAction(PACKS[domain], SCOPE, kind, canonical(body))
            action = call(owner, cmd, ACTOR, "PROPOSE")
        else:
            cmd = ReplacePackAction(previous.action_id, SCOPE, previous.action_revision,
                                    previous.payload_hash, canonical(body))
            action = call(owner, cmd, ACTOR, "REPLACE")
    finally:
        owner.shutdown()
    return action, body


def approve(root, domain, action):
    owner = CatalogCoordinator.start(settings(root))
    try:
        call(owner, ApprovePackAction(action.action_id, action.action_revision, action.payload_hash, SCOPE),
             _ENGINEER if domain == "devops" else _BUYER, "APPROVE")
    finally:
        owner.shutdown()


def initialize(root, domain, artifact_id, after=False):
    if domain == "document" and (artifact_id != CPYTHON or after):
        raise CommandRejected("INVALID_PROFILE")
    data = doc_bytes(1) if domain == "document" else dep_evidence(artifact_id, after)[0]
    root.mkdir(mode=0o700)
    (root / "release").mkdir(mode=0o700)
    with owner_lock(root):
        return _initialize(root, domain, artifact_id, after, data)


def _initialize(root, domain, artifact_id, after, data):
    (root / "inputs").mkdir(mode=0o700)
    created = now()
    _write(root / "profile.json", canonical({"format": "proofgate-local-domain-v1", "domain": domain,
           "artifact_id": artifact_id if domain == "devops" else "fictional-notice", "initial_advisory": after, "created_at": stamp(created),
           "valid_to": stamp(created + timedelta(days=1))}))
    seed_approvals(root / "native")
    grant = authority(OP_GRANT, OP_GRANT + "-v1", OPERATOR, SCOPE, ["VERIFY", "EXECUTE"])
    publish(root, replace(grant, valid_to=stamp(created + timedelta(days=1))))
    action, body = proposal(root, domain, data, 1)
    if domain == "devops":
        dev_support(root, body, after)
    else:
        document_review(root, body)
    approve(root, domain, action)
    return action
