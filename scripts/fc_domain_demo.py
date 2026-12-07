"""Operate a local-only DevOps promotion or document publication through its native ProofGate owner."""

import argparse
from datetime import timedelta
import json
import os
from pathlib import Path
import sys
from uuid import uuid4

from scripts import fc_domain_context as ctx
from proofgate.commands import CommandRejected
from proofgate.workspace import canonical_root
from proofgate_evaluation.coordinator import _grant
from proofgate_evaluation.pack_decisions import pack_check_ids, persist_pack_evaluation
from proofgate_evaluation.pack_preparation import BoundEvidenceSource, prepare_pack_evaluation
from proofgate_execution.local_publication import (canonical, corroborate, digest, history_proves, owner_lock, read_private,
                                                  read_publication, _commit_publication, _private_directory)
from proofgate_execution.pack_ledger import pack_effect_ids, pack_key_binding
from proofgate_packs.catalog import CompileCatalogPlan, _resolve_catalog
from proofgate_proposals.operations import _require_open_action
from proofgate_proposals.pack_actions import _canonical_body
from proofgate_provenance.pack_contract import EvidenceCut, build_pack_coverage_plan
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import owner_cut


def advisory_active(catalog, meta):
    return meta["initial_advisory"] or bool(catalog._execute(
        "MATCH (m:JuryAdvisoryPublication {session_id:$session}) RETURN m.artifact AS artifact"))


def verify(catalog, reader, cut, domain, action, body, meta):
    auth = _grant(reader, ctx.OP_GRANT, ctx.OPERATOR, "VERIFY", ctx.SCOPE,
                  cut.effective_at, cut.recorded_sequence, ctx.ANCHORS)
    _require_open_action(reader.history, {"action_id": action.action_id, "state": action.state})
    if action.pack_digest != ctx.pack(domain).digest:
        raise CommandRejected("LOCAL_POLICY_MISMATCH")
    command = CompileCatalogPlan(action.pack_id, ctx.SCOPE, action.action_type, body.get("environment"))
    plan = _resolve_catalog(catalog, command, cut, reader, ctx.ANCHORS)
    if plan.pack_digest != action.pack_digest:
        raise CommandRejected("LOCAL_POLICY_MISMATCH")
    sources, binding = (), None
    if domain == "devops":
        review = ctx.latest(catalog, ctx.SEC_SOURCE)
        report = ctx.latest(catalog, ctx.TEST_SOURCE)
        if not review or not report:
            raise CommandRejected("MISSING_LOCAL_EVIDENCE")
        after = advisory_active(catalog, meta)
        data, allowed, ref, source_hash = ctx.dep_evidence(meta["artifact_id"], after)
        raw = json.loads(review["raw"])
        if (digest(data) != body["artifact_digest"] or ref != raw["origin"]["reference"]
                or source_hash != raw["origin"]["manifest_sha256"] or (not allowed and raw["payload"]["approved"])):
            raise CommandRejected("DEPENDENCY_EVIDENCE_MISMATCH")
        binding = ctx.revision(body)
        sources = (BoundEvidenceSource("test_report", ctx.TEST_SOURCE, report["id"]),
                   BoundEvidenceSource("security_review", ctx.SEC_SOURCE, review["id"]))
    prepared = prepare_pack_evaluation(catalog, action, plan, cut, ctx.ANCHORS, sources=sources,
                                       required_binding=binding)
    did = uuid4().hex
    evidence_cut = EvidenceCut(action.workspace_id, action.session_id, action.scope_id,
                               plan.effective_at, cut.recorded_sequence)
    coverage = build_pack_coverage_plan(
        action, plan, did, pack_check_ids(plan, did), evidence=dict(prepared.evidence), evidence_cut=evidence_cut,
        approvals=prepared.approval_snapshot, approval_grants=dict(prepared.approval_grants), required_binding=binding)
    return persist_pack_evaluation(catalog, prepared, coverage, principal_id=ctx.OPERATOR, authority_ids=auth)


def action_summary(action, body):
    return {"action_id": action.action_id, "revision": action.action_revision, "payload_sha256": action.payload_hash,
            "artifact_sha256": body.get("artifact_digest", body.get("document_digest"))}


def recover_publication(root, domain, catalog, binding):
    rid, eid, _ = pack_effect_ids(binding)
    recovered = None
    for name in os.listdir(root / "release"):
        if name.startswith(".prepare-"):
            continue
        existing = read_publication(root, name, ctx.FILES[domain])
        history_proves(catalog, existing)
        if existing["key_hash"] == binding.key_hash and existing["fingerprint"] != binding.fingerprint:
            raise CommandRejected("IDEMPOTENCY_KEY_CONFLICT")
        if existing["effect_id"] == eid:
            if existing["fingerprint"] != binding.fingerprint or existing["receipt_id"] != rid:
                raise CommandRejected("UNPROVEN_LOCAL_RECEIPT")
            recovered = existing
    if recovered is not None:
        corroborate(catalog, recovered)
    elif catalog._execute("MATCH (r:JuryLocalReceipt {session_id:$session,effect_id:$eid}) "
                          "RETURN r.receipt_id AS id", eid=eid):
        raise CommandRejected("MISSING_LOCAL_EFFECT")
    return recovered


def enforce(root, domain, operation, expected, key):
    meta = ctx.profile(root, domain)
    with ctx.native(root) as (store, catalog, _):
        with store._transaction():
            action = ctx.current(catalog, domain)
            body = _canonical_body(action)
            result = action_summary(action, body)
            if expected is not None and expected != action.payload_hash:
                raise CommandRejected("PAYLOAD_CHANGED")
            if operation == "inspect":
                return result | {"status": action.state, "domain": domain, "profile": meta["artifact_id"]}
            reader = EvidenceReader(store)
            cut = owner_cut(reader, ctx.now)
            binding = pack_key_binding(action, ctx.OPERATOR, ("local_publication_" + domain, 1),
                                       key or "local-" + action.payload_hash)
            rid, eid, _ = pack_effect_ids(binding)
            if operation in ("execute", "recover"):
                grants = _grant(reader, ctx.OP_GRANT, ctx.OPERATOR, "EXECUTE", ctx.SCOPE,
                                cut.effective_at, cut.recorded_sequence, ctx.ANCHORS)
                recovered = recover_publication(root, domain, catalog, binding)
                if recovered is not None:
                    return result | {"status": "EXISTING", "receipt": recovered}
                if operation == "recover":
                    return result | {"status": "ABSENT"}
            _private_directory(root / "inputs")
            data = read_private(root / "inputs" / result["artifact_sha256"])
            if digest(data) != result["artifact_sha256"]:
                raise CommandRejected("ARTIFACT_MISMATCH")
            decision = verify(catalog, reader, cut, domain, action, body, meta)
            result.update(decision=decision.status, decision_id=decision.decision_id,
                          checks={row["rule"]: row["outcome"] for row in catalog._execute(
                              "MATCH (d:Decision {session_id:$session,decision_id:$id})-[:DEPENDS_ON]->(c:CheckResult) "
                              "RETURN c.rule_id AS rule,c.outcome AS outcome", id=decision.decision_id)},
                          reasons=sorted({item["code"] for item in decision.obligations}))
            if operation == "verify" or decision.status != "VALIDATED" or not decision.coverage.complete:
                return result | {"status": decision.status}
            (row,) = catalog._execute("MATCH (d:Decision {session_id:$session,decision_id:$decision}) "
                                      "RETURN d.evaluation_contract_sha256 AS sha", decision=decision.decision_id)
            ticket = action_summary(action, body) | {
                "format": "proofgate-local-receipt-v1", "domain": domain, "workspace_id": action.workspace_id,
                "session_id": action.session_id, "receipt_id": rid, "effect_id": eid, "fingerprint": binding.fingerprint,
                "key_hash": binding.key_hash, "scope": action.scope_id, "principal": ctx.OPERATOR,
                "grant_versions": list(grants), "decision_id": decision.decision_id, "decision_proof_sha256": row["sha"],
                "authorized_at": decision.effective_at,
                "expires_at": min(meta["valid_to"], ctx.stamp(ctx.now() + timedelta(seconds=30))),
                "cutoff": decision.knowledge_cutoff_sequence,
                "policy_sha256": action.pack_digest, "file": ctx.FILES[domain],
            }
            catalog._execute(
                "MATCH (d:Decision {session_id:$session,decision_id:$decision}) "
                "CREATE (p:JuryPublicationAuthorization {session_id:$session,decision_id:$decision,receipt_json:$ticket})"
                "-[:DEPENDS_ON]->(d) RETURN p.decision_id AS id",
                decision=decision.decision_id, ticket=canonical(ticket).decode())
        # The owner retains the native catalog lease after committing the decision and its authorization.
        _commit_publication(root, catalog, ticket, data)
        with store._transaction():
            corroborate(catalog, ticket)
        return result | {"status": "CREATED", "receipt": ticket}


def change(root, domain, state):
    meta = ctx.profile(root, domain)
    with ctx.native(root) as (store, catalog, _):
        with store._read_transaction():
            action = ctx.current(catalog, domain)
            body = _canonical_body(action)
            latest = ctx.latest(catalog, ctx.SEC_SOURCE if domain == "devops" else ctx.DOC_SOURCE)
    if domain == "devops":
        transitive = meta["artifact_id"] != ctx.CPYTHON
        if transitive:
            with ctx.native(root) as (store, catalog, _):
                with store._transaction():
                    active = advisory_active(catalog, meta)
                    if active and state == "valid":
                        raise CommandRejected("CANNOT_ROLL_BACK_PUBLIC_ADVISORY")
                    if not active and state == "invalid":
                        from proofgate import fc_transitive
                        fact = fc_transitive.metadata()["advisory"]
                        fc_transitive.advisory()
                        catalog._execute("CREATE (m:JuryAdvisoryPublication {session_id:$session,artifact:$artifact,"
                                         "source_sha256:$hash,source_url:$url}) RETURN m.artifact AS id",
                                         artifact=meta["artifact_id"], hash=fact["sha256"], url=fact["url"])
            after = active or state == "invalid"
            _, supported, ref, source_hash = ctx.dep_evidence(meta["artifact_id"], after)
            raw = json.loads(latest["raw"])
            if (raw["origin"]["reference"], raw["origin"]["manifest_sha256"], raw["payload"]["approved"]) != (
                    ref, source_hash, supported):
                ctx.dev_support(root, body, after=after)
        else:
            ctx.dev_support(root, body, withdrawn=state == "invalid")
    elif state == "invalid":
        edition = action.action_revision + 1
        action, body = ctx.proposal(root, domain, ctx.doc_bytes(edition), edition, action)
    elif latest["id"] != body["review_version_id"]:
        ctx.document_review(root, body)
        ctx.approve(root, domain, action)
    return action_summary(action, body) | {"status": "UPDATED"}


def operate(operation, root, domain, *, state=None, expected=None, key=None, artifact_id=ctx.CPYTHON, advisory=False):
    root = canonical_root(root)
    if domain not in ctx.PACKS:
        raise CommandRejected("UNKNOWN_DOMAIN")
    if operation == "init":
        action = ctx.initialize(root, domain, artifact_id, advisory)
        return action_summary(action, _canonical_body(action)) | {"status": "PROPOSED"}
    with owner_lock(root):
        if operation == "change" and state in ("valid", "invalid"):
            return change(root, domain, state)
        if operation in ("verify", "execute", "inspect", "recover"):
            return enforce(root, domain, operation, expected, key)
    raise CommandRejected("INVALID_OPERATION")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("operation", choices=("init", "change", "verify", "execute", "inspect", "recover"))
    p.add_argument("root", type=Path)
    p.add_argument("domain", choices=ctx.PACKS)
    p.add_argument("--state", choices=("valid", "invalid"))
    p.add_argument("--expected-payload")
    p.add_argument("--key")
    p.add_argument("--artifact-id", default=ctx.CPYTHON)
    p.add_argument("--advisory-published", action="store_true")
    args = p.parse_args()
    try:
        result = operate(args.operation, args.root, args.domain, state=args.state, expected=args.expected_payload,
                         key=args.key, artifact_id=args.artifact_id, advisory=args.advisory_published)
    except (CommandRejected, OSError, ValueError) as error:
        print(json.dumps({"status": "REJECTED", "reason": getattr(error, "code", type(error).__name__)}))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
