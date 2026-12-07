"""Read recorded rule details in the neutral fixture's closed VERIFY."""

from dataclasses import asdict
from hashlib import sha256
import re

from proofgate.commands import CommandRejected
from proofgate_evaluation.persistence import _decode_edges
from proofgate_evidence.integrity import EvidenceError, decode_json, reject_sensitive
from proofgate_graph.source_binding import _hex
from proofgate_provenance.pack_coverage import PackRouteComparison, validate_complete_verify_routes

from .demo_v2 import _PACK, _canonical


_RULE = "exact_document_review"
_APPROVAL_RULE = "reviewer_intent"
_APPROVAL_CONTRADICTION = "RECORDED_APPROVAL_CONTRADICTION"
_RULE_VERSION = 1
_REVISION = ("revision_id", "action_revision", "payload_hash")
_CUT = ("effective_at", "knowledge_cutoff_sequence")
_BINDING = ("action_id", *_REVISION, "decision_id", *_CUT)
_CONTEXT = ("workspace_id", "session_id", "scope_id")
_DISPLAY_CUT = ("decision_id", *_CUT)
_SOURCE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")


def _same(actual, expected, keys):
    return all(type(actual.get(key)) is type(expected[key]) and actual[key] == expected[key] for key in keys)


def _pinned_record(raw, digest):
    if type(raw) is not str or len(raw) > 4096 or sha256(raw.encode()).hexdigest() != digest:
        raise ValueError("Native fixture record was not corroborated")
    record = decode_json(raw)
    if type(record) is not dict:
        raise ValueError("Native fixture record is not an object")
    return record


def _edge_sets(proof):
    groups = (proof["expected"], proof["observed"])
    if any(type(group) is not list or len(group) > 64
           or any(type(edge) is not list or len(edge) != 5 for edge in group) for group in groups):
        raise ValueError("Invalid native proof routes")
    return groups


def _proved_edge(groups, source_type, source_id, target_type, target_id):
    edge = [source_type, source_id, "DEPENDS_ON", target_type, target_id]
    return all(group.count(edge) == 1 for group in groups)


def _source_edges_agree(groups, check_id, ids):
    prefix = ["CheckResult", check_id, "DEPENDS_ON", "SourceVersion"]
    return all([edge[4] for edge in group if edge[:4] == prefix] == ids for group in groups)


def _recorded_values(body, rows, row, edges, check_id):
    required, observed = body["required_value"], body["observed_value"]
    refs, reasons = body["input_refs"], body["reason_codes"]
    source = rows["source"]
    if (body["outcome"], required, observed, refs, reasons, source) == (
        "UNKNOWN", None, None, [], ["EVIDENCE_MISSING"], None,
    ) and _source_edges_agree(edges, check_id, []):
        return "MISSING", None, None, None

    _hex(required, 64)
    _hex(observed, 64)
    revision = rows["revision"]
    action = _pinned_record(revision["canonical_payload"], row["payload_hash"])["payload"]
    if source is None or type(action) is not dict:
        raise ValueError("The document source is absent")
    source_id = source["source_version_id"]
    if (not _SOURCE_ID.fullmatch(source_id)
            or source.get("workspace_id") not in (None, row["workspace_id"])
            or not _same(source, row, ("session_id", "scope_id"))
            or (source.get("kind"), source.get("origin")) != ("DOCUMENT_REVIEW", "fictional_fixture")
            or refs != [{"label": "SourceVersion", "id": source_id}]
            or not _source_edges_agree(edges, check_id, [source_id])):
        raise ValueError("Source version is not from this VERIFY")
    material = _pinned_record(source["raw_content"], source["content_hash"])
    if (action["review_version_id"] != source_id or action["document_id"] != material["document_id"]
            or (action["document_digest"], material["reviewed_digest"]) != (required, observed)):
        raise ValueError("Document binding is not from this VERIFY")
    if body["outcome"] == "PASS" and not reasons and required == observed:
        return "MATCHED", required, observed, source_id
    if body["outcome"] == "FAIL" and reasons == ["DRIFT_BINDING_MISMATCH"] and required != observed:
        return "MISMATCH", required, observed, source_id
    raise ValueError("No supported recorded document comparison")


def _projection_hash(decision, proof_sha256, binding):
    return sha256(_canonical([[decision[key] for key in _BINDING], proof_sha256, binding])).hexdigest()


def _read_recorded_check(native, row, proof, decision, rule_key):
    if (row["pack_id"] != _PACK or row["evaluation_operation"] != "VERIFY"
            or not _same(proof["record"], row, (*_BINDING, *_CONTEXT, "evaluated_at", "evaluator_version", "pack_id", "evaluation_operation"))):
        return None
    plans, checks = proof["planned_inputs"], proof["checks"]
    if not all(type(group) is list and 0 < len(group) <= 100 for group in (plans, checks)):
        return None
    (plan,) = [plan for plan in plans if plan.get("rule_id") == rule_key]
    check_id = plan["check"]["id"]
    rule_sha256 = plan["rule_sha256"]
    rule_id = f"{_PACK}:{rule_key}@{_RULE_VERSION}"
    _hex(check_id, 64)
    _hex(rule_sha256, 64)
    if (type(plan["rule_version"]) is not int or plan["rule_version"] != _RULE_VERSION
            or plan["check"] != {"label": "CheckResult", "id": check_id}
            or plan["rule"] != {"label": "RuleVersion", "id": rule_id}):
        return None
    parameters = {key: row[key] for key in (*_CONTEXT, "decision_id", "revision_id")}
    parameters.update(rule_id=rule_key, document_rule=_RULE)
    (nodes,) = native.execute(
        "MATCH (d:Decision {workspace_id:$workspace_id,session_id:$session_id,scope_id:$scope_id,"
        "decision_id:$decision_id})-[:DEPENDS_ON]->"
        "(c:CheckResult {workspace_id:$workspace_id,session_id:$session_id,scope_id:$scope_id,rule_id:$rule_id}) "
        "MATCH (c)-[:DEPENDS_ON]->(r:RuleVersion {workspace_id:$workspace_id,session_id:$session_id}) "
        "MATCH (c)-[:DEPENDS_ON]->(a:ActionRevision {workspace_id:$workspace_id,session_id:$session_id,"
        "scope_id:$scope_id,revision_id:$revision_id}) "
        "OPTIONAL MATCH (c)-[:DEPENDS_ON]->(s:SourceVersion) WHERE c.rule_id = $document_rule "
        "RETURN properties(c) AS check, properties(r) AS rule, properties(a) AS revision,"
        "properties(s) AS source LIMIT 2", parameters,
    ).data()
    check, rule, revision = (nodes[key] for key in ("check", "rule", "revision"))
    edges = _edge_sets(proof)
    if (not _same(check, row, (*_BINDING, *_CONTEXT, "evaluated_at", "evaluator_version"))
            or (check["check_id"], check["rule_id"], check["rule_revision"], check["rule_sha256"])
            != (check_id, rule_key, _RULE_VERSION, rule_sha256)
            or type(check["rule_revision"]) is not int or rule["version_id"] != rule_id
            or rule["sha256"] != rule_sha256
            or type(revision["revision"]) is not int or revision["revision"] != row["action_revision"]
            or not _same(revision, row, ("payload_hash", "pack_id", "pack_version", "pack_digest"))
            or [item for item in checks if item[0] == check_id] != [[check_id, sha256(_canonical(check)).hexdigest()]]
            or not _proved_edge(edges, "Decision", row["decision_id"], "CheckResult", check_id)
            or not _proved_edge(edges, "CheckResult", check_id, "RuleVersion", rule_id)
            or not _proved_edge(edges, "CheckResult", check_id, "ActionRevision", row["revision_id"])):
        return None

    rule_body = _pinned_record(rule["canonical"], rule_sha256)
    if (rule_body["rule_id"] != rule_key or type(rule_body["version"]) is not int
            or rule_body["version"] != _RULE_VERSION):
        return None
    body = _pinned_record(check["check_result_json"], check["check_result_sha256"])
    bodies = decision["checks"]
    if (body["outcome"] != check["outcome"] or not isinstance(bodies, (list, tuple)) or len(bodies) > 100
            or sum(_canonical(item) == _canonical(body) for item in bodies) != 1):
        return None
    return nodes, body, rule_body, edges


def _complete_drift_coverage(row, proof, edges):
    try:
        if ((row["status"], row["coverage_status"]) != ("BLOCKED", "COMPLETE")
                or not _same(proof["record"], row, ("status", "coverage_status"))
                or proof["limitations"] != [] or proof["plan_limitations"] != []):
            return False
        paths = proof["paths"]
        expected, observed = edges
        if (type(paths) is not list or not 0 < len(paths) <= len(expected)
                or any(type(path) is not list or not 0 < len(path) <= len(expected) for path in paths)):
            return False
        coverage = PackRouteComparison(
            expected_edges=_decode_edges(expected), observed_edges=_decode_edges(observed),
            validated_paths=tuple(_decode_edges(path) for path in paths),
        )
        validate_complete_verify_routes(coverage, action_id=row["action_id"], revision_id=row["revision_id"],
                                        decision_id=row["decision_id"], max_edges=64)
    except (AttributeError, KeyError, TypeError, ValueError):
        return False
    return True


def _recorded_document_binding(row, proof, record):
    nodes, body, rule, edges = record
    if rule["operator"] != {"id": "binding_matches", "version": 1} or rule["inputs"] != {
        "observed": {"source": "evidence", "type": "document_review", "field": "reviewed_digest"},
        "required": {"source": "action", "field": "document_digest"},
    }:
        return None
    check_id = nodes["check"]["check_id"]
    status, required, observed, source = _recorded_values(body, nodes, row, edges, check_id)
    binding = {key: row[key] for key in _DISPLAY_CUT} | {
        "status": status, "rule_id": _RULE, "rule_version": _RULE_VERSION, "check_id": check_id,
        "required_digest": required, "observed_digest": observed, "source_version_id": source,
        "reason_codes": body["reason_codes"],
    }
    if status == "MISMATCH" and _complete_drift_coverage(row, proof, edges):
        binding["drift_obligation"] = {key: row[key] for key in _BINDING} | {
            "origin": "DERIVED_FROM_RECORDED_VERIFY",
            "code": "EVIDENCE_REQUIRED", "rule_id": _RULE, "rule_version": _RULE_VERSION, "check_id": check_id,
            "input_slots": sorted(slot for slot, item in rule["inputs"].items() if item["source"] == "evidence"),
            "reasons": body["reason_codes"], "next_action": "PROVIDE_EXACT_BOUND_EVIDENCE",
        }
    reject_sensitive(_canonical(binding))
    return {"document_binding": binding,
            "binding_projection_sha256": _projection_hash(row, row["evaluation_contract_sha256"], binding)}



def project_document_binding(reopened, decision):
    binding = reopened.get("document_binding")
    if (type(binding) is dict and _same(binding, decision, _DISPLAY_CUT)
            and reopened.get("binding_projection_sha256")
            == _projection_hash(decision, reopened["proof_sha256"], binding)):
        return binding
    return {"status": "INCOMPLETE"}


def _approval_inputs_match(edges, check_id, refs):
    if type(refs) is not list or len(refs) > 64:
        return False
    approvals = [ref["id"] for ref in refs if ref["label"] == "Approval"]
    for identity in approvals:
        _hex(identity, 32)
    prefix = ["CheckResult", check_id, "DEPENDS_ON", "Approval"]
    return (len(approvals) == len(set(approvals))
            and all(sorted(edge[4] for edge in group if edge[:4] == prefix) == sorted(approvals)
                    for group in edges))


def _approval_values(body, rule):
    if (rule["operator"] != {"id": "distinct_approvals", "version": 1}
            or rule["inputs"] != {"approvals": {"source": "native_approvals"}}
            or rule["params"] != {"minimum": 1, "roles": ["approver"]}
            or type(rule["params"]["minimum"]) is not int
            or body["outcome"] not in ("PASS", "FAIL")):
        return None
    (minimum_name, minimum), (roles_name, required_roles) = body["required_value"]
    (count_name, eligible), (assignment_name, assignments) = body["observed_value"]
    if ((minimum_name, roles_name, count_name, assignment_name)
            != ("minimum", "roles", "distinct_eligible_actors", "role_assignments")
            or type(minimum) is not int or minimum != rule["params"]["minimum"]
            or required_roles != rule["params"]["roles"]
            or type(eligible) is not int or not 0 <= eligible < 2**53
            or type(assignments) is not list or len(assignments) > len(required_roles)):
        return None
    credited = []
    for role, actor in assignments:
        if role not in required_roles or type(actor) is not str or not actor:
            return None
        credited.append(role)
    return {"outcome": body["outcome"], "minimum": minimum, "distinct_eligible_actors": eligible,
            "required_roles": required_roles, "credited_roles": credited}


def _recorded_approval_summary(row, _proof, record):
    """Retain only aggregate values from the original approval check."""
    nodes, body, rule, edges = record
    check_id = nodes["check"]["check_id"]
    values = _approval_values(body, rule)
    if values is None or not _approval_inputs_match(edges, check_id, body["input_refs"]):
        return {}
    summary = {key: row[key] for key in _DISPLAY_CUT}
    has_minimum = values["distinct_eligible_actors"] >= values["minimum"]
    has_required_roles = values["credited_roles"] == values["required_roles"]
    # For this one-role, minimum-one rule, every eligible actor can fill the sole role.
    if has_minimum != has_required_roles or (values["outcome"] == "PASS") != has_minimum:
        summary.update(status="UNAVAILABLE", reason_code=_APPROVAL_CONTRADICTION)
    else:
        summary.update(values, status="RECORDED_IN_VERIFY", rule_id=_APPROVAL_RULE,
                       rule_version=_RULE_VERSION, check_id=check_id)
    reject_sensitive(_canonical(summary))
    return {"approval_summary": summary,
            "approval_projection_sha256": _projection_hash(row, row["evaluation_contract_sha256"], summary)}


def _closed_check_bodies(native, row, pins):
    if type(pins) is not list or not 0 < len(pins) <= 100:
        raise ValueError("Invalid recorded checks")
    bindings = {}
    for identity, fingerprint in pins:
        _hex(identity, 64)
        _hex(fingerprint, 64)
        if identity in bindings:
            raise ValueError("Repeated recorded check")
        bindings[identity] = fingerprint
    parameters = {key: row[key] for key in (*_CONTEXT, "decision_id")}
    rows = native.execute(
        "MATCH (d:Decision {workspace_id:$workspace_id,session_id:$session_id,scope_id:$scope_id,"
        "decision_id:$decision_id})-[:DEPENDS_ON]->(c:CheckResult) "
        "RETURN properties(c) AS check LIMIT $probe", parameters | {"probe": len(bindings) + 1},
    ).data()
    if len(rows) != len(bindings):
        raise ValueError("Recorded check links disagree")
    bodies = {}
    for item in rows:
        check = item["check"]
        identity = check["check_id"]
        if (identity in bodies or not _same(check, row, (*_CONTEXT, *_BINDING, "evaluated_at", "evaluator_version"))
                or sha256(_canonical(check)).hexdigest() != bindings.get(identity)):
            raise ValueError("Recorded check coordinates disagree")
        body = _pinned_record(check["check_result_json"], check["check_result_sha256"])
        if body["outcome"] != check["outcome"]:
            raise ValueError("Recorded check outcome disagrees")
        bodies[identity] = body
    return [bodies[identity] for identity in bindings]


def _closed_coverage(proof):
    expected, observed = map(_decode_edges, _edge_sets(proof))
    expected_set, observed_set = set(expected), set(observed)
    paths, limits = proof["paths"], proof["limitations"]
    if (len(expected_set) != len(expected) or len(observed_set) != len(observed)
            or type(paths) is not list or len(paths) > 64 or type(limits) is not list or len(limits) > 64
            or any(type(path) is not list or len(path) > 64 for path in paths)):
        raise ValueError("Invalid recorded route comparison")
    # The retained documentary fixture has no reversed edges or unresolved
    # references. The proof preserves original paths and limitations, not a
    # traversal of the current graph.
    return PackRouteComparison(
        expected_edges=expected, observed_edges=observed,
        missing_edges=tuple(sorted(expected_set - observed_set)),
        unexpected_edges=tuple(sorted(observed_set - expected_set)),
        validated_paths=tuple(_decode_edges(path) for path in paths), limitations=tuple(limits),
    )


def verify_closed_fixture_decision(native, row, proof, decision):
    """Corroborate the original report from one closed native VERIFY snapshot."""
    try:
        if not (_same(row, decision, _BINDING) and _same(
            proof["record"], row, (*_CONTEXT, *_BINDING, "evaluated_at", "evaluator_version", "coverage_status"),
        )):
            raise ValueError("Recorded VERIFY coordinates disagree")
        checks = _closed_check_bodies(native, row, proof["checks"])
        coverage = _closed_coverage(proof)
        obligations = proof["obligations"]
        if (type(obligations) is not list or len(obligations) > 100
                or row["coverage_status"] != ("COMPLETE" if coverage.complete else "INCOMPLETE")
                or _canonical(checks) != _canonical(decision["checks"])
                or _canonical(obligations) != _canonical(decision["obligations"])
                or _canonical(asdict(coverage)) != _canonical(decision["coverage"])):
            raise ValueError("Original report and recorded VERIFY disagree")
    except (AttributeError, EvidenceError, KeyError, TypeError, ValueError) as error:
        raise CommandRejected("PG16_REOPEN_DECISION_MISMATCH") from error


def verify_closed_fixture_publication(native, row, proof, decision, changes, *, publisher):
    """Bind the published review to the exact native event used by the final VERIFY."""
    try:
        if type(changes) is not list or not changes:
            raise ValueError("Recorded publication missing")
        change = changes[-1]
        published = change["observed"]
        event_id = published["event_id"]
        _hex(event_id, 32)
        expected = {
            "event_id": event_id,
            "event_type": "PUBLISH_SOURCE",
            "actor_id": publisher,
            "effective_at": row["effective_at"],
            "recorded_sequence": row["knowledge_cutoff_sequence"],
        }
        if not _same(published, expected, expected):
            raise ValueError("Publication is outside the final VERIFY cut")

        nodes, body, _, edges = _read_recorded_check(native, row, proof, decision, _RULE)
        status, _, _, version = _recorded_values(body, nodes, row, edges, nodes["check"]["check_id"])
        source = nodes["source"]
        if status not in ("MATCHED", "MISMATCH") or change["requested"] != {
            "source_id": source["source_id"], "source_version_id": version,
            "source_sha256": source["content_hash"], "origin": source["origin"],
        }:
            raise ValueError("Published version differs from the recorded review")

        (linked,) = native.execute(
            "MATCH (e:ChangeEvent {session_id:$session}) "
            "WHERE e.event_id = $event OR e.recorded_sequence = $sequence "
            "OPTIONAL MATCH (e)-[:TARGETS]->(s) "
            "RETURN properties(e) AS event, labels(s) AS labels, properties(s) AS source LIMIT 2",
            {"session": row["session_id"], "event": event_id, "sequence": expected["recorded_sequence"]},
        ).data()
        event = linked["event"]
        # Older journal rows inherit the workspace from the bound store.
        if (event.get("workspace_id") not in (None, row["workspace_id"])
                or not _same(event, expected, expected)
                or linked["labels"] != ["SourceVersion"] or linked["source"] != source):
            raise ValueError("Native publication does not target the recorded review")
    except (AttributeError, EvidenceError, KeyError, TypeError, ValueError) as error:
        raise CommandRejected("PG16_REOPEN_PUBLICATION_MISMATCH") from error


def _checks_projection(row, proof, decision, checks_by_id):
    """Bind each displayed rule to its native check body, in proof order."""
    try:
        ordered_ids = [identity for identity, _ in proof["checks"]]
        if len(ordered_ids) != 2 or len(set(ordered_ids)) != len(ordered_ids) or set(ordered_ids) != checks_by_id.keys():
            return {}
        bodies, rules = zip(*(checks_by_id[identity] for identity in ordered_ids), strict=True)
        if _canonical(bodies) != _canonical(decision["checks"]):
            return {}
        return {
            "check_rules": list(rules),
            "checks_projection_sha256": _projection_hash(row, row["evaluation_contract_sha256"], [bodies, rules]),
        }
    except (KeyError, TypeError, ValueError):
        return {}


def _coverage_projection_digest(row, proof):
    """Bind the recorded coverage summary separately from the displayed route list."""
    try:
        status, limitations, paths = row["coverage_status"], proof["limitations"], proof["paths"]
        if (not _same(proof["record"], row, (*_BINDING, *_CONTEXT, "coverage_status"))
                or type(limitations) is not list or type(paths) is not list
                or status != ("INCOMPLETE" if limitations else "COMPLETE")):
            return None
        summary = {"status": status, "limitations": limitations, "validated_path_count": len(paths)}
        return _projection_hash(row, row["evaluation_contract_sha256"], summary)
    except (AttributeError, KeyError, TypeError, ValueError):
        return None


def read_recorded_verify_details(native, row, proof, decision, *, include_current_summary=False):
    """Read the two fixture checks once from the reopened VERIFY, without replaying them."""
    details, checks_by_id = {}, {}
    for key, project in ((_RULE, _recorded_document_binding), (_APPROVAL_RULE, _recorded_approval_summary)):
        try:
            record = _read_recorded_check(native, row, proof, decision, key)
            if record is None:
                continue
            nodes, body, _, _ = record
            check = nodes["check"]
            checks_by_id[check["check_id"]] = body, {
                "rule_id": check["rule_id"], "rule_version": check["rule_revision"],
            }
            details.update(project(row, proof, record) or {})
        except (AttributeError, EvidenceError, IndexError, KeyError, TypeError, ValueError):
            continue
    if include_current_summary:
        details.update(_checks_projection(row, proof, decision, checks_by_id))
        coverage_digest = _coverage_projection_digest(row, proof)
        if coverage_digest is not None:
            details["coverage_projection_sha256"] = coverage_digest
    return details


def recorded_check_rules(reopened, decision):
    rules = reopened.get("check_rules")
    checks = decision["checks"]
    if type(rules) is not list or len(rules) != 2 or len(rules) != len(checks):
        return None
    if any(type(rule) is not dict or rule.keys() != {"rule_id", "rule_version"}
           or type(rule["rule_id"]) is not str or type(rule["rule_version"]) is not int
           or rule["rule_version"] != _RULE_VERSION for rule in rules):
        return None
    if {rule["rule_id"] for rule in rules} != {_RULE, _APPROVAL_RULE}:
        return None
    if reopened.get("checks_projection_sha256") != _projection_hash(
        decision, reopened["proof_sha256"], [checks, rules],
    ):
        return None
    return rules


def recorded_coverage_matches(reopened, decision, summary):
    return reopened.get("coverage_projection_sha256") == _projection_hash(
        decision, reopened["proof_sha256"], summary,
    )


def project_approval_summary(reopened, decision):
    summary = reopened.get("approval_summary")
    if (type(summary) is dict and _same(summary, decision, _DISPLAY_CUT)
            and reopened.get("approval_projection_sha256")
            == _projection_hash(decision, reopened["proof_sha256"], summary)):
        if summary.get("status") == "RECORDED_IN_VERIFY":
            return summary
        if summary.get("status") == "UNAVAILABLE" and summary.get("reason_code") == _APPROVAL_CONTRADICTION:
            return {"status": "UNAVAILABLE", "reason_code": _APPROVAL_CONTRADICTION}
    return {"status": "UNAVAILABLE"}
