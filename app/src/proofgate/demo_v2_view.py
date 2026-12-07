"""Project the neutral replay's own correlated VERIFY result for local display."""

from dataclasses import asdict
from hashlib import sha256
import re

from proofgate_evaluation.pack_decisions import PackDecision
from proofgate_evaluation.persistence import _encode_edges
from proofgate_evidence.integrity import EvidenceError, identifier, reject_sensitive
from proofgate_graph.history import Ref
from proofgate_graph.source_binding import _hex
from proofgate_graph.validation import utc_time
from proofgate_proposals.pack_actions import PackAction
from proofgate_provenance.pack_coverage import (
    PackRouteComparison, _validate_verify_route_shape, validate_complete_verify_routes,
)
from proofgate_provenance.routes import RouteEdge

from .demo_v2 import _canonical
from .demo_v2_binding import (
    project_approval_summary, project_document_binding, recorded_check_rules, recorded_coverage_matches,
)


_SUBJECT = ("action_id", "revision_id", "action_revision", "payload_hash")
_CURRENT = "A2_with_support"
_VERDICTS = {"VALIDATED", "BLOCKED", "REVIEW_REQUIRED"}
_OUTCOMES = {"PASS", "FAIL", "UNKNOWN"}
_TRACE_BINDING = (*_SUBJECT, "decision_id", "effective_at", "knowledge_cutoff_sequence")
_HISTORY_FIELDS = (*_TRACE_BINDING, "status")
_HISTORY_CONTEXT = ("workspace_id", "session_id", "scope_id")
_HISTORY_TRACE_BINDING = ("decision_id", "effective_at", "knowledge_cutoff_sequence")
_HISTORICAL_TRACE_LIMITATIONS = ("EVIDENCE_MISSING",)
_HISTORY_PHASES = ("A2_without_review_or_approval", "A2_without_review", _CURRENT)
# This stdout view is limited to the packaged document fixture. The names
# here bound the display. The proof supplies the actual values at each cut.
_OBLIGATION_RULES = {
    "APPROVAL_REQUIRED": (
        "RECORD_APPROVAL_FOR_REVISION", "reviewer_intent",
        {"APPROVAL_COUNT_INSUFFICIENT", "APPROVAL_ROLES_UNSATISFIED"},
    ),
    "EVIDENCE_REQUIRED": (
        "PROVIDE_EXACT_BOUND_EVIDENCE", "exact_document_review",
        {"EVIDENCE_MISSING", "EVIDENCE_UNPROVEN", "INPUT_UNPROVEN", "DEPENDENCY_UNPROVEN"},
    ),
}
_MAX_HISTORY_OBLIGATIONS = 8
_MAX_TRACE_PATHS = 16
_MAX_TRACE_DEPTH = 8
_MAX_TRACE_EDGES = 64
_MAX_TRACE_ID_LENGTH = 128
_RULE_VERSION_ID = re.compile(r"[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+@[1-9][0-9]{0,18}")


def _codes(values):
    if not isinstance(values, (list, tuple)) or len(values) > 100 or not all(map(identifier, values)):
        raise ValueError("Invalid display codes")
    return list(values)


def _trace_digest(proof_sha256, decision, expected, observed, paths, *, context=None):
    binding = {key: decision[key] for key in _TRACE_BINDING}
    parts = [proof_sha256, binding, expected, observed, paths]
    if context is not None:
        parts = ["historical-verify", context, _HISTORICAL_TRACE_LIMITATIONS, *parts]
    return sha256(_canonical(parts)).hexdigest()


def _reopened_trace_digest(row, proof, *, historical=False):
    """Pin bounded route coordinates from the verified native proof."""
    expected, observed, paths = (proof.get(key) for key in ("expected", "observed", "paths"))
    record = proof.get("record")
    required_coverage = "INCOMPLETE" if historical else "COMPLETE"
    limitations = list(_HISTORICAL_TRACE_LIMITATIONS) if historical else []
    context_fields = (*_HISTORY_CONTEXT, "pack_id", "pack_digest") if historical else ()
    if (row.get("coverage_status") != required_coverage or proof.get("limitations") != limitations
            or type(record) is not dict or any(
                type(record.get(key)) is not type(row[key]) or record[key] != row[key]
                for key in (*_TRACE_BINDING, *context_fields)
            )
            or type(expected) is not list or len(expected) > _MAX_TRACE_EDGES
            or type(observed) is not list or len(observed) > _MAX_TRACE_EDGES
            or type(paths) is not list or len(paths) > _MAX_TRACE_PATHS
            or any(type(path) is not list or len(path) > _MAX_TRACE_DEPTH for path in paths)):
        return None
    groups = (expected, observed, *paths)
    if any(type(edge) is not list or len(edge) != 5
           or not all(type(text) is str and len(text) <= _MAX_TRACE_ID_LENGTH for text in edge)
           for group in groups for edge in group):
        return None
    context = [row[key] for key in context_fields] if historical else None
    return _trace_digest(row["evaluation_contract_sha256"], row, expected, observed, paths, context=context)


def _display_ref(ref, decision, pack_id):
    exact = {"Action": decision["action_id"], "ActionRevision": decision["revision_id"],
             "Decision": decision["decision_id"]}
    if ref.label in exact:
        _hex(ref.id, 32)
        return ref.id == exact[ref.label]
    if ref.label in ("Approval", "CheckResult"):
        _hex(ref.id, 32 if ref.label == "Approval" else 64)
        return True
    if ref.label == "RuleVersion":
        return (len(ref.id) <= _MAX_TRACE_ID_LENGTH and _RULE_VERSION_ID.fullmatch(ref.id) is not None
                and ref.id.split(":", 1)[0] == pack_id)
    return ref.label == "SourceVersion" and identifier(ref.id)


def _display_trace_paths(paths, edges, *, historical=False):
    source_ids = {ref.id for edge in edges for ref in (edge.source, edge.target) if ref.label == "SourceVersion"}
    # The fixture's authority versions embed actor identifiers. Keep their
    # positions and edges, using view-local aliases instead of the native IDs.
    private = sorted(identity for identity in source_ids if historical or identity.startswith("pg16-fixture-"))
    label = "historical-source" if historical else "authority-source"
    aliases = {identity: f"{label}-{index}" for index, identity in enumerate(private, 1)}
    if source_ids.intersection(aliases.values()):
        raise ValueError("Ambiguous local route reference")
    result = [[asdict(edge) for edge in path] for path in paths]
    for path in result:
        for edge in path:
            for ref in (edge["source"], edge["target"]):
                if ref["label"] == "SourceVersion" and ref["id"] in aliases:
                    ref["id"] = aliases[ref["id"]]
    return result


def _traces(coverage, decision, reopened, pack_id):
    unavailable = {"status": "INCOMPLETE", "paths": []}
    paths = coverage.validated_paths
    if not coverage.complete:
        return unavailable | {"reason": "VERIFY_COVERAGE_INCOMPLETE"}
    if not paths:
        return unavailable | {"reason": "VERIFY_PATHS_EMPTY"}
    if (len(paths) > _MAX_TRACE_PATHS or len(coverage.expected_edges) > _MAX_TRACE_EDGES
            or len(coverage.observed_edges) > _MAX_TRACE_EDGES
            or any(type(path) is not tuple or len(path) > _MAX_TRACE_DEPTH for path in paths)):
        return unavailable | {"reason": "VERIFY_PATH_LIMIT"}
    try:
        validate_complete_verify_routes(coverage, action_id=decision["action_id"],
                                        revision_id=decision["revision_id"], decision_id=decision["decision_id"],
                                        max_edges=_MAX_TRACE_EDGES)
        if not all(_display_ref(ref, decision, pack_id)
                   for edge in coverage.expected_edges for ref in (edge.source, edge.target)):
            raise ValueError("Unsafe reference in VERIFY routes")
        projected = _display_trace_paths(paths, coverage.expected_edges)
        reject_sensitive(_canonical(projected))
    except (AttributeError, EvidenceError, TypeError, ValueError):
        return unavailable | {"reason": "VERIFY_PATHS_UNPROVEN"}
    pinned = _trace_digest(reopened["proof_sha256"], decision, _encode_edges(coverage.expected_edges),
                           _encode_edges(coverage.observed_edges), [_encode_edges(path) for path in paths])
    if reopened.get("trace_proof_sha256") != pinned:
        return unavailable | {"reason": "VERIFY_PATH_PROOF_UNPROVEN"}
    return {"status": "RECORDED_IN_VERIFY", "reason": None, "paths": projected}


def _recorded_edges(rows, limit):
    if not isinstance(rows, (tuple, list)) or not 0 < len(rows) <= limit:
        raise ValueError("Invalid recorded VERIFY path bounds")
    result = []
    for item in rows:
        if type(item) is not dict or item.keys() != {"source", "relation", "target"}:
            raise ValueError("Invalid recorded VERIFY edge")
        source, target = Ref(**item["source"]), Ref(**item["target"])
        if not all(type(value) is str and len(value) <= _MAX_TRACE_ID_LENGTH for value in
                   (source.label, source.id, item["relation"], target.label, target.id)):
            raise ValueError("Invalid recorded VERIFY edge coordinates")
        result.append(RouteEdge(source, item["relation"], target))
    return tuple(result)


def _reopened_traces(coverage, decision, reopened, pack_id):
    """Decode bounded routes from the report corroborated by the closed reader."""
    unavailable = {"status": "INCOMPLETE", "paths": []}
    if coverage["limitations"]:
        return unavailable | {"reason": "VERIFY_COVERAGE_INCOMPLETE"}
    paths = coverage["validated_paths"]
    if not paths:
        return unavailable | {"reason": "VERIFY_PATHS_EMPTY"}
    if len(paths) > _MAX_TRACE_PATHS:
        return unavailable | {"reason": "VERIFY_PATH_LIMIT"}
    try:
        if any(coverage[key] for key in ("missing_edges", "unexpected_edges", "reversed_edges", "mismatched_refs")):
            raise ValueError("Recorded routes do not show complete coverage")
        comparison = PackRouteComparison(
            _recorded_edges(coverage["expected_edges"], _MAX_TRACE_EDGES),
            _recorded_edges(coverage["observed_edges"], _MAX_TRACE_EDGES),
            validated_paths=tuple(_recorded_edges(path, _MAX_TRACE_DEPTH) for path in paths),
        )
    except (AttributeError, KeyError, TypeError, ValueError):
        return unavailable | {"reason": "VERIFY_PATHS_UNPROVEN"}
    return _traces(comparison, decision, reopened, pack_id)


def _historical_traces(decision, reopened, context, pack_id):
    missing = {"status": "INCOMPLETE", "coverage": "UNAVAILABLE", "paths": []}
    if not reopened.get("trace_proof_sha256"):
        return missing
    try:
        native = decision["coverage"]
        paths = native["validated_paths"]
        if (not isinstance(paths, (tuple, list)) or not 0 < len(paths) <= _MAX_TRACE_PATHS
                or tuple(native["limitations"]) != _HISTORICAL_TRACE_LIMITATIONS
                or any(native[key] for key in ("missing_edges", "unexpected_edges", "reversed_edges", "mismatched_refs"))):
            return missing
        expected = _recorded_edges(native["expected_edges"], _MAX_TRACE_EDGES)
        observed = _recorded_edges(native["observed_edges"], _MAX_TRACE_EDGES)
        paths = tuple(_recorded_edges(path, _MAX_TRACE_DEPTH) for path in paths)
        pinned = _trace_digest(
            reopened["proof_sha256"], decision, _encode_edges(expected), _encode_edges(observed),
            [_encode_edges(path) for path in paths], context=context,
        )
        if reopened["trace_proof_sha256"] != pinned:
            return missing
        coverage = PackRouteComparison(expected, observed, validated_paths=paths,
                                       limitations=_HISTORICAL_TRACE_LIMITATIONS)
        _validate_verify_route_shape(coverage, action_id=decision["action_id"], revision_id=decision["revision_id"],
                                     decision_id=decision["decision_id"], max_edges=_MAX_TRACE_EDGES)
        if not all(_display_ref(ref, decision, pack_id) for edge in expected for ref in (edge.source, edge.target)):
            return missing
        projected = _display_trace_paths(paths, expected, historical=True)
        reject_sensitive(_canonical(projected))
    except (AttributeError, EvidenceError, KeyError, TypeError, ValueError):
        return missing
    return {"status": "RECORDED_HISTORICAL_SUBSET", "coverage": "INCOMPLETE", "paths": projected,
            "binding": {key: decision[key] for key in _HISTORY_TRACE_BINDING}}


def _obligation_details(code, item):
    if code == "APPROVAL_REQUIRED":
        roles, missing = item["required_roles"], item["missing_count"]
        if roles not in (["approver"], ("approver",)) or type(missing) is not int or missing != 1:
            raise ValueError("Unsupported approval requirement")
        return {"required_roles": list(roles), "missing_count": missing}
    slots = item["input_slots"]
    if slots not in (["observed"], ("observed",)):
        raise ValueError("Unsupported evidence requirement")
    return {"input_slots": list(slots)}


def _history_obligations(decision, obligations):
    if not isinstance(obligations, (list, tuple)) or len(obligations) > _MAX_HISTORY_OBLIGATIONS:
        raise ValueError("Unbounded VERIFY obligations")
    result = []
    for item in obligations:
        if (type(item) is not dict or any(type(item.get(key)) is not type(decision[key])
                                        or item[key] != decision[key] for key in _SUBJECT)):
            raise ValueError("Obligation subject mismatch")
        code, next_action = item["code"], item["next_action"]
        rule_id, rule_version = item["rule_id"], item["rule_version"]
        allowed_action, allowed_rule, allowed_reasons = _OBLIGATION_RULES[code]
        reasons = _codes(item["reasons"])
        if ((next_action, rule_id) != (allowed_action, allowed_rule)
                or type(rule_version) is not int or rule_version != 1 or not reasons
                or len(reasons) != len(set(reasons)) or not set(reasons) <= allowed_reasons):
            raise ValueError("Unsupported VERIFY obligation")
        display = {"code": code, "next_action": next_action, "rule_id": rule_id,
                   "rule_version": rule_version, "reasons": reasons} | _obligation_details(code, item)
        if item.keys() != display.keys() | set(_SUBJECT):
            raise ValueError("Unexpected fields in VERIFY obligation")
        result.append(display)
    if len({item["code"] for item in result}) != len(result):
        raise ValueError("Duplicate VERIFY obligations")
    reject_sensitive(_canonical(result))
    return result


def _history_digest(context, proof_sha256, entry):
    return sha256(_canonical([context, proof_sha256, entry])).hexdigest()


def _history_entry(decision, sequence, obligations):
    timestamp = utc_time(decision["effective_at"])
    cutoff = decision["knowledge_cutoff_sequence"]
    if (type(sequence) is not int or not 0 < sequence < 2**63
            or type(cutoff) is not int or not 0 <= cutoff < 2**63
            or decision["status"] not in _VERDICTS):
        raise ValueError("Invalid native VERIFY ordinal or cut")
    return {key: decision[key] for key in _HISTORY_FIELDS} | {
        "decision_sequence": sequence, "obligations": _history_obligations(decision, obligations),
    }, (timestamp, cutoff)


def _reopened_history_digest(row, proof, decision):
    """Corroborate the displayed obligations against the already read native proof."""
    try:
        record = proof["record"]
        fields = (*_HISTORY_FIELDS, *_HISTORY_CONTEXT, "decision_sequence")
        if type(record) is not dict or any(
            type(record.get(key)) is not type(row[key]) or record[key] != row[key] for key in fields
        ):
            return None
        obligations = proof["obligations"]
        if type(obligations) is not list or _canonical(obligations) != _canonical(decision["obligations"]):
            return None
        entry, _ = _history_entry(row, row["decision_sequence"], obligations)
        context = [row[key] for key in _HISTORY_CONTEXT]
        return _history_digest(context, row["evaluation_contract_sha256"], entry)
    except (EvidenceError, KeyError, TypeError, ValueError):
        return None


def _corroborated_history_entry(context, decision, reopened):
    entry, cut = _history_entry(decision, reopened["decision_sequence"], decision["obligations"])
    if reopened.get("history_proof_sha256") != _history_digest(context, reopened["proof_sha256"], entry):
        raise ValueError("Recorded VERIFY obligations are not corroborated")
    return entry, cut


def _history(report, decision):
    missing = {"status": "INCOMPLETE", "entries": []}
    entries, cuts = [], []
    try:
        context = [report[key] for key in _HISTORY_CONTEXT]
        for phase in _HISTORY_PHASES:
            actual = report["targeted_verification"][phase]
            reopened = report["reopen"]["decisions"][phase]
            if (any(type(actual.get(key)) is not type(decision[key]) or actual[key] != decision[key] for key in _SUBJECT)
                    or reopened["decision_id"] != actual["decision_id"]
                    or reopened["current"] is not (phase == _CURRENT)):
                return missing
            _hex(actual["decision_id"], 32)
            _hex(reopened["proof_sha256"], 64)
            entry, cut = _corroborated_history_entry(context, actual, reopened)
            entry |= {"proof_sha256": reopened["proof_sha256"],
                      "document_binding": project_document_binding(reopened, entry),
                      "approval_summary": project_approval_summary(reopened, entry)}
            if phase != _CURRENT:
                trace_context = [*context, report["pack"], report["pack_digest"]]
                entry["traces"] = _historical_traces(actual, reopened, trace_context, report["pack"])
            entries.append(entry)
            cuts.append(cut)
    except (EvidenceError, KeyError, TypeError, ValueError):
        return missing
    if (len({entry["decision_id"] for entry in entries}) != len(_HISTORY_PHASES)
            or tuple(entry["decision_sequence"] for entry in entries) != (1, 2, 3)
            or any(a > b or x > y for (a, x), (b, y) in zip(cuts, cuts[1:]))):
        return missing
    return {"status": "RECORDED_IN_VERIFY", "entries": entries[:-1]}


def _live_verification(report, action, recorded):
    if (type(action) is not PackAction or type(recorded) is not PackDecision
            or report["eligible_stages"] != "COMPLETED"
            or (report["workspace_id"], report["session_id"], report["scope_id"],
                report["pack"], report["pack_version"], report["pack_digest"])
            != (action.workspace_id, action.session_id, action.scope_id,
                action.pack_id, action.pack_version, action.pack_digest)):
        raise ValueError("Replay subject mismatch")
    native = report["targeted_verification"][_CURRENT]
    if native != recorded.as_report() or any(native.get(field) != getattr(action, field) for field in _SUBJECT):
        raise ValueError("Revision mismatch")
    return _verification(report, native, recorded.coverage)


def _verification(report, native, route_coverage=None):
    publication = report["changes"][-1]["observed"]
    if (publication["event_type"] != "PUBLISH_SOURCE"
            or type(publication["recorded_sequence"]) is not int
            or (publication["effective_at"], publication["recorded_sequence"])
            != (native["effective_at"], native["knowledge_cutoff_sequence"])):
        raise ValueError("Replay cut mismatch")
    reopen = report["reopen"]
    observed = reopen["decisions"][_CURRENT]
    if (reopen["status"] != "READ_ONLY_REOPENED"
            or (reopen["workspace_id"], reopen["session_id"]) != (report["workspace_id"], report["session_id"])
            or observed["current"] is not True or observed["decision_id"] != native["decision_id"]):
        raise ValueError("Native decision binding unavailable")
    _hex(observed["proof_sha256"], 64)
    coverage = native["coverage"]
    checks = native["checks"]
    if (native["status"] not in _VERDICTS
            or not isinstance(checks, (list, tuple)) or not 0 < len(checks) <= 100):
        raise ValueError("Malformed verification record")
    rules = recorded_check_rules(observed, native)
    if rules is None:
        raise ValueError("Native VERIFY checks and rules are not corroborated")
    projected_checks = [
        rule | {"outcome": check["outcome"], "reason_codes": _codes(check["reason_codes"])}
        for check, rule in zip(checks, rules, strict=True)
    ]
    if any(check["outcome"] not in _OUTCOMES for check in projected_checks):
        raise ValueError("Malformed recorded check")
    decision = {field: native[field] for field in (
        *_SUBJECT, "decision_id", "status", "effective_at", "knowledge_cutoff_sequence",
    )}
    context = [report[key] for key in _HISTORY_CONTEXT]
    current_entry, _ = _corroborated_history_entry(context, native, observed)
    summary = {"status": "INCOMPLETE" if coverage["limitations"] else "COMPLETE",
               "limitations": _codes(coverage["limitations"]),
               "validated_path_count": len(coverage["validated_paths"])}
    if not recorded_coverage_matches(observed, decision, summary):
        raise ValueError("Native VERIFY coverage is not corroborated")
    decision.update(
        coverage=summary,
        checks=projected_checks,
        obligation_codes=[item["code"] for item in current_entry["obligations"]],
    )
    traces = (_reopened_traces(coverage, decision, observed, report["pack"]) if route_coverage is None
              else _traces(route_coverage, decision, observed, report["pack"]))
    return {"observation": "VERIFIED" if summary["status"] == "COMPLETE" else "INCOMPLETE",
            "decision": decision, "proof_sha256": observed["proof_sha256"],
            "traces": traces,
            "document_binding": project_document_binding(observed, decision),
            "approval_summary": project_approval_summary(observed, decision),
            "history": _history(report, decision)}


def project_neutral_view(report, action, recorded):
    """Return stdout-only data from the current authorized fixture run."""
    return _project(report, lambda: _live_verification(report, action, recorded))


def project_reopened_view(report):
    """Project the already corroborated report and fresh read-only observation."""
    view = _project(report, lambda: _verification(report, report["targeted_verification"][_CURRENT]))
    return view | {"observation_origin": "CLOSED_FIXTURE_SNAPSHOT"}


def _project(report, read_verification):
    view = {
        "kind": "NEUTRAL_DECISION_CENTER", "status": "UNAVAILABLE", "evidence_origin": "fictional_fixture",
        "run_id": report["run_id"], "verification": {"observation": "UNAVAILABLE"},
        "impact": {"observation": "UNAVAILABLE", "limitations": []},
        "revalidation": {"observation": "UNAVAILABLE"}, "effect_outcome": "UNKNOWN",
        "receipt_observation": "UNAVAILABLE", "experiment": "NOT_MEASURED",
    }
    if (report["status"] != "BLOCKED" or report.get("evidence_origin") != "fictional_fixture"
            or report["errors"] or report["oracle_differences"]):
        return view
    try:
        verification = read_verification()
        limitations = _codes(report["impact"]["limitations"])
    except (AttributeError, EvidenceError, KeyError, TypeError, ValueError, IndexError):
        return view
    view.update(status="INCOMPLETE", verification=verification)
    view["impact"]["limitations"] = limitations
    if report["reopen"].get("receipt_observation") == {"status": "ABSENT_IN_FIXTURE_SNAPSHOT"}:
        view["receipt_observation"] = "ABSENT_IN_FIXTURE_SNAPSHOT"
    return view
