"""Prove that an unaffected action still has the same inputs at the new cut."""
import json

import relate

from proofgate.commands import CommandRejected
from proofgate_evaluation.planning import _SOURCE_CHECKS, _approval_check, _requirements, _source_version
from proofgate_graph.procurement import proposal_ref
from proofgate_graph.history import Ref

from .persistence import known_fingerprints, latest_evaluation


_SOURCE_RULES = {"policy", "quote", "supplier", "certificate"}
_REQUIRED_CHECKS = _SOURCE_RULES | {"payload", "distinct_approvals", "operation"}
_PROBE_ERRORS = (CommandRejected, TimeoutError, relate.RelateError, ValueError)


def _same_facts(expected, current):
    return (
        (expected.outcome, expected.observed_value, expected.required_value, expected.reason_codes)
        == (current.outcome, current.observed_value, current.required_value, current.reason_codes)
    )


def _source_confirmed(reader, rule, selected, check, source_witness, payload, scope_digest):
    from .planning import _stored_fingerprint, resolved_source_fingerprint

    if selected.status != "RESOLVED":
        return False
    ref = Ref("SourceVersion", selected.selected_version_id)
    saved = {target for target in check.dependencies if target.label == "SourceVersion"}
    if saved != {ref}:
        return False
    version = _source_version(reader, ref)
    if source_witness is None:
        return _same_facts(check, _SOURCE_CHECKS[rule](payload, selected, version))
    witness = _stored_fingerprint(source_witness)
    return (
        witness is not None and witness.scope_digest == scope_digest
        and witness.inputs[1:] == resolved_source_fingerprint(reader, selected, version)
    )


def _confirmed_sources(reader, action, current, checks, fingerprints):
    from .planning import _scope_digest

    target = proposal_ref(action["proposal_id"], action["action_revision"])
    payload = json.loads(reader.history.require(target)["canonical_payload"])
    digest = _scope_digest(reader.history, current.bundle.scope_revision_id)
    return all(
        _source_confirmed(reader, rule, resolution, checks[rule],
                          fingerprints.get(checks[rule].check_id), payload, digest)
        for rule, resolution in current.by_rule.items()
    )


def _same_approvals(reader, action, checks, now, cutoff, anchors):
    check = checks["distinct_approvals"]
    if type(check.required_value) is not int:
        return False
    rule = checks["policy"]
    approval, references = _approval_check(reader, action, rule, now, cutoff, anchors)
    saved_dependencies = set(check.dependencies)
    retained_support = {ref for ref in saved_dependencies if ref.label in {"Approval", "SourceVersion"}}
    return (
        approval.outcome == check.outcome and approval.observed_value == check.observed_value
        and approval.required_value == check.required_value
        and sorted(approval.reason_codes) == sorted(check.reason_codes)
        and set(references) == retained_support
    )


def _same_context(decision, principal, authority):
    return (
        decision.status == "VALIDATED" and decision.evaluation_operation == "VERIFY"
        and decision.evaluation_principal_id == principal and decision.evaluation_authority_refs == authority
    )


def retained_evaluation(reader, action, scope, now, cutoff, anchors, principal, authority, budgets):
    try:
        row, previous = latest_evaluation(reader.history, action, budgets)
        if previous is None or not previous.coverage.complete:
            return None
        if not _same_context(previous.decision, principal, authority):
            return None
        return _prove_inputs(reader, action, scope, now, cutoff, anchors, previous, known_fingerprints(row))
    except _PROBE_ERRORS:
        return None


def _prove_inputs(reader, action, scope, now, cutoff, anchors, previous, fingerprints):
    checks = {check.rule_id: check for check in previous.checks}
    if checks.keys() != _REQUIRED_CHECKS or any(check.outcome != "PASS" for check in checks.values()):
        return None
    current = _requirements(reader, action, scope, now, cutoff, anchors, historical=False)
    selection = current.bundle
    if selection.coverage_status != "COMPLETE" or (selection.scope_revision_id,) != previous.decision.scope_revision_ids:
        return None
    if current.by_rule.keys() != _SOURCE_RULES:
        return None
    if not _confirmed_sources(reader, action, current, checks, fingerprints):
        return None
    if not _same_approvals(reader, action, checks, now, cutoff, anchors):
        return None
    return previous
