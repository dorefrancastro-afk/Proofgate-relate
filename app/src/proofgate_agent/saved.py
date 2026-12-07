"""Recover a saved local proposal only from its matching durable run and decision."""

import json
import re

from proofgate.commands import CommandRejected
from proofgate.replay_inspect import _with_owner
from proofgate_graph.history import Link, Ref
from proofgate_proposals.canonical import _unique_json_fields, canonicalize_purchase
from proofgate_provenance.contracts import action_target

from .contracts import parse_tool
from .runner import RunError


PURCHASE_FIELDS = ('order_id', 'scope_id', 'supplier_id', 'quote_version_id', 'currency', 'lines')
_INVALID = 'SAVED_PROPOSAL_INVALID'
_IDENTIFIER = re.compile(r'[a-f0-9]{32}')
_MAX_BYTES = 262_144


def report_folder(root):
    folder = root / 'agent-reports'
    if folder.is_symlink():
        raise RunError(_INVALID)
    return folder


def _read_report(root, run_id):
    if not _IDENTIFIER.fullmatch(run_id):
        raise RunError(_INVALID)
    path = report_folder(root) / f'{run_id}.json'
    if path.is_symlink() or not path.is_file():
        raise RunError(_INVALID)
    with path.open('rb') as stream:
        raw = stream.read(_MAX_BYTES + 1)
    if len(raw) > _MAX_BYTES:
        raise RunError(_INVALID)
    report = json.loads(raw, object_pairs_hook=_unique_json_fields)
    identity = (report['run_id'], report['status'])
    if identity != (run_id, 'passed') or report['mode'] not in ('replay', 'offline-double'):
        raise RunError(_INVALID)
    return report


def _local_purchase(report, allowed_scope):
    proposed = report['proposal']
    decoded = json.loads(proposed['canonical_payload'], object_pairs_hook=_unique_json_fields)
    fields = {field: decoded[field] for field in PURCHASE_FIELDS}
    if fields['scope_id'] != allowed_scope:
        raise RunError(_INVALID)
    parsed = canonicalize_purchase(parse_tool('propose_purchase', fields))
    expected = (proposed['canonical_payload'], proposed['payload_hash'], proposed['amount_cents'])
    if (parsed.canonical_payload, parsed.payload_hash, parsed.amount_cents) != expected:
        raise RunError(_INVALID)
    return fields


def _verify_saved(history, report):
    proposed = report['proposal']
    action, proposal_ref, persisted = action_target(
        history, proposed['action_id'], proposed['action_revision'], proposed['payload_hash'],
    )
    run = Ref('AgentRun', report['run_id'])
    if history.links(proposal_ref, 'PREPARED_BY') != (Link('PREPARED_BY', run),):
        raise RunError(_INVALID)
    run_row = history.require(run)
    if (run_row['mode'], run_row['status'], run_row['principal_id']) != (report['mode'], 'COMPLETED', 'agent'):
        raise RunError(_INVALID)
    if persisted['canonical_payload'] != proposed['canonical_payload']:
        raise RunError(_INVALID)
    decision = Ref('Decision', report['decision']['decision_id'])
    decision_row = history.require(decision)
    if (decision_row['evaluation_operation'], decision_row['evaluation_principal_id']) != ('VERIFY', 'agent'):
        raise RunError(_INVALID)
    action_ref = Ref('Action', action['action_id'])
    if Link('VERIFIED_BY', decision) not in history.links(action_ref, 'VERIFIED_BY'):
        raise RunError(_INVALID)
    return {}


def recover_purchase(root, run_id, allowed_scope):
    try:
        report = _read_report(root, run_id)
        fields = _local_purchase(report, allowed_scope)
        _with_owner(root, report['session_id'], _verify_saved, report)
        return fields
    except (OSError, KeyError, TypeError, ValueError, CommandRejected, RecursionError) as error:
        raise RunError(_INVALID) from error
