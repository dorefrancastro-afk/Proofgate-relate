import {humanize} from './presentation.js';

const CONTEXT = ['request_id', 'session_id', 'scope_id'];
const REVISION = ['revision_id', 'action_revision', 'payload_hash'];
const VERIFY_CUT = ['decision_id', 'effective_at', 'knowledge_cutoff_sequence'];
const DECISIONS = new Set(['VALIDATED', 'BLOCKED', 'REVIEW_REQUIRED']);
const CHECKS = new Set(['PASS', 'FAIL', 'UNKNOWN']);
const COVERAGE = new Set(['COMPLETE', 'INCOMPLETE']);
const MAX_ROWS = 100;
const MAX_NATIVE_SEQUENCE = '9223372036854775807';
const MAX_TRACE_PATHS = 16;
const MAX_TRACE_DEPTH = 8;
const TRACE_EDGES = new Set([
  'Action:EXECUTES:ActionRevision', 'Action:VERIFIED_BY:Decision',
  'Approval:APPROVES:ActionRevision', 'Approval:AUTHORIZED_BY:SourceVersion',
  'Decision:DEPENDS_ON:CheckResult', 'Decision:DEPENDS_ON:ActionRevision', 'Decision:DEPENDS_ON:SourceVersion',
  'CheckResult:DEPENDS_ON:CheckResult', 'CheckResult:DEPENDS_ON:ActionRevision', 'CheckResult:DEPENDS_ON:RuleVersion',
  'CheckResult:DEPENDS_ON:SourceVersion', 'CheckResult:DEPENDS_ON:Approval',
]);
const NEUTRAL_CHECK_RULES = new Set(['exact_document_review', 'reviewer_intent']);
const HISTORY_COUNT = 2;
const HISTORY_CODES = [
  ['APPROVAL_REQUIRED', 'EVIDENCE_REQUIRED'],
  ['EVIDENCE_REQUIRED'],
];
const HISTORY_RULES = new Map([
  ['APPROVAL_REQUIRED', ['RECORD_APPROVAL_FOR_REVISION', 'reviewer_intent',
    ['APPROVAL_COUNT_INSUFFICIENT', 'APPROVAL_ROLES_UNSATISFIED']]],
  ['EVIDENCE_REQUIRED', ['PROVIDE_EXACT_BOUND_EVIDENCE', 'exact_document_review',
    ['EVIDENCE_MISSING', 'EVIDENCE_UNPROVEN', 'INPUT_UNPROVEN', 'DEPENDENCY_UNPROVEN']]],
]);
const OBLIGATION_LABEL_FIELDS = ['code', 'next_action', 'rule_id', 'rule_version', 'reasons'];
const REFERENCE_BINDING = ['session_id', 'scope_id', 'change_id', 'pack_id'];
const REFERENCE_MESSAGES = Object.freeze({
  REVIEW_REQUIRED: 'Review required. No full reference is available at this cutoff.',
  FULL_FALLBACK_REFERENCE_INCOMPLETE: 'Full reference observed with incomplete evidence.',
  FULL_FALLBACK_REFERENCE_PREPARED: 'Full reference prepared. Impact coverage remains incomplete.',
});

const LOCAL_NAVIGATION = 'proofgate-decision-navigation';
const LOCAL_SECTIONS = [
  ['proofgate-current-decision', 'Current decision'],
  ['proofgate-evidence-details', 'Evidence details'],
  ['proofgate-decision-history', 'Decision history'],
];

function text(doc, tag, value) {
  const element = doc.createElement(tag);
  element.textContent = value;
  return element;
}

function focusTarget(element, id) {
  element.setAttribute('id', id);
  element.setAttribute('tabindex', '-1');
}

function section(doc, panel, label, id) {
  const group = doc.createElement('section');
  const heading = text(doc, 'h3', label);
  if (id) {
    focusTarget(heading, id);
    group.setAttribute('aria-labelledby', id);
  }
  group.append(heading);
  panel.append(group);
  return group;
}

function jumpLink(doc, id, label) {
  const link = text(doc, 'a', label);
  link.setAttribute('href', `#${id}`);
  return link;
}

function localNavigation(doc, panel) {
  const nav = doc.createElement('nav');
  nav.setAttribute('aria-label', 'Decision navigation');
  focusTarget(nav, LOCAL_NAVIGATION);
  const list = doc.createElement('ul');
  for (const [id, label] of LOCAL_SECTIONS) {
    const item = doc.createElement('li');
    item.append(jumpLink(doc, id, label));
    list.append(item);
  }
  nav.append(list);
  panel.append(nav);
}

function properties(doc, entries) {
  const rows = doc.createElement('dl');
  for (const [label, value] of entries) {
    rows.append(text(doc, 'dt', label), text(doc, 'dd', value));
  }
  return rows;
}

function showList(doc, group, label, values, empty) {
  group.append(text(doc, 'h4', label));
  if (!values.length) {
    group.append(text(doc, 'p', empty));
    return;
  }
  const rows = doc.createElement('ul');
  for (const value of values) rows.append(text(doc, 'li', value));
  group.append(rows);
}

function identifier(value) {
  return typeof value === 'string' && value.length > 0 && value.length <= 128 && !/\s/.test(value);
}

function hex(value, length) {
  return typeof value === 'string' && value.length === length && /^[a-f0-9]+$/.test(value);
}

function natural(value) {
  return Number.isSafeInteger(value) && value >= 0;
}

function hasRevision(value) {
  return value && hex(value.action_id, 32) && hex(value.revision_id, 32) && hex(value.payload_hash, 64)
    && natural(value.action_revision) && value.action_revision > 0;
}

function hasSubject(value) {
  return hasRevision(value) && CONTEXT.every(key => identifier(value[key]));
}

function hasTimestamp(value) {
  return typeof value === 'string'
    && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z$/.test(value)
    && Number.isFinite(Date.parse(value));
}

function hasCut(value) {
  return hasTimestamp(value?.effective_at) && natural(value.knowledge_cutoff_sequence);
}

function hasReferenceCut(value) {
  const sequence = value?.knowledge_cutoff_sequence;
  return hasTimestamp(value?.effective_at) && typeof sequence === 'string' && /^(0|[1-9][0-9]{0,18})$/.test(sequence)
    && (sequence.length < MAX_NATIVE_SEQUENCE.length || sequence <= MAX_NATIVE_SEQUENCE);
}

function codes(values) {
  return Array.isArray(values) && values.length <= MAX_ROWS && values.every(identifier);
}

function isVerification(value) {
  const coverage = value?.coverage;
  return hasRevision(value) && hex(value.decision_id, 32)
    && DECISIONS.has(value.status) && hasCut(value) && COVERAGE.has(coverage?.status)
    && codes(coverage.limitations) && natural(coverage.validated_path_count)
    && Array.isArray(value.checks) && value.checks.length > 0 && value.checks.length <= MAX_ROWS
    && value.checks.every(check => CHECKS.has(check?.outcome) && codes(check.reason_codes))
    && codes(value.obligation_codes) && hasConsistentVerdict(value);
}

function hasConsistentVerdict(value) {
  // Reject incoherent envelopes. The owner supplies the recorded verdict.
  const hasFailure = value.checks.some(check => check.outcome === 'FAIL');
  if (value.status === 'BLOCKED') return hasFailure;
  if (hasFailure) return false;
  const unproven = value.coverage.status === 'INCOMPLETE'
    || value.checks.some(check => check.outcome === 'UNKNOWN');
  return value.status === 'VALIDATED' ? !unproven : unproven;
}

function showNotice(doc, group, message) {
  const notice = text(doc, 'p', message);
  notice.setAttribute('role', 'status');
  group.append(notice);
}

function displayFailure(response) {
  const {body, status_code: status} = response;
  if (status === 503 && body.disposition === 'UNKNOWN' && body.error?.code === 'OUTCOME_UNKNOWN'
      && body.recovery === 'INSPECT_BEFORE_RETRY') {
    return 'Verification outcome unknown. Inspect the recorded result before retrying.';
  }
  if (Number.isInteger(status) && status >= 400 && status < 500 && body.disposition === 'REJECTED') {
    return 'Verification request rejected.';
  }
  return 'Verification unavailable.';
}

function showBinding(doc, group, label, value) {
  group.append(text(doc, 'h4', label), properties(doc, [
    ['Revision', String(value.action_revision)],
    ['Revision ID', value.revision_id],
    ['Payload digest', value.payload_hash],
  ]));
}

function hasNeutralCheckRules(checks) {
  return checks.length === NEUTRAL_CHECK_RULES.size
    && new Set(checks.map(check => check.rule_id)).size === checks.length
    && checks.every(check => NEUTRAL_CHECK_RULES.has(check.rule_id) && check.rule_version === 1);
}

function showResult(doc, group, result, expectedCut, local = false) {
  const coverage = result.coverage;
  group.append(properties(doc, [
    ['Recorded verdict', humanize(result.status)],
    ['Decision', result.decision_id],
    ['Effective at', result.effective_at],
    ['Knowledge cutoff sequence', String(result.knowledge_cutoff_sequence)],
    ['Coverage at this cutoff', humanize(coverage.status)],
    ['Validated paths reported by the service', String(coverage.validated_path_count)],
  ]));
  if (!expectedCut) group.append(text(doc, 'p', 'Current evidence cutoff unavailable.'));
  if (!local) group.append(text(doc, 'p', 'Evidence binding values and native path details are unavailable in this response.'));
  const withRules = local && hasNeutralCheckRules(result.checks);
  showList(doc, group, 'Checks', result.checks.map(({outcome, reason_codes: reasons, rule_id, rule_version}) => {
    const summary = reasons.length ? `${humanize(outcome)} · ${reasons.join(', ')}` : humanize(outcome);
    return withRules ? `${rule_id} @${rule_version} · ${summary}` : summary;
  }), '');
  showList(doc, group, 'Coverage limitations', coverage.limitations, 'No limitations reported.');
  showList(doc, group, 'Obligations', result.obligation_codes, 'No obligations reported.');
}

function showDecision(doc, group, expected, response) {
  const result = response?.body;
  if (result?.request_id !== expected.request_id) {
    showNotice(doc, group, 'Verification unavailable.');
    return;
  }
  if (response.status_code !== 200) {
    showNotice(doc, group, displayFailure(response));
    return;
  }
  if (!isVerification(result) || result.evaluation_operation !== 'VERIFY'
      || ![...CONTEXT, 'action_id'].every(key => result[key] === expected[key])) {
    showNotice(doc, group, 'Verification unavailable.');
    return;
  }
  showBinding(doc, group, 'Requested action binding', expected);
  const cut = expected.cut;
  if (cut) {
    group.append(properties(doc, [['Requested effective at', cut.effective_at],
      ['Requested knowledge cutoff sequence', String(cut.knowledge_cutoff_sequence)]]));
  }
  showBinding(doc, group, 'Observed action binding', result);
  const differentCut = cut && (cut.effective_at !== result.effective_at
    || cut.knowledge_cutoff_sequence !== result.knowledge_cutoff_sequence);
  if (REVISION.some(key => result[key] !== expected[key]) || differentCut) {
    group.append(text(doc, 'p', 'Verification is stale for the selected revision or evidence cutoff.'),
      properties(doc, [['Observed effective at', result.effective_at],
        ['Observed knowledge cutoff sequence', String(result.knowledge_cutoff_sequence)]]));
    return;
  }
  showResult(doc, group, result, cut);
}

function showRevalidationReference(doc, group, action, reference) {
  const {expected, observation} = reference ?? {};
  const unavailable = 'A revalidation reference is unavailable.';
  if (!hasSubject(action) || !hasReferenceCut(expected)
      || expected.session_id !== action.session_id || expected.scope_id !== action.scope_id
      || !REFERENCE_BINDING.every(key => identifier(expected[key]) && expected[key] === observation?.[key])) {
    showNotice(doc, group, unavailable);
    return;
  }
  const calls = observation.reference_predicate_calls;
  if (observation.kind !== 'REVALIDATION_REFERENCE' || observation.impact_coverage !== 'INCOMPLETE'
      || !hasReferenceCut(observation) || !Object.hasOwn(REFERENCE_MESSAGES, observation.status)
      || !natural(observation.reference_action_count) || observation.reference_action_count > MAX_ROWS
      || !natural(observation.reference_check_count)
      || (calls != null && (!natural(calls) || calls > observation.reference_check_count))
      || (observation.status === 'REVIEW_REQUIRED'
          && (observation.reference_action_count !== 0 || observation.reference_check_count !== 0 || calls != null))) {
    showNotice(doc, group, unavailable);
    return;
  }
  if (expected.effective_at !== observation.effective_at
      || expected.knowledge_cutoff_sequence !== observation.knowledge_cutoff_sequence) {
    showNotice(doc, group, 'The revalidation reference is stale for the selected evidence cutoff.');
    return;
  }
  showNotice(doc, group, REFERENCE_MESSAGES[observation.status]);
  group.append(properties(doc, [
    ['Impact coverage', 'Incomplete'],
    ['Effective at', observation.effective_at],
    ['Knowledge cutoff sequence', observation.knowledge_cutoff_sequence],
  ]));
  if (observation.status !== 'REVIEW_REQUIRED') {
    group.append(properties(doc, [
      ['Actions in the reference', String(observation.reference_action_count)],
      ['Checks in the reference', String(observation.reference_check_count)],
      ['Predicate calls in the reference', calls == null ? 'Not measured' : String(calls)],
    ]));
  }
}

function traceRef(value, decision) {
  const {label, id} = value ?? {};
  if (typeof id !== 'string' || id.length > 128 || /\s/.test(id)) return null;
  switch (label) {
    case 'Action': return id === decision.action_id ? `Action ${id}` : null;
    case 'ActionRevision': return id === decision.revision_id ? `ActionRevision ${id}` : null;
    case 'Decision': return id === decision.decision_id ? `Decision ${id}` : null;
    case 'Approval': return hex(id, 32) ? `Approval ${id}` : null;
    case 'CheckResult': return hex(id, 64) ? `CheckResult ${id}` : null;
    case 'SourceVersion':
      if (/^(?:authority|historical)-source-[1-9]\d*$/.test(id)) return `SourceVersion (local reference ${id})`;
      return /^[A-Za-z0-9][A-Za-z0-9_.-]*$/.test(id) ? `SourceVersion ${id}` : null;
    case 'RuleVersion': return /^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+@[1-9][0-9]{0,18}$/.test(id)
      ? `RuleVersion ${id}` : null;
    default: return null;
  }
}

function traceText(path, decision) {
  if (!Array.isArray(path) || path.length === 0 || path.length > MAX_TRACE_DEPTH) return null;
  let cursor = `Action ${decision.action_id}`;
  const parts = [cursor];
  const visited = new Set(parts);
  for (const edge of path) {
    const source = traceRef(edge?.source, decision);
    const target = traceRef(edge?.target, decision);
    if (source !== cursor || !target || visited.has(target)
        || !TRACE_EDGES.has(`${edge.source.label}:${edge.relation}:${edge.target.label}`)) return null;
    parts.push(` — ${edge.relation} → ${target}`);
    visited.add(target);
    cursor = target;
  }
  return parts.join('');
}

function terminalTraceSet(paths, decision) {
  const consumers = new Set(paths.flatMap(path => path.map(edge => traceRef(edge.source, decision))));
  const rootRelations = new Set(paths.map(path => path[0].relation));
  return rootRelations.size === 2
    && paths.every(path => !consumers.has(traceRef(path.at(-1).target, decision)));
}

function showNeutralTraces(doc, group, traces, decision) {
  const paths = traces?.paths;
  const complete = decision.coverage.status === 'COMPLETE' && traces?.status === 'RECORDED_IN_VERIFY'
    && Array.isArray(paths) && paths.length > 0 && paths.length <= MAX_TRACE_PATHS
    && paths.length === decision.coverage.validated_path_count;
  const labels = complete ? paths.map(path => traceText(path, decision)) : [];
  const safe = complete && labels.every(Boolean) && new Set(labels).size === labels.length
    && terminalTraceSet(paths, decision);
  showList(doc, group, 'Routes recorded by VERIFY', safe ? labels : [],
    'VERIFY path details are unavailable or incomplete.');
}

function showHistoricalTraces(doc, group, traces, decision) {
  const paths = traces?.paths;
  const binding = traces?.binding;
  const recorded = traces?.status === 'RECORDED_HISTORICAL_SUBSET' && traces.coverage === 'INCOMPLETE'
    && binding?.decision_id === decision.decision_id && binding.effective_at === decision.effective_at
    && binding.knowledge_cutoff_sequence === decision.knowledge_cutoff_sequence
    && Array.isArray(paths) && paths.length > 0 && paths.length <= MAX_TRACE_PATHS;
  const labels = recorded ? paths.map(path => traceText(path, decision)) : [];
  const safe = recorded && labels.every(Boolean) && new Set(labels).size === labels.length
    && terminalTraceSet(paths, decision)
    && paths.every(path => path.every(edge => [edge.source, edge.target].every(ref =>
      ref.label !== 'SourceVersion' || /^historical-source-[1-9]\d*$/.test(ref.id))));
  const title = safe ? 'Historical VERIFY routes · Incomplete coverage' : 'Historical VERIFY routes';
  showList(doc, group, title, safe ? labels : [], 'Historical VERIFY paths are unavailable.');
}

function hasRecordedName(values, name) {
  return Array.isArray(values) && values.length === 1 && values[0] === name;
}

function hasHistoryObligation(item) {
  const rule = HISTORY_RULES.get(item?.code);
  if (!rule) return false;
  const [nextAction, ruleId, reasons] = rule;
  if (item.next_action !== nextAction || item.rule_id !== ruleId || item.rule_version !== 1
      || !Array.isArray(item.reasons) || !item.reasons.length || item.reasons.length > reasons.length
      || new Set(item.reasons).size !== item.reasons.length
      || !item.reasons.every(reason => reasons.includes(reason))) return false;

  const fields = Object.keys(item).filter(key => !OBLIGATION_LABEL_FIELDS.includes(key));
  if (item.code === 'APPROVAL_REQUIRED') {
    return fields.length === 2 && fields.includes('required_roles') && fields.includes('missing_count')
      && hasRecordedName(item.required_roles, 'approver') && item.missing_count === 1;
  }
  return fields.length === 1 && fields[0] === 'input_slots' && hasRecordedName(item.input_slots, 'observed');
}

function hasHistoryObligations(values, phase) {
  const expected = HISTORY_CODES[phase];
  return Array.isArray(values) && values.length === expected.length
    && values.every((item, index) => item?.code === expected[index] && hasHistoryObligation(item));
}

function showHistoryObligations(doc, group, obligations) {
  group.append(text(doc, 'h4', 'Recorded obligations at this cutoff'));
  const list = doc.createElement('ul');
  for (const item of obligations) {
    const row = doc.createElement('li');
    const label = [item.code, item.next_action, `${item.rule_id}@${item.rule_version}`, ...item.reasons].join(' · ');
    const details = item.code === 'APPROVAL_REQUIRED'
      ? [['Required approval roles', item.required_roles.join(', ')],
         ['Approvals missing at this cutoff', String(item.missing_count)]]
      : [['Missing evidence inputs', `Reviewed document digest (${item.input_slots[0]})`]];
    row.append(text(doc, 'p', label), properties(doc, details));
    list.append(row);
  }
  group.append(list);
}

function timestampKey(timestamp) {
  return timestamp.replace(/(?:\.(\d{1,6}))?Z$/, (_, fraction = '') => `.${fraction.padEnd(6, '0')}Z`);
}

function showDriftObligation(doc, group, binding, decision) {
  const obligation = binding.drift_obligation;
  const tied = decision.status === 'BLOCKED' && decision.coverage?.status === 'COMPLETE'
    && decision.checks.some(check => check.outcome === 'FAIL' && check.reason_codes.includes('DRIFT_BINDING_MISMATCH'))
    && obligation?.origin === 'DERIVED_FROM_RECORDED_VERIFY' && obligation.code === 'EVIDENCE_REQUIRED'
    && ['action_id', ...REVISION, ...VERIFY_CUT].every(key => obligation[key] === decision[key])
    && ['check_id', 'rule_id', 'rule_version'].every(key => obligation[key] === binding[key])
    && Array.isArray(obligation.reasons) && obligation.reasons.length === 1
    && obligation.reasons[0] === 'DRIFT_BINDING_MISMATCH'
    && Array.isArray(obligation.input_slots) && obligation.input_slots.length === 1
    && obligation.input_slots[0] === 'observed' && obligation.next_action === 'PROVIDE_EXACT_BOUND_EVIDENCE';

  if (!tied) {
    showNotice(doc, group, 'Drift obligation is unavailable for this VERIFY.');
    return;
  }
  showNotice(doc, group, 'Derived drift obligation');
  group.append(properties(doc, [
    ['Obligation', 'Evidence required'],
    ['Evidence field', 'Document review'],
    ['Next step', 'Provide review evidence for this exact revision and document digest.'],
  ]));
}

function showDocumentBinding(doc, group, binding, decision, {includeDerivedObligation = false} = {}) {
  const selected = binding?.rule_id === 'exact_document_review' && binding.rule_version === 1
    && hex(binding.check_id, 64) && codes(binding.reason_codes)
    && VERIFY_CUT.every(key => binding[key] === decision[key]);
  const {status, required_digest, observed_digest, source_version_id, reason_codes} = binding ?? {};
  const pair = selected && hex(required_digest, 64) && hex(observed_digest, 64)
    && typeof source_version_id === 'string' && /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(source_version_id);
  const matched = pair && status === 'MATCHED' && required_digest === observed_digest && !reason_codes.length;
  const mismatch = pair && status === 'MISMATCH' && required_digest !== observed_digest
    && reason_codes.length === 1 && reason_codes[0] === 'DRIFT_BINDING_MISMATCH';
  const missing = selected && status === 'MISSING' && required_digest === null && observed_digest === null
    && source_version_id === null && reason_codes.length === 1 && reason_codes[0] === 'EVIDENCE_MISSING';

  if (!matched && !mismatch && !missing) {
    showNotice(doc, group, 'Document binding evidence is incomplete.');
    return;
  }
  showNotice(doc, group, missing ? 'Document review evidence was missing at this VERIFY cutoff.'
    : matched ? 'Recorded document digests match.' : 'Recorded document digests differ.');
  const details = [['Rule', `${binding.rule_id}@${binding.rule_version}`], ['CheckResult', binding.check_id]];
  if (!missing) details.push(['Source version', source_version_id],
    ['Required document digest', required_digest], ['Observed document digest', observed_digest]);
  group.append(properties(doc, details));
  if (mismatch && includeDerivedObligation) showDriftObligation(doc, group, binding, decision);
}

function showNeutralHistory(doc, group, history, decision) {
  group.append(text(doc, 'h4', 'Prior VERIFY records for this revision'));
  const entries = history?.entries;
  const observed = history?.status === 'RECORDED_IN_VERIFY'
    && Array.isArray(entries) && entries.length === HISTORY_COUNT
    && entries.every((entry, index) => hasRevision(entry) && hasCut(entry) && DECISIONS.has(entry.status)
      && entry.action_id === decision.action_id && REVISION.every(key => entry[key] === decision[key])
      && hex(entry.decision_id, 32) && entry.decision_id !== decision.decision_id && hex(entry.proof_sha256, 64)
      && entry.decision_sequence === index + 1 && hasHistoryObligations(entry.obligations, index))
    && new Set(entries.map(entry => entry.decision_id)).size === HISTORY_COUNT
    && entries.every((entry, index) => {
      const next = entries[index + 1] ?? decision;
      return timestampKey(entry.effective_at) <= timestampKey(next.effective_at)
        && entry.knowledge_cutoff_sequence <= next.knowledge_cutoff_sequence;
    });
  if (!observed) {
    showNotice(doc, group, 'VERIFY history is unavailable or incomplete.');
    return;
  }

  const rows = doc.createElement('ol');
  for (const entry of entries) {
    const row = doc.createElement('li');
    row.append(properties(doc, [
      ['Historical verdict', humanize(entry.status)],
      ['Decision', entry.decision_id],
      ['Effective at', entry.effective_at],
      ['Knowledge cutoff sequence', String(entry.knowledge_cutoff_sequence)],
    ]));
    showDocumentBinding(doc, row, entry.document_binding, entry);
    showApprovalSummary(doc, row, entry.approval_summary, entry);
    showHistoryObligations(doc, row, entry.obligations);
    showHistoricalTraces(doc, row, entry.traces, entry);
    rows.append(row);
  }
  group.append(rows);
}

function showExperiment(doc, panel, experiment, decision) {
  const group = section(doc, panel, 'Experiment');
  if (!(experiment?.status === 'DOCUMENTARY_OBSERVATIONS' && identifier(experiment.run_id)
      && hasCut(experiment) && VERIFY_CUT.slice(1).every(key => experiment[key] === decision?.[key])
      && Array.isArray(experiment.cells) && experiment.cells.length > 0 && experiment.cells.length <= 6)) {
    showNotice(doc, group, 'Not measured');
    return;
  }
  const completeRate = rate => natural(rate?.numerator) && natural(rate?.denominator)
    && rate.denominator > 0 && rate.numerator <= rate.denominator;
  const renderRate = rate => rate?.status === 'N/A' ? 'N/A' : completeRate(rate) ? `${rate.numerator}/${rate.denominator}` : 'Not measured';
  const strategies = ['B1', 'B2', 'P'];
  const valid = cell => [cell?.n_actions, cell?.n_affected, cell?.attempted_slots, cell?.valid_slots,
    cell?.failed_slots].every(natural) && cell.n_actions > 0 && cell.n_affected <= cell.n_actions
    && cell.attempted_slots > 0 && cell.valid_slots <= cell.attempted_slots && cell.failed_slots <= cell.attempted_slots
    && typeof cell.critical === 'boolean' && strategies.every(strategy => cell.arms?.[strategy] != null);
  if (!experiment.cells.every(valid)) {
    showNotice(doc, group, 'Not measured');
    return;
  }
  showNotice(doc, group, 'Documentary benchmark observations at this cutoff.');
  group.append(properties(doc, [['Benchmark run', experiment.run_id]]));
  for (const cell of experiment.cells) {
    group.append(text(doc, 'h4', `${cell.n_actions} actions · ${cell.n_affected} affected`),
      properties(doc, [
        ['Attempted slots', String(cell.attempted_slots)],
        ['Valid for comparison', String(cell.valid_slots)],
        ['Observed failed or interrupted slots', String(cell.failed_slots)],
      ]));
    if (cell.critical) showNotice(doc, group, 'Critical discrepancy. Performance comparison withheld.');
    for (const strategy of strategies) {
      const data = cell.arms[strategy];
      const p95 = !cell.critical && typeof data.total_wall_p95_ns === 'string'
        && /^[0-9]{1,19}$/.test(data.total_wall_p95_ns) ? `${data.total_wall_p95_ns} ns` : 'Not measured';
      group.append(text(doc, 'h5', strategy), properties(doc, [
        ['Final agreement', renderRate(data.agreement)],
        ['Improper outcomes over confirmed denials', renderRate(data.improper_execution)],
        ['Total wall time p95', p95],
      ]));
    }
  }
}

function showNeutralReplay(doc, panel, view) {
  const confirmed = view?.kind === 'NEUTRAL_DECISION_CENTER' && view.evidence_origin === 'fictional_fixture'
    && view.status === 'INCOMPLETE' && isVerification(view.verification?.decision)
    && hex(view.verification.proof_sha256, 64)
    && view.verification.observation ===
      (view.verification.decision.coverage.status === 'COMPLETE' ? 'VERIFIED' : 'INCOMPLETE');
  if (confirmed) {
    localNavigation(doc, panel);
    const [verification, evidence, history] = LOCAL_SECTIONS.map(([id, label]) => section(doc, panel, label, id));
    const {decision, observation} = view.verification;
    showNotice(doc, verification, 'Fictional fixture · Replay incomplete');
    showNotice(doc, verification, observation === 'VERIFIED'
      ? 'Recorded verification confirmed in Relate.'
      : 'Recorded verification has incomplete evidence coverage.');
    showBinding(doc, verification, 'Observed action binding', decision);
    showResult(doc, verification, decision, decision, true);
    showDocumentBinding(doc, evidence, view.verification.document_binding, decision,
      {includeDerivedObligation: true});
    showApprovalSummary(doc, evidence, view.verification.approval_summary, decision);
    showNeutralTraces(doc, evidence, view.verification.traces, decision);
    showNeutralHistory(doc, history, view.verification.history, decision);
    for (const group of [verification, evidence, history]) {
      group.append(jumpLink(doc, LOCAL_NAVIGATION, 'Back to decision navigation'));
    }

    const limits = section(doc, panel, 'Impact and effects');
    limits.append(text(doc, 'p', 'Impact and revalidation unavailable.'), text(doc, 'p', 'Effect outcome unknown.'));
    if (view.receipt_observation === 'ABSENT_IN_FIXTURE_SNAPSHOT') {
      limits.append(text(doc, 'p', 'No receipt observed in this closed fixture.'));
    }
  } else {
    showNotice(doc, section(doc, panel, 'Verification'), 'Verification unavailable.');
  }
  showExperiment(doc, panel, view?.experiment, confirmed ? view.verification.decision : null);
}

function showApprovalSummary(doc, group, summary, decision) {
  const bound = summary?.status === 'RECORDED_IN_VERIFY' && summary.rule_id === 'reviewer_intent'
    && summary.rule_version === 1 && hex(summary.check_id, 64)
    && ['decision_id', 'effective_at', 'knowledge_cutoff_sequence'].every(key => summary[key] === decision[key]);
  const {outcome, minimum, distinct_eligible_actors, required_roles, credited_roles} = summary ?? {};
  const valid = bound && (outcome === 'PASS' || outcome === 'FAIL') && minimum === 1
    && natural(distinct_eligible_actors) && hasRecordedName(required_roles, 'approver')
    && Array.isArray(credited_roles) && credited_roles.length <= Math.min(distinct_eligible_actors, 1)
    && credited_roles.every(role => role === 'approver');
  group.append(text(doc, 'h4', 'Approval check at this VERIFY'));
  if (!valid) {
    showNotice(doc, group, 'Recorded approval check details are unavailable.');
    return;
  }
  group.append(properties(doc, [
    ['Recorded approval result', humanize(outcome)],
    ['Minimum required', String(minimum)],
    ['Eligible identities recorded', String(distinct_eligible_actors)],
    ['Required roles', required_roles.join(', ')],
    ['Roles credited', credited_roles.length ? credited_roles.join(', ') : 'None recorded'],
  ]));
}

/**
 * Render the PG-18 VERIFY projection ({status_code, body}) after server admission.
 * The caller supplies an independent expected binding from the active workspace,
 * with an optional exact owner cutoff. Workspace is associated by the caller:
 * the response carries no workspace ID. An optional private reference has its
 * own independently supplied change, pack and exact cutoff. The separate
 * neutralReplay input is the local replay projection from its own run.
 * This module only writes to the given DOM.
 */
export function renderV2Panel(root, view) {
  const {expected, response, revalidationReference, neutralReplay} = view ?? {};
  const doc = root.ownerDocument;
  const panel = doc.createElement('article');
  panel.lang = 'en';
  panel.setAttribute('aria-label', 'ProofGate action details');
  panel.append(text(doc, 'h2', 'Action details'));

  if (neutralReplay != null) {
    showNeutralReplay(doc, panel, neutralReplay);
    root.replaceChildren(panel);
    return;
  }

  const verification = section(doc, panel, 'Verification');
  if (!hasSubject(expected) || (expected.cut != null && !hasCut(expected.cut))) {
    showNotice(doc, verification, 'No current action revision is available.');
  } else {
    showDecision(doc, verification, expected, response);
  }
  if (revalidationReference != null) {
    const referenceGroup = section(doc, panel, 'Revalidation reference');
    showRevalidationReference(doc, referenceGroup, expected, revalidationReference);
  }
  section(doc, panel, 'Impact and effects').append(text(doc, 'p', 'Unavailable in this view.'));
  section(doc, panel, 'Experiment').append(text(doc, 'p', 'Not measured'));
  root.replaceChildren(panel);
}
