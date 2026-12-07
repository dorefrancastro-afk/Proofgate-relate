const MONEY = new Intl.NumberFormat('en-US', {style: 'currency', currency: 'USD'});
const BINDING = ['action_id', 'action_revision', 'payload_hash'];
const REASONS = {
  APPROVAL_REQUIRED: 'A valid approval is required.',
  CERTIFICATE_REVOKED: 'The supplier certificate has been revoked.',
  SOURCE_EXPIRED: 'A required source has expired.',
  EVIDENCE_MISSING: 'Required evidence is missing.',
  EVIDENCE_UNAVAILABLE: 'Required evidence could not be verified.',
  COVERAGE_INCOMPLETE: 'Dependency coverage is incomplete.',
  SOURCE_CONFLICT: 'Applicable source versions conflict.',
  POLICY_SUPERSEDED: 'A newer policy applies.',
};

export function humanize(value) {
  return String(value ?? '').toLowerCase().replaceAll('_', ' ').replace(/^./, letter => letter.toUpperCase());
}

export function displayOrder(value) {
  return String(value ?? 'Unknown order').replace(/^OC(\d+)$/, 'OC-$1');
}

export function formatCents(value) {
  return Number.isSafeInteger(value) ? MONEY.format(value / 100) : 'Unavailable';
}

export function utc(value) {
  if (typeof value !== 'string' || !Number.isFinite(Date.parse(value))) return 'Unavailable';
  return new Date(value).toISOString().slice(0, 19).replace('T', ' ') + ' UTC';
}

export function receiptFor(row) {
  if (row?.action_state !== 'EXECUTED') return null;
  const {receipt} = row;
  if (!hasReceiptIdentity(receipt, row.receipt_id)) return null;
  return BINDING.every(field => row[field] != null && row[field] === receipt[field]) ? receipt : null;
}

function hasReceiptIdentity(receipt, expectedId) {
  return Boolean(receipt?.receipt_id && receipt.effect_id && (expectedId == null || receipt.receipt_id === expectedId));
}

function approvalHold(decision) {
  const approvals = decision?.check_results?.find(check => check.rule_id === 'distinct_approvals');
  if (approvals?.required_value === 2 && approvals.observed_value?.count === 1) return 'A second approval is required.';
  return REASONS.APPROVAL_REQUIRED;
}

export function reasonLabel(code) {
  return REASONS[code] || humanize(code);
}

function hold(row) {
  const codes = row.decision?.reason_codes ?? [];
  if (codes.includes('APPROVAL_REQUIRED')) return approvalHold(row.decision);
  return codes.length ? reasonLabel(codes[0]) : 'A required check did not pass.';
}

function disposition(title, tone, icon, description) {
  return {title, tone, icon, description};
}

const review = description => disposition('Review required', 'review', '!', description);
const recordedStates = {
  CANCELLED: disposition('Cancelled', 'neutral', '–', 'This action is closed.'),
  PROPOSED: disposition('Proposed', 'neutral', '○', 'Waiting for verification.'),
};
const unavailable = disposition('Unavailable', 'neutral', '–', 'No current action state is available.');

function reviewLabel(row) {
  const decision = row.decision;
  if (decision?.status !== 'REVIEW_REQUIRED') return review('Verify this order against current evidence.');
  const reasons = decision.reason_codes ?? [];
  if (reasons.includes('EVIDENCE_MISSING')) return review(REASONS.EVIDENCE_MISSING);
  if (reasons.includes('COVERAGE_INCOMPLETE')) return review(REASONS.COVERAGE_INCOMPLETE);
  return review(REASONS.EVIDENCE_UNAVAILABLE);
}

export function decisionLabel(row) {
  switch (row?.action_state) {
    case 'EXECUTED':
      return receiptFor(row)
        ? disposition('Executed', 'confirmed', '✓', 'Receipt confirmed.')
        : disposition('Receipt not confirmed', 'review', '!', 'Confirm the durable receipt before recording a result.');
    case 'BLOCKED': return disposition('Hold', 'hold', '⊘', hold(row));
    case 'REVIEW_REQUIRED': return reviewLabel(row);
    case 'VALIDATED':
      return row.decision?.status === 'REVIEW_REQUIRED'
        ? reviewLabel(row) : disposition('Allowed at last review', 'good', '✓', 'An evaluation is recorded.');
    default: return Object.hasOwn(recordedStates, row?.action_state) ? recordedStates[row.action_state] : unavailable;
  }
}

export function element(tag, value, className) {
  const node = document.createElement(tag);
  if (value != null) node.textContent = String(value);
  if (className) node.className = className;
  return node;
}

export function stateBadge(row) {
  const state = decisionLabel(row);
  const badge = element('span', null, `state state-${state.tone}`);
  const icon = element('span', state.icon);
  icon.setAttribute('aria-hidden', 'true');
  badge.append(icon, element('span', state.title));
  return badge;
}

export function properties(items) {
  const dl = element('dl', null, 'properties');
  for (const [label, value] of items) {
    if (value == null || value === '') continue;
    dl.append(element('dt', label), element('dd', value));
  }
  return dl;
}

function checkValue(value) {
  if (value == null) return 'Unavailable';
  if (typeof value !== 'object') return String(value);
  if (Array.isArray(value)) return value.length ? value.map(checkValue).join(', ') : 'None recorded';
  return Object.entries(value).map(([key, item]) => `${humanize(key)}: ${checkValue(item)}`).join(' · ');
}

function checkDetails(check) {
  const block = element('details', null, 'check');
  const label = element('summary');
  label.append(element('span', humanize(check.rule_id)), element('span', humanize(check.outcome)));
  block.append(label, properties([['Observed', checkValue(check.observed_value)], ['Required', checkValue(check.required_value)],
    ['Reason', check.reason_codes?.map(reasonLabel).join(' · ')], ['Rule version', check.rule_revision]]));
  return block;
}

function reviewContext(row) {
  const decision = row.decision ?? {};
  const checks = decision.check_results ?? [];
  const certificate = checks.find(check => check.rule_id === 'certificate');
  const supplier = typeof certificate?.required_value === 'string' ? certificate.required_value : null;
  return properties([['Revision', row.action_revision], ['Supplier', supplier],
    ['Evaluation', decision.evaluated_at ? utc(decision.evaluated_at) : null],
    ['Operation', decision.evaluation_operation], ['Principal', decision.evaluation_principal_id],
    ['Policy', (decision.policy_versions ?? []).join(', ')]]);
}

function receiptPanel(receipt) {
  const panel = element('div', null, 'receipt');
  const identifier = element('code', receipt.receipt_id);
  panel.append(element('h3', 'Receipt confirmed'), identifier,
    properties([['Simulation effect', receipt.effect_id], ['Recorded', utc(receipt.effective_at)]]));
  return panel;
}

export function describeDecision(row) {
  const fragment = document.createDocumentFragment();
  fragment.append(stateBadge(row), element('p', decisionLabel(row).description), reviewContext(row));
  const checks = row.decision?.check_results;
  if (checks?.length) {
    const list = element('div', null, 'checks');
    list.append(...checks.map(checkDetails));
    fragment.append(list);
  }
  const receipt = receiptFor(row);
  if (receipt) fragment.append(receiptPanel(receipt));
  return fragment;
}

const validRef = ref => ref && typeof ref.label === 'string' && typeof ref.id === 'string';

function getEdges(route) {
  const edges = Array.isArray(route) ? route : route?.edges;
  if (!Array.isArray(edges) || !edges.length) return null;
  return edges.every(edge => validRef(edge?.source) && validRef(edge.target) &&
    typeof edge.relation === 'string') ? edges : null;
}

function edgeLabel(edge) {
  return `${edge.source.label} ${edge.source.id} · ${edge.relation} · ${edge.target.label} ${edge.target.id}`;
}

function routeDetails(label, edges, identity) {
  const details = element('details', null, 'path');
  const visual = element('div', null, 'path-visual');
  visual.setAttribute('aria-hidden', 'true');
  for (const edge of edges) {
    const step = element('div', null, 'path-step');
    step.append(element('span', edge.source.id, 'path-node'),
      element('span', `→ ${edge.relation} →`, 'path-arrow'),
      element('span', edge.target.id, 'path-node'));
    visual.append(step);
  }
  const textual = element('ol', null, 'path-list');
  for (const edge of edges) textual.append(element('li', edgeLabel(edge)));
  details.append(element('summary', label), visual, textual);
  if (identity) details.append(properties([['Native path', identity]]));
  return details;
}

export function renderRoutes(container, routes, {heading, label}) {
  container.replaceChildren();
  const items = routes.map((route, index) => {
    const edges = getEdges(route);
    return edges && routeDetails(label(route, index), edges, route.path_id);
  }).filter(Boolean);
  if (!items.length) return;
  container.append(element('h3', heading), ...items);
}
