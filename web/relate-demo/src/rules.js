// The browser evaluates only the fictional purchase shape exported by build.py.
export function canonical(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  return '{' + Object.keys(value).sort().map(key => JSON.stringify(key) + ':' + canonical(value[key])).join(',') + '}';
}

export async function digest(value) {
  const bytes = new TextEncoder().encode(canonical(value));
  return [...new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))]
    .map(byte => byte.toString(16).padStart(2, '0')).join('');
}

export function dollarsToCents(value) {
  if (typeof value !== 'string' || !/^\d{1,4}(?:\.\d{1,2})?$/.test(value)) {
    throw Error('Enter dollars from 0.00 to 1000.00 with at most two decimals.');
  }
  const [whole, fraction = ''] = value.split('.');
  const cents = Number(whole) * 100 + Number(fraction.padEnd(2, '0'));
  if (cents > 100000) throw Error('The maximum hypothetical threshold is $1,000.00.');
  return cents;
}

const review = 'REVIEW_REQUIRED';
const blocked = 'BLOCKED';
const valid = 'VALIDATED';

function check(rule, rows, reason = '', state = valid, detail = '') {
  return {rule, state, reason, detail, evidence: [...new Set(rows.filter(Boolean).map(row => row.key))]};
}

function protect(value, from, to, at) {
  return value && Date.parse(from) <= Date.parse(at) && (to === null || Date.parse(at) < Date.parse(to));
}

function evidence(facts, key, by = 'source_id') {
  return facts.filter(row => row.kind === 'source' && row.body[by] === key);
}

function coversScope(source, scope) {
  return source.scope_id == null || source.scope_id === scope;
}

function resolve(rule, rows, at, scope, expectedKind, assessment) {
  if (rows.length !== 1) {
    return check(rule, rows, rows.length ? 'EVIDENCE_CONFLICT' : 'EVIDENCE_MISSING', review);
  }
  const [source] = rows;
  if (!coversScope(source.body, scope)) return check(rule, rows, 'SOURCE_SCOPE_MISMATCH', review);
  if (source.body.kind !== expectedKind || !protect(true, source.body.valid_from, source.body.valid_to, at)) {
    return check(rule, rows, 'EVIDENCE_INVALID', review);
  }
  const [reason, state, detail] = assessment(source.body.data, source);
  return check(rule, rows, reason, state, detail);
}

function approvalCheck(order, facts, at, minimum) {
  const orderApprovals = facts.filter(row => row.kind === 'approval' && row.body.proposal_id === order.proposal_id);
  const actors = new Set();
  const witnesses = [...orderApprovals];
  for (const {body: approval} of orderApprovals) {
    const authorities = evidence(facts, approval.authority_version_id, 'source_version_id');
    witnesses.push(...authorities);
    const authority = authorities[0]?.body;
    if (approval.intent !== 'APPROVE' || approval.action_revision !== order.action_revision
        || approval.payload_hash !== order.payload_hash || !protect(true, approval.valid_from, approval.valid_to, at)
        || authorities.length !== 1 || authority.kind !== 'AUTHORITY' || authority.data.actor_id !== approval.actor_id
        || !coversScope(authority, order.payload.scope_id) || !authority.data.operations.includes('APPROVE') || !protect(true, authority.valid_from, authority.valid_to, at)) continue;
    actors.add(approval.actor_id);
  }
  return check('distinct_approvals', witnesses, minimum > actors.size ? 'APPROVAL_REQUIRED' : '',
    minimum > actors.size ? blocked : valid, actors.size + ' of ' + minimum + ' distinct approvals');
}

function orderState(checks) {
  if (checks.some(item => item.state === review)) return review;
  return checks.some(item => item.state === blocked) ? blocked : valid;
}

export async function evaluate(record, facts, at, revoked) {
  const order = record.body;
  const payload = order.payload;
  const scope = payload.scope_id;
  const scopePolicy = {OPERACIONES: 'policy-operations', SERVICIOS: 'policy-services'}[scope];
  const policies = evidence(facts, scopePolicy);
  const policy = resolve('policy', policies, at, scope, 'POLICY', data => {
    const ok = data.scope_id === payload.scope_id && Number.isSafeInteger(data.second_approval_above_cents)
      && data.second_approval_above_cents >= 0;
    return ok ? ['', valid, 'Second approval above $' + (data.second_approval_above_cents / 100).toFixed(2)]
      : ['POLICY_UNPROVEN', review];
  });
  const threshold = policies[0]?.body.data.second_approval_above_cents;
  const amount = payload.lines.reduce((total, line) => total + line.quantity * line.unit_price_cents, 0);
  const hash = await digest(payload);
  const content = payload.currency === 'USD' && Number.isSafeInteger(amount) && amount > 0
    && amount === payload.amount_cents && hash === order.payload_hash && order.action_revision === 1;
  const verifier = resolve('operation', evidence(facts, 'authority-agent'), at, scope, 'AUTHORITY', data =>
    data.actor_id === 'agent' && data.operations.includes('VERIFY') ? ['', valid, 'Fictional proposal verification'] : ['OPERATION_UNPROVEN', review]);
  const quote = resolve('quote', evidence(facts, payload.quote_version_id, 'source_version_id'), at, scope, 'QUOTE', data =>
    data.supplier_id === payload.supplier_id && data.currency === payload.currency && data.amount_cents === amount
      && canonical(data.lines) === canonical(payload.lines) ? ['', valid] : ['QUOTE_MISMATCH', blocked]);
  const suppliers = evidence(facts, payload.supplier_id);
  const supplier = resolve('supplier', suppliers, at, scope, 'SUPPLIER', data =>
    data.enabled === true ? ['', valid, data.display_name] : ['SUPPLIER_DISABLED', blocked]);
  let revokedSource = '';
  const certificates = evidence(facts, suppliers[0]?.body.data.certificate_source_id);
  const certificate = resolve('certificate', certificates, at, scope, 'CERTIFICATE', (data, row) => {
    if (data.supplier_id !== payload.supplier_id) return ['CERTIFICATE_UNPROVEN', review];
    if (!revoked.includes(row.key)) return ['', valid, row.body.source_version_id];
    revokedSource = row.body.source_version_id;
    return ['CERTIFICATE_REVOKED', blocked, revokedSource];
  });
  const approvals = approvalCheck(order, facts, at, amount > threshold ? 2 : 1);
  const checks = [check('content', [record], content ? '' : 'CONTENT_UNPROVEN', content ? valid : review),
    verifier, policy, quote, supplier, certificate, approvals];
  return {order_id: payload.order_id, amount_cents: payload.amount_cents, scope: payload.scope_id,
    supplier: suppliers[0]?.body.data.display_name ?? payload.supplier_id, state: orderState(checks),
    active_causes: [...new Set(checks.map(item => item.reason).filter(Boolean))].sort(),
    revoked_source: revokedSource, checks};
}

export function totals(orders) {
  const result = {VALIDATED: 0, BLOCKED: 0, REVIEW_REQUIRED: 0};
  for (const order of orders) result[order.state] += order.amount_cents;
  return result;
}
