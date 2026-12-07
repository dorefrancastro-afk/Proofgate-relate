const byId = id => document.getElementById(id);
const requestedSession = () => new URL(location.href).searchParams.get('session');
const sessionPath = id => '/api/sessions/' + encodeURIComponent(id);
const money = new Intl.NumberFormat('en-US', {style: 'currency', currency: 'USD'});

const statusLabels = {
  VALIDATED: ['✓', 'Allowed', 'good'],
  BLOCKED: ['⊘', 'Held', 'hold'],
  REVIEW_REQUIRED: ['!', 'Review required', 'review'],
  EXECUTED: ['✓', 'Simulated', 'confirmed'],
  PROPOSED: ['○', 'Proposed', 'neutral'],
  CANCELLED: ['–', 'Cancelled', 'neutral'],
};

const errorMessages = {
  FROZEN_SESSION: 'This archive is read only. Open a recorded session to inspect its decisions and receipts.',
  SESSION_CHANGED: 'This session is historical. Start a new demo session to record a change.',
  SESSION_NOT_FOUND: 'The requested recorded session is unavailable.',
  SESSION_UNAVAILABLE: 'The requested recorded session is unavailable.',
  SOURCE_UNAVAILABLE: 'The selected evidence version is unavailable in this session.',
  CHANGE_ALREADY_APPLIED: 'Start a new demo session to apply this change.',
  EVENT_REVALIDATION_PENDING: 'Retry the recorded event to finish reviewing its orders.',
  REPLACEMENT_NOT_READY: 'Review the Alfa revocation before renewing the certificate.',
  INVALID_RESPONSE: 'The service response could not be matched to this view.',
  TIMEOUT: 'The service took too long to respond.',
};

const reasonMessages = {
  APPROVAL_REQUIRED: 'A valid approval is required.',
  CERTIFICATE_REVOKED: 'The supplier certificate has been revoked.',
  COVERAGE_INCOMPLETE: 'Dependency coverage is incomplete.',
  EVIDENCE_MISSING: 'Required evidence is missing.',
  SOURCE_CONFLICT: 'Applicable source versions conflict.',
};

let session = null;
let sourceGroups = [];
let initialStates = new Map();
let selectedAction = null;
let impact = null;
let detail = null;
let impactRead = 0;
let detailRead = 0;
let commandPending = false;
let eventRead = 0;
let comparisonRead = 0;

function element(tag, value, className) {
  const node = document.createElement(tag);
  if (value != null) node.textContent = String(value);
  if (className) node.className = className;
  return node;
}

function properties(items) {
  const list = element('dl', null, 'properties');
  for (const [label, value] of items) {
    if (value != null && value !== '') list.append(element('dt', label), element('dd', value));
  }
  return list;
}

function humanize(value) {
  return String(value ?? '').replace(/([a-z])([A-Z])/g, '$1 $2').toLowerCase()
    .replace(/[_-]/g, ' ').replace(/^./, letter => letter.toUpperCase());
}

function reasonLabel(code) {
  return reasonMessages[code] ?? humanize(code);
}

function formatCents(cents) {
  return Number.isSafeInteger(cents) ? money.format(cents / 100) : 'Unavailable';
}

function utc(value) {
  return Number.isFinite(Date.parse(value))
    ? new Date(value).toISOString().slice(0, 19).replace('T', ' ') + ' UTC'
    : 'Unavailable';
}

async function request(path, body) {
  const headers = {Accept: 'application/json'};
  const options = {headers, cache: 'no-store', redirect: 'error', signal: AbortSignal.timeout(15000)};
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    Object.assign(options, {method: 'POST', body: JSON.stringify(body)});
  }
  let response;
  try {
    response = await fetch(path, options);
    const data = await response.json().catch(() => null);
    if (!response.ok) {
      const error = new Error(typeof data?.detail === 'string' ? data.detail : 'SERVICE_UNAVAILABLE');
      error.status = response.status;
      throw error;
    }
    if (!data || typeof data !== 'object') throw Error('INVALID_RESPONSE');
    return data;
  } catch (error) {
    if (options.signal.aborted) throw Error('TIMEOUT');
    throw error;
  }
}

function errorCopy(error) {
  if (Object.hasOwn(errorMessages, error.message)) return errorMessages[error.message];
  if (error.status === 401 || error.status === 403) return 'The service declined this request. Access may have expired.';
  if (error.status === 404) return 'This record is unavailable in the requested session.';
  return 'The service could not confirm the request.';
}

function notice(id, message = '', isError = false) {
  const target = byId(id);
  target.textContent = message;
  target.dataset.kind = isError ? 'error' : '';
}

function badge(state) {
  const [icon, label, tone] = statusLabels[state] ?? ['–', 'Unavailable', 'neutral'];
  const box = element('span', null, 'state state-' + tone);
  const symbol = element('span', icon);
  symbol.setAttribute('aria-hidden', 'true');
  box.append(symbol, element('span', label));
  return box;
}

function scopeName(scope) {
  if (scope === 'OPERACIONES') return 'Operations';
  if (scope === 'SERVICIOS') return 'Services';
  return humanize(scope);
}

function codeList(values) {
  const list = element('ul', null, 'text-list');
  for (const value of values) list.append(element('li', value));
  return list;
}

function orderButton(order, fromTable = false) {
  const button = element('button', order.order_id, fromTable ? 'order-link' : 'secondary compact');
  button.type = 'button';
  button.setAttribute('aria-controls', 'detail-heading');
  if (fromTable) {
    button.dataset.actionId = order.action_id;
    if (order.action_id === selectedAction) button.setAttribute('aria-current', 'true');
  }
  button.addEventListener('click', () => openOrder(order.action_id));
  return button;
}

function renderOrders() {
  const activeOrder = document.activeElement?.dataset.actionId;
  const candidates = new Set(impact?.candidates.map(row => row.action_id));
  const hasChange = Boolean(session.change);
  const showCurrent = hasChange || session.orders.some(order => order.current_decision_id !== order.initial_decision_id);
  byId('current-column').hidden = !showCurrent;
  byId('order-count').textContent = String(session.orders.length);
  byId('orders-note').textContent = hasChange
    ? 'Compare initial decisions with decisions recorded after the change.'
    : 'Open an order to review its recorded decision.';
  const table = byId('orders');
  table.replaceChildren();
  for (const order of session.orders) {
    const row = element('tr', null, selectedAction === order.action_id ? 'selected' : '');
    row.setAttribute('role', 'row');
    const name = element('th');
    name.scope = 'row';
    name.setAttribute('role', 'rowheader');
    name.append(orderButton(order, true));
    if (candidates.has(order.action_id)) name.append(element('span', 'Candidate', 'order-result-note'));
    const scope = element('td', scopeName(order.scope_id), 'order-scope');
    const amount = element('td', formatCents(order.amount_cents), 'money order-amount');
    const before = element('td', null, 'order-before');
    const after = element('td', null, 'order-current');
    for (const cell of [scope, amount, before, after]) cell.setAttribute('role', 'cell');
    const beforeState = initialStates.get(order.initial_decision_id);
    if (showCurrent) before.append(element('span', 'Initial decision', 'mobile-label'));
    before.append(beforeState ? badge(beforeState) : element('span', 'See history', 'state'));
    after.append(element('span', 'Recorded now', 'mobile-label'), badge(order.state));
    after.hidden = !showCurrent;
    row.append(name, scope, amount, before, after);
    table.append(row);
  }
  renderTotals(showCurrent);
  if (activeOrder) focusOrder(activeOrder, {preventScroll: true});
}

function renderTotals(showCurrent) {
  const list = byId('order-totals');
  list.replaceChildren();
  list.hidden = !showCurrent || !session.orders.length
    || session.orders.some(order => !Number.isSafeInteger(order.amount_cents) || !Object.hasOwn(statusLabels, order.state));
  if (list.hidden) return;
  const totals = new Map();
  for (const order of session.orders) {
    totals.set(order.state, (totals.get(order.state) ?? 0) + order.amount_cents);
  }
  for (const state of ['BLOCKED', 'VALIDATED', 'REVIEW_REQUIRED', 'EXECUTED', 'PROPOSED', 'CANCELLED']) {
    if (!totals.has(state)) continue;
    const item = element('li');
    const label = state === 'VALIDATED' ? 'allowed to continue' : statusLabels[state][1].toLowerCase();
    item.append(element('strong', formatCents(totals.get(state))), element('span', ' ' + label));
    list.append(item);
  }
}

function focusOrder(actionId, options) {
  const order = [...byId('orders').querySelectorAll('button')].find(button => button.dataset.actionId === actionId);
  (order ?? byId('orders-heading')).focus(options);
}

function prepareSources(preferredVersion) {
  const groups = new Map();
  for (const version of session.sources) {
    const key = version.source_id ?? version.version_id.replace(/-v\d+$/, '');
    if (!groups.has(key)) groups.set(key, {key, label: version.label, versions: []});
    groups.get(key).versions.push(version);
  }
  sourceGroups = [...groups.values()];
  const picker = byId('source-picker');
  picker.replaceChildren(...sourceGroups.map(group => new Option(group.label, group.key)));
  const preferred = sourceGroups.find(group => group.versions.some(version => version.version_id === preferredVersion));
  if (preferred) picker.value = preferred.key;
  refreshVersionPicker(preferredVersion);
}

function refreshVersionPicker(preferredVersion) {
  const group = sourceGroups.find(group => group.key === byId('source-picker').value);
  const picker = byId('version-picker');
  picker.replaceChildren(...(group?.versions ?? []).map(version => new Option(version.version_id, version.version_id)));
  if (group?.versions.some(version => version.version_id === preferredVersion)) picker.value = preferredVersion;
}

function canApply(version) {
  if (!session || session.frozen || !version) return false;
  if (session.pending_event) return session.pending_event.source_version_id === version;
  const applied = new Set(session.events.map(event => event.source_version_id));
  return !applied.has(version) && !session.replacement
    && !applied.has('certificate-supplier-b-v1')
    && (version !== 'certificate-supplier-b-v1' || !applied.size);
}

function renderControls() {
  const source = session?.sources.find(item => item.version_id === byId('version-picker').value);
  const change = byId('open-change');
  const canChange = Boolean(source?.action_label && canApply(source.version_id));
  byId('new-session').hidden = !session || session.frozen;
  byId('new-session').disabled = commandPending;
  byId('source-picker').disabled = !sourceGroups.length || commandPending;
  byId('version-picker').disabled = !sourceGroups.length || commandPending;
  byId('explore-source').disabled = !source || commandPending;
  byId('change-area').hidden = !canChange;
  change.disabled = commandPending;
  change.textContent = source?.action_label ?? '';
  byId('renewal-area').hidden = !session || session.frozen || !session.can_renew_shared
    || Boolean(session.pending_event && session.pending_event.source_version_id !== 'certificate-supplier-a-v2');
  byId('replace-certificate').disabled = commandPending;
}

function renderProvenance() {
  byId('session-summary').hidden = false;
  byId('session-mode').textContent = session.frozen ? 'Frozen archive · Read only' : 'Fictional purchase scenario';
  byId('execution-status').textContent = session.frozen
    ? 'Inspect recorded decisions and the saved simulation receipt.'
    : 'Explore dependencies, change fictional evidence and review decisions.';
  byId('session-record').replaceChildren(properties([
    ['Session ID', session.session_id],
    ['Relate SHA-256', session.store_sha256],
    ['Recorded event', session.change?.event_id],
    ['Changed version', session.change?.source_version_id],
    ['Event sequence', session.change?.recorded_sequence],
    ['Recorded receipts', session.receipt_count],
    ['Simulated effects', session.simulated_effect_count],
    ['Execution', session.execution.message],
  ]));
}

async function showSession(data, expectedId = null) {
  if (data.fictional !== true || typeof data.session_id !== 'string' || (expectedId !== null && expectedId !== data.session_id)
      || !Array.isArray(data.orders) || !Array.isArray(data.events) || !Array.isArray(data.sources) || typeof data.frozen !== 'boolean' || !data.execution) {
    throw Error('INVALID_RESPONSE');
  }
  const sameSession = session?.session_id === data.session_id;
  const preferredVersion = data.pending_event?.source_version_id
    ?? (sameSession ? byId('version-picker').value : data.change?.source_version_id);
  if (!sameSession) {
    selectedAction = null;
    initialStates = new Map();
    byId('session-provenance').open = false;
    byId('event-history').open = false;
    byId('business-comparison').open = false;
  }
  session = data;
  for (const order of session.orders) {
    const state = order.initial_state ?? (order.initial_decision_id === order.current_decision_id ? order.state : null);
    if (state) initialStates.set(order.initial_decision_id, state);
  }
  impact = null;
  detail = null;
  const url = new URL(location.href);
  url.searchParams.set('session', data.session_id);
  history.replaceState(null, '', url);
  prepareSources(preferredVersion);
  renderControls();
  renderProvenance();
  renderEvents();
  byId('business-comparison').hidden = !data.events.length || data.frozen;
  if (byId('business-comparison').open) void showComparison();
  renderOrders();
  renderDetail();
  byId('workspace').hidden = false;
  byId('retry-session').hidden = true;
  notice('session-status', data.pending_event ? 'Review pending · Retry the recorded step.' : data.replacement
    ? 'Replacement certificate recorded · ' + data.replacement.source_version_id
    : data.change ? 'Recorded change · ' + data.change.event_id : '');
  await explore();
  await readInitialStates(data);
  if (selectedAction && !detail) await openOrder(selectedAction, false);
}

async function readInitialStates(view) {
  const missing = view.orders.filter(order => !initialStates.has(order.initial_decision_id));
  if (!missing.length) return;
  for (const order of missing) {
    const preview = impact?.candidates.find(candidate => candidate.decision_id === order.initial_decision_id);
    if (impact?.coverage_status === 'COMPLETE' && preview?.prior_status) {
      initialStates.set(order.initial_decision_id, preview.prior_status);
      continue;
    }
    try {
      const data = await readOrder(view, order);
      if (session !== view) return;
      initialStates.set(order.initial_decision_id, effectiveState(data.decisions[0]));
    } catch {
      // The row links to its native history when the initial decision cannot be read here.
    }
  }
  renderOrders();
}

async function openSession(id = null) {
  if (commandPending) return;
  commandPending = true;
  renderControls();
  byId('retry-session').hidden = true;
  notice('session-status', id ? 'Opening the recorded session…' : 'Preparing a new fictional session…');
  try {
    const data = id ? await request(sessionPath(id)) : await request('/api/sessions', {});
    await showSession(data, id);
  } catch (error) {
    notice('session-status', errorCopy(error), true);
    byId('retry-session').hidden = false;
  } finally {
    commandPending = false;
    renderControls();
  }
}

function renderImpact() {
  const target = byId('impact-result');
  target.replaceChildren();
  if (!impact) return;
  const count = impact.candidates.length;
  const complete = impact.coverage_status === 'COMPLETE';
  const countLabel = count === 1 ? '1 candidate for review' : count + ' candidates for review';
  target.append(element('h3', complete ? countLabel : 'Review required', 'impact-heading'));
  if (!complete) {
    target.append(element('p', count ? countLabel + ' found in the available evidence.' : 'Dependency coverage is incomplete.'));
  }
  if (count) {
    const links = element('div', null, 'impact-results');
    for (const candidate of impact.candidates) links.append(orderButton(candidate));
    target.append(links);
  }
  const independent = impact.independent_order_ids;
  if (complete && independent.length) {
    target.append(element('p', 'Outside this dependency set · ' + independent.join(', '), 'impact-meta'));
  }
  target.append(element('p', 'Coverage ' + humanize(impact.coverage_status) + ' · Knowledge cut '
    + impact.knowledge_cutoff_sequence + ' · ' + utc(impact.effective_at), 'impact-meta'));
  if (impact.traced_version_id && impact.traced_version_id !== impact.source_version_id) {
    target.append(element('p', 'Prior decisions depend on ' + impact.traced_version_id + '.', 'impact-meta'));
  }
  if (impact.limitations.length) target.append(codeList(impact.limitations.map(reasonLabel)));
  const query = element('details', null, 'query-details');
  query.append(element('summary', 'Cypher and parameters'),
    element('pre', impact.cypher), element('pre', JSON.stringify(impact.parameters, null, 2)));
  target.append(query);
}

async function explore() {
  const version = byId('version-picker').value;
  const view = session;
  const generation = ++impactRead;
  impact = null;
  renderImpact();
  renderControls();
  notice('change-notice');
  if (!view) return;
  renderOrders();
  renderDependencies();
  byId('impact-status').classList.remove('visually-hidden');
  if (!version) {
    notice('impact-status', 'No source versions are available in this session.');
    return;
  }
  notice('impact-status', 'Looking up dependencies…');
  try {
    const query = new URLSearchParams({source_version_id: version, active: String(!view.frozen)});
    const data = await request(sessionPath(view.session_id) + '/impact?' + query);
    if (generation !== impactRead || session !== view) return;
    if (data.session_id !== view.session_id || data.store_sha256 !== view.store_sha256 || data.source_version_id !== version || !Array.isArray(data.candidates)
        || !Array.isArray(data.independent_order_ids) || !Array.isArray(data.limitations)
        || !data.candidates.every(candidate => view.orders.some(order => order.action_id === candidate.action_id
          && order.order_id === candidate.order_id
          && (view.frozen ? order.initial_decision_id : order.current_decision_id) === candidate.decision_id))) {
      throw Error('INVALID_RESPONSE');
    }
    impact = data;
    const count = data.candidates.length;
    notice('impact-status', data.coverage_status === 'COMPLETE'
      ? 'Lookup complete. ' + count + (count === 1 ? ' candidate.' : ' candidates.')
      : 'Lookup complete. Dependency coverage requires review.');
    byId('impact-status').classList.add('visually-hidden');
    renderImpact();
    renderOrders();
    renderDependencies();
  } catch (error) {
    if (generation !== impactRead || session !== view) return;
    notice('impact-status', errorCopy(error) + ' Select Explore dependencies to retry.', true);
  }
}

function effectiveState(record) {
  const {decision} = record;
  const state = decision.status ?? decision.state;
  return state === 'VALIDATED' && record.coverage?.complete === false ? 'REVIEW_REQUIRED' : state;
}

function decisionCut(label, record, state) {
  const block = element('div', null, 'decision-cut');
  block.append(element('h3', label), badge(state));
  if (record?.decision.effective_at) block.append(element('p', utc(record.decision.effective_at), 'cut-meta'));
  return block;
}

function receiptDetails(receipt, detail, order) {
  if (!order.receipt_id) return null;
  const recorded = element('details', null, 'receipt');
  if (!receipt || receipt.receipt_id !== order.receipt_id || receipt.action_id !== order.action_id
      || !detail.decisions.some(record => record.decision.decision_id === receipt.decision_id
        && effectiveState(record) === 'VALIDATED')) {
    recorded.append(element('summary', 'Receipt could not be confirmed'),
      element('p', 'Reload the order to verify its receipt binding.'));
    return recorded;
  }
  recorded.append(element('summary', 'Recorded simulation receipt'),
    element('p', 'Retrieved from this session’s Relate record.'),
    properties([
      ['Receipt ID', receipt.receipt_id],
      ['Authorizing decision ID', receipt.decision_id],
      ['Simulation effect ID', receipt.effect_id],
      ['Revision', receipt.action_revision],
      ['Recorded sequence', receipt.recorded_sequence],
      ['Effective at', receipt.effective_at && utc(receipt.effective_at)],
    ]));
  return recorded;
}

function ruleName(rule) {
  if (rule === 'certificate' || rule === 'certificate-valid') return 'Supplier certificate';
  return humanize(rule);
}

function renderChecks(parent, checks) {
  if (!checks.length) return;
  const group = element('details', null, 'record-block');
  group.append(element('summary', 'Decision checks (' + checks.length + ')'));
  const list = element('ul', null, 'text-list');
  for (const check of checks) {
    const item = element('li');
    item.append(element('strong', ruleName(check.rule_id) + ' · ' + humanize(check.outcome)));
    const versions = (check.dependencies ?? []).filter(item => item.label === 'SourceVersion').map(item => item.id);
    if (versions.length) item.append(element('div', versions.join(' · ')));
    if (check.reason_codes?.length) item.append(element('div', check.reason_codes.map(reasonLabel).join(' ')));
    list.append(item);
  }
  group.append(list);
  parent.append(group);
}

function renderDependencies() {
  const target = byId('order-dependencies');
  target.replaceChildren();
  const candidate = impact?.candidates.find(row => row.action_id === selectedAction);
  if (!candidate?.paths?.length) return;
  const sourceVersion = impact.traced_version_id ?? impact.source_version_id;
  target.append(element('h3', 'Dependency paths'),
    element('p', 'Follow the arrows from order to evidence. Each path includes the equivalent text and recorded IDs.', 'path-legend'),
    properties([
      ['Source version', sourceVersion],
      [session.frozen ? 'Baseline decision ID' : 'Decision ID', candidate.decision_id],
    ]),
  );
  const checks = new Map((candidate.checks ?? []).map(check => [check.check_id, ruleName(check.rule_id)]));
  const label = node => checks.get(node.id) ?? (node.label === 'Action' ? candidate.order_id : humanize(node.label));
  for (const [index, edges] of candidate.paths.entries()) {
    if (!edges.length) continue;
    const path = element('details', null, 'path');
    const diagram = element('div', null, 'path-step path-visual-inline');
    diagram.setAttribute('aria-hidden', 'true');
    diagram.append(element('span', label(edges[0].source), 'path-node'));
    const text = element('ol', null, 'path-list');
    for (const edge of edges) {
      diagram.append(element('span', '→', 'path-arrow'), element('span', label(edge.target), 'path-node'));
      const step = element('li');
      step.append(element('code', edge.source.label + ' ' + edge.source.id),
        element('span', ' · ' + edge.relation + ' → '), element('code', edge.target.label + ' ' + edge.target.id));
      text.append(step);
    }
    path.append(element('summary', 'Path ' + (index + 1) + ' · graph and text'), diagram, text);
    target.append(path);
  }
}

function renderHistory(order) {
  const target = byId('order-history');
  target.replaceChildren();
  if (!detail) return;
  const current = detail.decisions.find(record => record.decision.decision_id === order.current_decision_id);
  const receipt = receiptDetails(detail.receipt, detail, order);
  if (receipt) target.append(receipt);
  const history = element('details', null, 'record-block');
  const records = new Map();
  history.append(element('summary', 'Decision history (' + detail.decisions.length + ')'));
  for (const {decision, evidence_version_ids: evidence = [], policy_versions: policies = []} of [...detail.decisions].reverse()) {
    const record = element('div', null, 'record-block');
    record.tabIndex = -1;
    records.set(decision.decision_id, record);
    const label = decision.decision_id === order.current_decision_id ? 'Current decision'
      : decision.decision_id === order.initial_decision_id ? 'Initial decision' : 'Prior decision';
    record.append(element('h3', label),
      properties([
        ['Decision ID', decision.decision_id],
        ['Effective at', utc(decision.effective_at)],
        ['Knowledge cut', decision.knowledge_cutoff_sequence],
        ['Outcome', humanize(decision.status ?? decision.state)],
        ['Coverage', humanize(decision.coverage_status)],
        ['Evidence versions', evidence.join(' · ')],
        ['Policy versions', policies.join(' · ')],
        ['Reason codes', decision.reason_codes?.join(' · ')],
      ]));
    history.append(record);
  }
  target.append(history);
  const authorizing = detail.receipt && records.get(detail.receipt.decision_id);
  if (receipt && authorizing && receipt.querySelector('dl')) {
    const openDecision = element('button', 'Open authorizing decision', 'secondary compact');
    openDecision.type = 'button';
    openDecision.addEventListener('click', () => {
      history.open = true;
      authorizing.focus();
    });
    receipt.append(openDecision);
  }
  if (current?.checks?.length) renderChecks(target, current.checks);
}

function renderCertificateTrail(parent, order, current) {
  if (!detail?.certificate_routes?.length || !current) return;
  const held = [...detail.decisions].reverse().find(row => row.decision.reason_codes?.includes('CERTIFICATE_REVOKED'));
  const records = held && held !== current ? [held, current] : [current];
  const section = element('section', null, 'record-block certificate-trail');
  section.append(element('h3', 'Certificate decision trail'));
  let found = false;
  for (const record of records) {
    const route = detail.certificate_routes.find(row => row.decision_id === record.decision.decision_id);
    if (!route) continue;
    const cert = record.checks.find(check => check.rule_id === 'certificate');
    const edges = route.paths.find(path => path.some(edge => edge.target.id === cert?.check_id)) ?? route.paths[0];
    const label = record === current ? 'Current decision' : 'Earlier hold';
    const block = element('div', null, 'certificate-route');
    block.append(element('h4', label), badge(effectiveState(record)),
      properties([['Certificate version', route.version_id], ['Decision ID', route.decision_id]]));
    if (record.decision.reason_codes?.includes('CERTIFICATE_REVOKED')) {
      block.append(element('p', reasonLabel('CERTIFICATE_REVOKED')));
    }
    const path = element('ol', null, 'path-list');
    const node = ref => ref.label === 'Action' ? order.order_id
      : ref.label === 'CheckResult' ? ruleName(record.checks.find(check => check.check_id === ref.id)?.rule_id)
      : ref.label === 'SourceVersion' ? ref.id : humanize(ref.label);
    for (const edge of edges) {
      path.append(element('li', node(edge.source) + ' → ' + node(edge.target)));
    }
    block.append(path);
    section.append(block);
    found = true;
  }
  if (found) parent.append(section);
}

async function replaceCertificate() {
  if (commandPending || session?.frozen || !session?.can_renew_shared) return;
  await recordChange('certificate-supplier-a-v2', '/replace-certificate', {scope: 'shared'}, 'replacement-status');
}

function renderDetail() {
  const order = session.orders.find(row => row.action_id === selectedAction);
  const target = byId('order-summary');
  target.replaceChildren();
  byId('detail-heading').textContent = order?.order_id ?? 'Decision detail';
  byId('detail-subtitle').textContent = order
    ? formatCents(order.amount_cents) + ' · ' + scopeName(order.scope_id)
    : 'Select a purchase order to inspect its evidence.';
  byId('back-to-orders').hidden = !order;
  byId('detail-status').hidden = true;
  if (!order) {
    byId('order-dependencies').replaceChildren();
    byId('order-history').replaceChildren();
    return;
  }
  const initial = detail?.decisions.find(record => record.decision.decision_id === order.initial_decision_id);
  const current = detail?.decisions.find(record => record.decision.decision_id === order.current_decision_id);
  const changed = order.initial_decision_id !== order.current_decision_id;
  if (changed) {
    const pair = element('div', null, 'decision-pair');
    pair.append(decisionCut('Initial decision', initial, initial ? effectiveState(initial) : initialStates.get(order.initial_decision_id)),
      decisionCut('Recorded now', current, order.state));
    target.append(pair);
  } else {
    target.append(badge(order.state));
    if (session.change) target.append(element('p', 'The initial decision remains in force.'));
  }
  const reasons = session.pending_event ? order.reason_codes : current?.decision.reason_codes ?? order.reason_codes;
  const approvals = current?.checks?.find(check => check.rule_id === 'approvals' || check.rule_id === 'distinct_approvals');
  const needsSecond = reasons?.includes('APPROVAL_REQUIRED') && approvals?.required_value === 2;
  if (reasons?.length) {
    target.append(element('p', reasons.map(code => needsSecond && code === 'APPROVAL_REQUIRED'
      ? 'A second approval is required.' : reasonLabel(code)).join(' '), 'decision-reason'));
  }
  const recordedApprovals = approvals?.observed_value?.count ?? approvals?.observed_value;
  if (needsSecond && Number.isSafeInteger(recordedApprovals)) {
    target.append(element('p', recordedApprovals + ' of ' + approvals.required_value + ' required approvals recorded.'));
  }
  if (reasons?.includes('CERTIFICATE_REVOKED')) {
    target.append(element('p', 'Next step · Provide a valid supplier certificate and request a new review.'));
  } else if (reasons?.includes('APPROVAL_REQUIRED')) {
    target.append(element('p', 'Next step · Obtain the required approval and request a new review.'));
  } else if (order.state === 'REVIEW_REQUIRED') {
    target.append(element('p', 'Next step · Resolve the evidence gaps before continuing.'));
  }
  renderCertificateTrail(target, order, current);
  if (session.replacement?.source_version_id && current?.evidence_version_ids.includes(session.replacement.source_version_id)
      && order.state === 'VALIDATED') {
    target.append(element('p', 'All requirements passed with the replacement certificate.'));
  }
  renderHistory(order);
}

async function readOrder(view, order) {
  const data = await request(sessionPath(view.session_id) + '/orders/' + encodeURIComponent(order.action_id));
  if (data.session_id !== view.session_id || data.action_id !== order.action_id || data.order_id !== order.order_id
      || data.current_decision_id !== order.current_decision_id || !Array.isArray(data.decisions)
      || data.decisions[0]?.decision?.decision_id !== order.initial_decision_id
      || !data.decisions.some(record => record.decision?.decision_id === order.current_decision_id)) {
    throw Error('INVALID_RESPONSE');
  }
  return data;
}

async function openOrder(actionId, moveFocus = true) {
  const view = session;
  const order = view.orders.find(row => row.action_id === actionId);
  if (!order) return;
  const generation = ++detailRead;
  selectedAction = order.action_id;
  detail = null;
  renderOrders();
  renderDetail();
  renderDependencies();
  if (moveFocus) byId('detail-heading').focus();
  const status = byId('detail-status');
  status.hidden = false;
  notice('detail-status', 'Reading recorded order details…');
  try {
    const data = await readOrder(view, order);
    if (generation !== detailRead || session !== view) return;
    detail = data;
    renderDetail();
  } catch (error) {
    if (generation !== detailRead || session !== view) return;
    notice('detail-status', errorCopy(error), true);
    const retry = element('button', 'Retry order details', 'secondary compact');
    retry.type = 'button';
    retry.addEventListener('click', () => void openOrder(actionId));
    status.append(document.createTextNode(' '), retry);
  }
}

async function recordChange(version, route, body, status) {
  const view = session;
  commandPending = true;
  renderControls();
  notice(status, 'Recording the change and reviewing affected orders…');
  try {
    const data = await request(sessionPath(view.session_id) + route, body);
    if (!data.events?.some(event => event.source_version_id === version && event.reviewed)) {
      throw Error('INVALID_RESPONSE');
    }
    await showSession(data, view.session_id);
    byId('session-status').setAttribute('tabindex', '-1');
    byId('session-status').focus();
  } catch (error) {
    let reconciled = false;
    try {
      const observed = await request(sessionPath(view.session_id));
      if (observed.events?.some(event => event.source_version_id === version)) {
        await showSession(observed, view.session_id);
        reconciled = observed.events.some(event => event.source_version_id === version && event.reviewed);
      }
    } catch {
      // Keep the last confirmed session visible if the reconciliation read fails.
    }
    if (reconciled) {
      notice('session-status', 'The service recovered the recorded change and its decisions.');
    } else {
      notice(status, errorCopy(error) + ' Retry the same step to recover the result.', true);
    }
  } finally {
    commandPending = false;
    renderControls();
    if (byId(status).dataset.kind === 'error') {
      byId(route === '/change' ? 'open-change' : 'replace-certificate').focus();
    }
  }
}

function applyChange() {
  const version = byId('version-picker').value;
  if (commandPending || !canApply(version)) return;
  return recordChange(version, '/change', {source_version_id: version}, 'change-notice');
}

function renderEvents() {
  ++eventRead;
  const timeline = byId('event-list');
  timeline.replaceChildren();
  byId('event-detail').replaceChildren();
  notice('event-status');
  byId('event-history').hidden = !session.events.length;
  for (const event of session.events) {
    const button = element('button', event.source_version_id, 'secondary compact');
    button.type = 'button';
    button.setAttribute('aria-controls', 'event-detail');
    button.addEventListener('click', () => void openEvent(event, button));
    timeline.append(button);
  }
}

async function openEvent(event, button) {
  const view = session;
  const generation = ++eventRead;
  const target = byId('event-detail');
  target.replaceChildren();
  notice('event-status', 'Reading event and its revalidation cut…');
  for (const previous of byId('event-list').querySelectorAll('button')) {
    previous.setAttribute('aria-pressed', String(previous === button));
  }
  try {
    const data = await request(sessionPath(view.session_id) + '/events/' + encodeURIComponent(event.event_id));
    if (session !== view || eventRead !== generation) return;
    if (data.session_id !== view.session_id || data.event?.event_id !== event.event_id) throw Error('INVALID_RESPONSE');
    const report = data.impact_report;
    const names = ids => view.orders.filter(order => ids?.includes(order.action_id)).map(order => order.order_id).join(', ');
    target.append(properties([
      ['Version', event.source_version_id], ['Event ID', event.event_id],
      ['Recorded sequence', event.recorded_sequence], ['Effective at', utc(event.effective_at)],
      ['Review', event.reviewed ? 'Recorded' : 'Pending'],
      ['Impact coverage', report && humanize(report.coverage_status)],
      ['Candidates for review', names(report?.candidate_action_ids)],
      ['Outside this dependency set', report?.coverage_status === 'COMPLETE' ? names(report.independent_action_ids) : ''],
    ]));
    if (report?.path_records.length) {
      const routes = element('details', null, 'query-details');
      routes.append(element('summary', 'Recorded impact routes'));
      for (const path of report.path_records) {
        const chain = path.edges.map(edge => edge.source.id);
        if (!chain.length) continue;
        chain.push(path.edges.at(-1).target.id);
        routes.append(element('p', chain.join(' → ')));
      }
      target.append(routes);
    }
    notice('event-status');
  } catch (error) {
    if (session === view && eventRead === generation) notice('event-status', errorCopy(error) + ' Select the event to retry.', true);
  }
}

async function showComparison() {
  const view = session;
  const generation = ++comparisonRead;
  const target = byId('comparison-result');
  target.textContent = 'Calculating from the recorded decisions…';
  try {
    const data = await request(sessionPath(view.session_id) + '/comparison');
    if (session !== view || comparisonRead !== generation) return;
    if (data.session_id !== view.session_id || data.store_sha256 !== view.store_sha256 || !data.fictional
        || !view.orders.every(order => data.decision_ids?.[order.order_id] === order.current_decision_id)) {
      throw Error('INVALID_RESPONSE');
    }
    const {continue_initial: initial, stop_all: stop, proofgate} = data.strategies;
    target.replaceChildren(properties([
      ['Continue with initial approvals', formatCents(initial.exposed_cents) + ' would proceed without current authorization'],
      ['Stop every order', formatCents(stop.unnecessarily_held_cents) + ' in authorized orders would stop'],
      ['ProofGate', formatCents(proofgate.allowed_cents) + ' allowed · ' + formatCents(proofgate.held_cents) + ' held for review'],
    ]));
  } catch (error) {
    if (session !== view || comparisonRead !== generation) return;
    const retry = element('button', 'Retry comparison', 'secondary compact');
    retry.type = 'button';
    retry.addEventListener('click', () => void showComparison());
    target.replaceChildren(element('p', errorCopy(error)), retry);
  }
}

byId('business-comparison').addEventListener('toggle', event => {
  if (event.target.open) void showComparison();
});
byId('replace-certificate').addEventListener('click', () => void replaceCertificate());
byId('source-form').addEventListener('submit', event => {
  event.preventDefault();
  void explore();
});
byId('source-picker').addEventListener('change', () => {
  refreshVersionPicker();
  void explore();
});
byId('version-picker').addEventListener('change', () => void explore());
byId('back-to-orders').addEventListener('click', () => focusOrder(selectedAction));
byId('new-session').addEventListener('click', () => void openSession());
byId('retry-session').addEventListener('click', () => void openSession(requestedSession()));

const dialog = byId('change-dialog');
byId('open-change').addEventListener('click', () => {
  const source = session.sources.find(item => item.version_id === byId('version-picker').value);
  if (!source) return;
  byId('change-heading').textContent = source.action_label;
  byId('change-description').textContent = 'Apply the change to ' + source.label + ' (' + source.version_id
    + ') and review the affected orders in this fictional session.';
  dialog.returnValue = '';
  dialog.showModal();
});
dialog.addEventListener('close', () => {
  if (dialog.returnValue === 'apply') void applyChange();
});

void openSession(requestedSession());
