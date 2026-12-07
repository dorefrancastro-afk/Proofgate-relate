import {ApiError, actionTarget, confirmedReceipt, createApi, priorDecisions} from './api.js';
import {createWorkflow} from './workflow.js';
import {baselineReady, impactView, preparationTargets, publishScenario, reviewTargets} from './scenario.js';
import {describeDecision, displayOrder, element, formatCents, humanize, properties, renderRoutes, stateBadge, utc} from './presentation.js';

const find = id => document.getElementById(id);
const api = createApi();
const workflow = createWorkflow(api);
const POLICIES = {policy: 'policy-change', certificate: 'certificate-revocation'};
const V2 = 'policy-operations-v2';
const ALFA = 'certificate-supplier-a-v1';
const SCENARIO_KEY = 'proofgate-fixture-scenario';
const identities = {reviewer: 'Reviewer', operator: 'Operator', publisher: 'Publisher', approver_a: 'Approver A', approver_b: 'Approver B', agent: 'Agent'};
const sample = {
  order_id: 'OC105', scope_id: 'OPERACIONES', supplier_id: 'supplier-b', quote_version_id: 'quote-OC102-base-v1',
  currency: 'USD', lines: [{line_id: 'item-1', description: 'Insumo industrial ficticio', quantity: 1, unit_price_cents: 25000}],
};

const state = {
  identity: null, actions: [], changes: [], changePage: null, selectedChange: null, eventId: '',
  impact: null, impactError: false,
  experiments: 'unavailable', before: new Map(), beforeEvent: '', scopeScenario: null,
  boardSequence: 0, impactSequence: 0, lastLoaded: null, boardStale: false, changesUnavailable: false, actionsPartial: true,
  busy: false,
};

function notice(text, failure = false) {
  const box = find('status-message');
  box.textContent = text;
  box.dataset.kind = failure ? 'error' : 'info';
}

function problem(error) {
  switch (error?.status) {
    case 401: return 'Local session unavailable. Reload this page to open a new session.';
    case 403: return 'The backend denied this command for the current demo identity.';
    case 404: return 'The resource is unavailable in this session or scope.';
    case 409: return 'The backend recorded a conflict. Refresh before submitting another command.';
    case 501: return 'This control is unavailable in the local backend.';
    case 503: return 'The store could not confirm the result.';
    default: return 'The local API did not return a usable response.';
  }
}

const has = permission => state.identity?.permissions.includes(permission) === true;
const hint = () => impactView(state.impact, state.actions, eventFor(state.eventId),
  !state.boardStale && !state.changesUnavailable && !state.actionsPartial
    && state.changePage?.knowledge_cutoff_sequence === state.impact?.read_cut?.knowledge_cutoff_sequence);

function control(id, visible, allowed = true) {
  const button = find(id);
  button.hidden = !visible;
  button.disabled = !visible || !allowed;
}

function eventFor(id) {
  return state.changes.find(change => change.event_id === id)
    ?? (state.selectedChange?.event_id === id ? state.selectedChange : null);
}

function eventLabel(change) {
  if (change.target?.id === V2) return 'Policy V2 published';
  if (change.event_type === 'REVOKE_SOURCE' && change.target?.id === ALFA) return 'CERT ALFA revoked';
  return `${humanize(change.event_type)} · ${change.target?.id ?? 'Unknown target'}`;
}

function scenarioFor(sessionId) {
  try {
    const [session, scenario] = (sessionStorage.getItem(SCENARIO_KEY) ?? '').split(':');
    return session === sessionId && Object.values(POLICIES).includes(scenario) ? scenario : null;
  } catch {
    return null;
  }
}

function rememberScenario(sessionId, scenario) {
  try {
    sessionStorage.setItem(SCENARIO_KEY, `${sessionId}:${scenario}`);
  } catch {
    // The selection remains available for the lifetime of this page.
  }
}

function presentSession() {
  find('demo-identity').value = state.identity?.alias || 'reviewer';
  find('session-label').textContent = state.identity
    ? `Local session ${state.identity.session_id.slice(0, 10)} · ${identities[state.identity.alias] || state.identity.alias}`
    : 'Local session unavailable';
}

function boardControls(snapshot = workflow.snapshot()) {
  const locked = state.busy || snapshot.busy;
  const write = !locked && !state.boardStale;
  find('demo-identity').disabled = !state.identity || locked;
  find('apply-identity').disabled = !state.identity || locked;
  find('refresh-orders').disabled = !state.identity || locked;
  find('change-picker').disabled = !state.changes.length || state.changesUnavailable || locked;
  find('older-changes').disabled = !state.changePage?.next_cursor || state.changesUnavailable || locked;
  control('review-baseline', has('VERIFY'), write && preparationTargets(state.actions).length > 0);
  const ready = write && !state.changesUnavailable && state.changePage?.page === 1
    && !state.changePage.has_more && baselineReady(state.actions);
  const alreadyPublished = state.changes.some(change => change.target?.id === V2);
  const alreadyRevoked = state.changes.some(change => change.event_type === 'REVOKE_SOURCE' && change.target?.id === ALFA);
  control('publish-policy', has('PUBLISH_SOURCE') && state.scopeScenario !== POLICIES.certificate, ready && !alreadyPublished);
  control('revalidate-affected', has('VERIFY') && Boolean(state.impact), write && reviewTargets(hint()).length > 0);
  control('revoke-certificate', has('REVOKE_SOURCE') && state.scopeScenario === POLICIES.certificate, ready && !alreadyRevoked);
  find('scenario-controls').hidden = !has('RESET_SCENARIO') && !has('PROPOSE');
  control('reset-policy', has('RESET_SCENARIO'), !locked);
  control('reset-certificate', has('RESET_SCENARIO'), !locked);
  control('prepare-proposal', has('PROPOSE'), write && !state.actions.some(row => row.order_id === sample.order_id));
}

function impactNote(row, view) {
  if (state.boardStale || state.changesUnavailable || state.impactError || !view.complete) return null;
  const original = state.beforeEvent === state.eventId ? state.before.get(row.action_id) : null;
  const current = row.current_decision_id;
  if (original && original === current && view.independent.includes(row) && row.decision?.coverage_status === 'COMPLETE') {
    return 'Preserved at the read cut';
  }
  if (view.independent.includes(row)) return 'Independent at the read cut';
  const changed = eventFor(state.eventId);
  if (view.candidates.includes(row) && row.decision?.policy_versions?.includes(V2) && changed?.target?.id === V2
      && row.decision.knowledge_cutoff_sequence >= changed.recorded_sequence && row.action_state !== 'REVIEW_REQUIRED') {
    return 'Revalidated under V2';
  }
  return null;
}

function decisionForDisplay(row, current) {
  if (row.receipt == null) return row;
  const withoutReceipt = {...row, receipt: undefined};
  if (!current || !state.identity) return withoutReceipt;
  try {
    const target = actionTarget(row);
    if (target.session_id === state.identity.session_id && state.identity.scopes.includes(target.scope_id)
      && confirmedReceipt(row, target)) return row;
  } catch (error) {
    if (!(error instanceof ApiError) || error.code !== 'INVALID_TARGET') throw error;
  }
  return withoutReceipt;
}

function rowsView(snapshot = workflow.snapshot()) {
  const list = find('order-list');
  const focus = document.activeElement === document.body ? null : document.activeElement?.dataset.action;
  const view = hint();
  const rows = [...state.actions].sort((left, right) => left.order_id.localeCompare(right.order_id));
  const fragment = document.createDocumentFragment();
  for (const row of rows) {
    const line = element('tr');
    const button = element('button', displayOrder(row.order_id), 'order-link');
    button.type = 'button';
    button.dataset.action = row.action_id;
    button.setAttribute('aria-pressed', String(row.action_id === snapshot.actionId));
    if (row.action_id === snapshot.actionId) line.className = 'selected';
    const order = element('th');
    order.scope = 'row';
    order.append(button);
    const decision = element('td');
    decision.append(stateBadge(decisionForDisplay(row, !state.boardStale)));
    const detail = impactNote(row, view);
    if (detail) decision.append(element('small', detail, 'state-note'));
    if (row.decision?.evaluated_at) decision.append(element('small', utc(row.decision.evaluated_at), 'state-note'));
    line.append(order, element('td', humanize(row.scope_id)), element('td', formatCents(row.amount_cents), 'money'), decision);
    fragment.append(line);
  }
  list.replaceChildren(fragment);
  if (focus) [...list.querySelectorAll('button')].find(button => button.dataset.action === focus)?.focus();
  const recent = state.boardStale && state.lastLoaded ? ` · Last known at ${utc(state.lastLoaded)}` : '';
  find('order-notes').textContent = state.lastLoaded ? `${rows.length} ${rows.length === 1 ? 'order' : 'orders'}${recent}` : 'Orders unavailable.';
}

function renderChanges() {
  const select = find('change-picker');
  const selected = state.eventId;
  select.replaceChildren(new Option('Select a change', ''));
  if (state.selectedChange && !state.changes.some(change => change.event_id === selected)) {
    select.append(new Option(eventLabel(state.selectedChange), selected));
  }
  for (const change of state.changes) select.append(new Option(eventLabel(change), change.event_id));
  select.value = selected;
  const page = state.changePage;
  find('change-page-status').textContent = state.changesUnavailable
    ? 'Change listing could not be continued. Refresh orders to restart.'
    : page ? `Page ${page.page} · ${page.has_more ? 'Older changes available' : 'End of this listing'}` : '';
  const summary = find('impact-summary');
  summary.replaceChildren();
  const event = eventFor(selected);
  find('impact-hint').textContent = state.changesUnavailable ? 'Recorded changes could not be refreshed.'
    : event ? `Effective ${utc(event.effective_at)} · ${event.actor_id}` : 'Choose a recorded change to inspect its impact.';
  const view = hint();
  const historical = view.status === 'HISTORICAL';
  if (selected && (state.impactError || (state.impact && view.status === 'UNAVAILABLE'))) {
    summary.append(element('p', 'Impact evidence unavailable. Independence is unconfirmed.', 'message'));
  } else if (state.impact) {
    const heading = historical ? 'Historical impact report. Current independence is unconfirmed.'
      : view.complete ? 'Complete coverage at the read cut' : 'Coverage incomplete or unconfirmed';
    summary.append(element('p', heading, view.complete ? null : 'message'));
    const orderNames = rows => rows.map(row => displayOrder(row.order_id)).join(', ');
    const report = state.impact;
    summary.append(properties([[historical ? 'Recorded candidates' : 'Candidates',
      orderNames(view.candidates) || (view.complete ? 'None recorded' : null)],
      ['Uncertain', orderNames(view.uncertain)], ['Independent at this cut', view.complete ? orderNames(view.independent) : null],
      ['Limits', view.limitations.map(humanize).join(' · ')], ['Report', report.report_id],
      ['Report time', report.evaluated_at], ['Report sequence', report.report_recorded_sequence],
      ['Owner read time', report.read_cut.effective_at], ['Owner read sequence', report.read_cut.knowledge_cutoff_sequence]]));
  }
  const byAction = new Map(state.actions.map(row => [row.action_id, row.order_id]));
  renderRoutes(find('impact-paths'), view.paths, {
    heading: historical ? 'Historical impact routes' : 'Recorded impact routes',
    label: (path, index) => `${displayOrder(byAction.get(path.action_id))} · ${humanize(path.cause)} · Path ${index + 1}`,
  });
}

function renderExperiments() {
  find('experiments').textContent = state.experiments === 'not_measured' ? 'Not measured' : 'Measurement status unavailable';
}

function renderDecisionHistory(body, history) {
  const section = element('section');
  section.append(element('h3', 'Decision history'));
  if (!history) {
    section.append(element('p', 'No verified decision history available.', 'message'));
  } else {
    if (history.status === 'PARTIAL') {
      section.append(element('p', 'Only part of the decision history is verified.', 'message'));
    }
    const list = element('ol');
    for (const entry of history.entries) {
      const item = element('li');
      item.append(properties([
        ['Recorded verdict', humanize(entry.status)], ['Effective at', entry.effective_at],
        ['Knowledge cutoff', entry.knowledge_cutoff_sequence], ['Decision ID', entry.decision_id],
      ]));
      list.append(item);
    }
    section.append(list);
  }
  body.append(section);
}

function renderDecision(snapshot) {
  const detail = snapshot.detail;
  const body = find('decision-body');
  const waiting = snapshot.loading ? 'Loading selected order…' : 'Select an order to review its decision.';
  find('detail-heading').textContent = detail ? `Decision detail · ${displayOrder(detail.order_id)}` : 'Decision detail';
  find('detail-meta').textContent = detail ? `${humanize(detail.scope_id)} · ${formatCents(detail.amount_cents)}` : waiting;
  body.replaceChildren();
  if (snapshot.stale || (detail && state.boardStale)) {
    body.append(element('p', 'Last known · Current evidence could not be confirmed.', 'message'));
  }
  const currentRead = !snapshot.stale && !snapshot.loading && !state.boardStale;
  const displayed = detail && decisionForDisplay(detail, currentRead);
  if (displayed) body.append(describeDecision(displayed));
  if (snapshot.error) body.append(element('p', problem(snapshot.error), 'message'));
  if (snapshot.requiresReview) body.append(element('p', 'Review the refreshed order before you submit a new command.', 'message'));
  if (snapshot.execution?.message && (snapshot.execution.status !== 'confirmed' || displayed?.receipt)) {
    body.append(element('p', snapshot.execution.message, 'message'));
  }
  const coverage = snapshot.evidence?.decision?.coverage;
  if (snapshot.evidenceError) body.append(element('p', 'Evidence could not be loaded. Coverage is unconfirmed.', 'message'));
  if (coverage) {
    const complete = coverage.complete && coverage.coverage_status === 'COMPLETE';
    body.append(element('p', complete ? 'Complete evidence coverage' : 'Incomplete evidence coverage', complete ? null : 'message'));
    if (coverage.limitations?.length) body.append(element('p', coverage.limitations.map(humanize).join(' · ')));
  }
  if (detail) renderDecisionHistory(body, currentRead ? priorDecisions(detail, snapshot.evidence) : null);
  const paths = coverage?.validated_paths ?? [];
  renderRoutes(find('evidence-paths'), paths, {heading: 'Evidence routes', label: (_, index) => `Evidence path ${index + 1}`});
  decisionControls(snapshot);
}

function decisionControls(snapshot) {
  const can = snapshot.can;
  const idle = !state.busy && !snapshot.busy;
  const current = idle && !state.boardStale;
  control('verify-order', Boolean(snapshot.actionId) && has('VERIFY'), current && can.verify);
  control('approve-order', Boolean(snapshot.actionId) && has('APPROVE'), current && can.approve);
  control('execute-order', Boolean(snapshot.actionId) && has('EXECUTE'), current && can.execute);
  control('cancel-order', Boolean(snapshot.actionId) && has('CANCEL'), current && can.cancel);
  control('acknowledge-revision', snapshot.requiresReview, current && !snapshot.stale);
  control('reconcile-execution', can.reconcileExecution, idle);
  control('retry-execution', can.retryExecution, idle);
}

function renderAll() {
  presentSession();
  rowsView();
  renderChanges();
  renderExperiments();
  renderDecision(workflow.snapshot());
  boardControls();
}

function readBoard() {
  return Promise.allSettled([api.listActions({page: 1, pageSize: 100}), api.listChanges(), api.getExperiments()]);
}

function acceptChangePage(page) {
  state.changePage = page;
  state.changes = page?.items ?? [];
}

async function olderChanges() {
  const previous = state.changePage;
  if (!previous?.next_cursor || state.changesUnavailable) return;
  try {
    const next = await api.listChanges({pageSize: previous.page_size, cursor: previous.next_cursor});
    if (state.changePage !== previous) return;
    const visibleIds = new Set(previous.items.map(change => change.event_id));
    if (state.selectedChange) visibleIds.add(state.selectedChange.event_id);
    if (next.page !== previous.page + 1 || next.knowledge_cutoff_sequence !== previous.knowledge_cutoff_sequence
      || next.next_cursor === previous.next_cursor
      || next.items.some(change => visibleIds.has(change.event_id))
      || next.items[0].recorded_sequence >= previous.items.at(-1).recorded_sequence) {
      throw new ApiError('INVALID_RESPONSE');
    }
    acceptChangePage(next);
    notice('Older change page loaded.');
  } catch (error) {
    if (state.changePage !== previous) return;
    state.changesUnavailable = true;
    if (error.status >= 500 || error.code === 'NETWORK_ERROR') {
      state.changePage = {...previous, next_cursor: null};
    } else {
      acceptChangePage(null);
      await selectChange('');
    }
    notice(problem(error), true);
  }
}

function acceptBoard([orders, changes, experiment]) {
  state.impactSequence += 1;
  state.impactError = Boolean(state.eventId);
  state.impact = null;
  state.boardStale = orders.status !== 'fulfilled';
  state.changesUnavailable = changes.status !== 'fulfilled';
  if (!state.boardStale) {
    state.actions = orders.value.items;
    state.actionsPartial = orders.value.has_more !== false;
    state.lastLoaded = new Date().toISOString();
  }
  acceptChangePage(state.changesUnavailable ? null : changes.value);
  state.selectedChange = state.changes.find(change => change.event_id === state.eventId) ?? null;
  if (!state.selectedChange) state.eventId = '';
  state.experiments = experiment.status === 'fulfilled' ? experiment.value.status : 'unavailable';
  return !state.boardStale;
}

async function refresh(quiet = false) {
  const epoch = ++state.boardSequence;
  const results = await readBoard();
  if (epoch !== state.boardSequence) return;
  const allCurrent = acceptBoard(results);
  if (!quiet && !allCurrent) notice('Orders could not be refreshed. Last known data remains visible.', true);
  renderAll();
}

async function selectChange(id) {
  const epoch = ++state.impactSequence;
  state.selectedChange = state.changesUnavailable ? null : eventFor(id);
  state.eventId = state.selectedChange?.event_id ?? '';
  state.impact = null;
  state.impactError = false;
  renderChanges();
  rowsView();
  if (state.eventId) {
    try {
      const report = await api.getImpact(id);
      if (epoch !== state.impactSequence) return;
      state.impact = report;
    } catch {
      if (epoch !== state.impactSequence) return;
      state.impactError = true;
    }
  }
  renderChanges();
  rowsView();
  boardControls();
}

function adoptIdentity(identity) {
  const same = identity.session_id === state.identity?.session_id;
  const previous = workflow.snapshot().actionId;
  state.identity = identity;
  state.boardSequence += 1;
  state.impactSequence += 1;
  state.actions = [];
  acceptChangePage(null);
  state.selectedChange = null;
  state.eventId = '';
  state.lastLoaded = null;
  state.impact = null;
  state.impactError = false;
  if (!same) {
    state.scopeScenario = scenarioFor(identity.session_id);
    state.eventId = '';
    state.before.clear();
    state.beforeEvent = '';
  }
  workflow.setIdentity(identity);
  return same ? previous : null;
}

async function loadIdentity(identity) {
  const previous = adoptIdentity(identity);
  await refresh(true);
  if (state.eventId) await selectChange(state.eventId);
  if (previous && state.actions.some(row => row.action_id === previous)) await workflow.selectAction(previous);
}

async function busyTask(task, started) {
  if (state.busy || workflow.snapshot().busy) return;
  state.busy = true;
  notice(started);
  boardControls();
  decisionControls(workflow.snapshot());
  try {
    await task();
  } catch (error) {
    notice(problem(error), true);
  } finally {
    state.busy = false;
    renderAll();
  }
}

async function verifyRows(rows, success) {
  if (!rows.length) return;
  try {
    for (const row of rows) await api.verify(row);
    notice(success);
  } finally {
    await refresh(true);
    const selected = workflow.snapshot().actionId;
    if (selected) await workflow.selectAction(selected);
  }
}

async function publish(scenario) {
  const before = new Map(state.actions.map(row => [row.action_id, row.current_decision_id]));
  const change = await publishScenario(api, scenario);
  state.before = before;
  state.beforeEvent = change.event_id;
  await refresh(true);
  await selectChange(change.event_id);
  const selected = workflow.snapshot().actionId;
  if (selected) await workflow.selectAction(selected);
  notice(state.impactError ? 'Change recorded. Impact evidence is unavailable.' : 'Change recorded. Review the impacted orders.');
}

async function reset(scenario) {
  await api.resetScenario(scenario);
  const identity = await api.bootstrap();
  rememberScenario(identity.session_id, scenario);
  await loadIdentity(identity);
  state.scopeScenario = scenario;
  notice('New local session opened as Reviewer. The prior graph remains stored.');
}

async function actionTask(method) {
  if (state.busy || workflow.snapshot().busy) return;
  await workflow[method]();
  if (method !== 'acknowledgeRevision') await refresh(true);
}

function bind(id, method) {
  find(id).addEventListener('click', () => void actionTask(method));
}

find('order-list').addEventListener('click', event => {
  const selected = event.target.closest('button[data-action]');
  if (selected) void workflow.selectAction(selected.dataset.action);
});
find('identity-form').addEventListener('submit', event => {
  event.preventDefault();
  void busyTask(async () => {
    const identity = await api.selectIdentity(find('demo-identity').value);
    await loadIdentity(identity);
    notice(`Demo identity switched to ${identities[identity.alias]}.`);
  }, 'Switching demo identity…');
});
find('refresh-orders').addEventListener('click', () => void busyTask(async () => {
  await refresh();
  if (state.eventId) await selectChange(state.eventId);
  const selected = workflow.snapshot().actionId;
  if (selected) await workflow.selectAction(selected);
  if (!state.boardStale) notice('Local data refreshed.');
}, 'Refreshing local data…'));
find('review-baseline').addEventListener('click', () => void busyTask(
  () => verifyRows(preparationTargets(state.actions), 'Baseline verification recorded.'), 'Verifying baseline orders…'));
find('revalidate-affected').addEventListener('click', () => void busyTask(
  () => verifyRows(reviewTargets(hint()), 'Impacted orders verified.'), 'Verifying impacted orders…'));
find('publish-policy').addEventListener('click', () => void busyTask(() => publish(POLICIES.policy), 'Publishing policy V2…'));
find('revoke-certificate').addEventListener('click', () => void busyTask(() => publish(POLICIES.certificate), 'Revoking CERT ALFA…'));
find('reset-policy').addEventListener('click', () => void busyTask(() => reset(POLICIES.policy), 'Opening policy scenario…'));
find('reset-certificate').addEventListener('click', () => void busyTask(() => reset(POLICIES.certificate), 'Opening certificate scenario…'));
find('prepare-proposal').addEventListener('click', () => void busyTask(async () => {
  const prepared = await api.createProposal(sample);
  await refresh(true);
  await workflow.selectAction(prepared.action_id);
  notice('Sample proposal prepared. Reset the scenario before running the four-order comparison.');
}, 'Preparing a fictional proposal…'));
find('change-picker').addEventListener('change', event => void selectChange(event.currentTarget.value));
find('older-changes').addEventListener('click', () => void busyTask(olderChanges, 'Loading older changes…'));

bind('verify-order', 'verify');
bind('approve-order', 'approve');
bind('execute-order', 'execute');
bind('cancel-order', 'cancel');
bind('acknowledge-revision', 'acknowledgeRevision');
bind('reconcile-execution', 'reconcileExecution');
bind('retry-execution', 'retryExecution');
workflow.subscribe(snapshot => {
  rowsView(snapshot);
  renderDecision(snapshot);
  boardControls(snapshot);
});
void busyTask(async () => {
  await loadIdentity(await api.bootstrap());
  notice(state.boardStale ? 'Orders unavailable.' : 'Local session ready.', state.boardStale);
}, 'Loading the decision board…');
