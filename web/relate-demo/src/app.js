import {dollarsToCents} from './rules.js';

const $ = id => document.getElementById(id);
const usd = new Intl.NumberFormat('en-US', {style: 'currency', currency: 'USD'});
const money = cents => usd.format(cents / 100);
const challengeTitle = $('challenge-title').textContent;
const challengeIntro = $('challenge-copy').textContent;
const totalSummary = totals => money(totals.VALIDATED) + ' eligible · '
  + money(totals.BLOCKED) + ' on hold · ' + money(totals.REVIEW_REQUIRED) + ' in review';
const EVENTS = {START: 'Initial review', REVOKE_ALFA: 'Alfa revoked', REVOKE_BETA: 'Beta revoked',
  POLICY_V2: 'Policy V2 published', RENEW_ALFA_SHARED: 'Alfa renewed',
  PREVIEW_THRESHOLD: 'Hypothetical threshold', SECOND_APPROVAL: 'Hypothetical approval'};
const LABEL = {VALIDATED: 'Eligible', BLOCKED: 'On hold', REVIEW_REQUIRED: 'Review required'};
const REASONS = {CERTIFICATE_REVOKED: 'Supplier certificate revoked', APPROVAL_REQUIRED: 'Second approval required',
  DEPENDENCY_UNPROVEN: 'A decision dependency is missing', EVIDENCE_MISSING: 'Required evidence missing',
  EVIDENCE_CONFLICT: 'Evidence versions conflict', EVIDENCE_INVALID: 'Evidence outside its valid scope or time',
  QUOTE_MISMATCH: 'Quote differs from the proposal', CONTENT_UNPROVEN: 'Purchase content could not be verified',
  OPERATION_UNPROVEN: 'Verification authority unproven', POLICY_UNPROVEN: 'Policy could not be verified',
  CERTIFICATE_UNPROVEN: 'Certificate does not match the supplier', SUPPLIER_DISABLED: 'Supplier disabled'};

let worker, requestId = 0, active, view, orderId, busy = false, prediction = null, predict = true, revealedPrediction;
const requests = new Map();
const forceMemory = new URLSearchParams(location.search).get('storage') === 'memory';
const storageKey = 'proofgate-r3:graph:' + location.pathname;

function element(tag, text, options = {}) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  Object.assign(node, options);
  return node;
}

function savedGraph() {
  try {
    const currentTab = sessionStorage.getItem(storageKey);
    if (currentTab) return currentTab;
  } catch { /* a browser may restrict one storage area */ }
  try { return localStorage.getItem(storageKey); } catch { return null; }
}

function rememberGraph(name) {
  for (const storage of ['sessionStorage', 'localStorage']) {
    try { window[storage].setItem(storageKey, name); } catch { /* the open graph remains usable */ }
  }
}

function client() {
  if (worker) return worker;
  worker = new Worker(new URL('./worker.js', import.meta.url), {type: 'module'});
  worker.onmessage = ({data}) => {
    const open = requests.get(data.id);
    if (!open) return;
    clearTimeout(open.timer);
    requests.delete(data.id);
    if (data.error) open.reject(Error(data.error));
    else open.resolve(data.result);
  };
  worker.onerror = () => {
    for (const open of requests.values()) {
      clearTimeout(open.timer);
      open.reject(Error('The Relate worker stopped. Reopen the saved graph to recover.'));
    }
    requests.clear();
    worker.terminate();
    worker = undefined;
  };
  return worker;
}

function send(operation, args = {}) {
  return new Promise((resolve, reject) => {
    const id = ++requestId;
    const target = client();
    const timer = setTimeout(() => {
      requests.delete(id);
      target.terminate();
      worker = undefined;
      reject(Error('Relate did not respond. Reopen the saved graph to recover.'));
    }, 45000);
    requests.set(id, {resolve, reject, timer});
    target.postMessage({id, operation, args});
  });
}

function text(id, value) { $(id).textContent = value; }

function syncControls() {
  for (const control of document.querySelectorAll(
    '#start, #restart-challenge, #reveal, #explore, #propose, #orders button, #choices input, #history, #latest, #compare-cut, #lookup, #threshold button, [data-issue]')) {
    control.disabled = busy;
  }
  if (!view) return;
  const historical = view.step !== view.head;
  const events = new Set(view.history.filter(row => row.step <= view.step).map(row => row.event));
  for (const button of $('events').querySelectorAll('button')) {
    const type = button.dataset.event;
    button.disabled = busy || historical || events.has(type) || type === 'RENEW_ALFA_SHARED' && !events.has('REVOKE_ALFA');
  }
  $('recover').disabled = busy || !(events.has('REVOKE_ALFA') && events.has('POLICY_V2') && !events.has('RENEW_ALFA_SHARED'));
}

async function action(task, loading = 'Reading from Relate…') {
  if (busy) return;
  const focused = document.activeElement;
  busy = true;
  syncControls();
  $('workspace').setAttribute('aria-busy', 'true');
  $('error').hidden = true;
  text('status', loading);
  try {
    const message = await task();
    text('status', message ?? 'Ready');
  } catch (error) {
    const retry = element('button', 'Reopen saved graph', {type: 'button'});
    retry.onclick = () => start(true, true);
    $('error').replaceChildren(element('p', error.message), retry);
    $('error').hidden = false;
    text('status', 'Action interrupted. Inspect the error for recovery.');
  } finally {
    busy = false;
    if (view) $('history').value = String(view.step);
    syncControls();
    $('workspace').removeAttribute('aria-busy');
    if (focused?.isConnected && !focused.disabled && !focused.closest('[hidden]') && document.activeElement === document.body) {
      focused.focus({preventScroll: true});
    }
  }
}

async function start(resume, challenge) {
  await action(async () => {
    const saved = resume && !forceMemory ? savedGraph() : null;
    const name = saved || 'r3_' + crypto.randomUUID().replaceAll('-', '');
    const result = await send('start', {name, existing: !!saved, forceMemory, challenge});
    if (result.mode === 'opfs') rememberGraph(name);
    prediction = null;
    predict = challenge;
    revealedPrediction = undefined;
    accept(result);
    text('storage', result.mode === 'opfs' ? 'Saved in this browser · OPFS' : 'Memory only · reload clears this graph');
    return saved ? 'Saved Relate graph reopened.' : 'New fictional Relate graph opened.';
  }, 'Opening Relate WebAssembly…');
}

function accept(snapshot) {
  active = snapshot;
  show(snapshot);
}

function show(snapshot) {
  view = snapshot;
  $('board').hidden = false;
  $('workspace').dataset.revision = snapshot.revision;
  $('workspace').dataset.step = String(snapshot.step);
  $('workspace').dataset.mode = snapshot.mode;
  $('workspace').dataset.event = snapshot.event;
  $('workspace').dataset.session = snapshot.session;
  $('workspace').dataset.effects = String(snapshot.effects);
  $('workspace').dataset.receipts = String(snapshot.receipts);
  text('cut', 'T' + snapshot.step + (snapshot.step === snapshot.head ? ' · Latest' : ' · Saved cut'));
  $('totals').replaceChildren(...Object.entries(LABEL).map(([key, label]) => {
    const card = element('div', undefined, {className: 'total ' + key.toLowerCase()});
    card.dataset.total = key;
    card.dataset.cents = snapshot.totals[key];
    card.append(element('span', label), element('strong', money(snapshot.totals[key])));
    return card;
  }));
  $('history').replaceChildren(...snapshot.history.map(row =>
    element('option', 'T' + row.step + ' · ' + EVENTS[row.event], {value: String(row.step)})));
  $('history').value = String(snapshot.step);
  $('cut-comparison').hidden = true;
  $('lab-results').replaceChildren();
  delete $('lab-results').dataset.sourceHash;
  $('impact-result').replaceChildren();
  drawOrders(snapshot.orders);
  $('sources').replaceChildren(...snapshot.source_choices.map(row =>
    element('option', row.id + (row.revoked ? ' (revoked)' : ''), {value: row.id})));
  text('query', snapshot.impact
    ? snapshot.impact.query + '\n\n' + JSON.stringify(snapshot.impact.parameters, null, 2)
    : 'Select an evidence version and run the impact query.');
  updateChallenge(snapshot);
}

function drawOrders(orders) {
  if (!orders.some(row => row.order_id === orderId)) orderId = orders[0]?.order_id;
  $('orders').replaceChildren(...orders.map(order => {
    const button = element('button', undefined, {type: 'button', className: 'order'});
    button.setAttribute('aria-pressed', String(order.order_id === orderId));
    button.dataset.order = order.order_id;
    button.dataset.state = order.state;
    button.dataset.cents = order.amount_cents;
    button.dataset.causes = order.active_causes.join('|');
    button.dataset.revokedSource = order.revoked_source;
    button.dataset.decision = order.decision;
    button.append(element('strong', order.order_id), element('span', order.supplier),
      element('span', money(order.amount_cents)), element('span', LABEL[order.state], {className: 'pill ' + order.state.toLowerCase()}));
    button.onclick = () => {
      orderId = order.order_id;
      for (const choice of $('orders').querySelectorAll('button')) {
        choice.setAttribute('aria-pressed', String(choice.dataset.order === orderId));
      }
      drawOrder(order);
    };
    return button;
  }));
  drawOrder(orders.find(order => order.order_id === orderId));
}

function drawOrder(order) {
  $('proposal-result').replaceChildren();
  text('propose', 'Propose ' + order.order_id);
  text('order-title', order.order_id + ' · Decision and dependencies');
  text('order-state', LABEL[order.state]);
  $('order-state').className = order.state.toLowerCase();
  const causes = order.active_causes.map(reason => REASONS[reason] ?? reason);
  const resolved = order.resolved_causes.map(reason => REASONS[reason] ?? reason);
  text('causes', (causes.length ? causes.join(' · ') : 'All required checks passed.')
    + (resolved.length ? ' Resolved at this cut: ' + resolved.join(' · ') + '.' : ''));
  $('routes').replaceChildren(...order.checks.map(check => {
    const item = element('details', undefined, {className: 'route'});
    const paths = order.paths.filter(path => path.check === check.key);
    const checkLabel = {VALIDATED: 'Passed', BLOCKED: 'Failed', REVIEW_REQUIRED: 'Unproven'}[check.state];
    item.append(element('summary', check.rule.replaceAll('_', ' ') + ' · ' + checkLabel));
    if (check.detail) item.append(element('p', check.detail));
    for (const path of paths.filter(row => row.evidence !== null)) {
      const source = path.source?.source_version_id ?? path.source?.approval_id ?? 'Bound proposal';
      const nodes = [order.order_id, 'Decision', check.rule.replaceAll('_', ' '), source];
      const route = element('ol', undefined, {className: 'edge'});
      route.setAttribute('aria-label', nodes.join(' → '));
      route.append(...nodes.map(label => element('li', label)));
      item.append(route);
      if (path.source) item.append(element('pre', JSON.stringify(path.source.data ?? path.source, null, 2)));
    }
    return item;
  }));
  text('trace', view.trace_query + '\n\n' + JSON.stringify(view.trace_parameters, null, 2));
}

function renewalSummary(snapshot) {
  if (snapshot.event !== 'RENEW_ALFA_SHARED' || !snapshot.impact?.complete) return null;
  const previous = snapshot.history[snapshot.step - 1];
  const released = snapshot.totals.VALIDATED - previous.totals.VALIDATED;
  const predicted = revealedPrediction?.revision === snapshot.revision ? revealedPrediction.cents : null;
  const feedback = predicted === null ? '' : predicted === released ? 'Your prediction matched. ' : 'Your prediction was ' + money(predicted) + '. ';
  const verdict = feedback + money(released) + ' became eligible. ' + money(snapshot.totals.BLOCKED) + ' remains on hold.';
  const evidence = snapshot.orders.filter(order => order.active_causes.includes('APPROVAL_REQUIRED'))
    .map(order => order.order_id + ' still needs a second approval.');
  if (snapshot.impact.independent.length) evidence.push(snapshot.impact.independent.join(' and ') + ' were unchanged.');
  return {verdict, evidence: evidence.join(' ')};
}

function updateChallenge(snapshot) {
  const held = snapshot.orders.filter(order => order.state === 'BLOCKED');
  const events = new Set(snapshot.history.map(row => row.event));
  const ready = predict && held.length === 2 && snapshot.step === snapshot.head && events.has('REVOKE_ALFA')
    && events.has('POLICY_V2') && !events.has('RENEW_ALFA_SHARED');
  const feedback = renewalSummary(snapshot);
  $('predict').hidden = !ready;
  $('challenge-next').hidden = ready;
  $('challenge-impact').hidden = !feedback;
  $('challenge-evidence').hidden = !feedback;
  text('challenge-evidence', feedback?.evidence ?? '');
  if (!ready) {
    text('challenge-title', 'Which purchases can proceed?');
    text('challenge-copy', feedback?.verdict ?? 'T' + snapshot.step + ' · ' + totalSummary(snapshot.totals) + '.');
    return;
  }
  text('challenge-title', challengeTitle);
  text('challenge-copy', challengeIntro);
  const choices = [...new Set([0, ...held.map(order => order.amount_cents), snapshot.totals.BLOCKED])].sort((a, b) => a - b);
  $('choices').replaceChildren(...choices.map(cents => {
    const label = element('label');
    const radio = element('input', undefined, {type: 'radio', name: 'prediction', value: String(cents)});
    radio.checked = prediction === cents;
    radio.onchange = () => { prediction = cents; };
    label.append(radio, element('span', money(cents)));
    return label;
  }));
}

function change(type, reveal = false) {
  return action(async () => {
    const result = await send('change', {type, revision: active.revision});
    if (reveal) {
      predict = false;
      revealedPrediction = {revision: result.revision, cents: prediction};
    }
    accept(result);
    if (reveal) $('challenge-copy').focus({preventScroll: true});
    return EVENTS[type] + '. T' + result.step + ' is ready to explore.';
  }, 'Finding impacted decisions and applying the rules…');
}

function outcomeRow(result, base, label) {
  const row = element('article', undefined, {className: 'outcome'});
  row.append(element('h3', label), element('p', totalSummary(result.totals)));
  for (const order of result.orders) {
    const previous = base.orders.find(item => item.order_id === order.order_id);
    const description = [LABEL[order.state], ...order.active_causes.map(reason => REASONS[reason] ?? reason)].join(' · ');
    const resolved = previous.active_causes.filter(reason => !order.active_causes.includes(reason));
    const item = element('p', order.order_id + ' · ' + description +
      (resolved.length ? ' · Resolved: ' + resolved.map(reason => REASONS[reason] ?? reason).join(', ') : ''));
    item.dataset.resultOrder = order.order_id;
    item.dataset.state = order.state;
    item.dataset.cents = order.amount_cents;
    item.dataset.causes = order.active_causes.join('|');
    item.dataset.revokedSource = order.revoked_source;
    row.append(item);
  }
  return row;
}

function showLab(data, rows) {
  if (data.source_step !== view.step || data.current_step !== active.step) {
    throw Error('The active cut changed. Run the comparison again.');
  }
  $('lab-results').dataset.sourceHash = data.source_hash;
  $('lab-results').replaceChildren(...rows);
}

$('start').onclick = () => start(false, false);
$('restart-challenge').onclick = () => start(false, true);
$('challenge-impact').onclick = () => { $('impact').open = true; };
$('reveal').onclick = () => change('RENEW_ALFA_SHARED', true);
$('explore').onclick = () => { predict = false; updateChallenge(view); text('status', 'Explore the saved events or try a hypothesis.'); };
$('propose').onclick = () => action(async () => {
  const result = await send('proposal', {id: orderId, step: view.step});
  const description = result.causes.map(reason => REASONS[reason] ?? reason).join(' · ');
  const evidence = element('details');
  evidence.append(element('summary', 'Bound proposal SHA-256'), element('code', result.hash));
  $('proposal-result').replaceChildren(
    element('strong', result.id + ' at T' + result.step + ' · ' + LABEL[result.state]),
    element('p', description || 'All required checks passed.'),
    element('p', 'Browser eligibility check only. Authorization and execution require the native gateway.'), evidence);
  return 'Proposal evaluated against the selected graph cut.';
});
$('events').onclick = ({target}) => { if (target.dataset.event) change(target.dataset.event); };
$('history').onchange = () => action(async () => {
  show(await send('snapshot', {step: Number($('history').value)}));
  return 'Saved cut T' + view.step + ' displayed.';
});
$('latest').onclick = () => action(async () => { accept(await send('snapshot')); });
$('compare-cut').onclick = () => action(async () => {
  const latest = await send('snapshot');
  const differences = latest.orders.flatMap(order => {
    const previous = view.orders.find(row => row.order_id === order.order_id);
    const changes = [];
    if (previous.state !== order.state) changes.push(LABEL[previous.state] + ' → ' + LABEL[order.state]);
    const added = order.active_causes.filter(reason => !previous.active_causes.includes(reason));
    const cleared = previous.active_causes.filter(reason => !order.active_causes.includes(reason));
    if (added.length) changes.push('Added: ' + added.map(reason => REASONS[reason] ?? reason).join(', '));
    if (cleared.length) changes.push('Resolved: ' + cleared.map(reason => REASONS[reason] ?? reason).join(', '));
    return changes.length ? [order.order_id + ' · ' + changes.join(' · ')] : [];
  });
  $('cut-comparison').hidden = false;
  text('cut-comparison', 'T' + view.step + ' → T' + latest.step + ' · ' + (differences.length
    ? differences.join(' | ')
    : 'No decision or cause changes.'));
});
$('lookup').onclick = () => action(async () => {
  const result = await send('impact', {version: $('sources').value, step: view.step});
  const title = result.complete ? 'Orders to recheck: ' + (result.related.join(', ') || 'none')
    : 'Review required. The query could not prove complete dependency coverage.';
  $('impact-result').replaceChildren(element('h3', result.version + ' · T' + view.step), element('p', title), element('p', result.complete
    ? 'Independent at this cut: ' + (result.independent.join(', ') || 'none') : 'Dependency coverage is incomplete.'),
  element('pre', result.query + '\n\n' + JSON.stringify(result.parameters, null, 2)));
});
$('slider').oninput = () => { $('dollars').value = (Number($('slider').value) / 100).toFixed(2); };
$('dollars').onchange = () => {
  try { $('slider').value = dollarsToCents($('dollars').value); } catch { /* preview reports the exact error */ }
};
$('threshold').onsubmit = event => {
  event.preventDefault();
  action(async () => {
    const input = $('dollars').value;
    const cents = dollarsToCents(input);
    const data = await send('threshold', {input, step: view.step});
    const row = outcomeRow(data.result, view, 'Hypothesis · ' + money(cents) + ' threshold');
    row.dataset.variant = 'threshold';
    showLab(data, [row]);
    return 'Threshold compared in an independent Relate graph.';
  });
};
$('recover').onclick = () => action(async () => {
  const data = await send('recovery', {step: view.step});
  const single = data.alternatives.filter(item => item.operations.length === 1);
  const max = Math.max(...single.map(item => item.delta));
  const ranked = [...single.filter(item => item.delta === max),
    ...data.alternatives.filter(item => !(item.operations.length === 1 && item.delta === max))];
  const rows = ranked.map(item => {
    const label = (item.operations.length === 1 && item.delta === max ? 'Best single intervention · ' : '')
      + (item.id === 'R_BOTH' ? 'Hypothetical T' + item.state.step + ' · ' : '')
      + item.label + ' · ' + money(item.delta) + ' newly eligible';
    const row = outcomeRow(item.state, data.base, label);
    row.dataset.variant = item.id;
    return row;
  });
  showLab(data, rows);
  return 'Four recovery alternatives compared from the same cut.';
});
for (const button of document.querySelectorAll('[data-issue]')) {
  button.onclick = () => action(async () => {
    const data = await send('evidence', {kind: button.dataset.issue, step: view.step});
    const row = outcomeRow(data.result.state, view, 'Hypothetical evidence gap');
    row.dataset.variant = button.dataset.issue;
    showLab(data, [row]);
    return 'Evidence gap tested in an independent Relate graph.';
  });
}
window.addEventListener('pagehide', () => {
  worker?.terminate();
  worker = undefined;
  for (const open of requests.values()) clearTimeout(open.timer);
  requests.clear();
});
let purchaseOpened = false;
function openPurchasing() {
  if (purchaseOpened) return;
  purchaseOpened = true;
  start(true, true);
}

$('case-picker').addEventListener('change', () => {
  if ($('case-picker').value === 'purchase') openPurchasing();
});
window.addEventListener('pageshow', event => {
  if (!event.persisted) return;
  busy = false;
  purchaseOpened = false;
  if ($('case-picker').value === 'purchase') openPurchasing();
});
if (!['devops', 'document'].includes(new URLSearchParams(location.search).get('case'))) openPurchasing();
