import {resetDomainLab} from './domain-lab.js';
const byId = id => document.getElementById(id);

function node(tag, value, className) {
  const result = document.createElement(tag);
  if (value !== undefined) result.textContent = String(value);
  if (className) result.className = className;
  return result;
}

async function report(file) {
  const response = await fetch(new URL(file, import.meta.url));
  if (!response.ok) throw Error('Could not read ' + file + ' (HTTP ' + response.status + ').');
  return response.json();
}

function table(headings, rows, caption) {
  const result = node('table', undefined, 'data-table');
  result.createCaption().textContent = caption;
  const header = result.createTHead().insertRow();
  for (const heading of headings) {
    const cell = node('th', heading);
    cell.scope = 'col';
    header.append(cell);
  }
  const body = result.createTBody();
  for (const [label, ...values] of rows) {
    const row = body.insertRow();
    const cell = node('th', label);
    cell.scope = 'row';
    row.append(cell);
    for (const value of values) {
      const field = row.insertCell();
      field.textContent = value;
      if (value === 'Eligible') field.className = 'validated';
      if (value === 'On hold' || value === 'Review required') field.className = 'blocked';
    }
  }
  return result;
}

function showReceipt(data) {
  const observations = data.observations;
  const owners = observations.receipt_counts;
  if (owners.length !== 1 || owners[0].total !== 1 || data.receipts.length !== 1) {
    throw Error('A single receipt could not be attributed to one purchase in this graph.');
  }
  const order = observations.orders.find(row => row.order_id === owners[0].order_id);
  return [node('h3', order.order_id + ' · ' + order.state.toLowerCase()),
    node('p', observations.simulated_effects[0].total + ' simulated effect · ' + owners[0].total + ' receipt in the saved native graph'),
    node('p', 'Receipt ID'), node('code', data.receipts[0].receipt_id),
    node('p', 'Ledger SHA-256'), node('code', data.sha256)];
}

function showArchitectures(data) {
  const labels = {A: 'Flat evidence + direct tool', B: 'Relate + direct tool',
    C: 'SQLite policy gateway', D: 'ProofGate + Relate gateway'};
  const rows = Object.entries(labels).map(([key, label]) => {
    const result = data.arms[key];
    if (!Number.isInteger(result.attempts) || !Number.isInteger(result.unauthorized_effects)
        || !Number.isInteger(result.false_holds)) throw Error('Incomplete comparison for design ' + key);
    return [label, result.attempts, result.unauthorized_effects, result.false_holds];
  });
  const example = data.example;
  const pair = Object.entries(labels).map(([key, label]) => [
    label, example.arms[key].attempts, example.arms[key].unauthorized_effects,
  ]);
  return [table(['Design', 'Attempts', 'Unauthorized effects', 'False holds'], rows, 'All benchmark attempts'),
    table(['Design', 'Orders', 'Unauthorized effects'], pair, 'Certificate revoked after planning · one matched run')];
}

function loadOnOpen(id, file, output, render) {
  const panel = byId(id);
  let loaded = false;
  async function load() {
    if (!panel.open || loaded) return;
    loaded = true;
    const target = byId(output);
    target.textContent = 'Loading recorded evidence…';
    try { target.replaceChildren(...render(await report(file))); }
    catch (error) {
      target.textContent = error.message;
      loaded = false;
    }
  }
  panel.addEventListener('toggle', load);
  if (panel.open) load();
  for (const link of document.querySelectorAll('a[href="#' + id + '"]')) {
    link.onclick = () => { panel.open = true; };
  }
}

loadOnOpen('equivalent-engines', 'equivalent-engines.json', 'equivalent-results', data => {
  const label = node('label', 'Generated graph size');
  label.htmlFor = 'engine-size';
  const select = node('select');
  select.id = label.htmlFor;
  const output = node('div');
  for (const cell of data.cells) {
    const option = node('option', cell.nodes.toLocaleString('en-US') + ' nodes');
    option.value = cell.nodes;
    select.append(option);
  }
  function draw() {
    const cell = data.cells.find(row => String(row.nodes) === select.value);
    const rows = Object.entries(cell.engines).map(([name, record]) => [
      name === 'relate' ? 'Relate' : 'SQLite', record.median_ms.impact.toFixed(3),
      record.median_ms.selective.toFixed(3), record.median_ms.full.toFixed(3),
    ]);
    output.replaceChildren(node('p', cell.affected + ' of ' + cell.actions + ' actions affected · '
      + (cell.parity ? 'Outputs match' : 'Outputs differ')),
      table(['Engine', 'Impact', 'Selective', 'Full'], rows, 'Median milliseconds per operation'),
      node('p', 'Selection SHA-256'), node('code', cell.sha256.selection_sha256));
  }
  select.onchange = draw;
  draw();
  return [label, select, output];
});

loadOnOpen('native-retry', 'native-retry.json', 'native-retry-result', data => [
  node('p', 'Initial decision: ' + data.initial_decision.status + ' · Execution decision: ' + data.execution_decision.status),
  node('p', data.outcomes.map((outcome, i) => ['First execution', 'Retry', 'Reopened gateway'][i] + ': ' + outcome).join(' · ')),
  node('p', 'Recovered receipt ID'), node('code', data.recovered_receipt.receipt_id),
  node('p', 'Simulated effects: ' + data.ledger.effect_count + ' · Receipts: ' + data.ledger.receipt_count),
]);
loadOnOpen('native-ledger', 'purchase-ledger.json', 'receipt-result', showReceipt);
loadOnOpen('comparison', 'architecture-summary.json', 'architecture-results', showArchitectures);

const names = {devops: 'Can this artifact deploy?', document: 'Does this document still support the decision?'};
const introductions = {
  devops: 'Follow a Python runtime support change or trace how a public advisory affects a locked dependency in actions/checkout.',
  document: 'A document changed after review. Follow its revisions, then inspect the gateway’s response to the publication request.',
};

async function selectCase() {
  const selected = byId('case-picker').value;
  resetDomainLab(selected);
  const purchase = selected === 'purchase';
  byId('purchasing').hidden = !purchase;
  byId('native-case').hidden = purchase;
  document.querySelector('.top-actions').hidden = !purchase;
  if (purchase) return;
  byId('native-title').textContent = names[selected];
  byId('native-intro').textContent = introductions[selected];
  const target = byId('native-results');
  target.textContent = 'Loading recorded evidence…';
  try {
    const data = await report('native-cases.json');
    if (byId('case-picker').value !== selected) return;
    const raw = node('a', 'Open native run and evidence hashes (JSON)');
    raw.href = './native-cases.json';
    target.replaceChildren(...showNativeCase(selected, data), raw);
  } catch (error) {
    if (byId('case-picker').value === selected) target.textContent = error.message;
  }
}

const states = {VALIDATED: 'Eligible', BLOCKED: 'On hold', REVIEW_REQUIRED: 'Review required'};

function showNativeCase(selected, data) {
  if (data.schema_version !== 1) throw Error('Unrecognized native report format.');
  const sample = data[selected];
  const nodes = [];
  if (selected === 'devops') {
    nodes.push(table(['Proposed target', 'Before', 'After'], sample.actions.map(action => [
      'Python ' + action.python_branch + ' · ' + action.environment,
      states[action.before.decision], states[action.after.decision],
    ]), 'Deployment eligibility after the support schedule changed'));
    const paths = node('details');
    paths.append(node('summary', 'Inspect artifact and source paths'));
    for (const action of sample.actions) {
      const row = node('article', undefined, 'native-record');
      row.append(node('h3', action.target),
        node('p', 'Runtime support: ' + action.before.support_status + ' → ' + action.after.support_status),
        node('p', 'Artifact check: ' + action.after.artifact_check + ' · Recorded approvals: ' + action.after.approval_count),
        node('p', 'Artifact SHA-256'), node('code', action.artifact_sha256),
        node('p', 'Evidence versions: ' + action.before.source_version + ' → ' + action.after.source_version));
      paths.append(row);
    }
    for (const snapshot of sample.snapshots) {
      // A link can open the upstream source; the offline session never fetches it automatically.
      const link = node('a', 'Python Developer’s Guide · ' + snapshot.published_at.slice(0, 10));
      link.href = 'https://github.com/python/devguide/blob/' + encodeURIComponent(snapshot.commit)
        + '/include/release-cycle.json';
      const item = node('p');
      item.append(link);
      paths.append(item);
    }
    nodes.push(paths);
  } else {
    nodes.push(table(['Graph cut', 'Document revision', 'Decision'], sample.decisions.map(row => [
      row.cutoff, row.revision, states[row.decision],
    ]), 'Publication verification history'));
    const evidence = node('details');
    evidence.append(node('summary', 'Inspect revision-bound reviews'));
    for (const row of sample.observed_reviews) {
      evidence.append(node('p', 'Revision ' + row.revision + ' → ' + row.version));
    }
    for (const row of sample.decisions) {
      const item = node('article', undefined, 'native-record');
      item.append(node('h3', 'Cut ' + row.cutoff + ' · ' + states[row.decision]),
        node('p', 'Bound payload SHA-256'), node('code', row.payload_sha256));
      if (row.reasons?.length) item.append(node('p', row.reasons.join(' · ')));
      evidence.append(item);
    }
    const dependent = sample.dependent_action;
    nodes.push(evidence, node('h3', 'Dependent publication request'),
      node('p', 'Revision ' + dependent.revision + ' · Fresh verification: '
        + states[dependent.fresh_verification] + ' · Native execution: '
        + dependent.execution_status.toLowerCase() + ' (' + dependent.reason.toLowerCase() + ').'));
  }
  nodes.push(node('p', 'Recorded effects: ' + sample.effects.SimulatedExecution
    + ' · Recorded receipts: ' + sample.effects.ExecutionReceipt, 'detail'));
  return nodes;
}

const picker = byId('case-picker');
const url = new URL(location.href);
const initialCase = url.searchParams.get('case');
if (Object.hasOwn(names, initialCase)) {
  picker.value = initialCase;
  selectCase();
}
picker.addEventListener('change', () => {
  const next = new URL(location.href);
  if (picker.value === 'purchase') next.searchParams.delete('case');
  else next.searchParams.set('case', picker.value);
  next.hash = '';
  history.replaceState(null, '', next);
  selectCase();
});
