import {IMPACT, TRACE} from './domain-graph.js';
const byId = id => document.getElementById(id);
const el = (tag, text) => {
  const element = document.createElement(tag);
  if (text !== undefined) element.textContent = text;
  return element;
};
let activeDomain, worker, busy;
let dependencyWorker;
const dependencyPanel = byId('dependency-lab');
const dependencyButton = byId('dependency-cut');
const changes = {
  devops: [['schedule:after', 'Use the EOL publication'], ['schedule:before', 'Restore the earlier publication']],
  document: [['review:v2', 'Publish review for revision 2'], ['approval:v2', 'Bind local approval to revision 2'],
    ['review:v1', 'Use review for revision 1'], ['approval:v1', 'Bind local approval to revision 1']],
};

function fill(select, choices) {
  select.replaceChildren(...choices.map(([value, label]) => {
    const option = el('option', label);
    option.value = value;
    return option;
  }));
}

export function resetDomainLab(domain) {
  worker?.terminate();
  worker = undefined;
  busy = false;
  activeDomain = domain;
  byId('domain-controls').hidden = true;
  byId('domain-start').hidden = false;
  byId('domain-start').disabled = false;
  byId('domain-decisions').replaceChildren();
  byId('domain-history').replaceChildren();
  byId('domain-trace').open = false;
  byId('domain-status').textContent = '';
  byId('domain-help').textContent = domain === 'devops'
    ? 'Propose Python 3.9 and 3.13 deployments, then apply the EOL publication. This browser check covers the artifact digest and runtime support. The native run below also checks environment policy and approvals.'
    : 'Propose revision 2 against the original review and approval. Change each binding and trace the decision. Approval changes here are local hypotheses.';
  byId('native-domain-effect').open = false;
  byId('domain-effect-output').replaceChildren();
  dependencyWorker?.terminate();
  dependencyWorker = undefined;
  dependencyPanel.open = false;
  dependencyPanel.hidden = domain !== 'devops';
  dependencyButton.hidden = true;
  byId('dependency-status').textContent = '';
  byId('dependency-results').replaceChildren();
}

function setBusy(value) {
  busy = value;
  for (const button of document.querySelectorAll('#domain-propose button, #domain-change button, #domain-start')) {
    button.disabled = value;
  }
}
function failure(message) {
  resetDomainLab(activeDomain);
  byId('domain-status').textContent = 'The local graph stopped. ' + message + ' Start a fresh case to try again.';
}

function render(data, operation) {
  setBusy(false);
  if (operation === 'start') {
    fill(byId('domain-option'), data.options.map(row => [row.id, row.label]));
    fill(byId('domain-condition'), changes[data.domain]);
    byId('domain-controls').hidden = false;
    byId('domain-start').hidden = true;
    byId('domain-option').focus();
  }
  const labels = new Map(data.options.map(row => [row.id, row.label]));
  const grouped = new Map();
  for (const row of data.rows) {
    const key = row.proposal + '/' + row.cut;
    if (!grouped.has(key)) grouped.set(key, []);
    grouped.get(key).push(row);
  }
  const latest = new Map();
  for (const rows of grouped.values()) latest.set(rows[0].proposal, rows[0]);
  const current = [...latest.values()].map(row => {
    const card = el('article');
    card.className = 'domain-verdict' + (row.state === 'Eligible' ? '' : ' held');
    card.dataset.proposal = row.proposal;
    card.dataset.cut = row.cut;
    card.dataset.state = row.state;
    card.append(el('strong', labels.get(row.proposal) + ' · ' + row.state), el('p', row.reason + ' Decision at cut ' + row.cut + '.'));
    return card;
  });
  byId('domain-decisions').replaceChildren(...current);
  const paths = [...grouped.values()].reverse().map(rows => {
    const head = rows[0];
    const item = el('details');
    item.append(el('summary', labels.get(head.proposal) + ' · cut ' + head.cut + ' · ' + head.state));
    for (const row of rows) {
      item.append(el('p', row.proposal + ' → decision at ' + row.cut + ' → ' + row.source + ' → ' + row.value),
        el('code', row.digest));
    }
    return item;
  });
  byId('domain-history').replaceChildren(...paths, el('p', 'Decision paths and reverse dependency query'),
    el('pre', TRACE + '\n\n' + IMPACT));
  const bindings = Object.entries(data.settings).map(([name, value]) => name + ' ' + value).join(', ');
  const rechecked = data.affected.map(id => labels.get(id)).join(', ');
  byId('domain-status').textContent = 'Cut ' + data.cut + ' · ' + bindings + '. '
    + (operation === 'change' ? 'Last evidence change rechecked: ' + (rechecked || 'no proposals') + '. '
      : operation === 'propose' ? 'Proposal inspected. ' : '') + 'Local eligibility only.';
}

function request(message) {
  if (busy) return;
  setBusy(true);
  if (!worker) {
    worker = new Worker(new URL('./domain-worker.js', import.meta.url), {type: 'module'});
    const opened = worker;
    worker.onerror = () => { if (worker === opened) failure('Relate could not start.'); };
  }
  const opened = worker;
  worker.onmessage = ({data}) => {
    if (worker !== opened) return;
    if (data.error) failure(data.error);
    else render(data.result, message.operation);
  };
  worker.postMessage(message);
}

byId('domain-start').onclick = () => request({operation: 'start', domain: activeDomain});
byId('domain-propose').onsubmit = event => {
  event.preventDefault();
  request({operation: 'propose', id: byId('domain-option').value});
};
byId('domain-change').onsubmit = event => {
  event.preventDefault();
  const [key, value] = byId('domain-condition').value.split(':');
  request({operation: 'change', key, value});
};

function renderDependency({published, advisory, name, range, selected, versions, query, parameters}) {
  const output = byId('dependency-results');
  const expanded = new Set([...output.querySelectorAll('details[data-artifact][open]')].map(card => card.dataset.artifact));
  const status = published
    ? 'Advisory applied. Relate selected ' + selected.length + ' affected release' + (selected.length === 1 ? '.' : 's.')
    : 'Before the advisory. Apply it to see which release Relate selects for rechecking.';
  byId('dependency-status').textContent = status;
  dependencyButton.textContent = published ? 'Return to before publication' : 'Apply advisory';
  const cards = versions.map(({id, label, source, state, releasedAfter, paths}) => {
    const card = el('details');
    card.dataset.artifact = id;
    card.dataset.state = state;
    card.open = expanded.has(id);
    const sourceLink = el('a', 'Open the pinned lockfile');
    sourceLink.href = source.url;
    const verdict = el('summary', label + ' · ' + state);
    if (state === 'On hold') verdict.className = 'blocked';
    card.append(verdict);
    if (releasedAfter) card.append(el('p', 'This revision was published after the advisory.'));
    if (state === 'On hold') card.append(el('p', 'The locked ' + name + ' version matches the advisory range.'));
    if (!paths.length) card.append(el('p', 'The locked runtime dependency graph has no path to ' + name + '.'));
    for (const path of paths) {
      const steps = el('ol');
      steps.className = 'edge';
      steps.setAttribute('aria-label', 'Locked dependency path');
      steps.append(...path.map(step => el('li', step)));
      card.append(steps);
    }
    card.append(sourceLink, el('p', 'Commit ' + source.reference + ' · MIT'),
      el('p', 'Lockfile SHA-256'), el('code', source.sha256));
    return card;
  });
  const source = el('a', 'Open ' + advisory.reference + ' on GitHub');
  source.href = advisory.url;
  const evidence = el('details');
  evidence.append(el('summary', 'Advisory provenance and impact query'), source,
    el('p', 'Published ' + advisory.published_at.slice(0, 10) + ' · ' + name + ' 5.x range ' + range + ' · CC BY 4.0'),
    el('p', 'Advisory projection SHA-256'), el('code', advisory.sha256),
    el('pre', query + '\n\n' + JSON.stringify(parameters, null, 2)));
  output.replaceChildren(...cards, evidence);
}

function requestDependency(published) {
  dependencyButton.disabled = true;
  if (!dependencyWorker) dependencyWorker = new Worker(new URL('./domain-worker.js', import.meta.url), {type: 'module'});
  const opened = dependencyWorker;
  const failed = () => {
    if (opened !== dependencyWorker) return;
    opened.terminate();
    dependencyWorker = undefined;
    dependencyButton.textContent = 'Retry dependency check';
    dependencyButton.disabled = dependencyButton.hidden = false;
    dependencyButton.onclick = () => requestDependency(published);
    byId('dependency-status').textContent = 'The local dependency graph could not be read.';
  };
  opened.onerror = failed;
  opened.onmessage = ({data}) => {
    if (opened !== dependencyWorker) return;
    if (data.error) { failed(); return; }
    dependencyButton.disabled = dependencyButton.hidden = false;
    dependencyButton.onclick = () => requestDependency(!published);
    renderDependency(data.result);
  };
  opened.postMessage({operation: 'dependency', published});
}

dependencyPanel.addEventListener('toggle', () => {
  if (dependencyPanel.open && !dependencyWorker) {
    byId('dependency-status').textContent = 'Loading the locked dependencies in Relate WASM…';
    requestDependency(false);
  }
});

byId('native-domain-effect').addEventListener('toggle', async () => {
  const panel = byId('native-domain-effect');
  if (!panel.open) return;
  const domain = activeDomain;
  const output = byId('domain-effect-output');
  const cli = el('pre', 'root=$(mktemp -d)/case\nfor op in init verify execute execute recover; do\n'
    + '  PYTHONPATH=app/src:tests:. python scripts/fc_domain_demo.py "$op" "$root" ' + domain + '\ndone');
  output.replaceChildren(el('p', 'Run from a local native installation. Each invocation reopens the isolated workspace.'), cli);
  if (domain === 'devops') {
    output.append(el('h3', 'Replay the native transitive case'),
      el('p', 'Run the pinned advisory and lockfiles through the native gateway and write local results to transitive.json.'),
      el('pre', 'root=$(mktemp -d)/transitive\nPYTHONPATH=app/src:tests:. python -B scripts/fc_dependency_evidence.py --with-gateway "$root"'));
  }
  try {
    const response = await fetch(new URL('./final-domain-effects.json', import.meta.url));
    if (!response.ok) throw Error('The saved native run could not be loaded.');
    const report = await response.json();
    if (domain !== activeDomain || !panel.open) return;
    const sample = report.domains[domain];
    const summary = el('section');
    summary.id = 'domain-effect-summary';
    const captured = sample.steps.filter(step => step.receipt);
    summary.append(el('h3', 'Recorded native ' + domain + ' execution'), el('p', 'Local files: ' + sample.effect_count
      + ' · Receipts: ' + sample.receipt_count), el('p', captured.map(step => step.operation + ' · ' + step.status).join(' / ')));
    const recovery = captured.findLast(step => step.operation === 'recover');
    if (recovery) summary.append(el('p', 'Recovered receipt ID'), el('code', recovery.receipt.receipt_id));
    const result = el('details');
    result.append(el('summary', 'Inspect the recorded native steps'));
    for (const step of sample.steps) {
      result.append(el('p', step.operation + ' · ' + step.status));
      if (step.receipt) result.append(el('pre', JSON.stringify(step.receipt, null, 2)));
    }
    const link = el('a', 'Open the native effects and receipts (JSON)');
    link.href = './final-domain-effects.json';
    output.append(summary, result, link);
  } catch (error) {
    if (domain === activeDomain) output.append(el('p', error.message));
  }
});
