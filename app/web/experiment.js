const numbers = new Intl.NumberFormat('en-US', {maximumFractionDigits: 3});

function element(tag, text) {
  const result = document.createElement(tag);
  if (text !== undefined) result.textContent = text;
  return result;
}

function duration(nanoseconds) {
  if (nanoseconds === null) return 'Not measured';
  if (nanoseconds < 1000) return `${numbers.format(nanoseconds)} ns`;
  if (nanoseconds < 1000000) return `${numbers.format(nanoseconds / 1000)} µs`;
  return `${numbers.format(nanoseconds / 1000000)} ms`;
}

function columns() {
  const header = element('tr');
  for (const label of ['Strategy', 'Affected', 'Valid / attempted', 'Total p50 / p95', 'Checks']) {
    const cell = element('th', label);
    cell.scope = 'col';
    header.append(cell);
  }
  const head = element('thead');
  head.append(header);
  return head;
}

function measurementRow(record) {
  const timings = record.timings_ns.total;
  const row = element('tr');
  const attempted = record.attempted_samples === null ? '—' : numbers.format(record.attempted_samples);
  const samples = `${numbers.format(record.samples)} / ${attempted}`;
  const values = [record.strategy, `${record.n_affected} / ${record.n_actions}`, samples,
    `${duration(timings.p50_ns)} / ${duration(timings.p95_ns)}`, numbers.format(record.recalculated_checks.total)];
  for (const value of values) row.append(element('td', value));
  return row;
}

function measurementView(result) {
  const provenance = element('p', `Run ${result.run_id} · ${result.critical.cases} critical cases matched.`);
  const model = element('p', `Model calls: ${result.model.calls}. API cost: not measured.`);
  const legend = element('p', 'B1 · Full review. B2 · Final checks. P · Selective review.');
  const table = element('table');
  table.setAttribute('aria-label', 'Observed experiment results');
  const rows = element('tbody');
  rows.append(...result.scale.map(measurementRow));
  table.append(columns(), rows);
  const wrap = element('div');
  wrap.className = 'table-wrap';
  wrap.append(table);
  return [provenance, legend, wrap, model];
}

class ExperimentPanel {
  #api;
  #status;
  #measured;
  #sequence = 0;
  #lastIdentity = null;

  constructor(api, status, measured) {
    this.#api = api;
    this.#status = status;
    this.#measured = measured;
  }

  clear() {
    this.#measured.replaceChildren();
    this.#status.hidden = false;
  }

  current(identity, sequence) {
    return sequence === this.#sequence && this.#api.identity === identity;
  }

  display(result) {
    if (result.status !== 'measured') {
      this.clear();
      if (result.status === 'not_measured') this.#status.textContent = 'Not measured';
      return;
    }
    this.#measured.replaceChildren(...measurementView(result));
    this.#status.hidden = true;
  }

  async refresh() {
    const identity = this.#api.identity;
    const sequence = ++this.#sequence;
    if (this.#lastIdentity !== identity) this.clear();
    this.#lastIdentity = identity;
    if (!identity) return;
    try {
      const result = await this.#api.getExperiments();
      if (this.current(identity, sequence)) this.display(result);
    } catch {
      if (this.current(identity, sequence)) this.clear();
    }
  }
}

export function attachExperimentPanel(api) {
  const status = document.getElementById('experiments');
  const session = document.getElementById('session-label');
  const panel = status?.closest('section');
  if (!panel || !session) return;
  const measured = element('div');
  measured.className = 'decision-body';
  measured.setAttribute('aria-live', 'polite');
  panel.append(measured);
  const view = new ExperimentPanel(api, status, measured);
  const observer = new MutationObserver(() => view.refresh());
  observer.observe(session, {childList: true});
  void view.refresh();
}
