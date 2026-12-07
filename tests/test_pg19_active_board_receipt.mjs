import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {test} from 'node:test';
import {setImmediate as nextTurn} from 'node:timers/promises';

const web = new URL('../app/web/', import.meta.url);
const html = readFileSync(new URL('index.html', web), 'utf8');
const entry = html.match(/<script type="module" src="\/assets\/([^"]+)"/)[1];

class Element {
  children = [];
  dataset = {};
  textContent = '';
  listeners = new Map();

  constructor(tag = '') { this.tag = tag; }
  append(...items) { this.children.push(...items); }
  replaceChildren(...items) { this.children = items; }
  setAttribute() {}
  addEventListener(type, listener) { this.listeners.set(type, listener); }
  closest() { return this.tag === 'button' && this.dataset.action ? this : null; }
  querySelectorAll(tag) {
    return this.children.flatMap(child => [...(child.tag === tag ? [child] : []), ...child.querySelectorAll(tag)]);
  }
  text() { return [this.textContent, ...this.children.map(child => child.text())].join(' '); }
}

const time = '2026-11-22T12:00:01Z';
const target = {session_id: 'fixture-session', scope_id: 'fixture-scope', action_id: 'fixture-action',
  proposal_id: 'fixture-proposal', action_revision: 2, payload_hash: 'a'.repeat(64)};
const decision = {session_id: target.session_id, action_id: target.action_id, action_revision: target.action_revision,
  payload_hash: target.payload_hash, decision_id: 'fixture-decision', effective_at: time, status: 'VALIDATED',
  evaluation_operation: 'EXECUTE', coverage_status: 'COMPLETE'};
const receipt = {action_id: target.action_id, proposal_id: target.proposal_id, action_revision: target.action_revision,
  payload_hash: target.payload_hash, receipt_id: 'fixture-receipt', effect_id: 'fixture-effect',
  decision_id: decision.decision_id, effective_at: time, recorded_sequence: 8};
const observation = {...target, order_id: 'OC101', amount_cents: 1000, current_decision_id: decision.decision_id,
  action_state: 'EXECUTED', decision, receipt_id: receipt.receipt_id, receipt};

async function waitFor(predicate) {
  for (let turn = 0; turn < 20 && !predicate(); turn++) await nextTurn();
  assert.ok(predicate(), 'board did not finish rendering');
}

async function loadBoard(t, row, run, {reference = target, loseRead = false, evidence = row, impactCase} = {}) {
  const nodes = new Map(Array.from(html.matchAll(/\bid="([^"]+)"/g), ([, id]) => [id, new Element()]));
  const get = id => nodes.get(id);
  const body = new Element('body');
  globalThis.document = {getElementById: get, body, activeElement: body,
    createElement: tag => new Element(tag), createDocumentFragment: () => new Element()};
  globalThis.Option = Element;
  t.after(() => {
    delete globalThis.document;
    delete globalThis.Option;
  });

  const requests = [];
  const identity = {alias: 'reviewer', session_id: reference.session_id, scopes: impactCase?.scopes ?? [reference.scope_id],
    permissions: ['LIST_ACTIONS', 'GET_ACTION', 'GET_EVIDENCE', 'LIST_CHANGES', 'EXPERIMENTS', 'GET_IMPACT', 'VERIFY'],
    csrf_token: 'inert-fixture-token'};
  const actionPath = '/api/v1/actions/' + reference.action_id;
  const changesPath = '/api/v1/changes?page_size=100';
  const paging = impactCase?.paging;
  const paths = new Map([
    ['/api/v1/browser/session', identity],
    ['/api/v1/actions?page=1&page_size=100', {session_id: reference.session_id,
      items: impactCase?.actions ?? [row], has_more: impactCase?.hasMore ?? false}],
    [changesPath, {session_id: reference.session_id, page: 1, page_size: 100,
      items: impactCase ? [impactCase.change] : [], has_more: false, next_cursor: null,
      knowledge_cutoff_sequence: impactCase?.report?.read_cut?.knowledge_cutoff_sequence ?? '99',
      ...paging?.first}],
    ['/api/v1/experiments', {status: 'not_measured'}],
    [actionPath, row],
    [actionPath + '/evidence', evidence],
  ]);
  const impactPath = impactCase ? '/api/v1/changes/' + impactCase.change.event_id + '/impact' : null;
  if (impactCase) paths.set(impactPath, impactCase.report);
  const olderPath = paging ? changesPath + '&cursor=' + encodeURIComponent(paging.first.next_cursor) : null;
  if (olderPath) paths.set(olderPath, paging.older);
  if (paging?.selected) paths.set('/api/v1/changes/' + paging.selected + '/impact', null);
  let unavailable = false;
  t.mock.method(globalThis, 'fetch', async (path, {method}) => {
    requests.push({path, method});
    if (unavailable && path.startsWith('/api/v1/actions')) return Response.json({}, {status: 503});
    if (path === actionPath + '/evidence' && evidence === null) return Response.json({}, {status: 503});
    if (path === impactPath && paths.get(path) === null) return Response.json({}, {status: 503});
    if (paths.has(path) && paths.get(path) === null) return Response.json({}, {status: 503});
    return Response.json(paths.get(path) ?? {}, {status: paths.has(path) && method === 'GET' ? 200 : 404});
  });

  await import(new URL(entry + '?receipt-case=' + run, web));
  await waitFor(() => get('status-message').textContent === 'Local session ready.');
  const button = get('order-list').querySelectorAll('button').find(item => item.dataset.action === reference.action_id);
  get('order-list').listeners.get('click')({target: button});
  await waitFor(() => requests.some(({path}) => path === actionPath + '/evidence'));
  await waitFor(() => !get('detail-meta').textContent.startsWith('Loading selected'));
  if (paging) {
    const button = get('older-changes');
    const picker = get('change-picker');
    if (paging.selected) {
      picker.value = paging.selected;
      picker.listeners.get('change')({currentTarget: picker});
      await waitFor(() => get('impact-summary').children.length > 0);
    }
    assert.equal(button.disabled, false);
    assert.match(get('change-page-status').textContent, /Page 1.*Older changes available/);
    button.listeners.get('click')();
    await waitFor(() => requests.some(({path}) => path === olderPath));
    await waitFor(() => button.disabled && !get('refresh-orders').disabled);
    if (paging.error) {
      assert.match(get('change-page-status').textContent, /could not be continued/i);
      if (paging.selected) assert.equal(picker.value, paging.selected);
    } else {
      assert.match(get('change-page-status').textContent, /Page 2.*End of this listing/);
      if (paging.selected) assert.equal(picker.value, paging.selected);
    }
  }
  if (impactCase && !paging?.error) {
    const picker = get('change-picker');
    picker.value = impactCase.change.event_id;
    picker.listeners.get('change')({currentTarget: picker});
    await waitFor(() => get('impact-summary').children.length > 0);
  }
  assert.equal(requests.length, paths.size - Number(Boolean(paging?.error)));
  if (impactCase?.refreshReport !== undefined) {
    assert.match(get('impact-summary').text(), /Complete coverage at the read cut/);
    paths.set(impactPath, impactCase.refreshReport);
    const refresh = get('refresh-orders');
    refresh.listeners.get('click')();
    await waitFor(() => !refresh.disabled);
    assert.equal(requests.filter(({path}) => path === impactPath).length, 2);
  }
  if (loseRead) {
    unavailable = true;
    const refresh = get('refresh-orders');
    refresh.listeners.get('click')();
    await waitFor(() => !refresh.disabled);
    assert.match(get('decision-body').text(), /Last known/);
    assert.match(get('order-notes').textContent, /Last known/);
  }
  assert.ok(requests.every(({path, method}) => paths.has(path) && method === 'GET'));
  assert.equal(get('execute-order').hidden, true);
  assert.equal(get('reconcile-execution').hidden, true);
  assert.equal(get('retry-execution').hidden, true);
  return {list: get('order-list').text(), detail: get('decision-body').text(),
    impact: get('impact-summary').text(), routes: get('impact-paths').text(),
    revalidate: !get('revalidate-affected').disabled && !get('revalidate-affected').hidden};
}

test('the active board uses the same receipt evidence in the list and detail', async t => {
  for (const [label, overrides, expected, unavailableDetail] of [
    ['exact inert v1 observation', {}, /Executed/, false],
    ['another action', {receipt: {...receipt, action_id: 'another-action'}}, /Receipt not confirmed/, false],
    ['another decision', {receipt: {...receipt, decision_id: 'another-decision'}}, /Receipt not confirmed/, false],
    ['another proposal', {receipt: {...receipt, proposal_id: 'another-proposal'}}, /Receipt not confirmed/, false],
    ['previous revision', {receipt: {...receipt, action_revision: 1}}, /Receipt not confirmed/, false],
    ['another digest', {receipt: {...receipt, payload_hash: 'b'.repeat(64)}}, /Receipt not confirmed/, false],
    ['another session', {session_id: 'another-session'}, /Receipt not confirmed/, true],
    ['another scope', {scope_id: 'another-scope'}, /Receipt not confirmed/, true],
    ['wrong receipt identity', {receipt_id: 'another-receipt'}, /Receipt not confirmed/, false],
    ['missing receipt identity', {receipt_id: null}, /Receipt not confirmed/, false],
    ['missing sequence', {receipt: {...receipt, recorded_sequence: null}}, /Receipt not confirmed/, false],
    ['missing decision', {decision: null}, /Receipt not confirmed/, false],
    ['decision from another revision', {decision: {...decision, action_revision: 1}}, /Receipt not confirmed/, false],
    ['decision is VERIFY', {decision: {...decision, evaluation_operation: 'VERIFY'}}, /Receipt not confirmed/, false],
    ['decision coverage incomplete', {decision: {...decision, coverage_status: 'INCOMPLETE'}}, /Receipt not confirmed/, false],
    ['decision cut disagrees', {receipt: {...receipt, effective_at: '2026-11-22T12:00:02Z'}}, /Receipt not confirmed/, false],
    ['receipt unknown', {receipt: null, receipt_id: null}, /Receipt not confirmed/, false],
    ['stored hold', {action_state: 'BLOCKED'}, /Hold/, false],
  ]) {
    await t.test(label, async child => {
      const row = Object.freeze({...observation, ...overrides});
      const {list, detail} = await loadBoard(child, row, encodeURIComponent(label));
      assert.match(list, expected);
      assert.match(detail, unavailableDetail ? /did not return a usable response/ : expected);
      if (label === 'exact inert v1 observation') {
        assert.match(detail, /Receipt confirmed/);
        assert.match(detail, /fixture-receipt/);
      } else {
        assert.doesNotMatch(detail, /Receipt confirmed|fixture-receipt|No receipt was found/i);
      }
    });
  }
});

test('the board withholds confirmation if the last-known receipt cannot be reread', async t => {
  const {list, detail} = await loadBoard(t, observation, 'stale-read', {loseRead: true});
  assert.match(list, /Receipt not confirmed/);
  assert.match(detail, /Receipt not confirmed/);
  assert.doesNotMatch(detail, /Receipt confirmed|fixture-receipt|No receipt was found/i);
});

const current = {...decision, decision_sequence: 3, knowledge_cutoff_sequence: 18};
const older = {...target, decision_id: 'original-first', decision_sequence: 1,
  status: 'BLOCKED', effective_at: '2026-11-22T12:00:00.000021Z', knowledge_cutoff_sequence: '17'};
const newer = {...older, decision_id: 'original-second', decision_sequence: 2,
  status: 'REVIEW_REQUIRED', effective_at: time, knowledge_cutoff_sequence: '18'};
const withCurrent = {...observation, decision: current};
const withHistory = {...withCurrent, history: {status: 'RECORDED', entries: [older, newer]}};

test('the board separates original verdicts and cuts from the current decision', async t => {
  const {list, detail} = await loadBoard(t, withCurrent, 'recorded-history', {evidence: withHistory});
  const [live, history] = detail.split('Decision history');
  assert.match(list, /Executed/);
  assert.match(live, /Receipt confirmed/);
  assert.doesNotMatch(live, /original-first|original-second/);
  assert.match(history, /Blocked.*2026-11-22T12:00:00\.000021Z.*17.*original-first.*Review required.*18.*original-second/);
  assert.doesNotMatch(history, /fixture-decision/);
});

test('the board distinguishes partial history from readings that cannot be confirmed', async t => {
  const cases = [
    ['partial', {...withHistory, history: {status: 'PARTIAL', entries: [newer]}}, true],
    ['empty', {...withHistory, history: {status: 'UNAVAILABLE', entries: []}}, false],
    ['legacy response', withCurrent, false],
    ['failed evidence read', null, false],
    ['current cut mismatch', {...withHistory, decision: {...current, knowledge_cutoff_sequence: 19}}, false],
    ['entry from another session', {...withHistory, history: {status: 'RECORDED', entries: [{...older, session_id: 'other'}]}}, false],
    ['entry from another scope', {...withHistory, history: {status: 'RECORDED', entries: [{...older, scope_id: 'other'}]}}, false],
    ['entry from another action', {...withHistory, history: {status: 'RECORDED', entries: [{...older, action_id: 'other'}]}}, false],
    ['entry from another revision', {...withHistory, history: {status: 'RECORDED', entries: [{...older, action_revision: 1}]}}, false],
    ['entry from another digest', {...withHistory, history: {status: 'RECORDED', entries: [{...older, payload_hash: 'b'.repeat(64)}]}}, false],
    ['current entry in history', {...withHistory, history: {status: 'RECORDED', entries: [{...newer, decision_id: current.decision_id}]}}, false],
    ['repeated entry', {...withHistory, history: {status: 'RECORDED', entries: [older, older]}}, false],
    ['history falsely claims completeness', {...withHistory, history: {status: 'RECORDED', entries: [older]}}, false],
  ];
  for (const [name, evidence, visible] of cases) {
    await t.test(name, async child => {
      const {detail} = await loadBoard(child, withCurrent, 'history-' + encodeURIComponent(name), {evidence});
      const [live, history] = detail.split('Decision history');
      assert.match(live, /Receipt confirmed/);
      if (visible) {
        assert.match(history, /Only part of the decision history is verified.*original-second/);
      } else {
        assert.match(history, /No verified decision history available/);
        assert.doesNotMatch(history, /original-first|original-second/);
      }
    });
  }
});

const retainedFixture = process.env.PROOFGATE_PG19_RETAINED_V1_RECEIPT;
const nativeHistory = process.env.PROOFGATE_PG19_NATIVE_HISTORY_VIEW;
const nativeImpact = process.env.PROOFGATE_PG12_NATIVE_IMPACT_VIEW;

const event = {event_id: 'fixture-change', scope_id: target.scope_id, event_type: 'PUBLISH_SOURCE',
  target: {label: 'SourceVersion', id: 'fixture-source'}, recorded_sequence: 15, effective_at: time};
const candidate = {...observation, action_id: 'fixture-candidate', order_id: 'OC102', action_state: 'REVIEW_REQUIRED',
  receipt_id: null, receipt: null, decision: null};
const recordedImpact = {session_id: target.session_id, change_id: event.event_id, report_id: 'fixture-impact',
  evaluated_at: time, recorded_sequence: 15, report_recorded_sequence: 16, coverage_status: 'COMPLETE', durable: true,
  candidate_action_ids: [candidate.action_id], independent_action_ids: [target.action_id],
  terminal_observation_ids: [], uncertain_action_ids: [], analyzed_action_ids: [target.action_id, candidate.action_id],
  path_records: [{path_id: 'fixture-path', action_id: candidate.action_id, cause: 'DEPENDENCY', origin: event.target,
    edges: [{source: {label: 'Action', id: candidate.action_id}, relation: 'DEPENDS_ON', target: event.target}]}],
  limitations: []};
const atCut = {status: 'AT_READ_CUT', session_id: target.session_id, change_id: event.event_id,
  report_id: recordedImpact.report_id, scope_id: event.scope_id, effective_at: time, knowledge_cutoff_sequence: '16'};

const firstChanges = Array.from({length: 100}, (_, index) => ({...event,
  event_id: 'inert-newer-' + index, recorded_sequence: 200 - index}));
const firstChangePage = {items: firstChanges, has_more: true, knowledge_cutoff_sequence: '210',
  next_cursor: 'a'.repeat(64) + '.' + 'b'.repeat(64) + '.100'};
const secondChangePage = {items: [event], has_more: false, knowledge_cutoff_sequence: '210',
  next_cursor: null, page: 2, page_size: 100, session_id: target.session_id};
const retainedImpact = {...recordedImpact,
  read_cut: {...atCut, status: 'HISTORICAL', knowledge_cutoff_sequence: '210'}};

test('selects an impact report from the next change page at a stable cut', async t => {
  const result = await loadBoard(t, observation, 'later-change-impact', {
    impactCase: {change: event, report: retainedImpact, actions: [observation, candidate], paging: {
      first: firstChangePage, older: secondChangePage, selected: firstChanges[0].event_id,
    }},
  });
  assert.match(result.impact, /Historical impact report/);
  assert.match(result.routes, /Historical impact routes/);
  assert.doesNotMatch(result.list, /Independent|Preserved/);
  assert.match(result.detail, /Receipt confirmed/);
});

test('does not reuse an unsuccessful or mismatched change continuation', async t => {
  for (const [label, older] of [
    ['failure', null],
    ['wrong session', {...secondChangePage, session_id: 'other-session'}],
    ['different watermark', {...secondChangePage, knowledge_cutoff_sequence: '211'}],
    ['overlapping change', {...secondChangePage, items: [firstChanges[99]]}],
    ['repeated identity at a different sequence', {...secondChangePage, items: [
      {...firstChanges[0], recorded_sequence: event.recorded_sequence},
    ]}],
  ]) {
    await t.test(label, async child => {
      const result = await loadBoard(child, observation, 'changes-' + encodeURIComponent(label), {
        impactCase: {change: event, report: retainedImpact, actions: [observation, candidate], paging: {
          first: firstChangePage, older, error: true,
          selected: label === 'failure' ? firstChanges[0].event_id : undefined,
        }},
      });
      assert.doesNotMatch(result.impact, /Complete coverage|Independent at this cut/);
      assert.match(result.detail, /Receipt confirmed/);
    });
  }
});

test('impact at the matching authorized cut keeps current evidence separate', async t => {
  const projected = await loadBoard(t, observation, 'impact-current', {
    impactCase: {change: event, report: {...recordedImpact, read_cut: atCut}, actions: [observation, candidate]},
  });
  assert.match(projected.impact, /Complete coverage at the read cut/);
  assert.match(projected.list, /Independent at the read cut/);
  assert.match(projected.detail, /Receipt confirmed/);
  assert.equal(projected.revalidate, true);
});

test('impact from an older, partial, unavailable or unbound read claims no current independence', async t => {
  const cases = [
    ['older sequence', {read_cut: {...atCut, status: 'HISTORICAL', knowledge_cutoff_sequence: '17'}}, /Historical impact report/, false],
    ['older effective time', {read_cut: {...atCut, status: 'HISTORICAL', effective_at: '2026-11-22T12:00:01.000001Z'}}, /Historical impact report/, false],
    ['missing cut', {read_cut: undefined}, /Impact evidence unavailable/, false],
    ['wrong report', {read_cut: {...atCut, report_id: 'other-report'}}, /Impact evidence unavailable/, false],
    ['wrong scope', {read_cut: {...atCut, scope_id: 'other-scope'}}, /Impact evidence unavailable/, false],
    ['wrong session', {session_id: 'other-session'}, /Impact evidence unavailable/, false],
    ['wrong trigger', {recorded_sequence: 14}, /Impact evidence unavailable/, false],
    ['wrong change', {change_id: 'other-change'}, /Impact evidence unavailable/, false],
    ['wrong cut relation', {read_cut: {...atCut, knowledge_cutoff_sequence: '17'}}, /Impact evidence unavailable/, false],
    ['report after owner cut', {read_cut: {...atCut, knowledge_cutoff_sequence: '15'}}, /Impact evidence unavailable/, false],
    ['GET failure', null, /Impact evidence unavailable/, false],
    ['partial action page', {}, /Coverage incomplete or unconfirmed/, true],
    ['partial recorded report', {coverage_status: 'INCOMPLETE'}, /Coverage incomplete or unconfirmed/, false],
    ['unmatched universe', {analyzed_action_ids: [target.action_id, 'another-action']}, /Coverage incomplete or unconfirmed/, false],
  ];
  for (const [label, delta, message, hasMore] of cases) {
    await t.test(label, async child => {
      const report = delta === null ? null : {...recordedImpact, read_cut: atCut, ...delta};
      const projected = await loadBoard(child, observation, 'impact-' + encodeURIComponent(label), {
        impactCase: {change: event, report, actions: [observation, candidate], hasMore},
      });
      assert.match(projected.impact, message);
      assert.doesNotMatch(projected.list, /Independent|Preserved/);
      assert.match(projected.detail, /Receipt confirmed/);
      assert.equal(projected.revalidate, false);
      if (label.startsWith('older')) assert.match(projected.routes, /Historical impact routes/);
    });
  }
});

test('the active board projects a durable historical report from native readback',
  {skip: !nativeImpact}, async t => {
    const {detail, evidence, change, report, actions} = JSON.parse(readFileSync(nativeImpact, 'utf8'));
    const state = await loadBoard(t, detail, 'impact-native', {reference: detail, evidence,
      impactCase: {change, report, actions, scopes: ['OPERACIONES', 'SERVICIOS']}});
    assert.match(state.impact, /Historical impact report/);
    assert.match(state.routes, /Historical impact routes/);
    assert.match(state.detail, /Receipt confirmed/);
    assert.doesNotMatch(state.list, /Independent|Preserved/);
  });

test('refresh replaces the preceding impact observation with a fresh historical read', async t => {
  const report = {...recordedImpact, read_cut: atCut};
  const refreshReport = {...report, read_cut: {...atCut, status: 'HISTORICAL', knowledge_cutoff_sequence: '17'}};
  const result = await loadBoard(t, observation, 'impact-refresh', {
    impactCase: {change: event, report, refreshReport, actions: [observation, candidate]},
  });
  assert.match(result.impact, /Historical impact report/);
  assert.doesNotMatch(result.list, /Independent|Preserved/);
  assert.match(result.detail, /Receipt confirmed/);
  assert.equal(result.revalidate, false);
});

test('the board renders the native readback from the authorized retained v1 store',
  {skip: !nativeHistory}, async t => {
    const {detail: selected, evidence} = JSON.parse(readFileSync(nativeHistory, 'utf8'));
    const {detail} = await loadBoard(t, selected, 'native-history', {reference: selected, evidence});
    const [live, history] = detail.split('Decision history');
    assert.match(live, /Receipt confirmed/);
    const entries = evidence.history.entries;
    assert.deepEqual(entries.map(row => row.knowledge_cutoff_sequence), ['24', '26']);
    assert.ok(history.indexOf(entries[0].decision_id) >= 0);
    assert.ok(history.indexOf(entries[1].decision_id) > history.indexOf(entries[0].decision_id));
    assert.ok(!history.includes(selected.current_decision_id));
  });

test('the board can display the retained fictional v1 receipt via the GET test transport',
  {skip: !retainedFixture}, async t => {
    function readPinned(name, digest) {
      const raw = readFileSync(join(retainedFixture, name));
      assert.equal(createHash('sha256').update(raw).digest('hex'), digest);
      return JSON.parse(raw);
    }
    const inspection = readPinned('inspect.json',
      '88964d50662006c304d0782fd5add6d88faaf3a1d8fa90fbabd854221d454edf');
    const stored = readPinned('dossier/receipt.json',
      '6e486a9b31ce72e6c547e693bcbd862218ee066f0a3e865e7e9d32cfd65cac29');
    assert.equal(inspection.receipt_count, 1);
    assert.deepEqual(inspection.receipt, stored);
    const {decision: recorded} = inspection.decisions.at(-1);
    assert.equal(inspection.current_decision_id, recorded.decision_id);
    const row = {...inspection, action_state: inspection.state, decision: recorded, receipt: stored};
    const {list, detail} = await loadBoard(t, row, 'retained-v1', {reference: inspection});
    assert.match(list, /Executed/);
    assert.match(detail, /Receipt confirmed/);
    assert.ok(detail.includes(stored.receipt_id));
  });
