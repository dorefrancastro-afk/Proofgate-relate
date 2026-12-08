import assert from 'node:assert/strict';
import test from 'node:test';
import {execFileSync} from 'node:child_process';
import {memory} from './graph_harness.mjs';
import {DomainGraph} from '../src/domain-graph.js';
import {DependencyGraph} from '../src/dependency-graph.js';

const inputs = JSON.parse(execFileSync('python3', ['-B', '-c',
  "import build,json; print(json.dumps(build.interactive_inputs(build.ROOT.parents[1] / 'docs/competitive')))"]));
const decisions = (snapshot, id) => snapshot.rows.filter(row => row.proposal === id && row.source !== 'review'
  && !row.source.startsWith('runtime-')).map(({cut, state}) => [cut, state]);

test('a schedule change selects only dependent user proposals and records actual graph paths', () => {
  const db = memory();
  try {
    const graph = new DomainGraph(db, 'devops', inputs);
    graph.propose('production-39');
    graph.propose('production-313');
    const result = graph.change('schedule', 'after');
    assert.deepEqual(result.affected, ['production-39']);
    assert.deepEqual(decisions(result, 'production-39'), [[0,'Eligible'],[1,'On hold']]);
    assert.deepEqual(decisions(result, 'production-313'), [[0,'Eligible']]);
    const source = result.rows.find(row => row.cut === 1 && row.source === 'runtime-3.9');
    assert.equal(source.digest, inputs.devops[0].support.after.digest);
    assert.equal(source.value, 'end-of-life');
    assert.deepEqual(graph.change('schedule', 'after'), result);
    assert.equal(graph.change('schedule', 'before').rows.at(-1).cut, 2);
    assert.throws(() => graph.propose('external-target'), /supplied proposal/);
  } finally { db.free(); }
});

test('document evidence and approval bind independently to the exact revision', () => {
  const db = memory();
  try {
    const graph = new DomainGraph(db, 'document', inputs);
    graph.propose('v2');
    const approved = graph.change('approval', 'v2');
    assert.deepEqual(decisions(approved, 'v2'), [[0,'On hold'],[1,'Review required']]);
    const reviewed = graph.change('review', 'v2');
    assert.deepEqual(decisions(reviewed, 'v2'), [[0,'On hold'],[1,'Review required'],[2,'Eligible']]);
    assert.deepEqual(graph.propose('v2'), reviewed);
    assert.deepEqual(graph.change('approval', 'v1').affected, ['v2']);
    assert.throws(() => graph.change('approval', '__invalid__'), /supplied evidence/);
    for (const label of ['ExecutionReceipt', 'SimulatedExecution']) {
      assert.equal(graph.query('MATCH (n:' + label + ') RETURN count(n) AS n')[0].n, 0);
    }
  } finally { db.free(); }
});

test('the pinned advisory selects only the release with an affected transitive dependency', () => {
  const db = memory();
  try {
    const graph = new DependencyGraph(db, inputs.transitive);
    const before = graph.snapshot(false);
    assert.deepEqual(before.selected, []);
    assert.equal(before.versions.find(row => row.id === 'checkout-v4.3.0').state, 'Released later');

    const after = graph.snapshot(true);
    const [independent, affected, replacement] = after.versions;
    assert.deepEqual(after.versions.map(row => row.label), [
      'actions/checkout 4.1.0', 'actions/checkout 4.2.2', 'actions/checkout 4.3.0',
    ]);
    assert.deepEqual(after.selected, ['checkout-v4.2.2']);
    assert.equal(independent.state, 'Eligible in this check');
    assert.deepEqual(independent.paths, []);
    assert.equal(affected.state, 'On hold');
    assert.ok(affected.paths.some(path => path.join(' → ') === 'actions/checkout 4.2.2 → @actions/core 1.10.1'
      + ' → @actions/http-client 2.2.1 → undici 5.28.4'));
    assert.equal(replacement.state, 'Eligible in this check');
    assert.ok(replacement.paths.some(path => path.at(-1) === 'undici 5.29.0'));
    assert.equal(after.advisory.reference, 'GHSA-cxrh-j4jr-qwg3');
    assert.deepEqual(graph.snapshot(false), before);
  } finally { db.free(); }
});

test('dependency graph reads reject WASM errors and missing rows', () => {
  const responses = new Map([
    ['RETURN 1', {error: 'Graph could not evaluate the query.', rows: []}],
    ['RETURN 2', {}],
  ]);
  const db = {execute: cypher => JSON.stringify(responses.get(cypher) ?? {rows: []})};
  const graph = new DependencyGraph(db, {artifacts: []});

  assert.throws(() => graph.query('RETURN 1', {}), {message: 'Graph could not evaluate the query.'});
  assert.throws(() => graph.query('RETURN 2', {}), {message: 'Could not read the dependency graph.'});
});

test('a release at the advisory timestamp is available before the advisory is applied', () => {
  const evidence = structuredClone(inputs.transitive);
  const replacement = evidence.artifacts.find(row => row.id === 'checkout-v4.3.0');
  replacement.source.published_at = evidence.advisory.published_at;
  const db = memory();
  try {
    const graph = new DependencyGraph(db, evidence);
    const before = graph.snapshot(false).versions.find(row => row.id === replacement.id);
    assert.equal(before.state, 'Eligible in this check');
    assert.equal(before.releasedAfter, false);
  } finally { db.free(); }
});
