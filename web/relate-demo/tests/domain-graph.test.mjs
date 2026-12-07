import assert from 'node:assert/strict';
import test from 'node:test';
import {execFileSync} from 'node:child_process';
import {memory} from './graph_harness.mjs';
import {DomainGraph} from '../src/domain-graph.js';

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
