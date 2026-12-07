import {test} from 'node:test';
import assert from 'node:assert/strict';
import {dollarsToCents} from '../src/rules.js';

test('policy amounts are exact, bounded USD cents', () => {
  for (const [input, cents] of [['0', 0], ['379.99', 37999], ['380.00', 38000], ['1000', 100000]]) {
    assert.equal(dollarsToCents(input), cents);
  }
  for (const invalid of ['-1', 'NaN', '1e2', '0.001', '1000.01', 'Infinity', '', '1.']) {
    assert.throws(() => dollarsToCents(invalid));
  }
});

test('a Relate-backed replay evaluates the steps of sequence A and keeps Services independent', async () => {
  const {open} = await import('./graph_harness.mjs');
  const {db, graph} = open();
  try {
    const start = await graph.open();
    assert.equal(start.totals.VALIDATED, 138000);
    assert.deepEqual(graph.impact('certificate-supplier-a-v1').related, ['OC101', 'OC104']);
    const revoked = await graph.apply({type:'REVOKE_ALFA'});
    assert.equal(revoked.totals.BLOCKED, 83000);
    const policy = await graph.apply({type:'POLICY_V2'});
    assert.deepEqual(policy.orders[0].active_causes, ['APPROVAL_REQUIRED', 'CERTIFICATE_REVOKED']);
    const renewed = await graph.apply({type:'RENEW_ALFA_SHARED'});
    assert.equal(renewed.totals.VALIDATED, 93000);
    assert.equal(renewed.orders[2].decision, start.orders[2].decision);
    assert.equal((await graph.apply({type:'RENEW_ALFA_SHARED'})).revision, renewed.revision);
    const missing = await graph.hypothetical(0, copy => copy.evidenceIssue('missing-link'));
    assert.equal(missing.result.state.orders.find(o => o.order_id === 'OC104').state, 'REVIEW_REQUIRED');
    assert.equal(missing.result.impact.complete, false);
    assert.deepEqual(missing.result.impact.independent, []);
    assert.equal(graph.snapshot().revision, renewed.revision);
  } finally {db.free();}
});

test('an interrupted cut is invisible until the commit marker and can be retried', async () => {
  const {memory, fixture} = await import('./graph_harness.mjs');
  const {PurchaseGraph} = await import('../src/graph.js');
  const db = memory();
  let interrupt = false;
  const backing = {execute(query, bindings) {
    if (interrupt && query.startsWith('CREATE (:Cut')) throw Error('Interrupted before commit marker');
    return db.execute(query, bindings);
  }};
  const graph = new PurchaseGraph(backing, fixture, memory);
  try {
    const first = await graph.open();
    interrupt = true;
    await assert.rejects(graph.apply({type: 'REVOKE_ALFA'}), /Interrupted before commit marker/);
    interrupt = false;
    const reopened = new PurchaseGraph(backing, fixture, memory);
    assert.equal((await reopened.open(true)).revision, first.revision);
    const applied = await reopened.apply({type: 'REVOKE_ALFA'});
    assert.equal(applied.step, 1);
    assert.equal(applied.totals.BLOCKED, 83000);
    assert.equal((await reopened.apply({type: 'REVOKE_ALFA'})).revision, applied.revision);
  } finally { db.free(); }
});

test('a duplicate, expired or revision-mismatched approval cannot resolve a hold', async () => {
  const {open} = await import('./graph_harness.mjs');
  const {db, graph} = open();
  const variants = [
    {actor_id: 'approver_a', authority_version_id: 'authority-approver_a-v1'},
    {valid_to: '2026-11-22T12:01:00Z'}, {action_revision: 2}, {payload_hash: 'mismatched'},
  ];
  try {
    await graph.open();
    await graph.apply({type: 'POLICY_V2'});
    const before = await graph.fingerprint();
    for (const approval of variants) {
      const {result, source_hash} = await graph.hypothetical(1, copy =>
        copy.apply({type: 'SECOND_APPROVAL'}, {hypothesis: true, approval}));
      assert.equal(result.orders[0].state, 'BLOCKED');
      assert.deepEqual(result.orders[0].active_causes, ['APPROVAL_REQUIRED']);
      assert.equal(before, source_hash);
    }
    assert.equal(await graph.fingerprint(), before);
  } finally { db.free(); }
});

test('all twelve valid event orders preserve the same final decisions and their history', async () => {
  const {open, memory, fixture} = await import('./graph_harness.mjs');
  const {PurchaseGraph} = await import('../src/graph.js');
  const revoke = 'REVOKE_ALFA';
  const renew = 'RENEW_ALFA_SHARED';
  const events = [revoke, renew, 'POLICY_V2', 'REVOKE_BETA'];
  const permutations = items => items.length
    ? items.flatMap((item, index) => permutations(items.filter((_, i) => i !== index)).map(tail => [item, ...tail]))
    : [[]];
  const sequences = permutations(events).filter(sequence => sequence.indexOf(revoke) < sequence.indexOf(renew));
  assert.equal(sequences.length, 12);
  for (const sequence of sequences) {
    const {db, graph} = open();
    try {
      const initial = await graph.open();
      const cuts = [initial];
      for (const type of sequence) cuts.push(await graph.apply({type}));
      const reopened = new PurchaseGraph(db, fixture, memory);
      const final = await reopened.open(true);
      assert.deepEqual(final, cuts.at(-1), sequence.join(', '));
      assert.deepEqual(final.orders.map(({order_id, state, active_causes}) => [order_id, state, active_causes]), [
        ['OC101', 'BLOCKED', ['APPROVAL_REQUIRED']],
        ['OC102', 'BLOCKED', ['CERTIFICATE_REVOKED']],
        ['OC103', 'VALIDATED', []],
        ['OC104', 'VALIDATED', []],
      ]);
      assert.deepEqual(final.totals, {VALIDATED: 68000, BLOCKED: 70000, REVIEW_REQUIRED: 0});
      for (const cut of cuts) {
        const saved = reopened.snapshot(cut.step);
        assert.deepEqual(saved.orders, cut.orders);
        assert.equal(saved.orders.find(order => order.order_id === 'OC103').decision, initial.orders[2].decision);
        assert.equal(saved.effects, 0);
        assert.equal(saved.receipts, 0);
      }
      const historical = reopened.snapshot(sequence.indexOf(renew));
      const versions = cut => cut.orders.find(order => order.order_id === 'OC104').paths
        .map(path => path.source?.source_version_id);
      assert.ok(versions(historical).includes('certificate-supplier-a-v1'));
      assert.ok(versions(final).includes('certificate-supplier-a-v2'));
    } finally { db.free(); }
  }
});

test('proposals use the selected cut and fail closed when a recorded path is missing', async () => {
  const {open} = await import('./graph_harness.mjs');
  const {db, graph} = open();
  try {
    await graph.open();
    await graph.apply({type: 'REVOKE_ALFA'});
    await graph.apply({type: 'POLICY_V2'});
    const current = graph.snapshot();
    assert.equal((await graph.assessProposal(0, 'OC101')).state, 'VALIDATED');
    const held = await graph.assessProposal(2, 'OC101');
    assert.equal(held.state, 'BLOCKED');
    assert.deepEqual(held.causes, ['APPROVAL_REQUIRED', 'CERTIFICATE_REVOKED']);
    assert.match(held.hash, /^[a-f0-9]{64}$/);
    assert.deepEqual(graph.snapshot(), current);
    await assert.rejects(graph.assessProposal(2, 'outside-scenario'), /Select a purchase/);
    await graph.evidenceIssue('missing-link');
    const unproven = await graph.assessProposal(2, 'OC104');
    assert.equal(unproven.state, 'REVIEW_REQUIRED');
    assert.deepEqual(unproven.causes, ['DEPENDENCY_UNPROVEN']);
  } finally { db.free(); }
});
