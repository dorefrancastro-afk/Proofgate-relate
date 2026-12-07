import {test} from 'node:test';
import assert from 'node:assert/strict';
import {fixture, open} from './graph_harness.mjs';

async function decision(sourceId, edit) {
  const input = structuredClone(fixture);
  const source = input.sources.find(row => row.source_id === sourceId);
  assert.ok(source);
  edit(source);
  const {db, graph} = open(input);
  try {
    const state = await graph.open();
    return state.orders.find(row => row.order_id === 'OC101');
  } finally {
    db.free();
  }
}

for (const [source, rule] of [
  ['quote-OC101-base', 'quote'],
  ['supplier-a', 'supplier'],
  ['certificate-supplier-a', 'certificate'],
  ['policy-operations', 'policy'],
  ['authority-agent', 'operation'],
]) {
  test(`a ${rule} record scoped to Services cannot validate an Operations purchase`, async () => {
    const order = await decision(source, row => { row.scope_id = 'SERVICIOS'; });
    assert.equal(order.state, 'REVIEW_REQUIRED');
    assert.equal(order.checks.find(row => row.rule === rule).reason, 'SOURCE_SCOPE_MISMATCH');
  });
}

test('an approver grant restricted to Services cannot count for an Operations purchase', async () => {
  const order = await decision('authority-approver_a', row => { row.scope_id = 'SERVICIOS'; });
  assert.equal(order.state, 'BLOCKED');
  assert.deepEqual(order.active_causes, ['APPROVAL_REQUIRED']);
});

test('the verification grant must name the verifying actor', async () => {
  const order = await decision('authority-agent', row => { row.data.actor_id = 'reviewer'; });
  assert.equal(order.state, 'REVIEW_REQUIRED');
  assert.deepEqual(order.active_causes, ['OPERATION_UNPROVEN']);
});

test('a grant explicitly restricted to the purchase scope is sufficient', async () => {
  const order = await decision('authority-approver_a', row => { row.scope_id = 'OPERACIONES'; });
  assert.equal(order.state, 'VALIDATED');
});
