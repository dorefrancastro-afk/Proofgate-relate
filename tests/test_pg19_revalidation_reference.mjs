import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import {renderV2Panel} from '../app/web/v2_panel.js';

const action = {
  request_id: 'fixture-request', session_id: 'fixture-session', scope_id: 'fixture-scope',
  action_id: 'a'.repeat(32), revision_id: 'b'.repeat(32), payload_hash: 'c'.repeat(64), action_revision: 1,
};
const cut = '9223372036854775807';
const expected = {
  session_id: action.session_id, scope_id: action.scope_id, change_id: 'fixture-publication',
  pack_id: 'fixture_document', effective_at: '2026-11-25T01:00:00Z', knowledge_cutoff_sequence: cut,
};
const observation = {
  ...expected, kind: 'REVALIDATION_REFERENCE', status: 'FULL_FALLBACK_REFERENCE_INCOMPLETE',
  impact_coverage: 'INCOMPLETE', reference_action_count: 3, reference_check_count: 9,
};

class Element {
  children = [];
  textContent = '';
  attributes = new Map();

  constructor(tag = '') { this.tag = tag; }

  append(...items) { this.children.push(...items); }
  replaceChildren(...items) { this.children = items; }
  setAttribute(name, value) { this.attributes.set(name, value); }

  descendants() { return this.children.flatMap(child => [child, ...child.descendants()]); }

  renderedText() {
    return [this.textContent, ...this.children.map(child => child.renderedText())].join('\n');
  }
}

function render(reference) {
  const root = new Element();
  root.ownerDocument = {createElement: () => new Element()};
  renderV2Panel(root, {expected: action, revalidationReference: reference});
  return root.renderedText();
}

test('renders only the exact reference and preserves the native sequence', () => {
  const output = render({expected, observation});
  assert.match(output, /Full reference observed with incomplete evidence/);
  assert.match(output, /Actions in the reference\n3/);
  assert.match(output, /Checks in the reference\n9/);
  assert.ok(output.includes(cut));
  assert.match(output, /Impact and effects\nUnavailable/);
});

test('reports stale or unavailable without displaying unbound counts', () => {
  const stale = render({
    expected, observation: {...observation, knowledge_cutoff_sequence: '9223372036854775806'},
  });
  assert.match(stale, /reference is stale/);
  assert.doesNotMatch(stale, /Actions in the reference/);
  for (const patch of [
    {session_id: 'other'}, {pack_id: 'other'}, {impact_coverage: 'COMPLETE'},
    {knowledge_cutoff_sequence: '9223372036854775808'}, {status: 'constructor'},
    {status: 'REVIEW_REQUIRED'}, {reference_action_count: 101},
  ]) {
    const output = render({expected, observation: {...observation, ...patch}});
    assert.match(output, /reference is unavailable/);
    assert.doesNotMatch(output, /Actions in the reference/);
  }
});

test('displays actual predicate calls separately from checks and preserves zero or unmeasured', () => {
  for (const [value, label] of [[2, '2'], [0, '0'], [null, 'Not measured'], [undefined, 'Not measured']]) {
    const output = render({expected, observation: {...observation, reference_predicate_calls: value}});
    assert.match(output, /Checks in the reference\n9/);
    assert.ok(output.includes('Predicate calls in the reference\n' + label));
  }
  for (const value of [true, -1, 10, '2']) {
    const output = render({expected, observation: {...observation, reference_predicate_calls: value}});
    assert.match(output, /reference is unavailable/);
    assert.doesNotMatch(output, /Predicate calls in the reference/);
  }
  assert.doesNotMatch(render({expected, observation: {
    ...observation, reference_predicate_calls: 2, knowledge_cutoff_sequence: '9223372036854775806',
  }}), /Predicate calls in the reference/);
});

test('shows abstention without presenting zero as processed work', () => {
  const output = render({
    expected, observation: {...observation, status: 'REVIEW_REQUIRED',
      reference_action_count: 0, reference_check_count: 0},
  });
  assert.match(output, /Review required. No full reference/);
  assert.doesNotMatch(output, /Checks in the reference/);
  const invalid = render({
    expected, observation: {...observation, status: 'REVIEW_REQUIRED',
      reference_action_count: 0, reference_check_count: 0, reference_predicate_calls: 0},
  });
  assert.match(invalid, /reference is unavailable/);
  assert.doesNotMatch(render(undefined), /Revalidation reference/);
});


const boundChecks = [
  {rule_id: 'exact_document_review', rule_version: 1, outcome: 'PASS', reason_codes: []},
  {rule_id: 'reviewer_intent', rule_version: 1, outcome: 'PASS', reason_codes: []},
];

function renderVerification(checks, {local = true} = {}) {
  const root = new Element();
  root.ownerDocument = {createElement: tag => new Element(tag)};
  const decision = {
    ...action,
    decision_id: 'd'.repeat(32),
    evaluation_operation: 'VERIFY',
    status: 'VALIDATED',
    effective_at: '2026-11-25T01:00:00Z',
    knowledge_cutoff_sequence: 14,
    coverage: {status: 'COMPLETE', limitations: [], validated_path_count: 0},
    obligation_codes: [],
    checks,
  };
  const neutralReplay = {
    kind: 'NEUTRAL_DECISION_CENTER', evidence_origin: 'fictional_fixture', status: 'INCOMPLETE',
    verification: {observation: 'VERIFIED', proof_sha256: 'e'.repeat(64), decision},
  };
  renderV2Panel(root, local ? {neutralReplay} : {expected: action, response: {status_code: 200, body: decision}});
  return root.renderedText().split('Checks\n')[1]?.split('Coverage limitations')[0].trim().split('\n');
}

test('labels each local check with the supplied rule and version in recorded order', () => {
  assert.deepEqual(renderVerification(boundChecks), [
    'exact_document_review @1 · Pass', 'reviewer_intent @1 · Pass',
  ]);
  assert.deepEqual(renderVerification([...boundChecks].reverse()), [
    'reviewer_intent @1 · Pass', 'exact_document_review @1 · Pass',
  ]);
});

test('withholds incomplete, duplicate or unfamiliar rule details and keeps outcomes', () => {
  const [first, second] = boundChecks;
  const {outcome, reason_codes} = second;
  const oldCheck = {outcome, reason_codes};
  for (const checks of [
    [first, oldCheck], [oldCheck, oldCheck], [first, first],
    [first, {...second, rule_id: 'other_document'}], [first, {...second, rule_version: 2}],
    [first, {...second, rule_version: '1'}], [first],
  ]) {
    assert.deepEqual(renderVerification(checks), checks.map(() => 'Pass'));
  }
});

test('keeps local-only rule labels out of the private REST projection view', () => {
  assert.deepEqual(renderVerification(boundChecks, {local: false}), ['Pass', 'Pass']);
});

const realReplayView = process.env.PROOFGATE_PG19_NATIVE_VIEW;

test('the neutral panel offers keyboard targets and return links only with an observed decision',
  {skip: !realReplayView}, () => {
    const view = JSON.parse(readFileSync(realReplayView, 'utf8'));
    const root = new Element();
    root.ownerDocument = {createElement: tag => new Element(tag)};
    renderV2Panel(root, {neutralReplay: view});
    const elements = root.descendants();
    const [navigation] = elements.filter(element => element.tag === 'nav');
    assert.ok(navigation, 'missing neutral decision navigation');
    assert.equal(navigation.attributes.get('aria-label'), 'Decision navigation');
    assert.equal(navigation.attributes.get('tabindex'), '-1');
    const targets = navigation.descendants().filter(element => element.tag === 'a');
    assert.deepEqual(targets.map(link => link.textContent), ['Current decision', 'Evidence details', 'Decision history']);
    const returnTo = '#' + navigation.attributes.get('id');
    for (const link of targets) {
      const href = link.attributes.get('href');
      assert.match(href, /^#proofgate-[a-z-]+$/);
      const matching = elements.filter(element => element.attributes.get('id') === href.slice(1));
      assert.equal(matching.length, 1, href);
      const [heading] = matching;
      assert.equal(heading.tag, 'h3');
      assert.equal(heading.attributes.get('tabindex'), '-1');
      const group = elements.find(element => element.tag === 'section'
        && element.attributes.get('aria-labelledby') === href.slice(1));
      assert.ok(group?.children.includes(heading));
      assert.equal(group.descendants().filter(element => element.tag === 'a'
        && element.attributes.get('href') === returnTo).length, 1);
    }
    assert.equal(new Set(targets.map(link => link.attributes.get('href'))).size, 3);
    assert.equal(elements.filter(element => element.tag === 'a').length, 6);
    assert.match(root.renderedText(), /Recorded verification confirmed in Relate/);

    renderV2Panel(root, {neutralReplay: {...view, verification: {observation: 'UNAVAILABLE'}}});
    assert.match(root.renderedText(), /Verification unavailable/);
    assert.ok(!root.descendants().some(element => element.tag === 'nav' || element.tag === 'a'));
  });

test('renders the native launcher view without adding a transport or overclaiming coverage',
  {skip: !realReplayView}, () => {
    const neutralReplay = JSON.parse(readFileSync(realReplayView, 'utf8'));
    const root = new Element();
    root.ownerDocument = {createElement: () => new Element()};
    renderV2Panel(root, {neutralReplay});
    const native = root.renderedText();
    assert.match(native, /Recorded verification confirmed in Relate/);
    assert.match(native, /Replay incomplete/);
    assert.match(native, /Impact and revalidation unavailable/);
    assert.match(native, /Effect outcome unknown/);
    assert.match(native, /No receipt observed in this closed fixture/);
    assert.match(native, /Not measured/);
    assert.ok(native.includes(neutralReplay.verification.decision.decision_id));
    if (neutralReplay.verification.decision.checks.every(check => check.rule_id != null)) {
      assert.match(native, /Checks\n+exact_document_review @1 · Pass\nreviewer_intent @1 · Pass/);
    }
    assert.match(native, /Routes recorded by VERIFY/);
    assert.match(native, /Action .* — VERIFIED_BY → Decision /);
    assert.match(native, /— DEPENDS_ON → RuleVersion fixture_document:exact_document_review@1/);
    const binding = neutralReplay.verification.document_binding;
    assert.match(native, /Recorded document digests match/);
    assert.ok(native.includes(binding.required_digest));
    assert.ok(native.includes(binding.observed_digest));
    assert.match(native, /Source version\nfixture-document-review-v2/);
    const [first, second] = neutralReplay.verification.history.entries;
    assert.match(native, /Prior VERIFY records for this revision/);
    const [beforeHistory, history] = native.split('Prior VERIFY records for this revision');
    assert.match(beforeHistory, /Obligations\nNo obligations reported/);
    assert.doesNotMatch(beforeHistory, /APPROVAL_REQUIRED|EVIDENCE_REQUIRED/);
    assert.ok(history.includes(first.decision_id));
    assert.ok(history.includes(second.decision_id));
    assert.equal((history.match(/Document review evidence was missing at this VERIFY cutoff/g) ?? []).length, 2);
    assert.ok(!history.includes(binding.required_digest));
    assert.doesNotMatch(history, /fixture-document-review-v2/);
    const [approvalAndEvidence, evidenceOnly] = history.split(second.decision_id);
    assert.match(approvalAndEvidence, /APPROVAL_REQUIRED.*RECORD_APPROVAL_FOR_REVISION/);
    assert.match(approvalAndEvidence, /EVIDENCE_REQUIRED.*PROVIDE_EXACT_BOUND_EVIDENCE/);
    assert.match(evidenceOnly, /EVIDENCE_REQUIRED.*PROVIDE_EXACT_BOUND_EVIDENCE/);
    assert.match(approvalAndEvidence, /Required approval roles\napprover/);
    assert.match(approvalAndEvidence, /Approvals missing at this cutoff\n1/);
    assert.match(approvalAndEvidence, /Missing evidence inputs\nReviewed document digest \(observed\)/);
    assert.match(evidenceOnly, /Missing evidence inputs\nReviewed document digest \(observed\)/);
    assert.doesNotMatch(evidenceOnly, /APPROVAL_REQUIRED|Required approval roles|Approvals missing at this cutoff/);
    assert.doesNotMatch(beforeHistory, /Required approval roles|Approvals missing at this cutoff|Missing evidence inputs/);
    assert.doesNotMatch(history, /fixture-document-reviewer/);
    assert.doesNotMatch(native, /Actions in the reference|Checks in the reference|Executed/);

    renderV2Panel(root, {neutralReplay: {...neutralReplay, verification: {observation: 'UNAVAILABLE'}}});
    assert.match(root.renderedText(), /Verification unavailable/);
    assert.ok(!root.renderedText().includes(neutralReplay.verification.decision.decision_id));
  });

test('the passive panel withholds missing, malformed or unbound VERIFY paths',
  {skip: !realReplayView}, () => {
    const neutralReplay = JSON.parse(readFileSync(realReplayView, 'utf8'));
    const root = new Element();
    root.ownerDocument = {createElement: () => new Element()};
    const traces = neutralReplay.verification.traces;
    for (const corrupt of [
      paths => paths[0][0].source.id = 'f'.repeat(32),
      paths => paths[0][0].target.id = 'e'.repeat(32),
      paths => paths[0][0].relation = 'TARGETS',
      paths => paths[0].push(paths[0][0]),
      paths => {
        const index = paths.findIndex(path => path[0].relation === 'VERIFIED_BY');
        paths[index] = paths[index].slice(0, 1);
      },
      paths => paths.push(paths[0]),
      paths => paths[0][0].source.id = '<b>forged</b>',
    ]) {
      const view = structuredClone(neutralReplay);
      corrupt(view.verification.traces.paths);
      renderV2Panel(root, {neutralReplay: view});
      assert.match(root.renderedText(), /VERIFY path details are unavailable or incomplete/);
      const [current] = root.renderedText().split('Prior VERIFY records for this revision');
      assert.doesNotMatch(current, /— VERIFIED_BY →|forged/);
    }
    const view = structuredClone(neutralReplay);
    view.verification.traces = {...traces, status: 'INCOMPLETE', paths: []};
    renderV2Panel(root, {neutralReplay: view});
    assert.match(root.renderedText(), /VERIFY path details are unavailable or incomplete/);
  });

test('the passive panel keeps unbound history out of the current VERIFY',
  {skip: !realReplayView}, () => {
    const neutralReplay = JSON.parse(readFileSync(realReplayView, 'utf8'));
    const root = new Element();
    root.ownerDocument = {createElement: () => new Element()};
    for (const corrupt of [
      view => view.verification.history = undefined,
      view => view.verification.history.status = 'INCOMPLETE',
      view => view.verification.history.entries[0].revision_id = 'a'.repeat(32),
      view => view.verification.history.entries[0].decision_id = view.verification.decision.decision_id,
      view => view.verification.history.entries[0].decision_sequence = 2,
      view => view.verification.history.entries[0].effective_at = '2026-11-22T12:00:00.000001Z',
      view => view.verification.history.entries[0].knowledge_cutoff_sequence = 14,
      view => view.verification.history.entries[0].obligations[0].next_action = 'PUBLISH_NOW',
      view => view.verification.history.entries[0].obligations[0].required_roles = ['untrusted-role'],
      view => view.verification.history.entries[0].obligations[0].required_roles = ['approver', 'approver'],
      view => view.verification.history.entries[0].obligations[0].missing_count = true,
      view => view.verification.history.entries[0].obligations[0].missing_count = 2,
      view => view.verification.history.entries[0].obligations.shift(),
      view => view.verification.history.entries[1].obligations = [],
      view => {
        const obligations = view.verification.history.entries[0].obligations;
        obligations[1] = {...obligations[0]};
      },
      view => {
        const [first, second] = view.verification.history.entries;
        second.obligations = first.obligations;
      },
      view => delete view.verification.history.entries[0].obligations[0].missing_count,
      view => view.verification.history.entries[0].obligations[0].input_slots = ['observed'],
      view => view.verification.history.entries[1].obligations[0].input_slots = ['required'],
      view => view.verification.history.entries[1].obligations[0].required_roles = ['approver'],
    ]) {
      const view = structuredClone(neutralReplay);
      corrupt(view);
      renderV2Panel(root, {neutralReplay: view});
      const output = root.renderedText();
      assert.match(output, /VERIFY history is unavailable or incomplete/);
      assert.match(output, /Recorded verification confirmed in Relate/);
      assert.match(output, /Obligations\nNo obligations reported/);
      for (const row of neutralReplay.verification.history.entries) {
        assert.ok(!output.includes(row.decision_id));
      }
      assert.doesNotMatch(output, /APPROVAL_REQUIRED|EVIDENCE_REQUIRED|PUBLISH_NOW/);
    }
  });


const mismatchedReplayView = process.env.PROOFGATE_PG19_MISMATCH_VIEW;

test('renders the recorded native mismatch and withholds a mismatched projection or a foreign cut',
  {skip: !mismatchedReplayView}, () => {
    const neutralReplay = JSON.parse(readFileSync(mismatchedReplayView, 'utf8'));
    const root = new Element();
    root.ownerDocument = {createElement: () => new Element()};
    renderV2Panel(root, {neutralReplay});
    const binding = neutralReplay.verification.document_binding;
    let output = root.renderedText();
    assert.match(output, /Recorded document digests differ/);
    assert.ok(output.includes(binding.required_digest));
    assert.ok(output.includes(binding.observed_digest));
    assert.match(output, /Source version\nfixture-document-review-v2/);
    assert.match(output, /Effect outcome unknown/);
    for (const patch of [
      {required_digest: binding.observed_digest},
      {decision_id: 'e'.repeat(32)}, {knowledge_cutoff_sequence: 13},
      {source_version_id: '<b>untrusted</b>'}, {reason_codes: []}, {rule_version: 2},
    ]) {
      const view = structuredClone(neutralReplay);
      Object.assign(view.verification.document_binding, patch);
      renderV2Panel(root, {neutralReplay: view});
      output = root.renderedText();
      assert.match(output, /Document binding evidence is incomplete/);
      assert.doesNotMatch(output, /Recorded document digests differ|untrusted/);
      assert.ok(!output.includes(binding.required_digest));
      assert.ok(!output.includes(binding.observed_digest));
      assert.match(output, /Recorded verdict\nBlocked/);
    }
  });


test('shows only the bound derived drift obligation and keeps recorded obligations separate',
  {skip: !mismatchedReplayView || !realReplayView}, () => {
    const nominal = JSON.parse(readFileSync(mismatchedReplayView, 'utf8'));
    const root = new Element();
    root.ownerDocument = {createElement: tag => new Element(tag)};
    const display = neutralReplay => {
      renderV2Panel(root, {neutralReplay});
      return root.renderedText();
    };
    const label = /Derived drift obligation/;
    const next = /Provide review evidence for this exact revision and document digest/;
    const unavailable = /Drift obligation is unavailable for this VERIFY/;
    const original = nominal.verification.document_binding.drift_obligation;
    assert.equal(original.origin, 'DERIVED_FROM_RECORDED_VERIFY');
    const shown = display(nominal);
    assert.match(shown, /Recorded document digests differ/);
    assert.match(shown, label);
    assert.match(shown, /Evidence field\nDocument review/);
    assert.match(shown, next);
    assert.doesNotMatch(shown, unavailable);
    assert.match(shown, /Obligations\nNo obligations reported/);
    assert.match(shown, /APPROVAL_REQUIRED/);
    assert.equal(root.descendants().filter(element => ['button', 'form'].includes(element.tag)).length, 0);

    for (const patch of [
      {check_id: 'f'.repeat(64)}, {rule_id: 'other-rule'}, {rule_version: 2},
      {action_id: 'e'.repeat(32)}, {revision_id: 'e'.repeat(32)}, {payload_hash: 'e'.repeat(64)}, {action_revision: 1},
      {decision_id: 'e'.repeat(32)}, {effective_at: '2026-11-22T12:00:02Z'}, {knowledge_cutoff_sequence: 13},
      {origin: 'RECORDED_OBLIGATION'}, {code: 'APPROVAL_REQUIRED'}, {next_action: 'PUBLISH_NOW'},
      {reasons: ['EVIDENCE_MISSING']}, {input_slots: ['observed', 'extra']},
    ]) {
      const view = structuredClone(nominal);
      Object.assign(view.verification.document_binding.drift_obligation, patch);
      const rendered = display(view);
      assert.doesNotMatch(rendered, label);
      assert.doesNotMatch(rendered, next);
      assert.match(rendered, unavailable);
      assert.match(rendered, /Recorded document digests differ/);
      assert.match(rendered, /APPROVAL_REQUIRED/);
    }

    const noObligation = structuredClone(nominal);
    delete noObligation.verification.document_binding.drift_obligation;
    assert.match(display(noObligation), unavailable);
    const incomplete = structuredClone(nominal);
    incomplete.verification.observation = 'INCOMPLETE';
    incomplete.verification.decision.coverage = {status: 'INCOMPLETE', limitations: ['EVIDENCE_MISSING'],
      validated_path_count: 0};
    assert.match(display(incomplete), unavailable);
    assert.doesNotMatch(display(incomplete), label);

    const matched = JSON.parse(readFileSync(realReplayView, 'utf8'));
    const {decision, document_binding: binding} = matched.verification;
    binding.drift_obligation = {...original, ...Object.fromEntries(
      ['action_id', 'revision_id', 'payload_hash', 'action_revision', 'decision_id',
        'effective_at', 'knowledge_cutoff_sequence'].map(key => [key, decision[key]])),
    check_id: binding.check_id};
    const matchedText = display(matched);
    assert.match(matchedText, /Recorded document digests match/);
    assert.doesNotMatch(matchedText, label);
    assert.doesNotMatch(matchedText, unavailable);

    const history = structuredClone(noObligation);
    const prior = history.verification.history.entries[0];
    const current = nominal.verification;
    const coordinates = Object.fromEntries(['decision_id', 'effective_at', 'knowledge_cutoff_sequence']
      .map(key => [key, prior[key]]));
    prior.document_binding = {...current.document_binding, ...coordinates,
      drift_obligation: {...original, ...coordinates}};
    prior.coverage = current.decision.coverage;
    prior.checks = current.decision.checks;
    assert.doesNotMatch(display(history), label);
  });


test('shows approval aggregates for each original VERIFY; refuses an unbound or malformed detail',
  {skip: !realReplayView}, () => {
    const nominal = JSON.parse(readFileSync(realReplayView, 'utf8'));
    function display(neutralReplay) {
      const root = new Element();
      root.ownerDocument = {createElement: () => new Element()};
      renderV2Panel(root, {neutralReplay});
      return root.renderedText();
    }
    const output = display(nominal);
    assert.equal(output.match(/Approval check at this VERIFY/g)?.length, 3);
    assert.match(output, /Minimum required\n1\nEligible identities recorded\n0/);
    assert.match(output, /Minimum required\n1\nEligible identities recorded\n1/);
    assert.match(output, /Required roles\napprover\nRoles credited\napprover/);
    assert.match(output, /Roles credited\nNone recorded/);
    assert.doesNotMatch(output, /fixture-document-reviewer|role_assignments/);
    for (const change of [
      {knowledge_cutoff_sequence: 13}, {credited_roles: ['fixture-document-reviewer']},
      {distinct_eligible_actors: -1}, {minimum: true}, {status: 'UNAVAILABLE'},
    ]) {
      const altered = structuredClone(nominal);
      Object.assign(altered.verification.approval_summary, change);
      const displayed = display(altered);
      assert.match(displayed, /Recorded approval check details are unavailable/);
      assert.equal(displayed.match(/Eligible identities recorded\n1/g)?.length, 1);
      assert.doesNotMatch(displayed, /fixture-document-reviewer/);
    }
    const contradiction = structuredClone(nominal);
    contradiction.verification.approval_summary = {
      status: 'UNAVAILABLE', reason_code: 'RECORDED_APPROVAL_CONTRADICTION',
    };
    assert.equal(display(contradiction).match(/Recorded approval check details are unavailable/g)?.length, 1);
    assert.equal(display(contradiction).match(/Eligible identities recorded\n1/g)?.length, 1);
  });


test('shows only a historical route subset bound to its own cut',
  {skip: !realReplayView}, () => {
    const view = JSON.parse(readFileSync(realReplayView, 'utf8'));
    const root = new Element();
    root.ownerDocument = {createElement: tag => new Element(tag)};
    const history = () => {
      renderV2Panel(root, {neutralReplay: view});
      return root.renderedText().split('Prior VERIFY records for this revision')[1];
    };
    const [first, second] = view.verification.history.entries;
    const title = /Historical VERIFY routes · Incomplete coverage/g;
    const before = history();
    assert.equal(before.match(title)?.length, 2);
    for (const decision of [first, second]) {
      assert.ok(before.includes(` — VERIFIED_BY → Decision ${decision.decision_id}`));
    }
    assert.match(before, /SourceVersion \(local reference historical-source-/);
    assert.doesNotMatch(before, /pg16-fixture-|fixture-document-reviewer/);

    const saved = first.traces;
    for (const foreign of [
      second.traces,
      {...saved, binding: {...saved.binding, knowledge_cutoff_sequence: second.knowledge_cutoff_sequence}},
      {...saved, coverage: 'COMPLETE'},
    ]) {
      first.traces = foreign;
      const text = history();
      assert.equal(text.match(title)?.length, 1);
      assert.match(text, /Historical VERIFY paths are unavailable/);
      assert.match(text, /APPROVAL_REQUIRED/);
      assert.ok(!text.includes(` — VERIFIED_BY → Decision ${first.decision_id}`));
    }
  });
