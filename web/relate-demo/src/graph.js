import {canonical, digest, evaluate, totals} from './rules.js';

const ENTRY_TYPES = {action: 'Action', source: 'SourceVersion', approval: 'Approval',
  decision: 'Decision', check: 'CheckResult', run: 'AgentRun'};
const RELATIONS = new Set(['VERIFIED_BY', 'DEPENDS_ON', 'PROPOSED']);
const ENTRY_READ = 'MATCH (n:Entry) WHERE n.key IN $keys RETURN n.key AS key, n.kind AS kind, n.body AS body';
const CUT_READ = 'MATCH (c:Cut) RETURN c.body AS body ORDER BY c.seq';
const REVIEW = 'REVIEW_REQUIRED';

export const IMPACT = 'MATCH (v:Entry {key:$source})<-[:DEPENDS_ON*1..2]-(d:Decision)'
  + '<-[:VERIFIED_BY]-(a:Action) WHERE d.key IN $decisions '
  + 'RETURN DISTINCT a.key AS action, d.key AS decision LIMIT $limit';
const TRACE = [
  'MATCH (a:Action)-[:VERIFIED_BY]->(d:Decision)-[:DEPENDS_ON]->(c:CheckResult)',
  'WHERE d.key IN $decisions',
  'OPTIONAL MATCH (c)-[:DEPENDS_ON]->(e:Entry)',
  'RETURN a.key AS action, d.key AS decision, c.key AS check, e.key AS evidence',
].join(' ');

function key() { return crypto.randomUUID(); }

function entry(kind, body) { return {key: key(), kind, body}; }

function advance(at) { return new Date(Date.parse(at) + 60000).toISOString(); }

function assert(value, message) { if (!value) throw Error(message); }

export class PurchaseGraph {
  constructor(db, fixture, createMemory) {
    assert(fixture.fictional === true && fixture.version === 'r3-1', 'Unsupported fictional fixture.');
    this.db = db;
    this.fixture = fixture;
    this.createMemory = createMemory;
    this.metrics = {queries: 0, writeQueries: 0, evaluated: 0};
  }

  query(cypher, bindings = {}, write = false) {
    const response = JSON.parse(this.db.execute(cypher, JSON.stringify(bindings)));
    this.metrics.queries += 1;
    if (write) this.metrics.writeQueries += 1;
    assert(!response.error && Array.isArray(response.rows), response.error || 'Malformed Relate result.');
    return response;
  }

  entries(keys) {
    return this.query(ENTRY_READ, {keys}).rows.map(row => ({...row, body: JSON.parse(row.body)}));
  }

  cuts() {
    return this.query(CUT_READ).rows.map(row => JSON.parse(row.body));
  }

  putEntries(entries, bulk = true) {
    for (const [kind, type] of Object.entries(ENTRY_TYPES)) {
      const rows = entries.filter(row => row.kind === kind)
        .map(row => ({key: row.key, kind, body: canonical(row.body)}));
      const query = 'UNWIND $rows AS row CREATE (:Entry:' + type
        + ' {key: row.key, kind: row.kind, body: row.body})';
      const groups = bulk ? [rows] : rows.map(row => [row]);
      for (const group of groups.filter(group => group.length)) {
        assert(this.query(query, {rows: group}, true).stats.nodes_created === group.length, 'Incomplete graph write.');
      }
    }
  }

  link(edges, bulk = true) {
    for (const type of RELATIONS) {
      const rows = edges.filter(edge => edge.type === type);
      const query = 'UNWIND $rows AS row MATCH (a:Entry {key:row.from}), (b:Entry {key:row.to})'
        + ' CREATE (a)-[:' + type + ']->(b)';
      const groups = bulk ? [rows] : rows.map(row => [row]);
      for (const group of groups.filter(group => group.length)) {
        assert(this.query(query, {rows: group}, true).stats.relationships_created === group.length,
          'Incomplete dependency write.');
      }
    }
  }

  async open(existing = false) {
    const cuts = this.cuts();
    if (cuts.length) {
      assert(cuts.every((cut, i) => cut.step === i && cut.fixture === this.fixture.fixture_sha256),
        'The saved graph has an invalid history or uses different inputs.');
      return this.snapshot();
    }
    assert(!existing, 'The saved graph has no complete cut. Start a new session to proceed.');
    const sources = this.fixture.sources.filter(row => this.fixture.initial_source_versions.includes(row.source_version_id))
      .map(row => entry('source', row));
    const actions = this.fixture.proposals.map(row => entry('action', row));
    const approvals = this.fixture.approvals.map(row => entry('approval', row));
    const run = entry('run', {mode: 'fixture replay', fictional: true});
    this.putEntries([run, ...actions, ...sources, ...approvals]);
    this.link(actions.map(row => ({from: run.key, to: row.key, type: 'PROPOSED'})));
    await this.publish({
      step: 0, fixture: this.fixture.fixture_sha256, session: key(), at: this.fixture.time,
      command: {type: 'START'}, actions: actions.map(row => row.key),
      active: [...sources, ...approvals].map(row => row.key), revoked: [], current: {}, impact: null,
    }, actions.map(row => row.key));
    return this.snapshot();
  }

  inspect(cut) {
    const decisions = this.entries(Object.values(cut.current));
    const trace = this.query(TRACE, {decisions: Object.values(cut.current)}).rows;
    const facts = new Map(this.entries(cut.active).map(row => [row.key, row]));
    return {decisions, trace, facts};
  }

  checkedOrders(cut) {
    const {decisions, trace, facts} = this.inspect(cut);
    const actions = new Map(this.entries(cut.actions).map(row => [row.key, row]));
    return Object.entries(cut.current).map(([action, id]) => {
      const proposed = actions.get(action);
      assert(proposed, 'The saved proposal is missing.');
      const saved = decisions.find(row => row.key === id)?.body;
      const paths = trace.filter(row => row.decision === id && row.action === action)
        .map(row => ({...row, source: facts.get(row.evidence)?.body ?? null}));
      const expected = saved?.checks.flatMap(check => check.evidence.length
        ? check.evidence.map(witness => [check.key, witness])
        : [[check.key, null]]);
      const observed = paths.map(row => [row.check, row.evidence ?? null]);
      const coverage = !!expected && canonical(expected.sort()) === canonical(observed.sort());
      const fallback = {order_id: proposed.body.payload.order_id, amount_cents: proposed.body.payload.amount_cents,
        scope: proposed.body.payload.scope_id, supplier: proposed.body.payload.supplier_id,
        checks: [], revoked_source: '', active_causes: []};
      const result = saved ?? fallback;
      return {...result, action, decision: id, coverage, paths, resolved_causes: result.resolved_causes ?? [],
        state: coverage ? result.state : REVIEW,
        active_causes: coverage ? result.active_causes : [...new Set([...result.active_causes, 'DEPENDENCY_UNPROVEN'])].sort()};
    }).sort((first, second) => first.order_id.localeCompare(second.order_id));
  }

  async assessProposal(step, id) {
    const cut = this.cuts()[step];
    assert(cut, 'Select a saved cut.');
    const action = this.entries(cut.actions).find(row => row.body.payload.order_id === id);
    assert(action, 'Select a purchase in this graph.');
    const recorded = this.checkedOrders(cut).find(row => row.action === action.key);
    const fresh = await evaluate(action, this.entries(cut.active), cut.at, cut.revoked);
    const proven = recorded.coverage && recorded.state === fresh.state
      && canonical(recorded.active_causes) === canonical(fresh.active_causes);
    return {id, step, state: proven ? fresh.state : REVIEW,
      causes: proven ? fresh.active_causes : ['DEPENDENCY_UNPROVEN'], hash: action.body.payload_hash};
  }

  snapshot(step) {
    const cuts = this.cuts();
    const cut = step === undefined ? cuts.at(-1) : cuts[step];
    assert(cut, 'Select a saved cut.');
    const orders = this.checkedOrders(cut);
    return {session: cut.session, step: cut.step, at: cut.at, event: cut.command.type,
      head: cuts.at(-1).step, revision: cut.revision,
      history: cuts.map(row => ({step: row.step, event: row.command.type, at: row.at, totals: row.totals})),
      impact: cut.impact, orders, totals: totals(orders),
      source_choices: this.entries(cut.active).filter(row => ['CERTIFICATE', 'POLICY'].includes(row.body.kind))
        .map(row => ({id: row.body.source_version_id, source_id: row.body.source_id, revoked: cut.revoked.includes(row.key)})),
      trace_query: TRACE, trace_parameters: {decisions: Object.values(cut.current)},
      effects: this.query('MATCH (e:SimulatedExecution) RETURN count(e) AS n').rows[0].n,
      receipts: this.query('MATCH (e:ExecutionReceipt) RETURN count(e) AS n').rows[0].n,
    };
  }

  impact(version, step) {
    const cut = this.cuts().at(step === undefined ? -1 : step);
    assert(cut, 'Select a saved cut.');
    const source = this.entries(cut.active).find(row => row.body.source_version_id === version);
    assert(source, 'Select a known active evidence version.');
    const orders = this.checkedOrders(cut);
    const parameters = {source: source.key, decisions: Object.values(cut.current), limit: cut.actions.length + 1};
    const rows = this.query(IMPACT, parameters).rows;
    const expected = orders.filter(order => order.checks.some(check => check.evidence.includes(source.key)))
      .map(order => order.action).sort();
    const actual = rows.map(row => row.action).sort();
    const complete = orders.every(order => order.coverage) && rows.length < parameters.limit
      && canonical(expected) === canonical(actual);
    return {version, query: IMPACT, parameters, rows, complete,
      related: orders.filter(order => actual.includes(order.action)).map(order => order.order_id),
      independent: complete ? orders.filter(order => !actual.includes(order.action)).map(order => order.order_id) : []};
  }

  async publish(cut, actionKeys, previous = new Map(), bulk = true) {
    const facts = this.entries(cut.active);
    const active = new Set(facts.map(row => row.key));
    const entries = [], links = [];
    for (const action of this.entries(actionKeys)) {
      const decision = entry('decision', await evaluate(action, facts, cut.at, cut.revoked));
      this.metrics.evaluated += 1;
      const prior = previous.get(action.key)?.active_causes ?? [];
      decision.body.resolved_causes = prior.filter(reason => !decision.body.active_causes.includes(reason));
      for (const check of decision.body.checks) {
        const witness = entry('check', {rule: check.rule, status: check.state});
        check.key = witness.key;
        entries.push(witness);
        links.push({from: decision.key, to: witness.key, type: 'DEPENDS_ON'});
        for (const target of check.evidence) {
          assert(active.has(target) || target === action.key, 'Evaluation referenced an inactive record.');
          links.push({from: witness.key, to: target, type: 'DEPENDS_ON'});
        }
      }
      entries.push(decision);
      links.push({from: action.key, to: decision.key, type: 'VERIFIED_BY'});
      cut.current[action.key] = decision.key;
    }
    this.putEntries(entries, bulk);
    this.link(links, bulk);
    const verified = this.checkedOrders(cut);
    assert(verified.length === cut.actions.length && verified.every(order => order.coverage),
      'The proposed cut did not pass dependency verification.');
    cut.totals = totals(verified);
    cut.revision = key();
    // WASM has no transaction block. A cut becomes visible in one final statement.
    // Incomplete writes are unreachable from the prior cut and use fresh IDs on retry.
    this.query('CREATE (:Cut {seq:$seq, body:$body})', {seq: cut.step, body: canonical(cut)}, true);
  }

  source(facts, logical) {
    const matches = facts.filter(row => row.body.source_id === logical);
    assert(matches.length === 1, 'The evidence version is missing or ambiguous.');
    return matches[0];
  }

  async apply(command, options = {}) {
    const cuts = this.cuts();
    const head = cuts.at(-1);
    assert(head, 'Start a session.');
    if (cuts.some(row => canonical(row.command) === canonical(command))) return this.snapshot();
    const {type} = command;
    const facts = this.entries(head.active);
    const orders = this.checkedOrders(head);
    assert(orders.every(order => order.coverage), 'Dependency coverage is incomplete. The last verified cut stays saved.');
    const cut = {...head, step: head.step + 1, at: options.at ?? advance(head.at), command,
      active: [...head.active], current: {...head.current}, revoked: [...head.revoked], impact: null};
    let candidateKeys;
    if (type === 'SECOND_APPROVAL') {
      const action = this.entries(head.actions).find(row => row.body.payload.order_id === 'OC101');
      assert(action, 'OC101 is required for this intervention.');
      if (!options.hypothesis) throw Error('Approvals are available only in a hypothetical copy.');
      const original = facts.find(row => row.kind === 'approval' && row.body.proposal_id === action.body.proposal_id);
      const approval = entry('approval', {...original.body, approval_id: key(), actor_id: 'approver_b',
        authority_version_id: 'authority-approver_b-v1', valid_from: cut.at, valid_to: null, ...options.approval});
      this.putEntries([approval]);
      cut.active.push(approval.key);
      candidateKeys = [action.key];
    } else if (type === 'NO_INTERVENTION' && options.hypothesis) {
      candidateKeys = head.actions;
    } else {
      const logical = {REVOKE_ALFA: 'certificate-supplier-a', REVOKE_BETA: 'certificate-supplier-b',
        RENEW_ALFA_SHARED: 'certificate-supplier-a', POLICY_V2: 'policy-operations',
        PREVIEW_THRESHOLD: 'policy-operations'}[type];
      assert(logical, 'Unsupported evidence change.');
      const prior = this.source(facts, logical);
      cut.impact = this.impact(prior.body.source_version_id);
      assert(cut.impact.complete, 'Impact coverage is incomplete. The active cut remains saved.');
      candidateKeys = cut.impact.rows.map(row => row.action);
      if (type === 'REVOKE_ALFA' || type === 'REVOKE_BETA') {
        cut.revoked.push(prior.key);
      } else {
        let body;
        if (type === 'POLICY_V2') {
          const draft = this.fixture.sources.find(row => row.source_version_id === this.fixture.policy_v2);
          body = {...draft, valid_from: cut.at, supersedes: prior.body.source_version_id};
        } else if (type === 'PREVIEW_THRESHOLD') {
          assert(options.hypothesis && Number.isSafeInteger(command.cents) && command.cents >= 0 && command.cents <= 100000,
            'Threshold must be an exact cent amount in a hypothetical copy.');
          body = {...prior.body, source_version_id: logical + '-hypothesis-' + command.cents, valid_from: cut.at,
            supersedes: prior.body.source_version_id, data: {...prior.body.data, second_approval_above_cents: command.cents}};
        } else {
          assert(cut.revoked.includes(prior.key), 'Revoke Alfa before renewing the shared certificate.');
          body = {...prior.body, source_version_id: 'certificate-supplier-a-v2', valid_from: cut.at,
            supersedes: prior.body.source_version_id, data: {...prior.body.data, display_name: 'Fictional Alfa renewal'}};
        }
        const replacement = entry('source', body);
        this.putEntries([replacement]);
        cut.active = cut.active.filter(id => id !== prior.key).concat(replacement.key);
      }
    }
    if (options.full) candidateKeys = head.actions;
    await this.publish(cut, candidateKeys, new Map(orders.map(row => [row.action, row])), options.bulk);
    return this.snapshot();
  }

  async fingerprint() {
    return digest(this.snapshot());
  }

  async hypothetical(step, operation) {
    const before = await this.fingerprint();
    const source = this.cuts();
    assert(source[step], 'Select an existing base cut.');
    const db = this.createMemory();
    try {
      const copy = new PurchaseGraph(db, this.fixture, this.createMemory);
      await copy.open();
      for (const cut of source.slice(1, step + 1)) await copy.apply(cut.command);
      const result = await operation(copy);
      assert(before === await this.fingerprint(), 'The source changed during the hypothesis.');
      return {result, source_step: step, source_hash: before, current_step: source.at(-1).step};
    } finally { db.free(); }
  }

  async evidenceIssue(kind) {
    const head = this.cuts().at(-1);
    const prior = this.source(this.entries(head.active), 'certificate-supplier-a');
    if (kind === 'missing-link') {
      const order = this.snapshot().orders.find(row => row.order_id === 'OC104');
      const path = order.paths.find(row => row.evidence === prior.key);
      this.query('MATCH (c:CheckResult {key:$check})-[r:DEPENDS_ON]->(e:Entry {key:$evidence}) DELETE r',
        {check: path.check, evidence: prior.key}, true);
      return {state: this.snapshot(), impact: this.impact(prior.body.source_version_id)};
    }
    assert(['missing-source', 'conflicting-source'].includes(kind), 'Choose a listed evidence issue.');
    const cut = {...head, step: head.step + 1, command: {type: 'EVIDENCE_ISSUE', kind},
      current: {...head.current}, active: head.active.filter(id => id !== prior.key), impact: null};
    if (kind === 'conflicting-source') {
      const conflict = entry('source', {...prior.body, source_version_id: prior.body.source_version_id + '-conflict'});
      this.putEntries([conflict]);
      cut.active.push(prior.key, conflict.key);
    }
    await this.publish(cut, cut.actions);
    return {state: this.snapshot()};
  }
}
