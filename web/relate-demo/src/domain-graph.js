// A local eligibility exercise. Only the native coordinator can authorize an effect.
export const IMPACT = 'MATCH (p:LabProposal)-[:REQUIRES]->(s:LabSource) WHERE s.id IN $sources '
  + 'RETURN DISTINCT p.id AS proposal ORDER BY proposal';
export const TRACE = 'MATCH (p:LabProposal)-[:HAS_DECISION]->(d:LabDecision)-[:USED]->(v:LabVersion)'
  + '-[:VERSION_OF]->(s:LabSource) RETURN p.id AS proposal, d.cut AS cut, d.state AS state, '
  + 'd.reason AS reason, s.id AS source, v.value AS value, v.digest AS digest ORDER BY cut, proposal, source';

export class DomainGraph {
  constructor(db, domain, inputs) {
    this.db = db;
    this.domain = domain;
    if (!['devops', 'document'].includes(domain)) throw Error('Unknown domain.');
    this.options = inputs[domain];
    this.cut = 0;
    this.settings = domain === 'devops' ? {schedule: 'before'} : {review: 'v1', approval: 'v1'};
    this.sources = this.facts(this.settings);
    for (const [id, version] of Object.entries(this.sources)) {
      this.query('CREATE (:LabSource {id:$id})', {id});
      this.version(id, version);
    }
    this.affected = [];
  }

  query(cypher, params = {}) {
    const result = JSON.parse(this.db.execute(cypher, JSON.stringify(params)));
    if (result.error || !Array.isArray(result.rows)) throw Error(result.error || 'Could not read the case graph.');
    return result.rows;
  }

  facts(settings) {
    if (this.domain === 'devops') {
      return Object.fromEntries(this.options.flatMap(item => [
        ['runtime-' + item.branch, item.support[settings.schedule]],
        ['artifact-' + item.id, {value: item.label, digest: item.artifact}],
      ]));
    }
    const review = this.options.find(row => row.id === settings.review);
    const approval = this.options.find(row => row.id === settings.approval);
    return {review: {value: review.review, digest: review.digest},
      approval: {value: 'Local approval hypothesis ' + approval.id, digest: approval.payload}};
  }

  version(id, version) {
    const key = id + '/' + version.digest;
    const [found] = this.query('MATCH (v:LabVersion {id:$key}) RETURN v.id AS id', {key});
    if (!found) {
      this.query('MATCH (s:LabSource {id:$id}) CREATE (v:LabVersion {id:$key,value:$value,digest:$digest})'
        + '-[:VERSION_OF]->(s)', {id, key, ...version});
    }
  }

  propose(id) {
    const option = this.options.find(row => row.id === id);
    if (!option) throw Error('Choose a supplied proposal.');
    const [exists] = this.query('MATCH (p:LabProposal {id:$id}) RETURN p.id AS id', {id});
    if (!exists) {
      this.query('CREATE (:LabProposal {id:$id,bound:$bound})', {id, bound: option.artifact ?? option.payload});
      const sources = this.domain === 'devops' ? ['artifact-' + id, 'runtime-' + option.branch] : ['review', 'approval'];
      this.query('MATCH (p:LabProposal {id:$id}), (s:LabSource) WHERE s.id IN $sources CREATE (p)-[:REQUIRES]->(s)',
        {id, sources});
      this.decide(option);
    }
    return this.snapshot();
  }

  decide(option) {
    const witnesses = this.query('MATCH (p:LabProposal {id:$id})-[:REQUIRES]->(s:LabSource)'
      + '<-[:VERSION_OF]-(v:LabVersion) WHERE v.id IN $versions RETURN s.id AS source, v.id AS version, '
      + 'v.value AS value, v.digest AS digest, p.bound AS bound ORDER BY source',
    {id: option.id, versions: Object.entries(this.sources).map(([id, v]) => id + '/' + v.digest)});
    if (witnesses.length !== 2) throw Error('Missing or ambiguous evidence for the proposal.');
    const facts = Object.fromEntries(witnesses.map(row => [row.source, row]));
    let state = 'Eligible', reason = 'Bound artifact and runtime support check passed.';
    if (this.domain === 'devops') {
      const status = facts['runtime-' + option.branch].value;
      const artifact = facts['artifact-' + option.id];
      if (artifact.digest !== artifact.bound || !['bugfix', 'security', 'end-of-life'].includes(status)) {
        state = 'Review required'; reason = 'Artifact binding or runtime status is unproven.';
      } else if (status === 'end-of-life') {
        state = 'On hold'; reason = 'The published runtime status is end-of-life.';
      }
    } else {
      const approval = facts.approval.digest === facts.approval.bound;
      const reviewed = facts.review.digest === option.digest && facts.review.value === option.review;
      state = !approval ? 'On hold' : !reviewed ? 'Review required' : 'Eligible';
      reason = [!approval && 'Approval belongs to a different proposal revision.',
        !reviewed && 'Review does not bind this document digest.'].filter(Boolean).join(' ')
        || 'Review and local approval hypothesis bind this revision.';
    }
    const id = option.id + '/' + this.cut;
    this.query('MATCH (p:LabProposal {id:$proposal}) CREATE (p)-[:HAS_DECISION]->'
      + '(d:LabDecision {id:$id,cut:$cut,state:$state,reason:$reason})',
    {id, proposal: option.id, cut: this.cut, state, reason});
    this.query('MATCH (d:LabDecision {id:$id}), (v:LabVersion) WHERE v.id IN $versions CREATE (d)-[:USED]->(v)',
      {id, versions: witnesses.map(row => row.version)});
  }

  change(key, value) {
    const allowed = this.domain === 'devops' ? {schedule: ['before', 'after']} : {review: ['v1', 'v2'], approval: ['v1', 'v2']};
    if (!Object.hasOwn(allowed, key) || !allowed[key].includes(value)) throw Error('Choose a supplied evidence version.');
    if (this.settings[key] === value) return this.snapshot();
    if (this.cut >= 64) throw Error('This session reached 64 evidence changes. Start a new session.');
    const settings = {...this.settings, [key]: value};
    const next = this.facts(settings);
    // A revised upstream file can leave individual branch facts unchanged. Keep their original witnesses.
    const changed = Object.keys(next).filter(id => next[id].value !== this.sources[id].value);
    const affected = this.query(IMPACT, {sources: changed}).map(row => row.proposal);
    this.cut++;
    this.settings = settings;
    this.affected = affected;
    for (const id of changed) {
      this.version(id, next[id]);
      this.sources[id] = next[id];
    }
    for (const id of affected) this.decide(this.options.find(row => row.id === id));
    return this.snapshot();
  }

  snapshot() {
    return {domain: this.domain, cut: this.cut, settings: this.settings, affected: this.affected,
      options: this.options.map(row => ({id: row.id, label: row.label})), rows: this.query(TRACE)};
  }
}
