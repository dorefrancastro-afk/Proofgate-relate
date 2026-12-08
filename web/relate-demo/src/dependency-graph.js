const PATHS = 'MATCH p = (root:RuntimeComponent {lock_path:\'\'})-[:REQUIRES*1..16]->(target:RuntimeComponent)\n'
  + 'WHERE target.name = $name\nRETURN DISTINCT root.artifact AS artifact, '
  + '[n IN nodes(p) | n.name + \' \' + n.version] AS path ORDER BY artifact, path';

const IMPACT = 'MATCH (root:RuntimeComponent {lock_path:\'\'})-[:REQUIRES*1..16]->(target:RuntimeComponent)\n'
  + 'WHERE target.name = $name AND target.version IN $affected\n'
  + 'RETURN DISTINCT root.artifact AS artifact ORDER BY artifact';

export class DependencyGraph {
  constructor(db, inputs) {
    this.db = db;
    this.inputs = inputs;
    const nodes = [], edges = [];
    for (const {id: artifact, packages} of inputs.artifacts) {
      for (const {path, name, version, requires} of packages) {
        const id = artifact + '/' + path;
        nodes.push({id, artifact, path, name, version});
        edges.push(...requires.map(child => ({parent: id, child: artifact + '/' + child})));
      }
    }
    this.query('UNWIND $nodes AS n CREATE (:RuntimeComponent '
      + '{id:n.id,artifact:n.artifact,lock_path:n.path,name:n.name,version:n.version})', {nodes});
    this.query('UNWIND $edges AS e MATCH (a:RuntimeComponent {id:e.parent}), (b:RuntimeComponent {id:e.child}) '
      + 'CREATE (a)-[:REQUIRES]->(b)', {edges});
  }

  query(cypher, parameters) {
    const result = JSON.parse(this.db.execute(cypher, JSON.stringify(parameters)));
    if (result.error || !Array.isArray(result.rows)) throw Error(result.error || 'Could not read the dependency graph.');
    return result.rows;
  }

  snapshot(published) {
    const {artifacts, advisory, package: name, range, affected} = this.inputs;
    const parameters = {name, affected};
    const selected = published ? this.query(IMPACT, parameters).map(row => row.artifact) : [];
    const paths = this.query(PATHS, {name});
    const versions = artifacts.map(({id, source, packages}) => {
      const closurePaths = paths.filter(row => row.artifact === id).map(row => row.path);
      const root = packages.find(node => node.path === '');
      const releasedAfter = source.published_at > advisory.published_at;
      const state = selected.includes(id) ? 'On hold'
        : releasedAfter && !published ? 'Released later' : 'Eligible in this check';
      return {id, label: root.name + ' ' + root.version, source, state, releasedAfter, paths: closurePaths};
    });
    return {published, advisory, name, range, selected, versions, query: IMPACT, parameters};
  }
}
