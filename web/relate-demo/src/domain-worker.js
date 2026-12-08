import init, {RelateDb} from './relate/relate.js';
import {DomainGraph} from './domain-graph.js';
import {DependencyGraph} from './dependency-graph.js';

let graph, dependencyDb, dependencyGraph;

async function caseInputs() {
  const response = await fetch(new URL('./case-inputs.json', import.meta.url));
  if (!response.ok) throw Error('Verified scenario inputs are unavailable.');
  return response.json();
}

let queue = Promise.resolve();
self.onmessage = ({data}) => {
  queue = queue.then(async () => {
    try {
      let result;
      if (data.operation === 'start') {
        await init();
        graph = new DomainGraph(new RelateDb(), data.domain, await caseInputs());
        result = graph.snapshot();
      } else if (data.operation === 'dependency') {
        if (!dependencyGraph) {
          await init();
          const inputs = await caseInputs();
          dependencyDb = new RelateDb();
          dependencyGraph = new DependencyGraph(dependencyDb, inputs.transitive);
        }
        result = dependencyGraph.snapshot(data.published);
      } else if (data.operation === 'propose') result = graph.propose(data.id);
      else if (data.operation === 'change') result = graph.change(data.key, data.value);
      else throw Error('Unknown local operation.');
      self.postMessage({result});
    } catch (error) {
      graph?.db.free();
      graph = undefined;
      dependencyDb?.free();
      dependencyDb = dependencyGraph = undefined;
      self.postMessage({error: error.message});
    }
  });
};
