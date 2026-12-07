import init, {RelateDb} from './relate/relate.js';
import {DomainGraph} from './domain-graph.js';

let graph;
let queue = Promise.resolve();
self.onmessage = ({data}) => {
  queue = queue.then(async () => {
    try {
      let result;
      if (data.operation === 'start') {
        await init();
        const response = await fetch(new URL('./case-inputs.json', import.meta.url));
        if (!response.ok) throw Error('Verified scenario inputs are unavailable.');
        graph = new DomainGraph(new RelateDb(), data.domain, await response.json());
        result = graph.snapshot();
      } else if (data.operation === 'propose') result = graph.propose(data.id);
      else if (data.operation === 'change') result = graph.change(data.key, data.value);
      else throw Error('Unknown local operation.');
      self.postMessage({result});
    } catch (error) {
      graph?.db.free();
      graph = undefined;
      self.postMessage({error: error.message});
    }
  });
};
