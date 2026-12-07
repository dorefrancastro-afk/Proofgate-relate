import init, {RelateDb} from './relate/relate.js';
import {PurchaseGraph} from './graph.js';
import {dollarsToCents} from './rules.js';

const memory = () => new RelateDb();
let graph, mode, release, fixture;
let queue = Promise.resolve();

async function lease(name) {
  await new Promise((resolve, reject) => {
    const abort = new AbortController();
    const timer = setTimeout(() => abort.abort(), 2200);
    navigator.locks.request(name, {mode: 'exclusive', signal: abort.signal}, () => {
      clearTimeout(timer);
      return new Promise(unlock => { release = unlock; resolve(); });
    }).catch(error => {
      clearTimeout(timer);
      reject(abort.signal.aborted ? Error('This graph is open in another tab. Close that tab and retry.') : error);
    });
  });
}

function close() {
  graph?.db.free();
  graph = undefined;
  release?.();
  release = undefined;
}

async function openPersistent(name) {
  for (const delay of [0, 100, 500]) {
    if (delay) await new Promise(resolve => setTimeout(resolve, delay));
    try {
      return await RelateDb.open('opfs://' + name);
    } catch (error) {
      // Chromium can release OPFS file handles after releasing the web lock.
      if (!String(error).includes('storage locked') || delay === 500) throw error;
    }
  }
}

async function start({name, existing, forceMemory, challenge}) {
  close();
  await init();
  if (!fixture) {
    const response = await fetch(new URL('./inputs.json', import.meta.url));
    if (!response.ok) throw Error('The fictional fixture could not be loaded.');
    fixture = await response.json();
  }
  if (!/^r3_[a-f0-9]{32}$/.test(name)) throw Error('Invalid session identifier.');
  const persistent = !forceMemory && navigator.storage?.getDirectory && navigator.locks;
  let available = Boolean(persistent);
  if (available) {
    try { await navigator.storage.getDirectory(); } catch { available = false; }
  }
  if (existing && !available) throw Error('Saved OPFS storage is unavailable. Retry or start a separate session.');
  try {
    if (available) await lease(name);
    const database = available ? await openPersistent(name) : memory();
    graph = new PurchaseGraph(database, fixture, memory);
    mode = available ? 'opfs' : 'memory';
    await graph.open(existing);
    if (!existing && challenge) {
      await graph.apply({type: 'REVOKE_ALFA'});
      await graph.apply({type: 'POLICY_V2'});
    }
    return {...graph.snapshot(), mode};
  } catch (error) {
    close();
    throw error;
  }
}

const RECOVERY = [
  ['R_NONE', 'No change', []],
  ['R_SECOND_APPROVAL_ONLY', 'Second approval only', ['SECOND_APPROVAL']],
  ['R_RENEW_ONLY', 'Renew Alfa only', ['RENEW_ALFA_SHARED']],
  ['R_BOTH', 'Renew Alfa and add approval', ['RENEW_ALFA_SHARED', 'SECOND_APPROVAL']],
];

async function recovery(step) {
  const base = graph.snapshot(step);
  if (!['REVOKE_ALFA', 'POLICY_V2'].every(type => base.history.some(cut => cut.step <= step && cut.event === type))
      || base.history.some(cut => cut.step <= step && cut.event === 'RENEW_ALFA_SHARED')) {
    throw Error('Select the saved cut where Alfa is revoked and policy V2 is active.');
  }
  const at = new Date(Date.parse(base.at) + 60000).toISOString();
  const alternatives = [];
  let origin;
  for (const [id, label, operations] of RECOVERY) {
    const {result, ...provenance} = await graph.hypothetical(step, async copy => {
      for (const type of operations.length ? operations : ['NO_INTERVENTION']) {
        await copy.apply({type}, {hypothesis: true, at});
      }
      return copy.snapshot();
    });
    origin = provenance;
    alternatives.push({id, label, operations, state: result, delta: result.totals.VALIDATED - base.totals.VALIDATED});
  }
  alternatives.sort((first, second) => second.delta - first.delta || first.operations.length - second.operations.length);
  return {...origin, base, alternatives, hypothetical_time: at};
}

async function handle({operation, args}) {
  if (operation === 'start') return start(args);
  if (operation === 'close') { close(); return null; }
  if (!graph) throw Error('Open a graph first.');
  switch (operation) {
    case 'snapshot': return {...graph.snapshot(args.step), mode};
    case 'proposal': return graph.assessProposal(args.step, args.id);
    case 'impact': return graph.impact(args.version, args.step);
    case 'change': {
      if (graph.snapshot().revision !== args.revision) throw Error('The active cut changed. Refresh before applying the event.');
      return {...await graph.apply({type: args.type}), mode};
    }
    case 'threshold': {
      const cents = dollarsToCents(args.input);
      return graph.hypothetical(args.step, copy => copy.apply({type: 'PREVIEW_THRESHOLD', cents}, {hypothesis: true}));
    }
    case 'recovery': return recovery(args.step);
    case 'evidence': return graph.hypothetical(args.step, copy => copy.evidenceIssue(args.kind));
    default: throw Error('Unknown browser operation.');
  }
}

self.onmessage = ({data}) => {
  queue = queue.then(async () => {
    try {
      self.postMessage({id: data.id, result: await handle(data)});
    } catch (error) {
      self.postMessage({id: data.id, error: String(error.message ?? error)});
    }
  });
};
