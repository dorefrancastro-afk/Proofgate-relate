import {readFileSync} from 'node:fs';
import {execFileSync} from 'node:child_process';
import init, {RelateDb} from '../node_modules/@relate/relate-wasm/relate.js';
import {PurchaseGraph} from '../src/graph.js';

const bytes = readFileSync(new URL('../node_modules/@relate/relate-wasm/relate_bg.wasm', import.meta.url));
await init({module_or_path: bytes});
export const fixture = JSON.parse(execFileSync('python3', ['-B', '-c', 'import build, json; print(json.dumps(build.project()))']));
export const memory = () => new RelateDb();
export function open(f = fixture) {
  const db = memory();
  return {db, graph: new PurchaseGraph(db, f, memory)};
}
