"""Matched in-browser Relate runs over the six R2 benchmark cohorts."""
from argparse import ArgumentParser
import json
from pathlib import Path
from statistics import median

from playwright.sync_api import sync_playwright
from proofgate_benchmark.datasets import DEFAULT_SEED, SCALE_COUNTS, scale_dataset

from browser_suite import CHROMIUM, serve, wait_step

MEASURE = """
async ({fixture, warmup, repetitions, serialPair}) => {
  const {default: init, RelateDb} = await import('./relate/relate.js');
  const {PurchaseGraph} = await import('./graph.js');
  await init();
  const memory = () => new RelateDb();
  const samples = [];
  const arms = serialPair ? ['bulk', 'serial'] : ['selective', 'exhaustive'];
  for (let index = -warmup; index < repetitions; index++) {
    let expected;
    for (const strategy of index % 2 ? [...arms].reverse() : arms) {
      const graph = new PurchaseGraph(memory(), fixture, memory);
      try {
        await graph.open();
        const previous = {...graph.metrics};
        const start = performance.now();
        const result = await graph.apply({type: 'POLICY_V2'}, {
          full: strategy === 'exhaustive', bulk: strategy !== 'serial',
        });
        const elapsed_ms = performance.now() - start;
        const projection = JSON.stringify(result.orders.map(order => [order.order_id, order.state, order.active_causes]));
        if (expected !== undefined && expected !== projection) throw Error('Different benchmark decisions');
        expected = projection;
        if (result.effects || result.receipts) throw Error('Unexpected browser effect');
        samples.push({strategy, warmup: index < 0, repetition: index,
          elapsed_ms, outcomes: result.totals, impacted: result.impact.related.length,
          ...Object.fromEntries(Object.entries(graph.metrics).map(([key, value]) => [key, value - previous[key]]))});
      } finally { graph.db.free(); }
    }
  }
  return samples;
}
"""


def cohort(size, affected):
    dataset = scale_dataset(size, affected, seed=DEFAULT_SEED)
    document = dataset.dataset_document
    event = dataset.event_sequence_document["event"]
    return {"version": "r3-1", "fictional": True, "fixture_sha256": dataset.dataset_hash,
            "time": document["clock"]["t0"], "proposals": document["proposals"],
            "approvals": document["approvals"], "sources": document["sources"],
            "initial_source_versions": document["initial_source_version_ids"],
            "policy_v2": event["source_version_id"], "checks": document["required_checks"]}


def summary(rows):
    arms = {}
    for strategy in sorted({row["strategy"] for row in rows}):
        samples = [row for row in rows if row["strategy"] == strategy and not row["warmup"]]
        elapsed = [row["elapsed_ms"] for row in samples]
        arms[strategy] = {"median_ms": median(elapsed), "min_ms": min(elapsed), "max_ms": max(elapsed),
                          "queries": median(row["queries"] for row in samples),
                          "evaluated": median(row["evaluated"] for row in samples)}
    return arms


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    result = {"seed": DEFAULT_SEED, "warmup": 1, "repetitions": 3, "cohorts": []}
    with serve() as base, sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=CHROMIUM)
        result["chromium"] = browser.version
        page = browser.new_page()
        page.goto(base + "/?storage=memory")
        wait_step(page, 2)
        cells = [(size, affected, False) for size, counts in SCALE_COUNTS.items() for affected in counts]
        for size, affected, serial_pair in [*cells, (10, 5, True)]:
            fixture = cohort(size, affected)
            rows = page.evaluate(MEASURE, {"fixture": fixture, "warmup": 1, "repetitions": 3, "serialPair": serial_pair})
            assert all(row["impacted"] == affected for row in rows), (size, affected, rows)
            result["cohorts"].append({"orders": size, "affected": affected, "dataset_sha256": fixture["fixture_sha256"],
                                      "kind": "batching" if serial_pair else "selection",
                                      "summary": summary(rows), "samples": rows})
            args.output.write_text(json.dumps(result, indent=2) + "\n")
            print(size, affected, summary(rows), flush=True)
        browser.close()


if __name__ == "__main__":
    main()
