"""Audit the static lab in Chromium with a local axe-core 4.11.0 distribution."""
from argparse import ArgumentParser
import json
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

from browser_suite import CHROMIUM, serve, wait_step


def inspect(page, source):
    page.evaluate(source)
    return page.evaluate("""async () => {
      if (axe.version !== '4.11.0') throw Error('Expected axe-core 4.11.0');
      const tags = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];
      const result = await axe.run(document, {runOnly: {type: 'tag', values: tags}});
      return {passed_rules: result.passes.length,
        incomplete: result.incomplete.map(item => item.id),
        violations: result.violations.map(item => ({id: item.id,
          targets: item.nodes.map(node => node.target)}))};
    }""")


def run(browser, base, source):
    results = {}
    for width in (390, 1280):
        page = browser.new_page(viewport={"width": width, "height": 840})
        try:
            for case in ("purchase", "devops", "document"):
                page.goto(f"{base}/?case={case}&storage=memory")
                if case == "purchase":
                    wait_step(page, 2)
                else:
                    expect(page.locator("#native-results table")).to_be_visible()
                name = f"{case}-{width}"
                results[name] = inspect(page, source)
                if case == "purchase":
                    page.get_by_role("button", name="Propose OC101").click()
                    expect(page.locator("#proposal-result")).to_contain_text("OC101 at T2")
                    page.get_by_role("link", name="Inspect a receipt", exact=True).click()
                    expect(page.locator("#receipt-result")).to_contain_text("OC102")
                    page.get_by_role("link", name="Compare architectures", exact=True).click()
                    expect(page.get_by_role("table", name="All benchmark attempts")).to_be_visible()
                else:
                    page.locator("#native-results summary").click()
                results[name + "-expanded"] = inspect(page, source)
                if case != "purchase":
                    page.get_by_role("button", name="Start interactive case").click()
                    expect(page.get_by_label("Proposed action")).to_be_focused()
                    option = "production-39" if case == "devops" else "v2"
                    page.get_by_label("Proposed action").select_option(option)
                    page.get_by_role("button", name="Propose action").click()
                    expect(page.locator(f'[data-proposal="{option}"]')).to_be_visible()
                    page.get_by_role("button", name="Apply evidence").click()
                    expect(page.locator("#domain-status")).to_contain_text("Cut 1")
                    page.locator("#domain-trace > summary").click()
                    page.locator("#domain-history summary").first.click()
                    results[name + "-interactive"] = inspect(page, source)
                    page.locator("#native-domain-effect > summary").click()
                    expect(page.locator("#domain-effect-summary code")).to_be_visible()
                    results[name + "-native-receipt"] = inspect(page, source)
                else:
                    page.locator("#equivalent-engines > summary").click()
                    page.get_by_label("Generated graph size").select_option("100000")
                    page.locator("#native-retry > summary").click()
                    expect(page.locator("#native-retry-result code")).to_be_visible()
                    results[name + "-paired-benchmark"] = inspect(page, source)
        finally:
            page.close()
    return results


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("axe_script", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    with serve() as base, sync_playwright() as p, p.chromium.launch(executable_path=CHROMIUM) as browser:
        results = run(browser, base, args.axe_script.read_text())
    args.output.write_text(json.dumps(results, indent=2) + "\n")
    raise SystemExit(any(row["violations"] or row["incomplete"] for row in results.values()))
