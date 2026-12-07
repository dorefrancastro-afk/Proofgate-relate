"""Check displayed benchmark values and native receipts against local source artifacts."""
from argparse import ArgumentParser
import json
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

from browser_suite import CHROMIUM, serve


def exercise(browser, base):
    page = browser.new_page(viewport={"width": 390, "height": 850})
    try:
        page.goto(base + "/?case=devops")
        page.locator("#equivalent-engines > summary").click()
        results = page.locator("#equivalent-results")
        selector = page.get_by_label("Generated graph size")
        expect(selector).to_be_visible()
        raw = page.request.get(base + "/equivalent-engines.json").json()
        for cell in raw["cells"]:
            selector.select_option(str(cell["nodes"]))
            expect(results).to_contain_text(f"{cell['affected']} of {cell['actions']} actions affected")
            expect(results.locator("code")).to_have_text(cell["sha256"]["selection_sha256"])
            for key, label in [("sqlite", "SQLite"), ("relate", "Relate")]:
                values = cell["engines"][key]["median_ms"]
                row = results.get_by_role("row", name=label, exact=False)
                assert row.get_by_role("cell").all_text_contents() == [
                    f"{values[name]:.3f}" for name in ("impact", "selective", "full")]
        assert page.evaluate("document.documentElement.scrollWidth === innerWidth")
        page.locator("#native-retry > summary").click()
        retry = page.locator("#native-retry-result")
        receipt = page.request.get(base + "/native-retry.json").json()
        expect(retry).to_contain_text("Retry: EXISTING · Reopened gateway: EXISTING")
        expect(retry.locator("code")).to_have_text(receipt["recovered_receipt"]["receipt_id"])
        domain_receipts = {}
        run = page.request.get(base + "/final-domain-effects.json").json()
        for domain in ("devops", "document"):
            page.get_by_label("Decision lab", exact=True).select_option(domain)
            panel = page.locator("#native-domain-effect")
            panel.locator("summary").first.click()
            native = run["domains"][domain]
            recovered = native["steps"][-1]["receipt"]["receipt_id"]
            expect(panel.locator("#domain-effect-summary code")).to_have_text(recovered)
            expect(panel.locator("#domain-effect-summary")).to_contain_text("execute · CREATED / execute · EXISTING / recover · EXISTING")
            assert native["effect_count"] == native["receipt_count"] == 1
            domain_receipts[domain] = recovered
        return {"native_domain_receipts": domain_receipts, "matched_scales": [cell["nodes"] for cell in raw["cells"]],
                "native_purchase_outcomes": receipt["outcomes"], "native_purchase_receipt": receipt["recovered_receipt"]["receipt_id"]}
    finally:
        page.close()


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    with serve() as base, sync_playwright() as p, p.chromium.launch(executable_path=CHROMIUM) as browser:
        result = exercise(browser, base)
    args.output.write_text(json.dumps(result, indent=2) + "\n")
