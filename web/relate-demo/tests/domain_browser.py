"""Exercise the user-driven domain graphs and preserve evidence outside the distribution."""
from argparse import ArgumentParser
import json
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

from browser_suite import CHROMIUM, serve


def propose(page, option):
    page.get_by_label("Proposed action").select_option(option)
    page.get_by_role("button", name="Propose action").click()
    return page.locator(f'[data-proposal="{option}"]')


def change(page, selected, cut):
    page.get_by_label("Evidence change").select_option(selected)
    page.get_by_role("button", name="Apply evidence").click()
    expect(page.locator("#domain-status")).to_contain_text(f"Cut {cut} ·")


def exercise(browser, base, out, width, case):
    page = browser.new_page(viewport={"width": width, "height": 850})
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    try:
        page.goto(base + "/ProofGate/?case=" + case)
        page.get_by_role("button", name="Start interactive case").click()
        expect(page.get_by_label("Proposed action")).to_be_focused(timeout=10000)
        if case == "devops":
            held = propose(page, "production-39")
            expect(held).to_have_attribute("data-state", "Eligible")
            independent = propose(page, "production-313")
            expect(independent).to_have_attribute("data-state", "Eligible")
            change(page, "schedule:after", 1)
            expect(held).to_have_attribute("data-state", "On hold")
            expect(independent).to_have_attribute("data-cut", "0")
            expect(page.locator("#domain-status")).to_contain_text("rechecked: Python 3.9 · production.")
            example = "Python 3.9 · production · cut 1"
            source = "end-of-life"
        else:
            held = propose(page, "v2")
            expect(held).to_have_attribute("data-state", "On hold")
            change(page, "approval:v2", 1)
            expect(held).to_have_attribute("data-state", "Review required")
            change(page, "review:v2", 2)
            expect(held).to_have_attribute("data-state", "Eligible")
            example = "Notice revision 2 · cut 2"
            source = "fixture-document-review-v2"
        page.locator("#domain-trace > summary").click()
        page.locator("#domain-history summary", has_text=example).click()
        expect(page.locator("#domain-history")).to_contain_text(source)
        assert page.evaluate("document.documentElement.scrollWidth === innerWidth")
        page.locator("#interactive-title").scroll_into_view_if_needed()
        page.screenshot(path=out / f"{case}-{width}.png")
        assert errors == [], errors
        return {"width": width, "case": case, "status": page.locator("#domain-status").text_content(),
                "decisions": page.locator("#domain-decisions").inner_text(), "page_errors": errors}
    finally:
        page.close()


def dependency(browser, base, out, width):
    page = browser.new_page(viewport={"width": width, "height": 850})
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    try:
        page.goto(base + "/ProofGate/?case=devops")
        page.locator("#dependency-lab > summary").click()
        status = page.locator("#dependency-status")
        affected = page.locator('[data-artifact="checkout-v4.2.2"]')
        unaffected = page.locator('[data-artifact="checkout-v4.1.0"]')
        replacement = page.locator('[data-artifact="checkout-v4.3.0"]')
        expect(status).to_contain_text("Before the advisory")
        expect(affected).to_have_attribute("data-state", "Eligible in this check")
        expect(replacement).to_have_attribute("data-state", "Released later")
        affected.locator("summary").click()
        page.get_by_role("button", name="Apply advisory").click()
        expect(status).to_contain_text("Relate selected 1 affected release")
        expect(affected).to_have_attribute("data-state", "On hold")
        expect(affected.get_by_role("list").first).to_contain_text("undici 5.28.4")
        expect(unaffected).to_have_attribute("data-state", "Eligible in this check")
        expect(replacement).to_have_attribute("data-state", "Eligible in this check")
        replacement.locator("summary").click()
        expect(replacement.get_by_role("list").first).to_contain_text("undici 5.29.0")
        page.get_by_text("Advisory provenance and impact query", exact=True).click()
        expect(page.get_by_role("link", name="Open GHSA-cxrh-j4jr-qwg3 on GitHub")).to_be_visible()
        assert page.evaluate("document.documentElement.scrollWidth === innerWidth")
        page.locator("#dependency-lab").scroll_into_view_if_needed()
        page.screenshot(path=out / f"dependency-{width}.png")
        page.get_by_role("button", name="Return to before publication").click()
        expect(affected).to_have_attribute("data-state", "Eligible in this check")
        page.get_by_label("Decision lab").select_option("document")
        expect(page.locator("#dependency-lab")).to_be_hidden()
        assert errors == [], errors
    finally:
        page.close()


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    out = parser.parse_args().output
    out.mkdir(parents=True, exist_ok=True)
    with serve() as base, sync_playwright() as p, p.chromium.launch(executable_path=CHROMIUM) as browser:
        rows = [exercise(browser, base, out, width, case) for width in (390, 1280) for case in ("devops", "document")]
        for width in (390, 1280):
            dependency(browser, base, out, width)
    (out / "results.json").write_text(json.dumps(rows, indent=2) + "\n")
