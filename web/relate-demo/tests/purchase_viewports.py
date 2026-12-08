"""Exercise the purchasing challenge and saved graph at the five target viewport sizes."""
from argparse import ArgumentParser
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

from browser_suite import CHROMIUM, serve, wait_step


VIEWPORTS = ((1920, 1080), (1440, 900), (1366, 768), (1280, 720), (390, 844))
PREFIX = "/Proofgate-relate/"
PROMPT = "Two orders. One renewed certificate. How much of $830 can proceed?"
ORDERS = {
    2: {
        "OC101": ("45000", "BLOCKED", "APPROVAL_REQUIRED|CERTIFICATE_REVOKED"),
        "OC102": ("25000", "VALIDATED", ""),
        "OC103": ("30000", "VALIDATED", ""),
        "OC104": ("38000", "BLOCKED", "CERTIFICATE_REVOKED"),
    },
    3: {
        "OC101": ("45000", "BLOCKED", "APPROVAL_REQUIRED"),
        "OC102": ("25000", "VALIDATED", ""),
        "OC103": ("30000", "VALIDATED", ""),
        "OC104": ("38000", "VALIDATED", ""),
    },
}


def inspect_orders(page, cut):
    total_eligible, total_held = {2: ("55000", "83000"), 3: ("93000", "45000")}[cut]
    expect(page.locator('[data-total=VALIDATED]')).to_have_attribute("data-cents", total_eligible)
    expect(page.locator('[data-total=BLOCKED]')).to_have_attribute("data-cents", total_held)
    expect(page.locator("#orders [data-order]")).to_have_count(4)
    decisions = {}
    for order, (cents, state, causes) in ORDERS[cut].items():
        button = page.locator(f"[data-order={order}]")
        expect(button).to_have_attribute("data-cents", cents)
        expect(button).to_have_attribute("data-state", state)
        expect(button).to_have_attribute("data-causes", causes)
        decisions[order] = button.get_attribute("data-decision")
    assert all(decisions.values()) and len(set(decisions.values())) == 4, decisions
    return decisions


def expect_no_overflow(page):
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), page.viewport_size


def expect_renewal(page):
    expect(page.locator("#challenge-copy")).to_contain_text("$380.00 became eligible. $450.00 remains on hold.")
    evidence = page.locator("#challenge-evidence")
    expect(evidence).to_contain_text("OC101 still needs a second approval")
    expect(evidence).to_contain_text("OC102 and OC103 were unchanged.")
    expect(page.locator("#challenge-impact")).to_be_visible()


def run_impact(page, source, affected, independent):
    page.get_by_label("Evidence version", exact=True).select_option(source)
    page.get_by_role("button", name="Run impact query").click()
    result = page.locator("#impact-result")
    expect(result.get_by_role("heading")).to_contain_text(source)
    expect(result).to_contain_text("Orders to recheck: " + affected)
    expect(result).to_contain_text("Independent at this cut: " + independent)
    statement, parameters = result.locator("pre").inner_text().split("\n\n", 1)
    assert "MATCH" in statement and "DEPENDS_ON" in statement and "$source" in statement, statement
    return json.loads(parameters)


def inspect_evidence(page, decisions):
    page.locator("#challenge-impact").click()
    expect(page.get_by_role("button", name="Run impact query")).to_be_visible()
    page.locator("[data-order=OC101]").click()
    expect(page.locator("#causes")).to_contain_text("Second approval required")
    routes = page.locator("#routes")
    routes.locator("summary", has_text="policy").click()
    expect(routes.get_by_text("policy-operations-v2", exact=True)).to_be_visible()
    expect(routes.get_by_text("Second approval above $400.00", exact=True)).to_be_visible()
    routes.locator("summary", has_text="certificate").click()
    expect(routes.get_by_role("list", name="OC101 → Decision → certificate → certificate-supplier-a-v2")).to_be_visible()

    alfa = run_impact(page, "certificate-supplier-a-v2", "OC101, OC104", "OC102, OC103")
    beta = run_impact(page, "certificate-supplier-b-v1", "OC102", "OC101, OC103, OC104")
    assert alfa["source"] != beta["source"], (alfa, beta)
    assert set(alfa["decisions"]) == set(beta["decisions"]) == set(decisions.values()), (alfa, beta)
    run_impact(page, "certificate-supplier-a-v2", "OC101, OC104", "OC102, OC103")
    expect_no_overflow(page)


def observe_page(page, responses, failures):
    page.on("response", lambda response: responses.append(
        (response.url, response.status, response.headers.get("content-type", ""))))
    page.on("requestfailed", lambda request: failures.append((request.url, request.failure)))
    page.on("pageerror", lambda error: failures.append(str(error)))


def verify_assets(base, responses, failures):
    assert not failures, failures
    bad = [response for response in responses
           if not response[0].startswith(base + PREFIX) or not 200 <= response[1] < 400]
    assert not bad, bad
    loaded = {urlsplit(url).path.removeprefix(PREFIX): (status, mime)
              for url, status, mime in responses if status == 200}
    required = {"style.css", "app.js", "worker.js", "inputs.json", "relate/relate.js", "relate/relate_bg.wasm"}
    assert required <= loaded.keys(), required - loaded.keys()
    assert loaded["relate/relate_bg.wasm"][1].split(";")[0] == "application/wasm", loaded


def exercise_viewport(playwright, base, width, height, output):
    target = base + PREFIX
    viewport = {"width": width, "height": height}
    label = f"{width}x{height}"
    responses, failures = [], []
    with TemporaryDirectory(prefix="proofgate-purchase-profile-") as profile:
        context = playwright.chromium.launch_persistent_context(
            profile, executable_path=CHROMIUM, viewport=viewport)
        try:
            page = context.pages[0]
            observe_page(page, responses, failures)
            page.goto(target)
            wait_step(page, 2)
            expect(page.get_by_role("heading", name=PROMPT, exact=True)).to_be_visible()
            expect(page.locator("#storage")).to_contain_text("OPFS")
            workspace = page.locator("#workspace")
            session = workspace.get_attribute("data-session")
            initial_revision = workspace.get_attribute("data-revision")
            before = inspect_orders(page, 2)
            expect_no_overflow(page)
            page.screenshot(path=output / f"{label}-opening.png", animations="disabled")

            prediction = page.locator('[name=prediction][value="38000"]')
            prediction.check()
            expect(prediction).to_be_checked()
            page.get_by_role("button", name="Reveal and renew Alfa").click()
            wait_step(page, 3)
            expect(page.locator("#challenge-copy")).to_contain_text("Your prediction matched")
            expect_renewal(page)
            after = inspect_orders(page, 3)
            assert {order for order in before if before[order] != after[order]} == {"OC101", "OC104"}
            revision = workspace.get_attribute("data-revision")
            assert session and initial_revision and revision and revision != initial_revision
            expect(workspace).to_have_attribute("data-session", session)
            expect(workspace).to_have_attribute("data-effects", "0")
            expect(workspace).to_have_attribute("data-receipts", "0")
            expect_no_overflow(page)
            page.screenshot(path=output / f"{label}-renewal.png", animations="disabled")

            inspect_evidence(page, after)
            page.reload()
            wait_step(page, 3)
            expect(workspace).to_have_attribute("data-revision", revision)
            expect(workspace).to_have_attribute("data-session", session)
            expect_renewal(page)
            assert inspect_orders(page, 3) == after
        finally:
            context.close()

        context = playwright.chromium.launch_persistent_context(
            profile, executable_path=CHROMIUM, viewport=viewport)
        try:
            page = next((tab for tab in context.pages if tab.url.split("#", 1)[0] == target), context.pages[0])
            for tab in context.pages:
                if tab != page:
                    tab.close()
            if page.url.split("#", 1)[0] != target:
                page.goto(target)
            wait_step(page, 3)
            workspace = page.locator("#workspace")
            expect(workspace).to_have_attribute("data-revision", revision)
            expect(workspace).to_have_attribute("data-session", session)
            expect(page.locator("#storage")).to_contain_text("OPFS")
            expect_renewal(page)
            assert inspect_orders(page, 3) == after
            page.get_by_label("Decision timeline").select_option("2")
            wait_step(page, 2)
            expect(workspace).to_have_attribute("data-revision", initial_revision)
            assert inspect_orders(page, 2) == before
            page.get_by_role("button", name="Back to latest").click()
            wait_step(page, 3)
            expect(workspace).to_have_attribute("data-revision", revision)
            assert inspect_orders(page, 3) == after
            page.locator("#restart-challenge").click()
            wait_step(page, 2)
            expect(workspace).not_to_have_attribute("data-session", session)
            expect(page.get_by_role("heading", name=PROMPT, exact=True)).to_be_visible()
            expect(page.locator('[name=prediction]:checked')).to_have_count(0)
            assert inspect_orders(page, 2) != before
        finally:
            context.close()
    verify_assets(base, responses, failures)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new directory for screenshots")
    output = parser.parse_args().output
    output.mkdir(mode=0o700)
    with serve() as base, sync_playwright() as playwright:
        for width, height in VIEWPORTS:
            exercise_viewport(playwright, base, width, height, output)
            print(f"{width}x{height}: prediction, renewal, Cypher, subpath assets and saved graph passed.", flush=True)


if __name__ == "__main__":
    main()
