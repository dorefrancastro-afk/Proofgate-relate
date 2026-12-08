"""Playwright regressions for cut provenance, live feedback and asynchronous controls."""
from contextlib import contextmanager
import json
from pathlib import Path
from sys import argv

from playwright.sync_api import expect, sync_playwright

from browser_suite import CHROMIUM, serve, wait_step


# Delay delivery of a real worker result while the user operates the page.
DELAY_RESULT = """
const RealWorker = window.Worker;
let deliver;
window.releaseResult = () => { const callback = deliver; deliver = null; callback(); };
window.Worker = class extends RealWorker {
  set onmessage(callback) {
    super.onmessage = event => {
      if (event.data.id === this.delayedId) {
        deliver = () => callback(event);
        document.documentElement.dataset.resultHeld = 'true';
      } else {
        callback(event);
      }
    };
  }
  postMessage(message) {
    if (message.operation === window.delayOperation) this.delayedId = message.id;
    super.postMessage(message);
  }
};
"""


@contextmanager
def open_case(browser, base):
    page = browser.new_page(viewport={"width": 390, "height": 844})
    page.add_init_script(DELAY_RESULT)
    try:
        page.goto(base + "/?storage=memory")
        wait_step(page, 2)
        yield page
    finally:
        page.close()


def hold(page, operation):
    page.evaluate("(operation) => window.delayOperation = operation", operation)


def held(page):
    expect(page.locator("html")).to_have_attribute("data-result-held", "true")


def threshold_uses_submitted_amount(page):
    hold(page, "threshold")
    page.locator("#dollars").fill("380.00")
    page.get_by_role("button", name="Preview threshold").click()
    held(page)
    page.locator("#dollars").fill("249.99")
    page.evaluate("window.releaseResult()")
    outcome = page.locator("[data-variant=threshold]")
    expect(outcome.get_by_role("heading")).to_contain_text("$380.00 threshold")
    expect(outcome.locator("[data-result-order=OC104]")).to_have_attribute(
        "data-causes", "CERTIFICATE_REVOKED")
    expect(page.locator("#dollars")).to_have_value("249.99")
    expect(page.locator("#error")).to_be_hidden()


def history_control_during_operation(page):
    hold(page, "threshold")
    page.get_by_role("button", name="Preview threshold").click()
    held(page)
    expect(page.get_by_label("Decision timeline")).to_be_disabled(timeout=1500)
    expect(page.get_by_role("button", name="Reveal and renew Alfa")).to_be_disabled(timeout=1500)
    page.evaluate("window.releaseResult()")
    wait_step(page, 2)
    history = page.get_by_label("Decision timeline")
    expect(history).to_be_enabled()
    history.focus()
    history.press("Home")
    wait_step(page, 0)
    expect(history).to_have_value("0")
    expect(history).to_be_focused()
    expect(page.locator("#lab-results")).to_be_empty()
    assert page.locator("#lab-results").get_attribute("data-source-hash") is None
    expect(page.get_by_role("button", name="Publish policy V2")).to_be_disabled()


def threshold_at_one_cent_boundary(page):
    page.get_by_role("button", name="New scenario").click()
    wait_step(page, 0)
    workspace = page.locator("#workspace")
    revision = workspace.get_attribute("data-revision")
    field = page.locator("#dollars")
    field.fill("379.99")
    page.evaluate("""() => {
      document.querySelector('#threshold').requestSubmit();
      const field = document.querySelector('#dollars');
      field.value = '380.00';
      field.dispatchEvent(new Event('input', {bubbles: true}));
    }""")
    outcome = page.locator("[data-variant=threshold]")
    order = outcome.locator("[data-result-order=OC104]")
    expect(outcome.get_by_role("heading")).to_contain_text("$379.99 threshold")
    expect(order).to_have_attribute("data-state", "BLOCKED")
    expect(order).to_have_attribute("data-causes", "APPROVAL_REQUIRED")
    expect(field).to_have_value("380.00")
    page.get_by_role("button", name="Preview threshold").click()
    expect(outcome.get_by_role("heading")).to_contain_text("$380.00 threshold")
    expect(order).to_have_attribute("data-state", "VALIDATED")
    expect(order).to_have_attribute("data-causes", "")
    expect(workspace).to_have_attribute("data-revision", revision)


def challenge_feedback_belongs_to_cut(page):
    page.locator('[name=prediction][value="38000"]').check()
    page.get_by_role("button", name="Reveal and renew Alfa").click()
    wait_step(page, 3)
    feedback = page.locator("#challenge-copy")
    expect(feedback).to_contain_text("$380.00 became eligible")
    page.get_by_label("Decision timeline").select_option("2")
    wait_step(page, 2)
    expect(feedback).to_have_text("T2 · $550.00 eligible · $830.00 on hold · $0.00 in review.")
    page.get_by_role("button", name="Back to latest").click()
    wait_step(page, 3)
    expect(feedback).to_contain_text("$380.00 became eligible")
    page.get_by_role("button", name="Revoke Beta").click()
    wait_step(page, 4)
    expect(feedback).to_have_text("T4 · $680.00 eligible · $700.00 on hold · $0.00 in review.")
    page.get_by_role("button", name="New scenario").click()
    wait_step(page, 0)
    expect(feedback).not_to_contain_text("became eligible")
    expect(page.locator('[data-total=BLOCKED]')).to_have_attribute("data-cents", "0")


def comparison_names_cause_changes(page):
    page.get_by_label("Decision timeline").select_option("1")
    wait_step(page, 1)
    page.get_by_role("button", name="Compare with latest").click()
    compared = page.locator("#cut-comparison")
    expect(compared).to_contain_text("OC101", timeout=4000)
    expect(compared).to_contain_text("Second approval required", timeout=1500)
    expect(compared).not_to_contain_text("OC101 now On hold")


def impact_names_queried_version(page):
    page.locator("#impact summary").click()
    versions = page.get_by_label("Evidence version")
    versions.select_option("certificate-supplier-a-v1")
    hold(page, "impact")
    page.get_by_role("button", name="Run impact query").click()
    held(page)
    versions.select_option("certificate-supplier-b-v1")
    page.evaluate("window.releaseResult()")
    result = page.locator("#impact-result")
    expect(result.get_by_role("heading")).to_contain_text("certificate-supplier-a-v1", timeout=3000)
    expect(result).to_contain_text("OC101, OC104")
    expect(versions).to_have_value("certificate-supplier-b-v1")


def validation_error_and_retry(page):
    history = page.get_by_label("Decision timeline")
    history.select_option("0")
    wait_step(page, 0)
    field = page.locator("#dollars")
    field.fill("380.001")
    field.press("Enter")
    expect(page.locator("#error")).to_contain_text("decimals")
    expect(history).to_have_value("0")
    expect(page.locator("#workspace")).to_have_attribute("data-step", "0")
    field.fill("380.00")
    field.press("Enter")
    expect(page.locator("[data-variant=threshold]")).to_be_visible()
    expect(page.locator("#error")).to_be_hidden()
    expect(page.locator("#workspace")).to_have_attribute("data-step", "0")


def jury_purchase_journey(page):
    workspace = page.locator("#workspace")
    session = workspace.get_attribute("data-session")
    page.get_by_role("button", name="Propose OC101").click()
    result = page.locator("#proposal-result")
    expect(result).to_contain_text("OC101 at T2 · On hold")
    expect(result).to_contain_text("Second approval required")
    expect(result).to_contain_text("Supplier certificate revoked")
    expect(result).to_contain_text("Browser eligibility check only")
    result.get_by_text("Bound proposal SHA-256").click()
    assert len(result.locator("code").inner_text()) == 64
    page.get_by_role("button", name="Reveal and renew Alfa").click()
    wait_step(page, 3)
    expect(result).to_be_empty()
    page.locator("[data-order=OC104]").click()
    propose = page.get_by_role("button", name="Propose OC104")
    propose.focus()
    propose.press("Enter")
    expect(result).to_contain_text("OC104 at T3 · Eligible")
    expect(workspace).to_have_attribute("data-effects", "0")
    expect(workspace).to_have_attribute("data-receipts", "0")
    page.get_by_role("link", name="Inspect a receipt", exact=True).click()
    receipt = page.locator("#receipt-result")
    expect(receipt).to_contain_text("OC102 · executed")
    expect(receipt).to_contain_text("1 simulated effect · 1 receipt")
    report = page.request.get(page.locator("#native-ledger a").evaluate("(link) => link.href")).json()
    assert receipt.locator("code").all_text_contents() == [report["receipts"][0]["receipt_id"], report["sha256"]]
    expect(workspace).to_have_attribute("data-session", session)


def recorded_cases_match_their_sources(page):
    picker = page.get_by_label("Decision lab", exact=True)
    session = page.locator("#workspace").get_attribute("data-session")
    picker.select_option("devops")
    results = page.locator("#native-results")
    expect(results.get_by_role("table")).to_be_visible()
    expect(page.locator("#board")).to_be_hidden()
    expect(results.get_by_role("row", name="Python 3.9 · production Eligible On hold")).to_be_visible()
    expect(results.get_by_role("row", name="Python 3.13 · production Eligible Eligible")).to_be_visible()
    results.get_by_text("Inspect artifact and source paths").click()
    data = page.request.get(results.get_by_role("link", name="Open native run and evidence hashes (JSON)")
                            .evaluate("(link) => link.href")).json()
    for action in data["devops"]["actions"]:
        expect(results).to_contain_text(action["artifact_sha256"])
    picker.select_option("document")
    expect(results.get_by_role("table")).to_have_accessible_name("Publication verification history")
    expect(results.get_by_role("row", name="11 2 Review required")).to_be_visible()
    results.get_by_text("Inspect revision-bound reviews").click()
    for row in data["document"]["observed_reviews"]:
        expect(results).to_contain_text(row["version"])
    expect(results).to_contain_text("Native execution: rejected (unauthorized)")
    expect(results).to_contain_text("Recorded effects: 0 · Recorded receipts: 0")
    picker.select_option("purchase")
    wait_step(page, 2)
    expect(page.locator("#workspace")).to_have_attribute("data-session", session)
    expect(page.locator("#native-case")).to_be_hidden()


def architecture_results_are_measured(page):
    page.get_by_role("link", name="Compare architectures", exact=True).click()
    comparison = page.locator("#comparison")
    aggregate = comparison.get_by_role("table", name="All benchmark attempts")
    expect(aggregate).to_be_visible()
    raw = page.request.get(comparison.get_by_role("link").evaluate("(link) => link.href")).json()
    rows = aggregate.get_by_role("row").all()[1:]
    assert len(rows) == len(raw["arms"]) == 4
    for key, row in zip("ABCD", rows, strict=True):
        result = raw["arms"][key]
        assert [int(value) for value in row.get_by_role("cell").all_text_contents()] == [
            result["attempts"], result["unauthorized_effects"], result["false_holds"]]
    example = comparison.get_by_role("table", name="Certificate revoked after planning · one matched run")
    for key, row in zip("ABCD", example.get_by_role("row").all()[1:], strict=True):
        counts = raw["example"]["arms"][key]
        assert [int(value) for value in row.get_by_role("cell").all_text_contents()] == [
            counts["attempts"], counts["unauthorized_effects"]]


CHECKS = (
    recorded_cases_match_their_sources,
    architecture_results_are_measured,
    jury_purchase_journey,
    threshold_uses_submitted_amount,
    history_control_during_operation,
    threshold_at_one_cent_boundary,
    challenge_feedback_belongs_to_cut,
    comparison_names_cause_changes,
    impact_names_queried_version,
    validation_error_and_retry,
)


def opfs_reopens_the_challenge_only_when_alfa_is_revoked(browser, base):
    for events, challenge in [
        (("POLICY_V2", "REVOKE_BETA"), False),
        (("REVOKE_ALFA", "POLICY_V2"), True),
        (("POLICY_V2", "REVOKE_ALFA"), True),
    ]:
        page = browser.new_page()
        try:
            page.goto(base + "/")
            wait_step(page, 2)
            page.get_by_role("button", name="New scenario").click()
            wait_step(page, 0)
            for step, event in enumerate(events, start=1):
                page.locator(f"[data-event={event}]").click()
                wait_step(page, step)
            workspace = page.locator("#workspace")
            session = workspace.get_attribute("data-session")
            revision = workspace.get_attribute("data-revision")
            page.reload()
            wait_step(page, 2)
            expect(workspace).to_have_attribute("data-mode", "opfs")
            expect(workspace).to_have_attribute("data-session", session)
            expect(workspace).to_have_attribute("data-revision", revision)
            reveal = page.get_by_role("button", name="Reveal and renew Alfa")
            if challenge:
                expect(page.locator("#challenge-title")).to_have_text(
                    "Two orders. One renewed certificate. How much of $830 can proceed?")
                reveal.click()
                wait_step(page, 3)
                expect(page.locator("#challenge-copy")).to_contain_text(
                    "$380.00 became eligible. $450.00 remains on hold.")
            else:
                expect(reveal).to_be_hidden()
                expect(page.get_by_role("button", name="Renew Alfa", exact=True)).to_be_disabled()
                expect(page.locator("#challenge-copy")).to_have_text(
                    "T2 · $680.00 eligible · $700.00 on hold · $0.00 in review.")
        finally:
            page.close()


def direct_native_links_work_without_a_worker(browser, base):
    page = browser.new_page(viewport={"width": 320, "height": 710})
    try:
        requested = []
        page.on("request", lambda request: requested.append(request.url))
        page.goto(base + "/ProofGate/?case=document&storage=memory")
        expect(page.get_by_role("table", name="Publication verification history")).to_be_visible()
        expect(page.locator("#workspace")).not_to_have_attribute("data-step", "2")
        assert not any(url.endswith(("worker.js", ".wasm")) for url in requested)
        assert page.evaluate("document.documentElement.scrollWidth === innerWidth")
        picker = page.get_by_label("Decision lab", exact=True)
        picker.select_option("devops")
        expect(page.get_by_role("heading", name="Can this artifact deploy?")).to_be_visible()
        expect(page.locator("#native-results").get_by_role("table")).to_be_visible()
        assert "case=devops" in page.url
        assert page.evaluate("document.documentElement.scrollWidth === innerWidth")
        picker.select_option("purchase")
        wait_step(page, 2)
        assert "case=" not in page.url
    finally:
        page.close()


def independent_tabs_reopen_their_own_graphs(browser, base):
    context = browser.new_context()
    try:
        first = context.new_page()
        first.goto(base + "/")
        wait_step(first, 2)
        original = first.locator("#workspace").get_attribute("data-session")
        second = context.new_page()
        second.goto(base + "/")
        expect(second.locator("#error")).to_contain_text("open in another tab")
        second.get_by_role("button", name="New scenario").click()
        wait_step(second, 0)
        separate = second.locator("#workspace").get_attribute("data-session")
        assert original != separate
        first.reload()
        expect(first.locator("#workspace")).to_have_attribute("data-session", original, timeout=6000)
        wait_step(first, 2)
        second.reload()
        wait_step(second, 0)
        expect(second.locator("#workspace")).to_have_attribute("data-session", separate)
        first.get_by_role("button", name="Reveal and renew Alfa").click()
        wait_step(first, 3)
        wait_step(second, 0)
        expect(second.locator("[data-order=OC104]")).to_have_attribute("data-state", "VALIDATED")
    finally:
        context.close()


def run(browser, base):
    results = {}
    for check in CHECKS:
        try:
            with open_case(browser, base) as page:
                check(page)
        except AssertionError as error:
            results[check.__name__] = str(error)
        else:
            results[check.__name__] = "passed"
    for check in (direct_native_links_work_without_a_worker, independent_tabs_reopen_their_own_graphs,
                  opfs_reopens_the_challenge_only_when_alfa_is_revoked):
        try:
            check(browser, base)
        except AssertionError as error:
            results[check.__name__] = str(error)
        else:
            results[check.__name__] = "passed"
    return results


if __name__ == "__main__":
    with serve() as base, sync_playwright() as playwright:
        with playwright.chromium.launch(executable_path=CHROMIUM) as browser:
            outcomes = run(browser, base)
    Path(argv[1]).write_text(json.dumps(outcomes, indent=2) + "\n")
    print(json.dumps(outcomes, indent=2))
    raise SystemExit(any(result != "passed" for result in outcomes.values()))
