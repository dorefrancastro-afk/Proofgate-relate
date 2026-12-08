"""Exercise the distributed product through Chromium, independent of the CSV oracle."""
from argparse import ArgumentParser
from contextlib import contextmanager
import csv
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic

from playwright.sync_api import expect, sync_playwright
from scenarios import EXTRA_THRESHOLDS, SEED

DIST = Path(__file__).resolve().parents[1] / "dist"
FIELDS = ("sequence", "step", "event", "order_id", "amount_cents", "state",
          "active_causes", "revoked_source", "effects", "receipts")
SEQUENCES = {"A": ("REVOKE_ALFA", "POLICY_V2", "RENEW_ALFA_SHARED"),
             "B": ("POLICY_V2", "REVOKE_ALFA", "RENEW_ALFA_SHARED"),
             "C": ("REVOKE_ALFA", "RENEW_ALFA_SHARED"), "D": ("REVOKE_BETA",)}
THRESHOLDS = (20000, 24999, 25000, 25001, 35000, 37999, 38000, 38001, 40000, 44999, 45000, 50000)
VARIANTS = ("R_NONE", "R_SECOND_APPROVAL_ONLY", "R_RENEW_ONLY", "R_BOTH")
CHROMIUM = os.environ.get("CHROMIUM", "/usr/bin/chromium")
TIMEOUT = 30000


class Static(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def translate_path(self, path):
        for prefix in ("/Proofgate-relate", "/ProofGate"):
            if path.startswith(prefix + "/"):
                path = path.removeprefix(prefix)
                break
        return super().translate_path(path)

    def guess_type(self, path):
        return "application/wasm" if path.endswith(".wasm") else super().guess_type(path)


@contextmanager
def serve():
    with ThreadingHTTPServer(("127.0.0.1", 0), partial(Static, directory=str(DIST))) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()


def wait_step(page, step):
    try:
        expect(page.locator("#workspace")).to_have_attribute("data-step", str(step), timeout=TIMEOUT)
    except AssertionError as error:
        raise AssertionError(f"Could not open cut {step}. {page.locator('#error').text_content()}") from error
    expect(page.locator("#workspace")).not_to_have_attribute("aria-busy", "true", timeout=TIMEOUT)
    expect(page.locator("#error")).to_be_hidden()


def order_rows(page, selector, group, step, event, hypothesis=False):
    rows = page.locator(selector).evaluate_all("""(items, hypothesis) => items.map(
      ({dataset:d}) => [hypothesis ? d.resultOrder : d.order, d.cents, d.state, d.causes, d.revokedSource])""", hypothesis)
    effects = page.locator("#workspace").get_attribute("data-effects")
    receipts = page.locator("#workspace").get_attribute("data-receipts")
    assert len(rows) == 4 and effects == receipts == "0", (group, rows, effects, receipts)
    return [dict(zip(FIELDS, (group, step, event, *row, effects, receipts), strict=True)) for row in rows]


def network_watch(page, base, requests):
    page.on("response", lambda response: requests.append(
        {"url": response.url, "status": response.status, "content_type": response.headers.get("content-type")}))
    page.route("**/*", lambda route: route.continue_() if route.request.url.startswith(base + "/") else route.abort())


def matrix(page, base, writer, exploratory, report):
    page.goto(base + "/?storage=memory")
    wait_step(page, 2)
    rows_by_cut = {}
    for group, events in SEQUENCES.items():
        old_session = page.locator("#workspace").get_attribute("data-session")
        page.locator("#start").click()
        wait_step(page, 0)
        assert page.locator("#workspace").get_attribute("data-session") != old_session
        independent = page.locator("[data-order=OC103]").get_attribute("data-decision")
        for step, event in enumerate(("START", *events)):
            if step:
                started = monotonic()
                page.locator(f'[data-event="{event}"]').click()
                wait_step(page, step)
                report["events"].append({"group": group, "event": event, "ms": (monotonic() - started) * 1000})
                assert "MATCH" in page.locator("#query").text_content()
            rows = order_rows(page, "#orders [data-order]", group, step, event)
            assert page.locator("[data-order=OC103]").get_attribute("data-decision") == independent
            writer.writerows(rows)
            rows_by_cut[group, step] = [{key: value for key, value in row.items()
                                        if key not in {"sequence", "step", "event"}} for row in rows]
    for step in (2, 3):
        assert rows_by_cut["A", step] == rows_by_cut["B", step]
    page.locator("#start").click()
    wait_step(page, 0)
    revision = page.locator("#workspace").get_attribute("data-revision")
    for cents in (*THRESHOLDS, *EXTRA_THRESHOLDS):
        page.locator("#dollars").fill(f"{cents // 100}.{cents % 100:02d}")
        page.locator("#threshold button").click()
        expect(page.locator("#status")).to_contain_text("Threshold compared", timeout=TIMEOUT)
        destination = writer if cents in THRESHOLDS else exploratory
        destination.writerows(order_rows(page, "[data-variant=threshold] [data-result-order]",
                                         f"U{cents}", 0, "PREVIEW_THRESHOLD", True))
        assert page.locator("#workspace").get_attribute("data-revision") == revision
    for event in ("REVOKE_ALFA", "POLICY_V2"):
        step = int(page.locator("#workspace").get_attribute("data-step")) + 1
        page.locator(f'[data-event="{event}"]').click()
        wait_step(page, step)
    revision = page.locator("#workspace").get_attribute("data-revision")
    page.locator("#recover").click()
    expect(page.locator("#status")).to_contain_text("Four recovery alternatives", timeout=TIMEOUT)
    expect(page.locator("#lab-results article").first).to_contain_text("Best single intervention")
    for variant in VARIANTS:
        writer.writerows(order_rows(page, f'[data-variant="{variant}"] [data-result-order]',
                                   variant, 0, "PREVIEW_RECOVERY", True))
    assert page.locator("#workspace").get_attribute("data-revision") == revision
    report["matrix_session"] = page.locator("#workspace").get_attribute("data-session")
    report["source_hash"] = page.locator("#lab-results").get_attribute("data-source-hash")
    page.locator("summary", has_text="Check incomplete evidence").click()
    for issue in ("missing-link", "missing-source", "conflicting-source"):
        page.locator(f'[data-issue="{issue}"]').click()
        expect(page.locator(f'[data-variant="{issue}"] [data-result-order=OC104]')).to_have_attribute(
            "data-state", "REVIEW_REQUIRED", timeout=TIMEOUT)
        assert page.locator("#workspace").get_attribute("data-revision") == revision
    for invalid in ("-1", "1000.01", "380.001", "1e2", "NaN"):
        page.locator("#dollars").fill(invalid)
        page.locator("#threshold button").click()
        expect(page.locator("#error")).to_contain_text("threshold" if invalid == "1000.01" else "decimals")


def persistence(playwright, base, out, report, requests):
    with TemporaryDirectory(prefix="proofgate-r3-profile-") as profile:
        def reopen():
            return playwright.chromium.launch_persistent_context(profile, executable_path=CHROMIUM,
                                                                viewport={"width": 1280, "height": 960})
        ctx = reopen()
        first = ctx.pages[0]
        network_watch(first, base, requests)
        started = monotonic()
        first.goto(base + "/ProofGate/")
        wait_step(first, 2)
        report["initial_load_ms"] = (monotonic() - started) * 1000
        expect(first.locator("#challenge-title")).to_have_text(
            "Two orders. One renewed certificate. How much of $830 can proceed?")
        expect(first.locator("#storage")).to_contain_text("OPFS")
        before = order_rows(first, "#orders [data-order]", "A", 2, "POLICY_V2")
        first.screenshot(path=out / "challenge.png", full_page=True, animations="disabled")
        first.locator('[name=prediction][value="38000"]').check()
        first.locator("#reveal").click()
        wait_step(first, 3)
        expect(first.locator("#challenge-copy")).to_contain_text("$380.00 became eligible. $450.00 remains on hold.")
        expect(first.locator("#challenge-evidence")).to_contain_text("OC102 and OC103 were unchanged")
        first.locator("#challenge-impact").click()
        expect(first.locator("#impact")).to_have_attribute("open", "")
        after = order_rows(first, "#orders [data-order]", "A", 3, "RENEW_ALFA_SHARED")
        result = first.locator("#workspace").get_attribute("data-revision")
        first.get_by_role("button", name="OC104 Alfa $380.00 Eligible").click()
        first.locator("#routes summary", has_text="certificate").click()
        expect(first.locator("#routes")).to_contain_text("certificate-supplier-a-v2")
        first.screenshot(path=out / "renewal.png", full_page=True, animations="disabled")
        second = ctx.new_page()
        second.goto(base + "/ProofGate/")
        expect(second.locator("#error")).to_contain_text("open in another tab", timeout=TIMEOUT)
        first.close()
        second.get_by_role("button", name="Reopen saved graph").click()
        wait_step(second, 3)
        assert second.locator("#workspace").get_attribute("data-revision") == result
        ctx.close()
        ctx = reopen()
        target = base + "/ProofGate/"
        report["restored_tabs"] = [tab.url for tab in ctx.pages]
        page = next((tab for tab in ctx.pages if tab.url == target), ctx.pages[0])
        for tab in ctx.pages:
            if tab != page:
                tab.close()
        if page.url != target:
            page.goto(target)
        wait_step(page, 3)
        assert page.locator("#workspace").get_attribute("data-revision") == result
        expect(page.locator("#storage")).to_contain_text("OPFS")
        assert order_rows(page, "#orders [data-order]", "A", 3, "RENEW_ALFA_SHARED") == after
        page.locator("[data-order=OC101]").click()
        expect(page.locator("#causes")).to_contain_text("Second approval required")
        page.locator("#routes summary", has_text="certificate").click()
        expect(page.locator("#routes")).to_contain_text("certificate-supplier-a-v2")
        page.screenshot(path=out / "oc101-reopened.png", full_page=True, animations="disabled")
        page.locator("#history").select_option("2")
        wait_step(page, 2)
        assert order_rows(page, "#orders [data-order]", "A", 2, "POLICY_V2") == before
        expect(page.locator("[data-order=OC104]")).to_have_attribute("data-state", "BLOCKED")
        page.locator("[data-order=OC104]").click()
        page.locator("#routes summary", has_text="certificate").click()
        expect(page.locator("#routes")).to_contain_text("certificate-supplier-a-v1")
        page.locator("#compare-cut").click()
        expect(page.locator("#cut-comparison")).to_contain_text("OC104 · On hold → Eligible")
        expect(page.locator("#cut-comparison")).to_contain_text("Resolved: Supplier certificate revoked")
        page.locator("#latest").click()
        wait_step(page, 3)
        page.locator("#routes summary", has_text="certificate").click()
        expect(page.locator("#routes")).to_contain_text("certificate-supplier-a-v2")
        ctx.close()
        report["reopened_revision"] = result
        report["reopened_cuts"] = before + after


def browser_checks(browser, base, out, requests):
    for width in (375, 390, 1280):
        page = browser.new_page(viewport={"width": width, "height": 940})
        network_watch(page, base, requests)
        page.goto(base + "/?storage=memory")
        wait_step(page, 2)
        expect(page.locator("#storage")).to_contain_text("Memory only")
        page.keyboard.press("Tab")
        expect(page.locator(".skip")).to_be_focused()
        page.locator("#explore").focus()
        page.keyboard.press("Enter")
        expect(page.locator("#predict")).to_be_hidden()
        assert page.evaluate("document.documentElement.scrollWidth === innerWidth"), width
        page.screenshot(path=out / f"layout-{width}.png", full_page=True, animations="disabled")
        page.evaluate("document.documentElement.style.zoom='1.25'")
        assert page.evaluate("document.documentElement.scrollWidth === innerWidth"), width
        page.close()
    broken = browser.new_page()
    broken.route("**/relate_bg.wasm", lambda route: route.abort())
    broken.goto(base + "/")
    expect(broken.locator("#error")).to_be_visible(timeout=TIMEOUT)
    expect(broken.locator("#board")).to_be_hidden()
    assert broken.locator("#workspace").get_attribute("data-revision") is None
    broken.unroute("**/relate_bg.wasm")
    broken.get_by_role("button", name="Reopen saved graph").click()
    wait_step(broken, 2)
    broken.close()


def engines_available(playwright, base):
    results = {}
    for name in ("firefox", "webkit"):
        engine = getattr(playwright, name)
        if not Path(engine.executable_path).is_file():
            results[name] = "omitted: Playwright browser binary is unavailable"
            continue
        try:
            browser = engine.launch()
            page = browser.new_page()
            page.goto(base + "/?storage=memory")
            wait_step(page, 2)
            browser.close()
            results[name] = "memory smoke passed"
        except Exception as error:
            results[name] = "smoke failed: " + str(error).splitlines()[0]
    return results


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    out = parser.parse_args().output
    os.umask(0o077)
    out.mkdir(mode=0o700)
    requests, report = [], {"events": [], "exploratory_seed": SEED, "exploratory_thresholds": EXTRA_THRESHOLDS}
    with serve() as base, sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=CHROMIUM)
        report["chromium"] = browser.version
        page = browser.new_page(viewport={"width": 1280, "height": 900})
        network_watch(page, base, requests)
        with ((out / "wasm.csv").open("w", encoding="utf-8", newline="") as stream,
              (out / "wasm-extra.csv").open("w", encoding="utf-8", newline="") as extra):
            writer = csv.DictWriter(stream, FIELDS)
            exploratory = csv.DictWriter(extra, FIELDS)
            writer.writeheader()
            exploratory.writeheader()
            matrix(page, base, writer, exploratory, report)
        browser_checks(browser, base, out, requests)
        browser.close()
        persistence(playwright, base, out, report, requests)
        report["alternate_engines"] = engines_available(playwright, base)
    with (out / "wasm.csv").open(encoding="utf-8", newline="") as stream:
        reference = [row for row in csv.DictReader(stream) if row["sequence"] == "A" and row["step"] in {"2", "3"}]
    assert [{key: str(value) for key, value in row.items()} for row in report["reopened_cuts"]] == reference
    assert requests and all(row["url"].startswith(base + "/") for row in requests)
    wasm = [row for row in requests if row["url"].endswith(".wasm")]
    assert any(row["content_type"] == "application/wasm" and row["status"] == 200 for row in wasm)
    assert any("/ProofGate/relate/" in row["url"] for row in wasm)
    (out / "network.json").write_text(json.dumps(requests, indent=2) + "\n")
    report |= {"layout_widths": [375, 390, 1280], "zoom": 1.25, "evidence_issues": 3,
               "wasm_load_failure_closed": True, "persistent_browser_restart": True}
    (out / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print("Browser observations: 116. Static root and subpath, persistent restart, layouts, errors and isolation exercised.")


if __name__ == "__main__":
    main()
