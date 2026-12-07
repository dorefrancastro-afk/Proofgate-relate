"""Browser acceptance for the loopback Decision Center and its frozen CLI record."""

from contextlib import suppress
import json
import os
import subprocess
from time import perf_counter
from pathlib import Path
import unittest
from urllib.parse import parse_qs, urlparse

import relate
from playwright.sync_api import Error, expect, sync_playwright

RUN = Path(os.environ["PROOFGATE_BROWSER_RUN"])
EVIDENCE = RUN / "browser-evidence"
EVIDENCE.mkdir(mode=0o700, exist_ok=True)
LIVE = os.environ.get("PROOFGATE_LIVE_URL", "http://127.0.0.1:3002")
FROZEN = os.environ.get("PROOFGATE_FROZEN_URL", "http://127.0.0.1:3003")
MILESTONE = json.loads((RUN / "milestone.json").read_text())
ALFA = "certificate-supplier-a-v1"
BETA = "certificate-supplier-b-v1"
POLICY = "policy-operations-v2"
INITIAL = {"OC101": "VALIDATED", "OC102": "VALIDATED", "OC103": "VALIDATED", "OC104": "VALIDATED"}
STATUS_LABEL = {"BLOCKED": "Held", "EXECUTED": "Simulated", "REVIEW_REQUIRED": "Review required", "VALIDATED": "Allowed"}


class DecisionCenterBrowser(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.playwright = sync_playwright().start()
        cls.addClassCleanup(cls.playwright.stop)
        cls.browser = cls.playwright.chromium.launch(
            executable_path=os.environ.get("PROOFGATE_CHROMIUM", "/usr/bin/chromium"), headless=True, args=["--no-sandbox"],
        )
        cls.addClassCleanup(cls.browser.close)
        print("Chromium", cls.browser.version, flush=True)

    def page(self, **kwargs):
        context = self.browser.new_context(**kwargs)
        self.addCleanup(context.close)
        page = context.new_page()
        page.set_default_timeout(20000)
        self.page_errors = []
        page.on("pageerror", lambda error: self.page_errors.append(str(error)))
        return page

    def tearDown(self):
        self.assertEqual(self.page_errors, [])

    def get(self, page, path):
        response = page.request.get(path)
        self.assertTrue(response.ok, f"{path} returned {response.status}")
        return response.json()

    def path(self, page):
        identity = parse_qs(urlparse(page.url).query)["session"][0]
        return f"{urlparse(page.url).scheme}://{urlparse(page.url).netloc}/api/sessions/{identity}"

    def orders(self, data):
        return {order["order_id"]: order for order in data["orders"]}

    def row(self, page, order_id):
        return page.locator("#orders tr").filter(has=page.get_by_role("button", name=order_id, exact=True))

    def readiness(self, page, url):
        page.goto(url)
        expect(page.locator("#workspace")).to_be_visible(timeout=25000)
        expect(page.locator("#orders tr")).to_have_count(4)
        expect(page.locator("#impact-result .impact-heading")).to_be_visible(timeout=20000)

    def candidates(self, page, expected):
        expect(page.locator(".impact-results button")).to_have_text(expected)
        subject = "candidate" if len(expected) == 1 else "candidates"
        expect(page.locator(".impact-heading")).to_have_text(f"{len(expected)} {subject} for review")

    def source(self, page, label, version, expected):
        page.get_by_label("Source", exact=True).select_option(label=label)
        expect(page.get_by_label("Source version")).to_have_value(version)
        self.candidates(page, expected)

    def apply(self, page, command):
        events = page.locator("#event-list button")
        previous = events.count()
        page.get_by_role("button", name=command, exact=True).click()
        expect(page.get_by_role("dialog")).to_be_visible()
        page.get_by_role("button", name="Apply change", exact=True).click()
        expect(page.locator("#session-status")).to_contain_text("Recorded change", timeout=20000)
        expect(page.get_by_role("dialog")).to_be_hidden()
        expect(events).to_have_count(previous + 1, timeout=20000)
        expect(page.get_by_role("button", name=command, exact=True)).to_be_hidden(timeout=20000)
        return self.get(page, self.path(page))

    def capture(self, page, name, *, full=False):
        page.screenshot(path=EVIDENCE / name, full_page=full, animations="disabled")

    def check_orders(self, page, data, expected):
        orders = self.orders(data)
        self.assertEqual({name: row["state"] for name, row in orders.items()}, expected)
        for name, state in expected.items():
            row = self.row(page, name)
            expect(row).to_contain_text(f'${orders[name]["amount_cents"] / 100:,.2f}')
            expect(row).to_contain_text("Services" if orders[name]["scope_id"] == "SERVICIOS" else "Operations")
            cell = ".order-current" if data["change"] else ".order-before"
            expect(row.locator(cell)).to_contain_text(STATUS_LABEL[state])

    def test_alfa_baseline_paths_and_change_retry(self):
        page = self.page(viewport={"width": 1440, "height": 1024})
        self.readiness(page, LIVE + "/")
        path = self.path(page)
        baseline = self.get(page, path)
        self.check_orders(page, baseline, INITIAL)
        self.candidates(page, ["OC101", "OC104"])
        self.capture(page, "desktop-alfa.png")
        self.source(page, "Beta supplier certificate", BETA, ["OC102"])
        self.source(page, "Alfa supplier certificate", ALFA, ["OC101", "OC104"])
        self.assertEqual(self.get(page, path), baseline, "Changing source selection must be read only")

        order_link = self.row(page, "OC104").get_by_role("button", name="OC104")
        order_link.focus()
        page.keyboard.press("Enter")
        expect(page.locator("#detail-heading")).to_be_focused()
        expect(page.locator("#detail-subtitle")).to_have_text("$380.00 · Operations")
        route = page.locator("#order-dependencies .path").first
        route.locator("summary").click()
        expect(route.locator(".path-list")).to_contain_text(ALFA)
        expect(route.locator(".path-list")).to_contain_text("DEPENDS_ON")
        page.get_by_role("button", name="Back to orders").click()
        expect(order_link).to_be_focused()
        expect(order_link).to_have_attribute("aria-current", "true")
        expect(page.get_by_label("Source version")).to_have_value(ALFA)

        page.get_by_role("button", name="Revoke certificate", exact=True).click()
        page.keyboard.press("Escape")
        expect(page.get_by_role("dialog")).to_be_hidden()
        self.assertEqual(self.get(page, path), baseline)
        after = self.apply(page, "Revoke certificate")
        self.check_orders(page, after, {**INITIAL, "OC101": "BLOCKED", "OC104": "BLOCKED"})
        expect(page.locator("#order-summary")).to_contain_text("The supplier certificate has been revoked.")
        expect(page.get_by_role("button", name="Renew Alfa and review affected orders")).to_be_enabled()
        expect(page.locator("#order-totals")).to_contain_text("$830.00 held")
        expect(page.locator("#order-totals")).to_contain_text("$550.00 allowed to continue")
        expect(page.locator("#orders .order-before").first).to_contain_text("Allowed")
        for name in ("OC102", "OC103"):
            self.assertEqual(self.orders(after)[name]["current_decision_id"], self.orders(baseline)[name]["current_decision_id"])

        retry = page.request.post(path + "/change", data={"source_version_id": ALFA})
        self.assertTrue(retry.ok, retry.text())
        retried = retry.json()
        for key in ("change", "orders", "receipt_count", "simulated_effect_count"):
            self.assertEqual(retried[key], after[key])
        self.assertEqual((retried["receipt_count"], retried["simulated_effect_count"]), (0, 0))
        route.locator("summary").click()
        expect(route.locator(".path-list")).to_be_visible()
        self.capture(page, "desktop-oc104.png", full=True)

    def test_new_session_beta_and_policy(self):
        page = self.page()
        self.readiness(page, LIVE + "/")
        original = self.path(page)
        self.source(page, "Beta supplier certificate", BETA, ["OC102"])
        beta = self.apply(page, "Revoke certificate")
        self.check_orders(page, beta, {**INITIAL, "OC102": "BLOCKED"})
        self.assertEqual(beta["change"]["source_version_id"], BETA)
        page.get_by_role("button", name="New demo session").click()
        expect(page.locator("#session-status")).to_be_empty(timeout=20000)
        self.candidates(page, ["OC101", "OC104"])
        self.assertNotEqual(self.path(page), original)
        self.assertEqual(self.get(page, original)["change"], beta["change"])
        baseline = self.get(page, self.path(page))
        self.check_orders(page, baseline, INITIAL)

        self.source(page, "Operations policy V2", POLICY, ["OC101", "OC102", "OC104"])
        expect(page.locator("#impact-result")).to_contain_text("Prior decisions depend on policy-operations-v1.")
        published = self.apply(page, "Publish policy V2")
        self.check_orders(page, published, {**INITIAL, "OC101": "BLOCKED"})
        self.row(page, "OC101").get_by_role("button").click()
        expect(page.locator("#order-summary")).to_contain_text("A second approval is required.")
        self.assertEqual(self.orders(published)["OC103"]["current_decision_id"],
                         self.orders(baseline)["OC103"]["current_decision_id"])

    def test_source_parity_from_fresh_equivalent_sessions(self):
        page = self.page()
        records = {}
        selections = (
            ("Alfa supplier certificate", ALFA, ["OC101", "OC104"]),
            ("Beta supplier certificate", BETA, ["OC102"]),
            ("Operations policy V2", POLICY, ["OC101", "OC102", "OC104"]),
        )
        for label, version, expected in selections:
            self.readiness(page, LIVE + "/")
            path = self.path(page)
            before = self.get(page, path)
            self.check_orders(page, before, INITIAL)
            self.source(page, label, version, expected)
            api = self.get(page, path + "/impact?source_version_id=" + version + "&active=true")
            cli = json.loads(subprocess.check_output(
                [str(RUN / "venv/bin/python"), "-B", "-m", "proofgate.a1_purchases_cli",
                 "--data-dir", str(RUN / "live"), "impact", "--session-id", before["session_id"],
                 "--source-version-id", version, "--active"],
            ))
            self.assertEqual(api, cli)
            self.assertEqual(self.get(page, path), before)
            with relate.connect(str(RUN / "live" / before["store_path"]), read_only=True) as database:
                raw = database.execute(cli["cypher"], cli["parameters"]).data()
            orders = {row["action_id"]: row["order_id"] for row in before["orders"]}
            self.assertEqual(sorted(orders[row["action_id"]] for row in raw), expected)
            self.assertEqual({(row["action_id"], row["decision_id"]) for row in raw},
                             {(row["action_id"], row["decision_id"]) for row in api["candidates"]})
            records[version] = {"rendered_orders": expected, "cli": cli, "native_rows": raw}
        self.assertEqual(len({row["cli"]["session_id"] for row in records.values()}), 3)
        (EVIDENCE / "source-parity.json").write_text(json.dumps(records, indent=2, sort_keys=True))

    def test_order_error_retry_and_replacement_history(self):
        page = self.page(viewport={"width": 1440, "height": 1024})
        self.readiness(page, LIVE + "/")
        after = self.apply(page, "Revoke certificate")
        action = self.orders(after)["OC104"]["action_id"]
        route = "**/orders/" + action
        page.route(route, lambda handler: handler.fulfill(status=503, json={"detail": "RELATE_BUSY"}))
        link = self.row(page, "OC104").get_by_role("button")
        link.focus()
        page.keyboard.press("Enter")
        expect(page.get_by_role("button", name="Retry order details")).to_be_visible()
        page.unroute(route)
        page.get_by_role("button", name="Retry order details").focus()
        page.keyboard.press("Enter")
        expect(page.locator("#detail-heading")).to_be_focused()
        expect(page.locator(".certificate-trail")).to_contain_text(ALFA)
        expect(page.locator("#detail-subtitle")).to_contain_text("$380.00")
        button = page.get_by_role("button", name="Renew Alfa and review affected orders")
        pattern = "**/replace-certificate"
        page.route(pattern, lambda handler: handler.fulfill(status=503, json={"detail": "RELATE_BUSY"}))
        button.click()
        expect(page.locator("#replacement-status")).to_contain_text("Retry the same step")
        expect(button).to_be_focused()
        page.unroute(pattern)
        page.keyboard.press("Enter")
        expect(page.locator("#session-status")).to_contain_text("Replacement certificate recorded", timeout=20000)
        trail = page.locator(".certificate-trail")
        expect(trail).to_contain_text("certificate-supplier-a-v2")
        expect(trail).to_contain_text("Earlier hold")
        expect(trail).to_contain_text(ALFA)
        expect(page.locator("#order-summary")).to_contain_text("All requirements passed")
        final = self.get(page, self.path(page))
        self.check_orders(page, final, INITIAL)
        self.assertNotEqual(self.orders(after)["OC101"]["current_decision_id"],
                            self.orders(final)["OC101"]["current_decision_id"])
        self.assertEqual(final["receipt_count"], 0)
        self.capture(page, "desktop-replacement.png", full=True)

    def test_fault_empty_and_review_states(self):
        page = self.page()
        self.readiness(page, LIVE + "/")
        baseline = self.get(page, self.path(page))
        pattern = "**/impact?source_version_id=*"
        page.route(pattern, lambda route: route.fulfill(status=503, json={"detail": "OWNER_UNAVAILABLE"}))
        page.get_by_role("button", name="Explore dependencies").click()
        expect(page.locator("#impact-status")).to_be_visible()
        expect(page.locator("#impact-status")).to_contain_text("could not confirm")
        expect(page.locator("#impact-result")).to_be_empty()
        self.check_orders(page, baseline, INITIAL)
        page.unroute(pattern)

        def empty_response(route, *, incomplete):
            body = route.fetch().json()
            body["candidates"] = []
            body["independent_order_ids"] = []
            body["coverage_status"] = "INCOMPLETE" if incomplete else "COMPLETE"
            body["limitations"] = ["PRIOR_COVERAGE_INCOMPLETE"] if incomplete else []
            route.fulfill(json=body)

        page.route(pattern, lambda route: empty_response(route, incomplete=False))
        page.get_by_role("button", name="Explore dependencies").click()
        expect(page.locator(".impact-heading")).to_have_text("0 candidates for review")
        page.unroute(pattern)
        page.route(pattern, lambda route: empty_response(route, incomplete=True))
        page.get_by_role("button", name="Explore dependencies").click()
        expect(page.locator(".impact-heading")).to_have_text("Review required")
        expect(page.locator("#impact-result")).to_contain_text("Dependency coverage is incomplete")
        expect(page.locator("#impact-result")).not_to_contain_text("0 candidates")
        self.assertEqual(self.get(page, self.path(page)), baseline)
        page.unroute(pattern)
        paused = []
        page.route(pattern, lambda route: paused.append(route))
        page.get_by_role("button", name="Explore dependencies").click()
        expect(page.locator("#impact-status")).to_contain_text("took too long", timeout=20000)
        expect(page.locator("#impact-result")).to_be_empty()
        for route in paused:
            with suppress(Error):
                route.abort()
        page.unroute(pattern)
        page.get_by_role("button", name="Explore dependencies").click()
        self.candidates(page, ["OC101", "OC104"])

    def test_accumulated_orders_in_both_event_orders(self):
        durations = {}
        for index, sequence in enumerate(("A", "B")):
            with self.subTest(sequence=sequence):
                mobile = index == 1
                page = self.page(viewport={"width": 390 if mobile else 1440, "height": 844 if mobile else 1024},
                                 is_mobile=mobile, has_touch=mobile)
                page.context.tracing.start(screenshots=True, snapshots=True, sources=True)
                self.addCleanup(lambda context=page.context, name=sequence:
                                context.tracing.stop(path=EVIDENCE / f"{name}-trace.zip"))
                started = perf_counter()
                self.readiness(page, LIVE + "/")
                initial = self.get(page, self.path(page))
                self.check_orders(page, initial, INITIAL)
                alfa = ("Alfa supplier certificate", ALFA, ["OC101", "OC104"], "Revoke certificate")
                v2 = ("Operations policy V2", POLICY, ["OC101", "OC102", "OC104"], "Publish policy V2")
                for step, (label, version, candidates, verb) in enumerate((alfa, v2) if not mobile else (v2, alfa)):
                    self.source(page, label, version, candidates)
                    data = self.apply(page, verb)
                    self.assertIs(data["events"][-1]["reviewed"], True)
                    if step == 0:
                        dollars = "$830.00" if version == ALFA else "$450.00"
                        expect(page.locator("#order-totals")).to_contain_text(dollars + " held")
                        durations[sequence] = round(perf_counter() - started, 3)
                    expect(page.locator("#event-list button")).to_have_count(step + 1)
                self.check_orders(page, data, {**INITIAL, "OC101": "BLOCKED", "OC104": "BLOCKED"})
                expect(page.locator("#order-totals")).to_contain_text("$830.00 held")
                expect(page.locator("#order-totals")).to_contain_text("$550.00 allowed")
                self.row(page, "OC101").get_by_role("button").press("Enter")
                expect(page.locator("#detail-heading")).to_be_focused()
                detail = page.locator("#order-summary")
                expect(detail).to_contain_text("The supplier certificate has been revoked.")
                expect(detail).to_contain_text("A second approval is required.")
                expect(detail).to_contain_text("1 of 2 required approvals recorded.")
                page.get_by_text("Compare fictional strategies", exact=True).click()
                comparison = page.locator("#comparison-result")
                expect(comparison).to_contain_text("$830.00 would proceed without current authorization")
                expect(comparison).to_contain_text("$550.00 in authorized orders would stop")
                expect(comparison).to_contain_text("$550.00 allowed")
                self.assertEqual(self.get(page, self.path(page)), data)
                self.capture(page, f"{sequence}-combined.png", full=True)
                page.get_by_role("button", name="Renew Alfa and review affected orders").click()
                expect(page.locator("#session-status")).to_contain_text("Replacement certificate recorded", timeout=20000)
                expect(comparison).to_contain_text("$930.00 allowed", timeout=20000)
                expect(detail).to_contain_text("1 of 2 required approvals recorded.")
                expect(detail.locator(".decision-reason")).not_to_contain_text("The supplier certificate has been revoked.")
                final = self.get(page, self.path(page))
                self.check_orders(page, final, {**INITIAL, "OC101": "BLOCKED"})
                renewal = final["events"][-1]
                self.assertIs(renewal["reviewed"], True)
                self.assertEqual(renewal["mode"], "shared")
                recorded = self.get(page, self.path(page) + "/events/" + renewal["event_id"])
                self.assertEqual(recorded["event"], renewal)
                self.assertEqual(self.orders(final)["OC103"]["current_decision_id"],
                                 self.orders(initial)["OC103"]["current_decision_id"])
                self.row(page, "OC104").get_by_role("button").click()
                expect(page.locator("#detail-subtitle")).to_contain_text("$380.00")
                expect(page.locator(".certificate-trail")).to_contain_text(ALFA)
                expect(page.locator(".certificate-trail")).to_contain_text("certificate-supplier-a-v2")
                page.get_by_text("Evidence change history", exact=True).click()
                page.locator("#event-list").get_by_role("button", name="certificate-supplier-a-v2").click()
                expect(page.locator("#event-detail")).to_contain_text("OC101, OC104")
                expect(page.locator("#event-detail").get_by_text("Recorded", exact=True)).to_be_visible()
                self.capture(page, f"{sequence}-renewed.png", full=True)
                self.readiness(page, page.url)
                self.assertEqual(self.get(page, self.path(page)), final)
                page.get_by_role("button", name="New demo session").click()
                expect(page.locator("#order-totals")).to_be_hidden()
                self.assertNotEqual(self.get(page, self.path(page))["session_id"], final["session_id"])
        (EVIDENCE / "automated-first-hold-seconds.json").write_text(json.dumps(durations))

    def test_frozen_browser_cli_and_native_parity(self):
        page = self.page(viewport={"width": 1440, "height": 1024})
        closed = MILESTONE["closed"]
        url = FROZEN + "/?session=" + closed["session_id"]
        writes = []
        page.on("request", lambda request: writes.append(request.url) if request.method != "GET" else None)
        self.readiness(page, url)
        path = self.path(page)
        state = self.get(page, path)
        self.assertTrue(state["frozen"])
        self.assertFalse(state["execution"]["available"])
        for key in ("session_id", "store_sha256", "change", "receipt_count", "simulated_effect_count"):
            self.assertEqual(state[key], closed[key], key)
        for cli_order in closed["orders"]:
            api_order = self.orders(state)[cli_order["order_id"]]
            for key, value in cli_order.items():
                self.assertEqual(api_order[key], value, (cli_order["order_id"], key))
        self.check_orders(page, state, {name: row["state"] for name, row in self.orders(state).items()})
        self.candidates(page, ["OC101", "OC104"])
        expect(page.locator("#session-mode")).to_have_text("Frozen archive · Read only")
        expect(page.locator("#execution-status")).to_have_text(
            "Inspect recorded decisions and the saved simulation receipt."
        )
        expect(page.locator("#new-session")).to_be_hidden()
        expect(page.locator("#open-change")).to_be_hidden()
        impact = self.get(page, path + "/impact?source_version_id=" + ALFA)
        for key in ("coverage_status", "knowledge_cutoff_sequence", "candidates", "independent_order_ids"):
            self.assertEqual(impact[key], MILESTONE["impact"][key])

        for name in ("OC101", "OC104", "OC103", "OC102"):
            order = self.orders(state)[name]
            native = self.get(page, path + "/orders/" + order["action_id"])
            self.assertEqual(native["current_decision_id"], order["current_decision_id"])
            self.assertEqual(native["store_sha256"], closed["store_sha256"])
            self.row(page, name).get_by_role("button").click()
            page.locator("#order-history").get_by_text("Decision history", exact=False).click()
            expect(page.locator("#order-history")).to_contain_text(order["current_decision_id"])
            if name != "OC102":
                self.assertIsNone(native["receipt"])
                expect(page.locator("#order-history .receipt")).to_have_count(0)
                continue
            receipt = MILESTONE["attempts"]["reopened"]["receipt"]
            self.assertEqual(native["receipt"], receipt)
            self.assertEqual(receipt, MILESTONE["attempts"]["retry"]["receipt"])
            self.assertEqual(receipt, MILESTONE["attempts"]["created"]["receipt"])
            page.get_by_text("Recorded simulation receipt", exact=True).click()
            for key in ("receipt_id", "decision_id", "effect_id"):
                expect(page.locator("#order-history .receipt")).to_contain_text(receipt[key])
            page.get_by_role("button", name="Open authorizing decision").focus()
            page.keyboard.press("Enter")
            expect(page.locator(":focus")).to_contain_text(receipt["decision_id"])
            self.capture(page, "frozen-receipt.png", full=True)
            button = page.get_by_role("button", name="Open authorizing decision")
            button.focus()
            page.keyboard.press("Enter")
            expect(page.locator("#order-history .record-block:focus")).to_contain_text(receipt["decision_id"])
        page.get_by_text("Session and record provenance", exact=True).click()
        expect(page.locator("#session-record")).to_contain_text(closed["store_sha256"])
        self.assertEqual(writes, [])
        self.assertEqual(page.request.post(path + "/change", data={"source_version_id": ALFA}).status, 403)
        self.assertEqual(page.request.post(path + "/replace-certificate", data={}).status, 403)

    def test_mobile_alfa_and_oc104(self):
        page = self.page(viewport={"width": 390, "height": 844}, device_scale_factor=1, is_mobile=True, has_touch=True)
        self.readiness(page, FROZEN + "/?session=" + MILESTONE["closed"]["session_id"])
        self.candidates(page, ["OC101", "OC104"])
        dimensions = page.evaluate("() => [document.documentElement.scrollWidth, innerWidth]")
        self.assertEqual(dimensions[0], dimensions[1])
        expect(page.get_by_role("button", name="Explore dependencies")).to_be_enabled()
        self.capture(page, "mobile-alfa.png", full=True)
        self.row(page, "OC104").get_by_role("button").tap()
        expect(page.locator("#detail-subtitle")).to_have_text("$380.00 · Operations")
        trail = page.locator(".certificate-trail")
        expect(trail).to_contain_text("The supplier certificate has been revoked.")
        expect(trail).to_contain_text(ALFA)
        expect(trail).to_contain_text("certificate-supplier-a-v2")
        expect(trail).to_contain_text("Earlier hold")
        expect(trail).to_contain_text("Allowed")
        expect(page.locator("#order-history")).to_contain_text("Decision history")
        page.locator("#order-dependencies .path summary").first.tap()
        expect(page.locator("#order-dependencies .path-list").first).to_be_visible()
        page.locator("#detail-heading").evaluate("(heading) => heading.scrollIntoView({block: 'start'})")
        page.evaluate("window.getSelection()?.removeAllRanges()")
        page.wait_for_timeout(250)
        self.capture(page, "mobile-oc104.png")
        page.get_by_role("button", name="Back to orders").tap()
        expect(self.row(page, "OC104").get_by_role("button")).to_be_focused()
        expect(page.get_by_label("Source version")).to_have_value(ALFA)


if __name__ == "__main__":
    unittest.main(verbosity=2)
