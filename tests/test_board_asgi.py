"""Exercise the real board and typed API directly over ASGI."""

import asyncio
from hashlib import sha256
from http.cookies import SimpleCookie
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from proofgate.replay_inspect import scenario_snapshot
from proofgate.webapp import create_app


CHECKOUT = Path(__file__).resolve().parents[1]
ORIGIN = "http://127.0.0.1:8000"
API = "/api/v1"
BROWSER = {"X-ProofGate-Browser": "1", "Sec-Fetch-Site": "same-origin"}


async def request(app, method, path, *, headers=None, document=None):
    supplied = {"host": "127.0.0.1:8000", **(headers or {})}
    payload = b""
    if document is not None:
        supplied["content-type"] = "application/json"
        payload = json.dumps(document).encode()
    scope = {
        "type": "http", "asgi": {"version": "3.0", "spec_version": "2.4"},
        "http_version": "1.1", "method": method, "scheme": "http", "path": path,
        "raw_path": path.encode(), "query_string": b"",
        "headers": [(name.lower().encode(), value.encode()) for name, value in supplied.items()],
        "server": ("127.0.0.1", 8000), "client": ("127.0.0.1", 40000), "root_path": "",
    }
    incoming = iter(({"type": "http.request", "body": payload, "more_body": False},))
    sent = []

    async def receive():
        event = next(incoming, None)
        if event is not None:
            return event
        await asyncio.Event().wait()

    async def send(event):
        sent.append(event)

    await app(scope, receive, send)
    start, *parts = sent
    returned = [(name.decode(), value.decode("latin-1")) for name, value in start["headers"]]
    return start["status"], returned, b"".join(event.get("body", b"") for event in parts)


class BoardTests(unittest.IsolatedAsyncioTestCase):
    async def enroll(self, app):
        status, headers, body = await request(app, "GET", API + "/browser/session", headers=BROWSER)
        self.assertEqual(status, 200)
        identity = json.loads(body)
        self.assertEqual(identity["alias"], "reviewer")
        return identity, self.cookies(headers)

    def cookies(self, headers):
        jar = SimpleCookie()
        for name, value in headers:
            if name == "set-cookie":
                jar.load(value)
        self.assertEqual(len(jar), 2)
        for item in jar.values():
            self.assertTrue(item["httponly"])
            self.assertEqual(item["samesite"].lower(), "strict")
        return "; ".join(f"{name}={item.coded_value}" for name, item in jar.items())

    def binding(self, identity, cookies):
        return {"Cookie": cookies, "X-ProofGate-Session": identity["session_id"]}

    def mutation(self, identity, cookies):
        return self.binding(identity, cookies) | {"X-CSRF-Token": identity["csrf_token"], "Origin": ORIGIN}

    async def assets(self, app):
        ready, _, body = await request(app, "GET", "/health")
        self.assertEqual((ready, json.loads(body)), (200, {"status": "ready"}))
        index, _, html = await request(app, "GET", "/")
        javascript, headers, source = await request(app, "GET", "/assets/ui.js")
        self.assertEqual((index, javascript), (200, 200))
        self.assertIn(b"Taller Norte", html)
        self.assertIn(b"Fictional purchasing", html)
        self.assertIn("script-src 'self'", dict(headers)["content-security-policy"])
        self.assertEqual(source, (CHECKOUT / "app/web/ui.js").read_bytes())

    async def verify_order(self, app):
        anonymous, _, _ = await request(app, "GET", API + "/actions")
        self.assertEqual(anonymous, 401)
        reviewer, cookies = await self.enroll(app)
        listing, _, body = await request(app, "GET", API + "/actions", headers=self.binding(reviewer, cookies))
        self.assertEqual(listing, 200)
        orders = {item["order_id"]: item for item in json.loads(body)["items"]}
        self.assertEqual(set(orders), {"OC101", "OC102", "OC103", "OC104"})
        row = orders["OC102"]
        endpoint = API + f"/actions/{row['action_id']}/verify"
        exact = {key: row[key] for key in ("action_revision", "payload_hash")}
        denied, _, denied_body = await request(app, "POST", endpoint, headers=self.mutation(reviewer, cookies),
                                               document=exact)
        self.assertEqual(denied, 403)
        self.assertIn("code", json.loads(denied_body)["error"])

        selected, response_headers, response = await request(
            app, "POST", API + "/browser/identity", headers=BROWSER | self.mutation(reviewer, cookies),
            document={"alias": "operator"},
        )
        self.assertEqual(selected, 200)
        operator = json.loads(response)
        self.assertEqual(operator["alias"], "operator")
        self.assertEqual(operator["session_id"], reviewer["session_id"])
        headers = self.mutation(operator, self.cookies(response_headers))
        bad, _, rejected = await request(app, "POST", endpoint, headers=headers,
                                         document=exact | {"action_revision": True})
        self.assertEqual(bad, 422)
        self.assertIn("code", json.loads(rejected)["error"])
        verified, _, response = await request(app, "POST", endpoint, headers=headers, document=exact)
        self.assertEqual(verified, 200)
        decision = json.loads(response)
        self.assertEqual((decision["status"], decision["evaluation_operation"]), ("VALIDATED", "VERIFY"))
        return operator["session_id"], decision["decision_id"]

    async def test_authenticated_board_serves_static_assets_and_persists_verify_without_receipt(self):
        with TemporaryDirectory(prefix="proofgate-board-") as directory:
            data = Path(directory).resolve() / "data"
            app = create_app(data, 8000)
            async with app.router.lifespan_context(app):
                await self.assets(app)
                session, decision = await self.verify_order(app)
            store = data / f"{session}.rl"
            before = sha256(store.read_bytes()).hexdigest()
            reopened = scenario_snapshot(data, session)
            order = reopened["actions"]["OC102"]
            self.assertEqual((order["current_decision_id"], order["state"]), (decision, "VALIDATED"))
            self.assertEqual((reopened["receipt_count"], reopened["simulated_effect_count"]), (0, 0))
            self.assertEqual(reopened["store_sha256"], before)
            self.assertEqual(sha256(store.read_bytes()).hexdigest(), before)
