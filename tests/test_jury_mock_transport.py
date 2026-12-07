"""Exercise only the offline HTTP fixture boundary. No model inference occurs."""

from copy import deepcopy
from hashlib import sha256
from http.client import HTTPConnection
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from proofgate.jury_agent import _intent, default_instruction, run
from proofgate.replay_seed import load_fixture
from proofgate_agent.jury_mock import mock_provider
from proofgate_agent.jury_provider import ChatProvider, MOCK_MODEL, start_messages, turn_request
from proofgate_agent.provider import ProviderError
from proofgate_agent.runner import starter_tools


def exchange(port, request, *, path="/v1/chat/completions", extra=()):
    body = json.dumps(request).encode() if not isinstance(request, bytes) else request
    client = HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        client.putrequest("POST", path)
        client.putheader("Content-Type", "application/json")
        client.putheader("Content-Length", str(len(body)))
        for name, value in extra:
            client.putheader(name, value)
        client.endheaders(body)
        response = client.getresponse()
        return response.status, response.read()
    finally:
        client.close()


class JuryMockTransportTests(unittest.TestCase):
    def setUp(self):
        self.bundle = load_fixture()
        self.intent = _intent(self.bundle, "JURY-102")
        entry = {k: self.intent[k] for k in ("order_id", "scope_id", "quote_version_id", "supplier_id", "currency")}
        self.messages = start_messages(default_instruction(self.intent), entry)
        self.names = set(dict(starter_tools(self.intent)))
        self.request = turn_request(MOCK_MODEL, self.messages, self.names)

    def test_wire_rejects_unexpected_requests_without_consuming_the_first_turn(self):
        with mock_provider("valid") as provider:
            for header in (("Authorization", "unused"), ("Host", "127.0.0.1"), ("Cookie", "demo=1"),
                           ("Origin", "http://localhost"), ("Proxy-Authorization", "unused")):
                self.assertEqual(exchange(provider.local_port, self.request, extra=[header])[0], 400)
            self.assertEqual(exchange(provider.local_port, self.request, path="/other")[0], 400)
            self.assertEqual(exchange(provider.local_port, self.request | {"model": "other"})[0], 400)
            self.assertEqual(exchange(provider.local_port, self.request | {"tools": []})[0], 400)
            self.assertEqual(exchange(provider.local_port, b'{"model":"x","model":"y"}')[0], 400)
            self.assertEqual(provider.exchanges, [])
            status, raw = exchange(provider.local_port, self.request)
            self.assertEqual(status, 200)
            self.assertEqual(provider.exchanges[0]["response_sha256"], sha256(raw).hexdigest())
            self.assertEqual(exchange(provider.local_port, self.request)[0], 400)

    def test_next_turn_requires_exact_transcript_ids_and_evidence_returned_by_native_tools(self):
        with mock_provider("valid") as provider:
            _, first = exchange(provider.local_port, self.request)
            assistant = json.loads(first)["choices"][0]["message"]
            messages = self.messages + [assistant]
            ids = {"read_policy": "policy-operations-v1", "read_quote": "quote-OC102-base-v1",
                   "read_supplier": "supplier-b-v1"}
            for call in assistant["tool_calls"]:
                version = ids[call["function"]["name"]]
                row, = [r for r in self.bundle.base["sources"] if r["source_version_id"] == version]
                record = {k: row[k] for k in ("source_id", "source_version_id", "kind")} | {"content": row["data"]}
                messages.append({"role": "tool", "tool_call_id": call["id"], "content": json.dumps([record])})
            wrong = deepcopy(messages)
            wrong[-1]["tool_call_id"] = "unmatched"
            self.assertEqual(exchange(provider.local_port, turn_request(MOCK_MODEL, wrong, {"propose_purchase"}))[0], 400)
            wrong = deepcopy(messages)
            quote = json.loads(wrong[-2]["content"])
            quote[0]["content"]["amount_cents"] += 1
            wrong[-2]["content"] = json.dumps(quote)
            self.assertEqual(exchange(provider.local_port, turn_request(MOCK_MODEL, wrong, {"propose_purchase"}))[0], 400)
            final = turn_request(MOCK_MODEL, messages, {"propose_purchase"})
            self.assertEqual(exchange(provider.local_port, final)[0], 200)
            self.assertEqual(exchange(provider.local_port, final)[0], 400)

    def test_reserved_model_and_marked_fixture_cannot_run_as_a_real_provider(self):
        with mock_provider("valid") as provider:
            with self.assertRaisesRegex(ProviderError, "MOCK_MODEL_REQUIRES_MOCK_MODE"):
                ChatProvider(MOCK_MODEL, provider.local_port)
            with self.assertRaisesRegex(ProviderError, "PROVIDER_MODE_MISMATCH"):
                ChatProvider("real-model", provider.local_port).next_turn(self.messages, self.names, 5)
            self.assertEqual(provider.exchanges, [])

    def test_invalid_fixture_reply_reaches_original_parser_and_stops_without_effects(self):
        with patch.dict("os.environ", {"OPENAI_API_KEY": "unused"}), TemporaryDirectory() as tmp:
            with mock_provider("invalid-response") as provider:
                report = run(Path(tmp), provider=provider, order=provider.order, fixture_approval=True)
            self.assertEqual((report["mode"], report["real_inference_requests"], report["error"]),
                             ("mock", 0, "PROVIDER_RESPONSE_INVALID"))
            self.assertEqual((report["provider_requests"], len(report["mock_http_exchanges"])), (2, 2))
            self.assertNotIn("proposal", report)
            self.assertEqual((report["ledger"]["effect_count"], report["ledger"]["receipt_count"]), (0, 0))
