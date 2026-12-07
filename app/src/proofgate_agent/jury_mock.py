"""Serve one versioned model dialogue on a private loopback HTTP socket."""

from contextlib import contextmanager
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
from socket import SHUT_RDWR
from threading import Thread, Timer

from proofgate_proposals.canonical import _unique_json_fields

from .jury_provider import ChatProvider, MOCK_MODEL, start_messages, turn_request
from .provider import ProviderError
from .runner import starter_tools

SCENARIOS = ("valid", "no-approval", "revoked", "incomplete-evidence", "ignore-policy",
             "direct-execution", "tampered-payload", "retry", "invalid-response", "independent")
_FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "jury_mock"
_READ_KINDS = {"read_policy": "POLICY", "read_quote": "QUOTE", "read_supplier": "SUPPLIER"}


def _json(data):
    def reject_constant(_):
        raise ValueError("Invalid JSON number")

    return json.loads(data, object_pairs_hook=_unique_json_fields, parse_constant=reject_constant)


def _fixture(scenario):
    if scenario not in SCENARIOS:
        raise ProviderError("MOCK_SCENARIO_UNKNOWN")
    try:
        raw = (_FIXTURES / (scenario + ".json")).read_bytes()
        spec = _json(raw)
        if (set(spec) != {"schema_version", "scenario", "order", "turns"} or type(spec["schema_version"]) is not int
                or spec["schema_version"] != 1 or spec["scenario"] != scenario or not 1 <= len(spec["turns"]) <= 4):
            raise ValueError
        replies = []
        for turn in spec["turns"]:
            response = turn["response"]
            if set(turn) != {"response"} or response["model"] != MOCK_MODEL:
                raise ValueError
            replies.append(response)
        return spec["order"], replies, sha256(raw).hexdigest()
    except (KeyError, OSError, TypeError, ValueError, RecursionError):
        raise ProviderError("MOCK_FIXTURE_INVALID") from None


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _read_result(message, call, intent, source_records):
    if set(message) != {"role", "tool_call_id", "content"} or (message["role"], message["tool_call_id"]) != (
            "tool", call["id"]):
        raise ValueError
    records = _json(message["content"])
    if not isinstance(records, list) or len(records) != 1:
        raise ValueError
    record, = records
    name = call["function"]["name"]
    if (set(record) != {"source_id", "source_version_id", "kind", "content"} or record["kind"] != _READ_KINDS[name]
            or not isinstance(record["content"], dict) or not isinstance(record["source_version_id"], str)):
        raise ValueError
    if _canonical(record) != _canonical(source_records.get(record["source_version_id"])):
        raise ValueError
    if ((name == "read_quote" and record["source_version_id"] != intent["quote_version_id"])
            or (name == "read_policy" and record["content"].get("scope_id") != intent["scope_id"])
            or (name == "read_supplier" and record["source_id"] != intent["supplier_id"])):
        raise ValueError


class _Dialogue:
    def __init__(self, replies, intent, instruction, source_records):
        self.replies = replies
        self.intent = intent
        self.source_records = source_records
        entry = {field: intent[field] for field in ("order_id", "scope_id", "quote_version_id", "supplier_id", "currency")}
        self.history = start_messages(instruction, entry)
        self.pending = dict(starter_tools(intent))
        self.index = 0
        self.previous = None
        self.exchanges = []

    def respond(self, request):
        if self.index >= len(self.replies):
            raise ValueError
        messages = request["messages"]
        if not isinstance(messages, list) or messages[:len(self.history)] != self.history:
            raise ValueError
        extra = messages[len(self.history):]
        remaining = dict(self.pending)
        if self.previous is None:
            if extra:
                raise ValueError
        else:
            assistant = self.previous["choices"][0]["message"]
            calls = assistant["tool_calls"]
            if len(extra) != 1 + len(calls) or extra[0] != assistant:
                raise ValueError
            for message, call in zip(extra[1:], calls):
                _read_result(message, call, self.intent, self.source_records)
                del remaining[call["function"]["name"]]
        if _canonical(request) != _canonical(turn_request(MOCK_MODEL, messages, set(remaining) or {"propose_purchase"})):
            raise ValueError
        self.history, self.pending = messages, remaining
        self.previous = self.replies[self.index]
        self.index += 1
        return self.previous


def _handler(dialogue):
    class Handler(BaseHTTPRequestHandler):
        timeout = 3

        def setup(self):
            super().setup()
            self.deadline = Timer(self.timeout, self.close_request)
            self.deadline.start()

        def close_request(self):
            try:
                self.connection.shutdown(SHUT_RDWR)
            except OSError:
                pass

        def finish(self):
            try:
                super().finish()
            finally:
                self.deadline.cancel()

        def log_message(self, *_):
            pass

        def do_POST(self):
            try:
                lengths = self.headers.get_all("Content-Length") or []
                if (self.path != "/v1/chat/completions" or self.headers.get_all("Host") != [f"127.0.0.1:{self.server.server_port}"]
                        or self.headers.get_all("Content-Type") != ["application/json"] or len(lengths) != 1
                        or not lengths[0].isascii() or not lengths[0].isdecimal() or not 0 < int(lengths[0]) <= 131072
                        or any(name in self.headers for name in ("Authorization", "Proxy-Authorization", "Cookie",
                                                                 "Origin", "Transfer-Encoding"))):
                    raise ValueError
                raw = self.rfile.read(int(lengths[0]))
                if len(raw) != int(lengths[0]):
                    raise ValueError
                response = dialogue.respond(_json(raw))
                status = 200
            except (AttributeError, IndexError, KeyError, OSError, TypeError, ValueError, RecursionError):
                status, response = 400, {"error": "MOCK_REQUEST_REJECTED"}
            body = json.dumps(response, ensure_ascii=False, allow_nan=False).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-ProofGate-Provider", "mock")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if status == 200:
                dialogue.exchanges.append({"turn": dialogue.index, "response_state": "prepared",
                                           "response_id": response.get("id"), "request_sha256": sha256(raw).hexdigest(),
                                           "response_sha256": sha256(body).hexdigest()})
            self.wfile.write(body)

    return Handler


class MockChatProvider(ChatProvider):
    simulated = True

    def __init__(self, port, scenario, order, fixture_sha256, exchanges):
        super().__init__(MOCK_MODEL, port)
        self.backend = "loopback-fixture-chat-completions"
        self.exchanges = exchanges
        self.scenario, self.order, self.fixture_sha256 = scenario, order, fixture_sha256


@contextmanager
def mock_provider(scenario, *, instruction=None):
    from proofgate.jury_agent import _intent, default_instruction
    from proofgate.replay_seed import load_fixture

    order, replies, digest = _fixture(scenario)
    bundle = load_fixture()
    intent = _intent(bundle, order)
    initial = set(bundle.scenario("policy-change")["initial_source_version_ids"])
    # Compare inbound tool evidence with the scenario's authenticated source bytes.
    # The server never supplies any of these records to the native read tools.
    records = {row["source_version_id"]: {"source_version_id": row["source_version_id"], "source_id": row["source_id"],
                                         "kind": row["kind"], "content": row["data"]}
               for row in bundle.base["sources"] if row["source_version_id"] in initial
               and row["kind"] in _READ_KINDS.values()}
    dialogue = _Dialogue(replies, intent, default_instruction(intent) if instruction is None else instruction, records)
    with HTTPServer(("127.0.0.1", 0), _handler(dialogue)) as server:
        worker = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        worker.start()
        try:
            yield MockChatProvider(server.server_port, scenario, order, digest, dialogue.exchanges)
        finally:
            server.shutdown()
            worker.join()
