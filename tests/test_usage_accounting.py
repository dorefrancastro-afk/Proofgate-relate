"""Hermetic forensic accounting for the offline double's generation attempts."""
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
import socket
import sys
from tempfile import TemporaryDirectory
import unittest

from proofgate_agent.anthropic import AnthropicAdapter, MODEL
from proofgate_agent.budget import open_budget
from proofgate_agent.plan import load_plan
from proofgate_agent.runner import run_double


_deny_socket_activity = ContextVar("pg17_deny_socket_activity", default=False)


def deny_sockets(event, _args):
    if _deny_socket_activity.get() and event.startswith("socket."):
        raise RuntimeError("PG17_OFFLINE_SOCKET_DENIED")


@contextmanager
def offline_socket_scope():
    token = _deny_socket_activity.set(True)
    try:
        yield
    finally:
        _deny_socket_activity.reset(token)


sys.addaudithook(deny_sockets)
UNKNOWN_USAGE = {"input_tokens": None, "output_tokens": None}


def response(*, stop="refusal", blocks=None, usage=None):
    return {"type": "message", "role": "assistant", "model": MODEL, "id": "msg_fixture",
            "content": blocks or [], "stop_reason": stop, "usage": usage}


class NativeToolSentinel:
    def begin(self, *_args):
        pass

    def invoke(self, *_args):
        raise AssertionError("An unsuccessful model turn cannot invoke a native tool")

    def finish(self, *_args):
        pass


class OfflineUsageAccountingTests(unittest.TestCase):
    def exercise(self, generated, *, estimates=113):
        called = []

        def transport(path, _headers, _body, _deadline):
            # The double invokes the callback on a new thread.
            with offline_socket_scope():
                called.append(path)
                if path == "/v1/messages/count_tokens":
                    return {"input_tokens": estimates}
                if isinstance(generated, Exception):
                    raise generated
                return generated() if callable(generated) else generated

        with offline_socket_scope(), TemporaryDirectory() as root:
            plan = load_plan()
            with open_budget(Path(root), plan) as budget:
                result = run_double(NativeToolSentinel(), AnthropicAdapter(transport), budget, plan,
                                    run_id="fixture-local", session_id="fixture", scope_id="OPERACIONES")
        self.assertEqual(result["inference_calls"], 0)
        self.assertEqual(result["tool_calls"], 0)
        self.assertFalse(result["connected"])
        return result, tuple(called)

    def assert_attempt(self, generated, code, usage):
        result, called = self.exercise(generated)
        self.assertEqual(result["error"], {"code": code})
        self.assertEqual(result["synthetic_token_usage"], [usage])
        self.assertEqual(result["model_turns"], 1)
        self.assertEqual(result["pilot_reservations"]["generations"], 1)
        self.assertEqual(called, ("/v1/messages/count_tokens", "/v1/messages"))

    def test_refusal_preserves_already_parsed_usage(self):
        known = {"input_tokens": 113, "output_tokens": 7}
        self.assert_attempt(response(usage=known), "PROVIDER_REFUSED", known)

    def test_malformed_tool_blocks_keep_trusted_envelope_usage(self):
        known = {"input_tokens": 113, "output_tokens": 7}
        body = response(stop="tool_use", blocks=[{"type": "unrecognized-block"}], usage=known)
        self.assert_attempt(body, "PROVIDER_RESPONSE_INVALID", known)

    def test_timeout_or_missing_usage_records_unknown_instead_of_zero(self):
        for body, code in ((TimeoutError(), "PROVIDER_TIMEOUT"), (response(), "PROVIDER_USAGE_INVALID")):
            with self.subTest(code=code):
                self.assert_attempt(body, code, UNKNOWN_USAGE)

    def test_observed_over_budget_usage_is_retained_without_native_tool(self):
        known = {"input_tokens": 16001, "output_tokens": 7}
        body = response(stop="end_turn", usage=known)
        self.assert_attempt(body, "ACCOUNTED_TOKEN_LIMIT", known)

    def test_socket_guard_is_local_to_the_fixture_and_worker_callback(self):
        with offline_socket_scope(), self.assertRaisesRegex(RuntimeError, "PG17_OFFLINE_SOCKET_DENIED"):
            sys.audit("socket.__new__", None, socket.AF_UNIX, socket.SOCK_STREAM, 0)

        def generated():
            with self.assertRaisesRegex(RuntimeError, "PG17_OFFLINE_SOCKET_DENIED"):
                sys.audit("socket.__new__", None, socket.AF_UNIX, socket.SOCK_STREAM, 0)
            return response(usage={"input_tokens": 113, "output_tokens": 7})

        result, _ = self.exercise(generated)
        self.assertEqual(result["error"], {"code": "PROVIDER_REFUSED"})
        sys.audit("socket.__new__", None, socket.AF_UNIX, socket.SOCK_STREAM, 0)

    def test_precount_denial_has_no_generation_usage_or_reservation(self):
        result, called = self.exercise(None, estimates=12001)
        self.assertEqual(result["error"], {"code": "INPUT_TOKEN_LIMIT"})
        self.assertEqual(result["synthetic_token_usage"], [])
        self.assertEqual(result["model_turns"], 0)
        self.assertEqual(result["pilot_reservations"]["generations"], 0)
        self.assertEqual(called, ("/v1/messages/count_tokens",))


if __name__ == "__main__":
    unittest.main()
