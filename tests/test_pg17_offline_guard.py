"""Keep PG-17 offline limits fail-closed across provider implementations."""

from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from proofgate_agent.budget import open_budget
from proofgate_agent.plan import load_plan
from proofgate_agent.provider import ModelTurn, ProviderError, ToolCall
from proofgate_agent.runner import run_double, run_replay, starter_tools

from test_pg08_intake import purchase


_SCOPE = "OPERACIONES"
_CONTEXT = {"run_id": "fixture-budget", "session_id": "fixture-session", "scope_id": _SCOPE}
_ACTION = {"action_id": "fixture-action", "action_revision": 1, "payload_hash": "a" * 64}


def reading_turn(*, duplicate=False, input_tokens=120, output_tokens=12):
    calls = [ToolCall(f"read-{index}", name, payload)
             for index, (name, payload) in enumerate(starter_tools(purchase()))]
    if duplicate:
        calls.append(replace(calls[0], call_id="duplicate-read"))
    return ModelTurn(tuple(calls), input_tokens, output_tokens, "fixture-provider-turn")


def proposal_turn():
    return ModelTurn((ToolCall("proposal-1", "propose_purchase", purchase()),), 120, 12, "fixture-proposal-turn")


class Tools:
    def __init__(self):
        self.calls = []
        self.outcome = None

    def begin(self, *_arguments):
        pass

    def finish(self, _run_id, status, code):
        self.outcome = status, code

    def invoke(self, _run_id, name, _arguments, _deadline):
        self.calls.append(name)
        if name == "propose_purchase":
            return _ACTION
        if name == "request_verification":
            return {"decision_id": "fixture-decision", "status": "BLOCKED"}
        return {"outcome": "RETURNED", "read_id": "fixture-" + name, "source_version_ids": ["fixture-source"]}


class Double:
    mode = "double"

    def __init__(self, count=120, turns=()):
        self.count = count
        self.turns = iter(turns)
        self.calls = []

    def count_tokens(self, *_arguments, **_limits):
        self.calls.append("count")
        return self.count() if callable(self.count) else self.count

    def generate(self, *_arguments, **_limits):
        self.calls.append("generate")
        turn = next(self.turns)
        if isinstance(turn, ProviderError):
            raise turn
        return turn


class OfflineProviderGuardTests(unittest.TestCase):
    def exercise(self, adapter, *, plan=None, clock=None):
        plan = plan or load_plan()
        tools = Tools()
        with TemporaryDirectory() as temporary, open_budget(Path(temporary), plan) as budget:
            options = _CONTEXT if clock is None else _CONTEXT | {"monotonic": clock}
            report = run_double(tools, adapter, budget, plan, **options)
        self.assertEqual((report["mode"], report["connected"], report["inference_calls"],
                          report["actual_billed_usd"]), ("offline-double", False, 0, "0.00"))
        return report, tools

    def test_invalid_token_estimate_stops_before_reservation(self):
        for value in (False, -1, 1.0, "120", 2**63):
            with self.subTest(value=value):
                adapter = Double(count=value)
                report, tools = self.exercise(adapter)
                self.assertEqual(report["error"], {"code": "PROVIDER_USAGE_INVALID"})
                self.assertEqual(adapter.calls, ["count"])
                self.assertEqual(tools.calls, [])
                self.assertEqual(report["pilot_reservations"]["generations"], 0)

    def test_invalid_usage_is_unknown_and_keeps_the_generation_reservation(self):
        for tokens in ((-1, 8), (12, True), (11.0, 8)):
            with self.subTest(tokens=tokens):
                adapter = Double(turns=(reading_turn(input_tokens=tokens[0], output_tokens=tokens[1]),))
                report, tools = self.exercise(adapter)
                self.assertEqual(report["error"], {"code": "PROVIDER_USAGE_INVALID"})
                self.assertEqual(tools.calls, [])
                self.assertEqual(report["synthetic_token_usage"], [{"input_tokens": None, "output_tokens": None}])
                self.assertEqual(report["pilot_reservations"]["generations"], 1)

    def test_invalid_usage_on_a_provider_error_does_not_override_it(self):
        adapter = Double(turns=(ProviderError("PROVIDER_RATE_LIMIT", (False,)),))
        report, tools = self.exercise(adapter)
        self.assertEqual(report["error"], {"code": "PROVIDER_RATE_LIMIT"})
        self.assertEqual(tools.calls, [])
        self.assertEqual(report["synthetic_token_usage"], [{"input_tokens": None, "output_tokens": None}])
        self.assertEqual(adapter.calls, ["count", "generate"])

    def test_duplicate_semantic_read_is_rejected_before_native_tools(self):
        adapter = Double(turns=(reading_turn(duplicate=True),))
        report, tools = self.exercise(adapter)
        self.assertEqual(report["error"], {"code": "TOOL_PHASE_INVALID"})
        self.assertEqual((tools.calls, adapter.calls), ([], ["count", "generate"]))

    def test_generation_cap_never_reports_incomplete_verification_as_passed(self):
        adapter = Double(turns=(reading_turn(), proposal_turn()))
        report, tools = self.exercise(adapter, plan=replace(load_plan(), max_generations=2))
        self.assertEqual(report["error"], {"code": "GENERATION_LIMIT"})
        self.assertEqual(report["pilot_reservations"]["generations"], 2)
        self.assertEqual(adapter.calls, ["count", "generate", "count", "generate"])
        self.assertEqual(tools.calls, ["read_policy", "read_quote", "read_supplier", "propose_purchase"])
        self.assertIsNone(report["decision"])

    def test_replay_tool_cap_stops_before_partial_recording(self):
        tools = Tools()
        report = run_replay(tools, purchase(), replace(load_plan(), max_tools=4), **_CONTEXT)
        self.assertEqual(report["error"], {"code": "TOOL_LIMIT"})
        self.assertEqual(tools.calls, [])
        self.assertEqual(report["model_turns"], 0)

    def test_expiry_between_estimate_and_generation_has_no_reservation(self):
        now = [0]

        def count_then_expire():
            now[0] = load_plan().seconds + 1
            return 120

        adapter = Double(count=count_then_expire)
        report, tools = self.exercise(adapter, clock=lambda: now[0])
        self.assertEqual(report["error"], {"code": "RUN_TIMEOUT"})
        self.assertEqual(tools.outcome, ("TIMED_OUT", "RUN_TIMEOUT"))
        self.assertEqual(report["pilot_reservations"]["generations"], 0)
        self.assertEqual(adapter.calls, ["count"])


if __name__ == "__main__":
    unittest.main()
