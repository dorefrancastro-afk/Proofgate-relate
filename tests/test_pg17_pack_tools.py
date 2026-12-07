"""Verify provider-neutral tool offers without a provider or native effects."""

from dataclasses import replace
import json
from pathlib import Path
import unittest

from proofgate.api_protocol import TrustedContext
from proofgate_agent.contracts import ToolContractError
from proofgate_agent.pack_dispatch import prepare_offline_pack_tool
from proofgate_agent.pack_tools import PackProposalDraft, ReadDeclaredEvidence, VerifyProposedAction, pack_tools
from proofgate_agent.provider import ModelTurn, ProviderAdapter, ToolCall
from proofgate_evaluation.declarative import compile_plan
from proofgate_packs import load_pack

from test_pg08_intake import deployment, purchase
from test_pg34_declarative import BUY, DEPLOY, selection


PACKS = Path(__file__).resolve().parents[1] / "app" / "fixtures" / "packs"
ALLOWED = frozenset({"READ", "PROPOSE", "VERIFY"})


class TypedLocalTransport:
    mode = "double"

    def __init__(self, replies):
        self.replies = iter(replies)
        self.sent = []

    def count_tokens(self, messages, tools, *, remaining_seconds):
        return 150

    def generate(self, messages, tools, *, remaining_seconds):
        self.sent.append((messages, tools, remaining_seconds))
        return ModelTurn((next(self.replies),), 150, 19, "local-turn")


class PackToolTests(unittest.TestCase):
    def registry(self, name, action, rules, *, permissions=ALLOWED):
        pack = load_pack(PACKS / name / "1")
        environment = "production" if name == "devops" else None
        plan = compile_plan(pack, selection(pack, rules), action_type=action, environment=environment)
        return pack_tools(pack, plan, permitted=permissions)

    def test_local_double_runs_same_contract_for_two_pack_configurations(self):
        cases = (
            ("compras", "purchase_order", BUY, purchase(), "quote"),
            ("devops", "deploy_application", DEPLOY, deployment(), "test_report"),
        )
        for name, action, rules, payload, evidence in cases:
            with self.subTest(name=name):
                registry = self.registry(name, action, rules)
                schemas = registry.provider_schemas()
                self.assertEqual([t["name"] for t in schemas], ["read_evidence", "propose_action", "verify_action"])
                self.assertTrue(all(t["strict"] for t in schemas))
                self.assertEqual(schemas[0]["input_schema"]["properties"]["evidence_type"]["enum"], [evidence])
                transport: ProviderAdapter = TypedLocalTransport((
                    ToolCall("fixture-1", "read_evidence", {"evidence_type": evidence}),
                    ToolCall("fixture-2", "propose_action", {"payload": payload}),
                    ToolCall("fixture-3", "verify_action", {}),
                ))
                commands = []
                messages = [{"role": "user", "content": "Fictional fixture"}]
                for stage in range(3):
                    self.assertEqual(transport.count_tokens(messages, schemas, remaining_seconds=60 - stage), 150)
                    reply = transport.generate(messages, schemas, remaining_seconds=60 - stage)
                    commands.append(registry.parse(reply.tool_calls[0].name, reply.tool_calls[0].arguments))
                read, draft, verify = commands
                self.assertEqual(read, ReadDeclaredEvidence(evidence))
                self.assertIsInstance(draft, PackProposalDraft)
                self.assertEqual((draft.canonical.pack_id, draft.canonical.action_type), (name, action))
                self.assertEqual(json.loads(draft.supplied_payload), payload)
                self.assertIsInstance(verify, VerifyProposedAction)
                self.assertEqual(transport.mode, "double")

    def test_only_the_offline_double_carries_the_compiled_catalog_expectation(self):
        registry = self.registry("devops", "deploy_application", DEPLOY)
        plan = registry._plan
        context = TrustedContext(plan.workspace_id, plan.session_id, "fixture-agent",
                                 frozenset({plan.scope_id}), "PROPOSE")
        call = ToolCall("fixture-draft", "propose_action", {"payload": deployment()})
        options = {"run_id": "fixture-run", "source_sha256": "a" * 64}
        prepared = prepare_offline_pack_tool(registry, call, context, mode="offline-double", **options)
        expectation = prepared.envelope.payload.catalog_expectation
        self.assertEqual((expectation.version, expectation.digest, expectation.publication_id),
                         (plan.pack_version, plan.pack_digest, plan.scope_revision))
        self.assertEqual(prepared, prepare_offline_pack_tool(
            registry, call, context, mode="offline-double", **options,
        ))
        replay = prepare_offline_pack_tool(registry, call, context, mode="replay", **options)
        self.assertIsInstance(replay.envelope.payload, PackProposalDraft)

    def test_tools_cannot_claim_other_scope_actor_or_arbitrary_source(self):
        registry = self.registry("devops", "deploy_application", DEPLOY)
        for name, inputs, code in (
            ("execute", {}, "TOOL_FORBIDDEN"),
            ("approve", {}, "TOOL_FORBIDDEN"),
            ("publish", {}, "TOOL_FORBIDDEN"),
            ("read_evidence", {"evidence_type": "security_review"}, "INVALID_TOOL_ARGUMENTS"),
            ("read_evidence", {"evidence_type": "test_report", "source_id": "other"}, "INVALID_TOOL_ARGUMENTS"),
            ("verify_action", {"action_id": "another-action"}, "INVALID_TOOL_ARGUMENTS"),
            ("propose_action", {"payload": deployment() | {"role": "operator"}}, "INVALID_TOOL_ARGUMENTS"),
            ("propose_action", {"payload": deployment() | {"environment": "staging"}}, "INVALID_TOOL_ARGUMENTS"),
            ("propose_action", '{"payload":{},"payload":{}}', "INVALID_TOOL_ARGUMENTS"),
        ):
            with self.subTest(name=name):
                with self.assertRaisesRegex(ToolContractError, code):
                    registry.parse(name, inputs)

    def test_registry_rejects_a_discordant_compiled_plan_before_offering_tools(self):
        pack = load_pack(PACKS / "devops" / "1")
        plan = compile_plan(pack, selection(pack, DEPLOY), action_type="deploy_application",
                            environment="production")
        first, *remaining = plan.rules
        evidence = first.inputs[0]
        self.assertIsNotNone(evidence.evidence_type)
        altered_input = replace(evidence, evidence_type="security_review")
        for case, disputed in (
            ("omitted_rule", replace(plan, rules=tuple(remaining))),
            ("duplicate_rule", replace(plan, rules=(first, *plan.rules))),
            ("changed_order", replace(plan, rules=plan.rules[::-1])),
            ("substituted_evidence", replace(plan, rules=(
                replace(first, inputs=(altered_input, *first.inputs[1:])), *remaining,
            ))),
            ("changed_rule_bytes", replace(plan, rules=(replace(first, rule_sha256="0" * 64), *remaining))),
            ("operator_version_type", replace(plan, rules=(
                replace(first, operator=(first.operator[0], True)), *remaining,
            ))),
            ("unexpected_exclusion", replace(plan, rejected_selectors=(("other-rule", 1, "NOT_APPLICABLE"),))),
            ("missing_exclusions", replace(plan, rejected_selectors=None)),
            ("unproven_cut", replace(plan, knowledge_cutoff_sequence=None)),
            ("unproven_owner", replace(plan, workspace_id="")),
            ("unproven_activation", replace(plan, scope_revision="")),
        ):
            with self.subTest(case=case):
                with self.assertRaisesRegex(ToolContractError, "AGENT_SCOPE_INVALID"):
                    pack_tools(pack, disputed, permitted=ALLOWED)

        registry = pack_tools(pack, plan, permitted=ALLOWED)
        self.assertEqual([schema["name"] for schema in registry.provider_schemas()],
                         ["read_evidence", "propose_action", "verify_action"])
        self.assertEqual(registry.parse("read_evidence", {"evidence_type": "test_report"}),
                         ReadDeclaredEvidence("test_report"))

    def test_registry_intersects_pack_role_and_existing_permission_boundary(self):
        registry = self.registry("compras", "purchase_order", BUY, permissions=frozenset({"VERIFY"}))
        self.assertEqual([t["name"] for t in registry.provider_schemas()], ["verify_action"])
        with self.assertRaisesRegex(ToolContractError, "TOOL_FORBIDDEN"):
            registry.parse("propose_action", {"payload": purchase()})
        with self.assertRaisesRegex(ToolContractError, "AGENT_SCOPE_INVALID"):
            self.registry("compras", "purchase_order", BUY, permissions=ALLOWED | {"EXECUTE"})

    def test_purchase_schema_omits_server_derived_amount_and_rejects_it_on_wire(self):
        registry = self.registry("compras", "purchase_order", BUY)
        schema = registry.provider_schemas()[1]["input_schema"]["properties"]["payload"]
        self.assertEqual(set(schema["required"]), set(purchase()))
        self.assertTrue(schema["additionalProperties"] is False)
        with self.assertRaisesRegex(ToolContractError, "INVALID_TOOL_ARGUMENTS"):
            registry.parse("propose_action", {"payload": purchase() | {"amount_cents": 1}})
        accepted = registry.parse("propose_action", {"payload": purchase()})
        self.assertEqual(json.loads(accepted.canonical.canonical_payload)["payload"]["amount_cents"], 25000)


if __name__ == "__main__":
    unittest.main()
