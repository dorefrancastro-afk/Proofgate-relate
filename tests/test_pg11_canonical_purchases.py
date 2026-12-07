"""PG03 independent purchasing expectations through the native v2 catalog owner."""

from contextlib import contextmanager
from dataclasses import asdict, replace
from datetime import datetime
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from proofgate.api_protocol import TrustedContext
from proofgate.catalog import SessionCatalog
from proofgate.commands import CommandEnvelope, ResultStatus
from proofgate.coordinator import CoordinatorConfig, Lifecycle, _SessionRuntime
from proofgate.replay_seed import load_fixture
from proofgate.storage import RelateStore
from proofgate_approvals.pack_ledger import ApprovePackAction
from proofgate_execution.changes import PublishChange, RevokeSource, apply_change
from proofgate_graph import PublishSourceVersion
from proofgate_graph.context import ChangeEvent, _record_event
from proofgate_graph.history import History, Ref
from proofgate_graph.versioned import VersionedStore
from proofgate_packs import load_pack
from proofgate_packs.catalog import ActivatePack, CatalogCoordinator, CatalogSettings, VerifyPackAction
from proofgate_proposals.pack_intake import ProposePackAction
from proofgate_resolution.model import AuthorityAnchor
from proofgate_resolution.storage import EvidenceReader

from test_pg33_catalog import canonical


ROOT = Path(__file__).resolve().parents[1]
PACKS = ROOT / "app/fixtures/packs/compras"
OPERATIONS = "OPERACIONES"
SERVICES = "SERVICIOS"
PUBLISHER = "publisher"
OPERATOR = "operator"
PUBLISHER_SOURCE = "authority-publisher"
PUBLISHER_VERSION = "authority-publisher-v1"
APPROVER = "approver_a"
APPROVER_SOURCE = "authority-approver_a"
ALFA = "certificate-supplier-a-v1"
V1 = {OPERATIONS: "policy-operations-v1", SERVICES: "policy-services-v1"}
V2 = "policy-operations-v2"
RULE_IDS = frozenset({
    "quote_present", "quote_supplier", "quote_total", "supplier_present", "supplier_active",
    "certificate_present", "certificate_valid", "policy_scope", "distinct_approvals",
})
LEDGER_LABELS = ("ExecutionKey", "ExecutionReceipt", "SimulatedExecution")


def source_draft(row, *, supersedes=None):
    data = row["data"]
    content = canonical(data)
    return PublishSourceVersion(
        row["source_id"], row["source_version_id"], content.decode(), sha256(content).hexdigest(),
        row["kind"], data.get("scope_id"), row["valid_from"], row["valid_to"], "fictional_fixture", supersedes,
    )


def sources_at_open(rows):
    for row in rows:
        draft = source_draft(row)
        if draft.source_id == PUBLISHER_SOURCE:
            data = row["data"] | {"operations": [*row["data"]["operations"], "PUBLISH_PACK"]}
            yield source_draft(row | {"data": data})
        elif draft.kind == "AUTHORITY" and "APPROVE" in row["data"]["operations"]:
            data = row["data"] | {"principal_type": "human", "roles": ["approver"]}
            typed = source_draft(row | {"data": data})
            yield replace(typed, scope_id=OPERATIONS)
            yield replace(typed, scope_id=SERVICES, source_id=f"{typed.source_id}-servicios",
                          source_version_id=f"{typed.source_version_id}-servicios")
        else:
            yield draft


@contextmanager
def fixture_store(directory):
    with SessionCatalog(directory) as catalog:
        runtime = _SessionRuntime(catalog, VersionedStore)
        info = runtime.open()
        try:
            yield runtime.store, info
        finally:
            runtime.close()


def publish_fixture_source(store, draft):
    reader = EvidenceReader(store)
    store.publish_source_version(draft)
    _record_event(History(store), ChangeEvent(
        f"pg11-fixture-publish:{draft.source_version_id}", "PUBLISH_SOURCE",
        Ref("SourceVersion", draft.source_version_id), PUBLISHER, draft.valid_from, draft.valid_from,
        reader.cutoff() + 1, canonical({"authority_version_id": PUBLISHER_VERSION}).decode(),
    ))


def without_derived(payload):
    return {name: value for name, value in payload.items() if name not in {"amount_cents", "schema_version"}}


def native_audit(path):
    with RelateStore._open(path, read_only=True) as native:
        decisions = native.execute(
            "MATCH (a:Action)-[:VERIFIED_BY]->(d:Decision), (p:DomainPackVersion) "
            "WHERE p.workspace_id=d.workspace_id AND p.session_id=d.session_id "
            "AND p.logical_id=d.pack_id AND p.version=d.pack_version "
            "RETURN d.decision_id AS decision, a.action_id AS action, a.current_decision_id AS current, "
            "d.revision_id AS revision, d.payload_hash AS hash, d.scope_id AS scope, d.scope_revision AS activation, "
            "d.status AS status, d.coverage_status AS coverage, d.pack_version AS version, "
            "p.version_id AS pack_ref, d.pack_digest AS pack_digest, d.effective_at AS effective_at, "
            "d.knowledge_cutoff_sequence AS cutoff ORDER BY d.decision_id",
        ).data()
        checks = native.execute(
            "MATCH (d:Decision)-[:DEPENDS_ON]->(c:CheckResult)-[:DEPENDS_ON]->(r:RuleVersion) "
            "RETURN d.decision_id AS decision, c.check_id AS check, c.rule_id AS rule, "
            "c.rule_revision AS version, c.rule_sha256 AS sha256, r.version_id AS rule_ref, "
            "c.check_result_json AS result ORDER BY c.check_id",
        ).data()
        sources = native.execute(
            "MATCH (d:Decision)-[:DEPENDS_ON]->(c:CheckResult)-[:DEPENDS_ON]->(s:SourceVersion) "
            "RETURN d.decision_id AS decision, c.rule_id AS rule, s.source_version_id AS source "
            "ORDER BY d.decision_id, c.rule_id, s.source_version_id",
        ).data()
        changes = native.execute(
            "MATCH (e:ChangeEvent)-[:TARGETS]->(s:SourceVersion) "
            "WHERE e.event_type IN ['PUBLISH_SOURCE','REVOKE_SOURCE'] "
            "RETURN e.event_id AS event, e.event_type AS operation, e.recorded_sequence AS sequence, "
            "s.source_version_id AS target ORDER BY e.recorded_sequence",
        ).data()
        counts = {label: native.execute(f"MATCH (n:{label}) RETURN count(n) AS n").data()[0]["n"]
                  for label in (*LEDGER_LABELS, "Action", "ActionRevision", "Decision")}
    return {"decisions": decisions, "checks": checks, "sources": sources, "changes": changes, "counts": counts}


def record(name, value):
    destination = os.environ.get("PROOFGATE_PG11_PURCHASES_ARTIFACT_DIR")
    if destination is None:
        return
    root = Path(destination)
    root.mkdir(mode=0o700, exist_ok=True)
    with (root / f"{name}.json").open("x", encoding="utf-8") as artifact:
        json.dump(value, artifact, ensure_ascii=False, indent=2, sort_keys=True)
        artifact.write("\n")


class CanonicalPurchasesTests(unittest.TestCase):
    def test_canonical_policy_packs_include_the_required_rules(self):
        for version in (2, 3):
            with self.subTest(version=version):
                pack = load_pack(PACKS / str(version))
                self.assertEqual((pack.pack_id, pack.version), ("compras", version))
                self.assertEqual({name for name, _ in pack.rule_order}, RULE_IDS)


class NativePurchaseOracleTests(unittest.TestCase):
    def setUp(self):
        temporary = self.enterContext(TemporaryDirectory(prefix="pg11-purchase-oracle-"))
        self.directory = Path(temporary).resolve() / "workspace"
        self.directory.mkdir(mode=0o700)
        self.bundle = load_fixture()
        self.source_rows = {row["source_version_id"]: row for row in self.bundle.base["sources"]}
        self.times = self.bundle.base["clock"]
        self.set_clock("t0")
        self.packs = {version: load_pack(PACKS / str(version)) for version in (2, 3)}
        self.activations = {}

    def set_clock(self, key):
        self.now = datetime.fromisoformat(self.times[key])

    def seed(self, scenario_name, *, extra=(), v2_draft=False):
        scenario = self.bundle.scenario(scenario_name)
        initial = [self.source_rows[identity] for identity in scenario["initial_source_version_ids"]]
        grants = tuple(sources_at_open(initial))
        (anchor,) = [draft for draft in grants if draft.source_version_id == PUBLISHER_VERSION]
        self.anchors = (AuthorityAnchor(anchor.source_version_id, anchor.content_hash),)
        with fixture_store(self.directory) as (store, self.info):
            publish_fixture_source(store, anchor)
            for draft in (*grants, *extra):
                if draft != anchor:
                    publish_fixture_source(store, draft)
            if v2_draft:
                store.publish_source_version(source_draft(self.source_rows[V2], supersedes=V1[OPERATIONS]))
        source_map = {
            (PUBLISHER, OPERATIONS): PUBLISHER_SOURCE,
            (PUBLISHER, SERVICES): PUBLISHER_SOURCE,
            (OPERATOR, OPERATIONS): "authority-operator",
            (OPERATOR, SERVICES): "authority-operator",
            (APPROVER, OPERATIONS): APPROVER_SOURCE,
            (APPROVER, SERVICES): f"{APPROVER_SOURCE}-servicios",
        }
        self.settings = CatalogSettings(CoordinatorConfig(self.directory), lambda: self.now, source_map, self.anchors)
        return scenario

    @contextmanager
    def worker(self):
        owner = CatalogCoordinator.start(self.settings, store_factory=VersionedStore)
        try:
            self.assertEqual(owner.state, Lifecycle.READY, owner.startup_error)
            yield owner
        finally:
            owner.shutdown()

    def send(self, owner, command, request, operation, actor=OPERATOR):
        session = owner.session
        context = TrustedContext(session.workspace_id, session.session_id, actor,
                                 frozenset({command.scope_id}), operation)
        result = owner.submit(CommandEnvelope(request, session.session_id, command), context).result(timeout=15)
        self.assertEqual((result.status, result.code), (ResultStatus.SUCCEEDED, None),
                         f"{operation} {request}: {result.code}")
        return result.value

    def activate(self, owner, version, scope, previous=None):
        pack = self.packs[version]
        command = ActivatePack(pack, scope, previous)
        result = self.send(owner, command, f"activate-{scope}-{version}", "PUBLISH_PACK", PUBLISHER)
        self.assertEqual((result["status"], result["digest"], result["version"]), ("ACTIVE", pack.digest, version))
        self.activations[scope, version] = result["event_id"]

    def propose_and_approve(self, owner, payload, actor=APPROVER):
        scope, order = payload["scope_id"], payload["order_id"]
        command = ProposePackAction("compras", scope, "purchase_order", canonical(payload))
        action = self.send(owner, command, f"proposal-{order}", "PROPOSE")
        approval = ApprovePackAction(action.action_id, action.action_revision, action.payload_hash, scope)
        saved = self.send(owner, approval, f"approval-{order}", "APPROVE", actor)
        self.assertEqual((saved["actor_id"], saved["revision_id"], saved["payload_hash"]),
                         (actor, action.revision_id, action.payload_hash))
        return action

    def baseline(self, scenario):
        approvers = {approval["proposal_id"]: approval["actor_id"] for approval in scenario["approvals"]}
        actions, payloads = {}, {}
        with self.worker() as owner:
            for scope in (OPERATIONS, SERVICES):
                self.activate(owner, 2, scope)
            for proposal in scenario["proposals"]:
                payload = proposal["payload"]
                order = payload["order_id"]
                payloads[order] = payload
                actions[order] = self.propose_and_approve(owner, without_derived(payload),
                                                          approvers[proposal["proposal_id"]])
                expected_body = {
                    "action_type": "purchase_order", "schema_id": "proofgate.purchase.v1",
                    "schema_version": 1, "payload": payload,
                }
                self.assertEqual(actions[order].canonical_payload.encode(), canonical(expected_body))
                self.assertEqual(actions[order].payload_hash, sha256(canonical(expected_body)).hexdigest())
        self.assertEqual(set(actions), {"OC101", "OC102", "OC103", "OC104"})
        return actions, payloads

    def verify(self, owner, action, request):
        command = VerifyPackAction(action.action_id, action.action_revision, action.payload_hash, action.scope_id)
        decision = self.send(owner, command, request, "VERIFY")
        self.assertEqual((decision.action_id, decision.revision_id, decision.action_revision, decision.payload_hash),
                         (action.action_id, action.revision_id, action.action_revision, action.payload_hash))
        self.assertEqual(decision.effective_at, self.now.isoformat().replace("+00:00", "Z"))
        return decision

    def verify_all(self, owner, actions, phase):
        return {name: self.verify(owner, action, f"{phase}-{name}") for name, action in actions.items()}

    def source_change(self, command, request, event_type):
        admission = SimpleNamespace(sources={PUBLISHER: PUBLISHER_SOURCE}, anchors=self.anchors)
        with fixture_store(self.directory) as (store, _info):
            reader = EvidenceReader(store)
            with store._transaction():
                outcome = apply_change(reader, command, request, PUBLISHER, self.now, reader.cutoff(), admission)
        self.assertEqual((outcome["event_type"], outcome["actor_id"]), (event_type, PUBLISHER))
        self.assertEqual(outcome["effective_at"], self.now.isoformat().replace("+00:00", "Z"))
        return outcome

    def reopened(self):
        path = self.info.store_path
        original = sha256(path.read_bytes()).hexdigest()
        process = subprocess.run([sys.executable, "-B", __file__, "--audit-store", str(path)],
                                 cwd=ROOT, capture_output=True, timeout=30, check=False)
        self.assertEqual(process.returncode, 0, process.stderr.decode(errors="replace"))
        observed = json.loads(process.stdout)
        self.assertEqual(sha256(path.read_bytes()).hexdigest(), original)
        self.assertNotEqual(observed["process_id"], os.getpid())
        self.assertEqual({name: observed["counts"][name] for name in LEDGER_LABELS}, dict.fromkeys(LEDGER_LABELS, 0))
        return observed | {"physical_sha256": original}

    def assert_statuses(self, actual, expected):
        self.assertEqual({name: decision.status for name, decision in actual.items()}, expected)

    def native_row(self, view, decision, action, version):
        (row,) = [item for item in view["decisions"] if item["decision"] == decision.decision_id]
        facts = (row["action"], row["revision"], row["hash"], row["scope"], row["status"])
        self.assertEqual(facts, (action.action_id, action.revision_id, action.payload_hash, action.scope_id,
                                 decision.status))
        self.assertEqual((row["version"], row["pack_ref"], row["pack_digest"]),
                         (version, f"compras@{version}", self.packs[version].digest))
        self.assertEqual((row["activation"], row["effective_at"], row["cutoff"]),
                         (self.activations[action.scope_id, version], decision.effective_at,
                          decision.knowledge_cutoff_sequence))
        return row

    def native_checks(self, view, decision, version):
        by_rule = {row["rule"]: row for row in view["checks"] if row["decision"] == decision.decision_id}
        self.assertEqual(set(by_rule), RULE_IDS)
        pack = self.packs[version]
        documents, manifest = pack.documents, pack.manifest
        rules = {documents[path]["rule_id"]: (documents[path]["version"], manifest["files"][path])
                 for path in manifest["rules"]}
        decoded = {}
        for name, row in by_rule.items():
            revision, digest = rules[name]
            self.assertEqual((row["version"], row["rule_ref"], row["sha256"]),
                             (revision, f"compras:{name}@{revision}", digest))
            decoded[name] = json.loads(row["result"])
        self.assertCountEqual(decoded.values(), decision.checks)
        return decoded

    def native_source_ids(self, view, decision):
        return {row["source"] for row in view["sources"] if row["decision"] == decision.decision_id}

    def assert_native_change(self, view, event, target):
        self.assertIn({
            "event": event["event_id"], "operation": event["event_type"],
            "sequence": event["recorded_sequence"], "target": target,
        }, view["changes"])

    def assert_complete_decision(self, view, decision, action, payload, policy, version, count):
        row = self.native_row(view, decision, action, version)
        self.assertTrue(decision.coverage.complete, asdict(decision.coverage))
        self.assertEqual(row["coverage"], "COMPLETE")
        checks = self.native_checks(view, decision, version)
        approval = checks["distinct_approvals"]
        self.assertEqual(dict(approval["required_value"])["minimum"], count)
        self.assertEqual(dict(approval["observed_value"])["distinct_eligible_actors"], 1)
        expected = {payload["quote_version_id"], f'{payload["supplier_id"]}-v1',
                    f'certificate-{payload["supplier_id"]}-v1', policy}
        self.assertTrue(expected <= self.native_source_ids(view, decision))

    def test_four_orders_match_baseline_and_published_v2_with_services_v1(self):
        scenario = self.seed("policy-change", v2_draft=True)
        actions, payloads = self.baseline(scenario)
        observations = self.bundle.oracle["observations"]
        with self.worker() as owner:
            initial = self.verify_all(owner, actions, "baseline")
        self.assert_statuses(initial, observations["baseline"]["statuses"])

        self.set_clock("t1")
        with self.worker() as owner:
            unpublished = self.verify(owner, actions["OC101"], "v2-unpublished-draft")
        self.assertEqual(unpublished.status, observations["baseline"]["statuses"]["OC101"])
        (event,) = scenario["events"]
        publication = self.source_change(PublishChange(event["source_version_id"]), "pg11-publish-v2", "PUBLISH_SOURCE")
        self.assertEqual(publication["effective_at"], event["effective_at"])

        scoped = {name: action for name, action in actions.items() if action.scope_id == OPERATIONS}
        with self.worker() as owner:
            self.activate(owner, 3, OPERATIONS, 2)
            updated = self.verify_all(owner, scoped, "published-v2")
        interim = self.reopened()
        service = self.native_row(interim, initial["OC103"], actions["OC103"], 2)
        self.assertEqual(service["current"], initial["OC103"].decision_id)
        with self.worker() as owner:
            updated["OC103"] = self.verify(owner, actions["OC103"], "separate-services-comparison")

        expected = observations["v2-revalidated"]
        self.assert_statuses(updated, expected["statuses"])
        view = self.reopened()
        self.assertEqual(view["counts"]["Decision"], 9)
        self.assert_native_change(view, publication, V2)
        self.assertLess(unpublished.knowledge_cutoff_sequence, publication["recorded_sequence"])
        for decision in updated.values():
            self.assertGreaterEqual(decision.knowledge_cutoff_sequence, publication["recorded_sequence"])
        for name, action in actions.items():
            with self.subTest(order=name):
                self.assert_complete_decision(view, initial[name], action, payloads[name], V1[action.scope_id], 2, 1)
                version, source = (3, V2) if action.scope_id == OPERATIONS else (2, V1[SERVICES])
                self.assert_complete_decision(view, updated[name], action, payloads[name], source,
                                              version, expected["approval_counts_required"][name])
        self.assert_complete_decision(view, unpublished, actions["OC101"], payloads["OC101"], V1[OPERATIONS], 2, 1)
        self.assertNotIn(V2, self.native_source_ids(view, unpublished))
        (obligation,) = updated["OC101"].obligations
        self.assertEqual(obligation["code"], expected["reason_codes_required"]["OC101"][0])
        self.assertEqual((obligation["revision_id"], obligation["payload_hash"], obligation["missing_count"]),
                         (actions["OC101"].revision_id, actions["OC101"].payload_hash, 1))
        record("policy", {"oracle": expected, "observed": view, "v2_publication": publication,
                          "draft_decision": unpublished.decision_id, "services_before_comparison": service,
                          "oc101_obligation": obligation})

    def test_certificate_alfa_revocation_blocks_only_its_two_orders(self):
        scenario = self.seed("certificate-revocation")
        actions, payloads = self.baseline(scenario)
        observations = self.bundle.oracle["observations"]
        with self.worker() as owner:
            initial = self.verify_all(owner, actions, "alfa-before")
        self.assert_statuses(initial, observations["baseline"]["statuses"])
        self.set_clock("t2")
        (event,) = scenario["events"]
        self.assertEqual(event["source_version_id"], ALFA)
        revoked = self.source_change(RevokeSource(Ref("SourceVersion", ALFA)), "pg11-revoke-alfa", "REVOKE_SOURCE")
        self.assertEqual(revoked["effective_at"], event["effective_at"])
        with self.worker() as owner:
            current = self.verify_all(owner, actions, "alfa-after")
        expected = observations["alfa-revalidated"]
        self.assert_statuses(current, expected["statuses"])
        view = self.reopened()
        self.assertEqual(view["counts"]["Decision"], 8)
        self.assert_native_change(view, revoked, ALFA)
        for name, action in actions.items():
            with self.subTest(order=name):
                self.assert_complete_decision(view, initial[name], action, payloads[name], V1[action.scope_id], 2, 1)
                self.native_row(view, current[name], action, 2)
                checks = self.native_checks(view, current[name], 2)
                required = expected["reason_codes_required"].get(name)
                prior_refs = self.native_source_ids(view, initial[name])
                self.assertEqual(ALFA in prior_refs, required is not None)
                if required is not None:
                    gate = checks["certificate_present"]
                    self.assertEqual((gate["outcome"], gate["observed_value"]), ("FAIL", "REVOKED"))
                    self.assertTrue(set(required) <= set(gate["reason_codes"]))
                    self.assertIn({"label": "SourceVersion", "id": ALFA}, gate["input_refs"])
                    self.assertIn(ALFA, self.native_source_ids(view, current[name]))
                    self.assertLess(initial[name].knowledge_cutoff_sequence, revoked["recorded_sequence"])
                    self.assertGreaterEqual(current[name].knowledge_cutoff_sequence, revoked["recorded_sequence"])
                else:
                    self.assert_complete_decision(view, current[name], action, payloads[name], V1[action.scope_id], 2, 1)
        record("alfa", {"oracle": expected, "observed": view, "revocation": revoked})

    def test_exact_v2_threshold_demands_one_more_person_at_one_cent_above(self):
        cases = [item for item in self.bundle.oracle["thresholds"] if item["policy_version_id"] == V2]
        self.assertEqual([item["amount_cents"] for item in cases], [40000, 40001])
        quote = self.source_rows["quote-OC102-base-v1"]
        drafts, payloads = [], {}
        for item in cases:
            cents = item["amount_cents"]
            order, source = f"BOUNDARY-{cents}", f"quote-boundary-{cents}"
            lines = [quote["data"]["lines"][0] | {"unit_price_cents": cents}]
            row = quote | {
                "source_id": source, "source_version_id": f"{source}-v1",
                "data": quote["data"] | {"amount_cents": cents, "lines": lines},
            }
            drafts.append(source_draft(row))
            payloads[order] = {key: row["data"][key] for key in ("currency", "supplier_id", "lines")} | {
                "order_id": order, "scope_id": OPERATIONS, "quote_version_id": row["source_version_id"],
            }

        self.seed("policy-change", extra=drafts, v2_draft=True)
        with self.worker() as owner:
            self.activate(owner, 2, OPERATIONS)
        self.set_clock("t1")
        self.source_change(PublishChange(V2), "threshold-publish-v2", "PUBLISH_SOURCE")
        with self.worker() as owner:
            self.activate(owner, 3, OPERATIONS, 2)
            actions = {order: self.propose_and_approve(owner, payload) for order, payload in payloads.items()}
            results = self.verify_all(owner, actions, "threshold")
        view = self.reopened()
        for fixed in cases:
            order = f'BOUNDARY-{fixed["amount_cents"]}'
            with self.subTest(order=order):
                decision = results[order]
                self.assertEqual(decision.status, fixed["outcome_with_one"])
                self.assert_complete_decision(view, decision, actions[order], payloads[order], V2,
                                              3, fixed["approvals_required"])
                actual = json.loads(actions[order].canonical_payload)["payload"]["amount_cents"]
                self.assertEqual(actual, fixed["amount_cents"])
        record("threshold", {"oracle": cases, "observed": view})


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "--audit-store":
        raise SystemExit(2)
    print(json.dumps(native_audit(Path(sys.argv[2])) | {"process_id": os.getpid()}, sort_keys=True))
