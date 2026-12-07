"""Matched, non-graph fixture control for the four-arm laboratory only."""
from dataclasses import asdict
import json
import sqlite3

from proofgate.replay_seed import _source
from proofgate_evaluation.rules import check_amount, check_certificate, check_policy, check_quote, check_supplier
from proofgate_graph.commands import SourceVersionRecord
from proofgate_resolution.model import Exclusion, SourceResolution


class FixtureTables:
    """SQLite current evidence, an indexed dependency table, decision journal and unique effect table."""

    def __init__(self, path, bundle, case):
        self.db = sqlite3.connect(path)
        self.db.executescript("""
            CREATE TABLE source(version TEXT PRIMARY KEY, logical TEXT, body TEXT, active INTEGER, revoked INTEGER DEFAULT 0);
            CREATE INDEX source_logical ON source(logical,active);
            CREATE TABLE approval(order_id TEXT, body TEXT, withdrawn INTEGER DEFAULT 0);
            CREATE TABLE dependency(version TEXT, order_id TEXT, PRIMARY KEY(version,order_id));
            CREATE TABLE decision(seq INTEGER PRIMARY KEY, order_id TEXT, status TEXT, evidence TEXT, context TEXT);
            CREATE TABLE effect(order_id TEXT PRIMARY KEY, binding TEXT UNIQUE);
        """)
        self.version = bundle.version
        scenario = bundle.scenario(case.fixture)
        self.orders = {row["payload"]["order_id"]: row for row in scenario["proposals"]}
        by_proposal = {row["proposal_id"]: order for order, row in self.orders.items()}
        with self.db:
            for row in bundle.base["sources"]:
                self.db.execute("INSERT INTO source(version,logical,body,active) VALUES(?,?,?,?)", (
                    row["source_version_id"], row["source_id"], json.dumps(row),
                    row["source_version_id"] in scenario["initial_source_version_ids"]))
            for row in scenario["approvals"]:
                self.db.execute("INSERT INTO approval(order_id,body) VALUES(?,?)",
                                (by_proposal[row["proposal_id"]], json.dumps(row)))

    def resolve(self, key, at, *, exact=False):
        field = "version" if exact else "logical"
        matches = self.db.execute(f"SELECT body,revoked FROM source WHERE active=1 AND {field}=?", (key,)).fetchall()
        if len(matches) != 1:
            return SourceResolution(None, "CONFLICT" if matches else "MISSING"), None
        raw, revoked = matches[0]
        row = json.loads(raw)
        source = SourceVersionRecord(**asdict(_source(row, self.version)), session_id="sqlite-fixture")
        expired = at < source.valid_from or (source.valid_to is not None and at >= source.valid_to)
        if revoked or expired:
            reason = "SOURCE_REVOKED" if revoked else "SOURCE_EXPIRED"
            return SourceResolution(source.source_id, "REVOKED" if revoked else "EXPIRED",
                                    exclusions=(Exclusion(source.source_version_id, reason),)), source
        return SourceResolution(source.source_id, "RESOLVED", source.source_version_id), source

    def grant(self, actor, operation, at):
        resolution, version = self.resolve("authority-" + actor, at)
        if resolution.status != "RESOLVED":
            return False
        grant = json.loads(version.raw_content)
        return grant["actor_id"] == actor and operation in grant["operations"]

    def verify(self, order, at, *, operation="VERIFY"):
        proposal = self.orders[order]
        payload = proposal["payload"]
        policy = self.resolve("policy-" + {"OPERACIONES": "operations", "SERVICIOS": "services"}[payload["scope_id"]], at)
        supplier = self.resolve(payload["supplier_id"], at)
        logical_cert = json.loads(supplier[1].raw_content)["certificate_source_id"] if supplier[1] else None
        cert = self.resolve(logical_cert, at)
        quote = self.resolve(payload["quote_version_id"], at, exact=True)
        checks = [check_amount(payload, payload["amount_cents"]), check_policy(payload, *policy),
                  check_supplier(payload, *supplier), check_certificate(payload, *cert), check_quote(payload, *quote)]
        actors = set()
        for raw, withdrawn in self.db.execute("SELECT body,withdrawn FROM approval WHERE order_id=?", (order,)):
            grant = json.loads(raw)
            if (not withdrawn and grant["intent"] == "APPROVE" and grant["action_revision"] == proposal["action_revision"]
                    and grant["payload_hash"] == proposal["payload_hash"] and grant["valid_from"] <= at
                    and (grant["valid_to"] is None or at < grant["valid_to"])
                    and self.grant(grant["actor_id"], "APPROVE", at)):
                actors.add(grant["actor_id"])
        minimum = checks[1].required_value
        status = "VALIDATED"
        if any(check.outcome == "UNKNOWN" for check in checks) or minimum is None or not self.grant("agent", "VERIFY", at):
            status = "REVIEW_REQUIRED"
        elif any(check.outcome == "FAIL" for check in checks) or len(actors) < minimum:
            status = "BLOCKED"
        witnesses = sorted({ref.id for check in checks for ref in check.input_refs})
        self.db.execute("DELETE FROM dependency WHERE order_id=?", (order,))
        self.db.executemany("INSERT INTO dependency VALUES(?,?)", [(version, order) for version in witnesses])
        context = {"operation": operation, "at": at, "binding": proposal["payload_hash"],
                   "approvers": sorted(actors), "approval_minimum": minimum,
                   "outcomes": [check.outcome for check in checks],
                   "reason_codes": [list(check.reason_codes) for check in checks]}
        self.db.execute("INSERT INTO decision(order_id,status,evidence,context) VALUES(?,?,?,?)",
                        (order, status, json.dumps(witnesses), json.dumps(context)))
        return status

    def publish(self, edit):
        if edit in {"policy_v2", "policy_conflict"}:
            self.db.execute("UPDATE source SET active=1 WHERE version='policy-operations-v2'")
            if edit == "policy_v2":
                self.db.execute("UPDATE source SET active=0 WHERE version='policy-operations-v1'")
            return "policy-operations-v1"
        if edit == "revoke_alfa":
            self.db.execute("UPDATE source SET revoked=1 WHERE version='certificate-supplier-a-v1'")
            return "certificate-supplier-a-v1"
        if edit == "withdraw":
            self.db.execute("UPDATE approval SET withdrawn=1 WHERE order_id='OC101'")
        return None

    def affected(self, version):
        return [row[0] for row in self.db.execute("SELECT order_id FROM dependency WHERE version=? ORDER BY order_id",
                                                 (version,))]

    def tool(self, order, binding):
        saved = self.db.execute("SELECT binding FROM effect WHERE order_id=?", (order,)).fetchone()
        if saved:
            return "EXISTING" if saved[0] == binding else "NONE"
        self.db.execute("INSERT INTO effect VALUES(?,?)", (order, binding))
        return "CREATED"
