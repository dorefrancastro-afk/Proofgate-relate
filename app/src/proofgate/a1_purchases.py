"""Taller Norte inspection and changes through the native replay services."""

from dataclasses import asdict
from datetime import datetime, timedelta
import json
from pathlib import Path

from proofgate_evaluation import EvaluationCoordinator, VerifyAction
from proofgate_evaluation.persistence import decision_identity
from proofgate_execution import ExecutionCoordinator, PublishChange, RevokeSource
from proofgate_execution.demo_release import release_record
from proofgate_graph import GraphCoordinator
from proofgate_graph.history import Ref
from proofgate_impact import AssessImpact, ImpactCoordinator
from proofgate_impact.persistence import existing_report, impact_identity
from proofgate_resolution.storage import EvidenceReader
from proofgate_impact.queries import _target_paths
from proofgate_provenance.routes import RouteEdge
from proofgate_revalidation import RevalidateImpact, RevalidationCoordinator
from proofgate_revalidation.coordinator import _decision_key

from .commands import CommandRejected
from .replay import ScenarioReplay, _target, new_report
from .replay_inspect import _inspect, _snapshot, _with_owner
from .replay_runtime import ReplayFailure, ReplayRuntime, create_session, replay_directory
from .replay_seed import _source, load_fixture, seed_replay, stage_change

ALFA = "certificate-supplier-a-v1"
ALFA_REPLACEMENT = "certificate-supplier-a-v2"
_REPLACEMENT_ORDER = "OC104"
_REPLACEMENT_VERIFY = "taller-norte-verify-oc104-replacement"
BETA = "certificate-supplier-b-v1"
POLICY = "policy-operations-v2"
_SOURCES = {
    ALFA: ("Alfa supplier certificate", "Revoke certificate"),
    BETA: ("Beta supplier certificate", "Revoke certificate"),
    POLICY: ("Operations policy V2", "Publish policy V2"),
}
_SCENARIO = "certificate-revocation"
_IMPACT_REQUEST = "taller-norte-impact"
_REVIEW_REQUEST = "taller-norte-review"
_INDIVIDUAL_PUBLICATION = "taller-norte-replacement-publication"
_REVERSE = (
    "MATCH (v:SourceVersion {session_id:$session,source_version_id:$version})"
    "<-[:DEPENDS_ON*1..8]-(d:Decision {session_id:$session})"
    "<-[:VERIFIED_BY]-(a:Action {session_id:$session}) "
    "WHERE d.decision_id IN $decisions "
    "RETURN DISTINCT a.action_id AS action_id, d.decision_id AS decision_id LIMIT $probe"
)


def _fail(code, message):
    raise ReplayFailure(code, message)


def _execution_availability():
    try:
        release_record()
    except CommandRejected as error:
        message = "The isolated demo authorization is unavailable. Recorded receipts remain readable."
        if error.code == "DEMO_RELEASE_OUTSIDE_VALIDITY":
            message = "The isolated demo authorization is outside its validity window. Recorded receipts remain readable."
        return {"available": False, "code": error.code, "message": message}
    return {"available": False, "code": "PROTECTED_DEMO_RELEASE_REQUIRED",
            "message": "Live execution uses the separately authorized isolated demo. Recorded receipts remain readable."}


def _source_choices(state):
    choices = [{"version_id": version, "label": label, "action_label": action}
               for version, (label, action) in _SOURCES.items()]
    if state["replacement"]:
        choices.append({"version_id": ALFA_REPLACEMENT, "label": _SOURCES[ALFA][0], "action_label": None})
    return choices


def _event_request(source, phase):
    return f"taller-norte:{source}:{phase}"


def _events(history):
    rows = history.query(
        "MATCH (e:ChangeEvent {session_id:$session})-[:TARGETS]->"
        "(v:SourceVersion {session_id:$session}) "
        "WHERE (e.event_type='REVOKE_SOURCE' AND v.source_version_id IN $certificates) "
        "OR (e.event_type='PUBLISH_SOURCE' AND v.source_version_id IN $publications) "
        "RETURN e.event_id AS event_id, v.source_version_id AS source_version_id, "
        "e.recorded_sequence AS recorded_sequence, e.effective_at AS effective_at, "
        "e.recorded_at AS recorded_at, e.details AS details ORDER BY recorded_sequence LIMIT 4",
        {"session": history.session_id, "certificates": [ALFA, BETA],
         "publications": [POLICY, ALFA_REPLACEMENT]},
    )
    seen = set()
    events = []
    for row in rows:
        # Relate records keep the original query columns in keys().
        event = dict(row)
        source = event["source_version_id"]
        request = json.loads(event.pop("details")).get("request_id")
        if request == _event_request(source, "publish"):
            event["mode"] = "shared"
        elif source != ALFA_REPLACEMENT and request == "taller-norte-change":
            event["mode"] = "historical"
        elif source == ALFA_REPLACEMENT and request == _INDIVIDUAL_PUBLICATION:
            event["mode"] = "individual"
        else:
            _fail("UNRECOGNIZED_CHANGE", "The replay contains an unrecognized fixture publication.")
        if (source in seen or BETA in seen or ALFA_REPLACEMENT in seen
                or (source == BETA and seen)
                or (source == ALFA_REPLACEMENT and ALFA not in seen)
                or (event["mode"] == "individual" and seen != {ALFA})):
            _fail("MULTIPLE_CHANGES", "The session has conflicting fixture events.")
        if events and (datetime.fromisoformat(event["recorded_at"])
                       < datetime.fromisoformat(events[-1]["recorded_at"])):
            _fail("EVENT_CLOCK_REGRESSION", "Fixture event time moved backwards.")
        seen.add(source)
        event["reviewed"] = _reviewed(history, event)
        events.append(event)
    return events


def _orders(history):
    snapshot = _snapshot(history)
    details = [_inspect(history, row["action_id"]) for row in snapshot["actions"].values()]
    if not details or any(not row["decisions"] for row in details):
        _fail("BASELINE_INCOMPLETE", "The session has no complete purchase baseline.")
    return snapshot, details


def _status(order):
    initial = order["decisions"][0]["decision"]
    current = order["decisions"][-1]
    state = order["state"]
    if state == "VALIDATED" and not current["coverage"]["complete"]:
        state = "REVIEW_REQUIRED"
    fields = ("action_id", "order_id", "scope_id", "amount_cents", "current_decision_id", "receipt_id")
    return {key: order[key] for key in fields} | {
        "state": state,
        "initial_decision_id": initial["decision_id"],
        "initial_state": initial["status"],
        "reason_codes": current["decision"]["reason_codes"],
        "coverage_complete": current["coverage"]["complete"],
    }


def _state(history):
    snapshot, orders = _orders(history)
    events = _events(history)
    summaries = [_status(order) for order in orders]
    pending = next((row for row in events if not row["reviewed"] and row["mode"] != "individual"), None)
    if pending:
        for summary in summaries:
            if summary["state"] not in {"EXECUTED", "CANCELLED"}:
                summary["state"] = "REVIEW_REQUIRED"
                summary["reason_codes"] = ("EVENT_REVALIDATION_PENDING",)
    changes = [row for row in events if row["source_version_id"] != ALFA_REPLACEMENT]
    change = changes[-1] if changes else None
    replacement = next((row for row in events if row["source_version_id"] == ALFA_REPLACEMENT), None)
    target = next((row for row in summaries if row["order_id"] == _REPLACEMENT_ORDER), None)
    alfa_revoked = any(row["source_version_id"] == ALFA and row["reviewed"] for row in changes)
    eligible = bool(len(changes) == 1 and alfa_revoked and target and
                    target["state"] == "BLOCKED" and target["coverage_complete"] and
                    "CERTIFICATE_REVOKED" in target["reason_codes"])
    replacement_identity = {key: value for key, value in replacement.items() if key != "reviewed"} if replacement else None
    change_identity = {key: value for key, value in change.items() if key not in {"reviewed", "mode"}} if change else None
    return {"orders": summaries, "change": change_identity, "replacement": replacement_identity, "events": events,
            "pending_event": pending, "can_renew_shared": alfa_revoked and (
                not replacement or replacement["mode"] == "shared" and not replacement["reviewed"]),
            "replacement_action_id": target["action_id"] if eligible else None,
            "receipt_count": snapshot["receipt_count"], "simulated_effect_count": snapshot["simulated_effect_count"]}


def _phase_request(event, phase):
    if event["mode"] == "historical":
        return _IMPACT_REQUEST if phase == "impact" else _REVIEW_REQUEST
    return _event_request(event["source_version_id"], phase)


def _reviewed(history, event):
    if event["mode"] == "individual":
        return history.get(Ref("Decision", decision_identity(history.session_id, _REPLACEMENT_VERIFY))) is not None
    event_id = event["event_id"]
    report = _event_report(history, event)
    if report is None:
        return False
    # Decisions in a batch commit atomically. One persisted decision proves that it committed.
    request = _phase_request(event, "review")
    return any(history.get(Ref("Decision", _decision_key(history, request, action_id, event_id)))
               is not None for action_id in report.analyzed_action_ids)


def _event_report(history, event):
    if event["mode"] == "individual":
        return None
    identity = impact_identity(history.session_id, "operator", _phase_request(event, "impact"))
    return existing_report(history, identity, event["event_id"])


def _event_detail(history, event_id):
    event = next((row for row in _events(history) if row["event_id"] == event_id), None)
    if event is None:
        _fail("SOURCE_UNAVAILABLE", "The selected event is unavailable in this session.")
    report = _event_report(history, event)
    return {"event": event, "impact_report": asdict(report) if report else None}


def _comparison(history):
    state = _state(history)
    orders = state["orders"]
    allowed = {"VALIDATED", "EXECUTED"}
    total = sum(row["amount_cents"] for row in orders)
    continuing = sum(row["amount_cents"] for row in orders if row["initial_state"] in allowed)
    exposed = sum(row["amount_cents"] for row in orders
                  if row["initial_state"] in allowed and row["state"] not in allowed)
    validated = sum(row["amount_cents"] for row in orders if row["state"] in allowed)
    return {
        "fictional": True,
        "decision_ids": {row["order_id"]: row["current_decision_id"] for row in orders},
        "knowledge_cutoff_sequence": EvidenceReader(history._store).cutoff(),
        "strategies": {
            "continue_initial": {"allowed_cents": continuing, "held_cents": total - continuing,
                                 "exposed_cents": exposed},
            "stop_all": {"allowed_cents": 0, "held_cents": total, "unnecessarily_held_cents": validated},
            "proofgate": {"allowed_cents": validated, "held_cents": total - validated},
        },
    }


def _edge(row):
    return RouteEdge(Ref(**row["source"]), row["relation"], Ref(**row["target"]))


def _paths(order, target, previous):
    coverage = previous["coverage"]
    expected = set(map(_edge, coverage["expected_edges"]))
    observed = set(map(_edge, coverage["observed_edges"]))
    trusted = tuple(sorted((expected & observed) - set(map(_edge, coverage["mismatched_refs"]))))
    paths, limits = _target_paths(Ref("Action", order["action_id"]), trusted, {target}, 30)
    if not coverage["complete"]:
        limits = (*limits, "PRIOR_COVERAGE_INCOMPLETE", *coverage["limitations"])
    return paths, limits


def _candidate(order, paths, prior):
    checks = {edge.target.id for path in paths for edge in path if edge.target.label == "CheckResult"}
    return {
        "order_id": order["order_id"], "action_id": order["action_id"],
        "decision_id": prior["decision"]["decision_id"], "prior_status": prior["decision"]["status"],
        "paths": [[asdict(edge) for edge in path] for path in paths],
        "checks": [{key: check[key] for key in ("rule_id", "check_id", "outcome")}
                   for check in prior["checks"] if check["check_id"] in checks],
    }


def _traced_version(history, version, predecessor):
    target = Ref("SourceVersion", predecessor if version == POLICY else version)
    if history.get(target) is None:
        _fail("SOURCE_UNAVAILABLE", "The selected source version is unavailable in this session.")
    return target


def _preview(history, version, predecessor, active):
    _, orders = _orders(history)
    events = _events(history) if active else []
    if version == POLICY and any(event["source_version_id"] == POLICY and event["reviewed"] for event in events):
        predecessor = POLICY
    target = _traced_version(history, version, predecessor)
    records = [order["decisions"][-1 if active else 0] for order in orders]
    baseline = [record["decision"] for record in records]
    parameters = {"session": history.session_id, "version": target.id,
                  "decisions": [decision["decision_id"] for decision in baseline], "probe": len(orders) + 1}
    rows = history.query(_REVERSE, parameters)
    reverse = {(row["action_id"], row["decision_id"]) for row in rows}
    candidates, limitations, checked = [], set(), set()
    for order, record in zip(orders, records, strict=True):
        decision_id = record["decision"]["decision_id"]
        paths, limits = _paths(order, target, record)
        limitations.update(limits)
        if paths:
            checked.add((order["action_id"], decision_id))
            candidates.append(_candidate(order, paths, record))
    if reverse != checked:
        limitations.add("REVERSE_PATH_COVERAGE_MISMATCH")
    cuts = {(row["effective_at"], row["knowledge_cutoff_sequence"]) for row in baseline}
    if active:
        effective_at = max((row["effective_at"] for row in (*baseline, *events)), key=datetime.fromisoformat)
        cutoff = EvidenceReader(history._store).cutoff()
        if any(not event["reviewed"] for event in events):
            limitations.add("EVENT_REVALIDATION_PENDING")
    else:
        if len(cuts) != 1:
            _fail("BASELINE_CUT_MISMATCH", "The prior decisions do not share a knowledge cut.")
        effective_at, cutoff = cuts.pop()
    affected = {row["order_id"] for row in candidates}
    return {
        "source_version_id": version, "traced_version_id": target.id, "effective_at": effective_at,
        "knowledge_cutoff_sequence": cutoff, "coverage_status": "INCOMPLETE" if limitations else "COMPLETE",
        "limitations": sorted(limitations), "candidates": candidates,
        "independent_order_ids": [] if limitations else [
            row["order_id"] for row in orders if row["order_id"] not in affected
        ],
        "cypher": _REVERSE, "parameters": parameters,
    }


def _order_detail(history, action_id):
    order = _inspect(history, action_id)
    evidence = []
    for record in order["decisions"]:
        for version in (ALFA, ALFA_REPLACEMENT, BETA):
            paths, limits = _paths(order, Ref("SourceVersion", version), record)
            if paths and not limits:
                evidence.append({
                    "decision_id": record["decision"]["decision_id"],
                    "version_id": version,
                    "paths": [[asdict(edge) for edge in path] for path in paths],
                })
    return order | {"certificate_routes": evidence}


class Purchases:
    """Facade shared by the loopback Decision Center and CLI. Only fixture writes."""

    def __init__(self, root: Path, *, frozen=False):
        self.root = root
        self.frozen = frozen
        self.bundle = load_fixture()

    def _writable(self):
        if self.frozen:
            _fail("FROZEN_SESSION", "The frozen session is read only.")

    def _read(self, session_id, operation, *args):
        result = _with_owner(self.root, session_id, operation, *args)
        if result["mode"] != "replay":
            _fail("NOT_A_REPLAY_SESSION", "Select a fictional Taller Norte replay session.")
        return result

    def start(self):
        self._writable()
        with replay_directory(self.root, create=True) as root:
            previous, session = create_session(root)
            report = new_report(session, self.bundle, _SCENARIO, previous)
            replay = ScenarioReplay(root, self.bundle, report)
            rows = seed_replay(replay.runtime, self.bundle, _SCENARIO)
            replay._baseline(rows)
            return self.state(session.session_id)

    def state(self, session_id=None):
        state = self._read(session_id, _state)
        return state | {
            "fictional": True, "sources": _source_choices(state), "frozen": self.frozen,
            "execution": _execution_availability(),
        }

    def impact(self, session_id, source_version_id, active=False):
        (event,) = self.bundle.scenario("policy-change")["events"]
        return self._read(session_id, _preview, source_version_id, event["supersedes_version_id"], active)

    def event(self, session_id, event_id):
        return self._read(session_id, _event_detail, event_id)

    def comparison(self, session_id):
        return self._read(session_id, _comparison)

    def order(self, session_id, action_id):
        return self._read(session_id, _order_detail, action_id)

    def replace_certificate(self, session_id, scope="individual"):
        if scope == "shared":
            return self._apply_event(session_id, ALFA_REPLACEMENT)
        if scope != "individual":
            _fail("UNSUPPORTED_REPLACEMENT_SCOPE", "Choose individual or shared certificate review.")
        self._writable()
        with replay_directory(self.root, create=False) as root:
            if self.state()["session_id"] != session_id:
                _fail("SESSION_CHANGED", "Start a fresh session before writing evidence.")
            state = self.state(session_id)
            target = next(row for row in state["orders"] if row["order_id"] == _REPLACEMENT_ORDER)
            if state["replacement"] and state["replacement"]["mode"] != "individual":
                _fail("REPLACEMENT_SCOPE_CONFLICT", "The certificate was published for shared review.")
            if state["replacement"] and target["current_decision_id"] == decision_identity(
                session_id, _REPLACEMENT_VERIFY,
            ):
                return state
            if state["replacement_action_id"] != target["action_id"]:
                _fail("REPLACEMENT_NOT_READY", "Review the Alfa revocation before replacing the certificate.")
            if self.impact(session_id, ALFA)["coverage_status"] != "COMPLETE":
                _fail("REPLACEMENT_NOT_READY", "Complete evidence coverage is required for this demo step.")
            runtime = ReplayRuntime(root, session_id, self.bundle)
            _, revoked_at, actor = self._change_event(_SCENARIO)
            at = datetime.fromisoformat(revoked_at) + timedelta(minutes=1)
            runtime.set_time(at)
            if not state["replacement"]:
                self._stage_replacement(runtime, actor)
                with runtime.worker(ExecutionCoordinator) as worker:
                    runtime.send(worker, PublishChange(ALFA_REPLACEMENT),
                                 actor=actor, request_id=_INDIVIDUAL_PUBLICATION)
            order = self.order(session_id, target["action_id"])
            with runtime.worker(EvaluationCoordinator) as worker:
                runtime.send(worker, VerifyAction(*_target(order)), request_id=_REPLACEMENT_VERIFY)
            return self.state(session_id)

    def _stage_replacement(self, runtime, actor):
        old = next(row for row in self.bundle.base["sources"] if row["source_version_id"] == ALFA)
        draft = old | {"source_version_id": ALFA_REPLACEMENT,
                       "valid_from": runtime.clock().isoformat().replace("+00:00", "Z"),
                       "data": old["data"] | {"display_name": "Taller Norte fictional Alfa replacement"}}
        with runtime.worker(GraphCoordinator) as worker:
            runtime.send(worker, _source(draft, self.bundle.version, supersedes=ALFA),
                         actor=actor, setup=True, request_id=_event_request(ALFA_REPLACEMENT, "draft"))
        return PublishChange(ALFA_REPLACEMENT)

    def _publish(self, runtime, source):
        _, _, actor = self._change_event(_SCENARIO)
        if source == ALFA_REPLACEMENT:
            payload = self._stage_replacement(runtime, actor)
        elif source == POLICY:
            payload, _, actor = stage_change(runtime, self.bundle, "policy-change")
        else:
            payload = RevokeSource(Ref("SourceVersion", source))
        with runtime.worker(ExecutionCoordinator) as worker:
            return runtime.send(worker, payload, actor=actor, request_id=_event_request(source, "publish"))

    def _change_event(self, scenario):
        (event,) = self.bundle.scenario(scenario)["events"]
        return event["source_version_id"], event["effective_at"], event["principal_id"]

    def change(self, session_id, source_version_id):
        if source_version_id not in _SOURCES:
            _fail("UNSUPPORTED_FIXTURE_CHANGE", "Choose Alfa, Beta or Operations policy V2.")
        return self._apply_event(session_id, source_version_id)

    def _apply_event(self, session_id, source):
        self._writable()
        with replay_directory(self.root, create=False) as root:
            if self.state()["session_id"] != session_id:
                _fail("SESSION_CHANGED", "This session is historical. Start a fresh session to make changes.")
            state = self.state(session_id)
            prior = next((row for row in state["events"] if row["source_version_id"] == source), None)
            if prior and prior["mode"] == "individual":
                _fail("REPLACEMENT_SCOPE_CONFLICT", "The certificate was published for individual review.")
            if prior and prior["reviewed"]:
                return state
            pending = state["pending_event"]
            if pending and pending != prior:
                _fail("EVENT_REVALIDATION_PENDING", "Finish reviewing the recorded event before the next change.")
            if prior is None:
                _allow_event(state, source)
            runtime = ReplayRuntime(root, session_id, self.bundle)
            if prior:
                runtime.set_time(prior["effective_at"])
                event = prior
            else:
                at = datetime.fromisoformat(self.bundle.base["clock"]["t2"])
                if state["events"]:
                    previous = datetime.fromisoformat(state["events"][-1]["effective_at"])
                    at = max(at, previous + timedelta(minutes=1))
                runtime.set_time(at)
                event = self._publish(runtime, source) | {"mode": "shared", "source_version_id": source}
                runtime.set_time(event["effective_at"])
            with runtime.worker(ImpactCoordinator) as worker:
                runtime.send(worker, AssessImpact(event["event_id"]), request_id=_phase_request(event, "impact"))
            with runtime.worker(RevalidationCoordinator) as worker:
                runtime.send(worker, RevalidateImpact(event["event_id"]), request_id=_phase_request(event, "review"))
            return self.state(session_id)


def _allow_event(state, source):
    applied = {row["source_version_id"] for row in state["events"]}
    if source == ALFA_REPLACEMENT:
        if not state["can_renew_shared"]:
            _fail("REPLACEMENT_NOT_READY", "Review the Alfa revocation before replacing the certificate.")
    elif ALFA_REPLACEMENT in applied or BETA in applied or (source == BETA and applied):
        _fail("CHANGE_ALREADY_APPLIED", "Start a fresh session for this source change.")
