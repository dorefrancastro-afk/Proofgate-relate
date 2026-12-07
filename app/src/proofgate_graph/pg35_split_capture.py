"""Pure PG-35 split capture comparison for producer and admission readers."""
from datetime import datetime
from hashlib import sha256
import json
import re


PLAN_SCHEMA = "pg35.runner-preparation/v1"
CAPTURE_SCHEMA = "pg35.split-capture/v1"
LINE_SCHEME = "cpython-3.12-line-table-v1"
SLOTS = ("C0", "C1")
LANES = ("base", "venv")


class PreparationError(ValueError):
    """An input does not match the retained preparation."""


def require(condition, reason):
    if not condition:
        raise PreparationError(reason)


def canonical(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")).encode()


def digest(raw):
    return sha256(raw).hexdigest()


def worker_argv(lane, partition, interpreter):
    require(partition["unittest_options"] == ["-s", "-B", "-m", "unittest", "-v"]
            and partition["interpreter"] == {"base": "base-cpython-3.12.14",
                                             "venv": "locked-venv-cpython-3.12.14"}[lane],
            "UNEXPECTED_PARTITION_TOOL")
    return [interpreter, "-s", "-B", "/producer/pg35_split_worker.py", lane, *partition["case_ids"]]


def line_hits(sources, inventory):
    require(inventory.keys() == {"version", "scheme", "files"}
            and type(inventory["version"]) is int and inventory["version"] == 1 and inventory["scheme"] == LINE_SCHEME,
            "CAPTURE_LINE_SCHEME_MISMATCH")
    rows = inventory["files"]
    require(type(rows) is list and len(rows) == len(sources), "CAPTURE_SOURCE_SCOPE_MISMATCH")
    hits = set()
    for source, row in zip(sources, rows, strict=True):
        require(row.keys() == {"path", "sha256", "eligible", "executed"}
                and row["path"] == source["path"] and row["sha256"] == source["sha256"]
                and type(row["eligible"]) is list and all(type(line) is int for line in row["eligible"])
                and row["eligible"] == source["eligible"], "CAPTURE_SOURCE_SCOPE_MISMATCH")
        observed = row["executed"]
        require(type(observed) is list and all(type(line) is int for line in observed)
                and observed == sorted(set(observed)) and set(observed) <= set(source["eligible"]),
                "CAPTURE_LINE_HIT_MISMATCH")
        hits.update((source["path"], line) for line in observed)
    return hits


def capture_time(value):
    require(type(value) is str and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
                                               r"(?:\.[0-9]{1,6})?Z", value), "CAPTURE_TIME_INVALID")
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        raise PreparationError("CAPTURE_TIME_INVALID") from None


def verify_capture(plan, capture, logs):
    require(capture.keys() == {"schema", "slot", "plan_sha256", "lanes"}
            and plan["schema"] == PLAN_SCHEMA and capture["schema"] == CAPTURE_SCHEMA
            and capture["plan_sha256"] == digest(canonical(plan)), "CAPTURE_PLAN_MISMATCH")
    slot = capture["slot"]
    require(slot in SLOTS and slot in plan["subjects"], "CAPTURE_SUBJECT_MISMATCH")
    planned = plan["subjects"][slot]
    require(capture["lanes"].keys() == planned["lanes"].keys() == logs.keys() == set(LANES), "CAPTURE_LANE_MISMATCH")
    run_ids = set()
    observed = set()
    case_ids = set()
    for name in LANES:
        lane = capture["lanes"][name]
        require(lane.keys() == {"slot", "lane", "run_id", "exit_code", "case_results", "argv", "log_sha256",
                                "started_at", "finished_at", "line_inventory"}
                and lane["slot"] == slot and lane["lane"] == name, "CAPTURE_LANE_MISMATCH")
        require(type(lane["run_id"]) is str and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", lane["run_id"]),
                "CAPTURE_RUN_MISMATCH")
        run_ids.add(lane["run_id"])
        partition = planned["lanes"][name]
        selected = partition["case_ids"]
        require(type(selected) is list and bool(selected) and all(type(item) is str for item in selected)
                and len(selected) == len(set(selected)) and case_ids.isdisjoint(selected),
                "CAPTURE_CASE_IDS_DUPLICATE_OR_INVALID")
        require(lane["argv"] == [partition["interpreter"], *partition["unittest_options"], *selected],
                "CAPTURE_COMMAND_MISMATCH")
        require(capture_time(lane["started_at"]) <= capture_time(lane["finished_at"]), "CAPTURE_TIME_INVALID")
        require(bool(logs[name]) and digest(logs[name]) == lane["log_sha256"], "CAPTURE_LOG_MISMATCH")
        cases = lane["case_results"]
        require(type(lane["exit_code"]) is int and lane["exit_code"] == 0 and type(cases) is dict
                and cases.keys() == set(selected)
                and all(result == "PASSED" for result in cases.values()), "CAPTURE_CASES_INCOMPLETE")
        case_ids.update(selected)
        observed.update(line_hits(planned["sources"], lane["line_inventory"]))
    require(len(run_ids) == 1, "CAPTURE_RUN_MISMATCH")
    sources = planned["sources"]
    require(len({row["path"] for row in sources}) == len(sources)
            and all(row["eligible"] == sorted(set(row["eligible"]))
                    and all(type(line) is int and line > 0 for line in row["eligible"]) for row in sources),
            "CAPTURE_SOURCE_SCOPE_MISMATCH")
    total_lines = sum(len(row["eligible"]) for row in sources)
    require(total_lines > 0, "CAPTURE_SOURCE_SCOPE_EMPTY")
    return {"status": "SUPPLIED_DATA_CONSISTENT", "slot": slot, "case_count": len(case_ids),
            "coverage": {"covered_lines": len(observed), "total_lines": total_lines},
            "provenance": "UNVERIFIED", "admission": "NOT_EVALUATED", "producer_execution": "NOT_RUN"}
