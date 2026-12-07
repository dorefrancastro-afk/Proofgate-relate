"""Read existing replay sessions through the physical read-only Relate owner."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from dataclasses import asdict, dataclass
from hashlib import file_digest
import os
from pathlib import Path
import stat

import relate

from proofgate.catalog import SessionCatalog
from proofgate.commands import CommandRejected
from proofgate.storage import RelateStore, StoreSessionMismatch, WorkspaceMismatch
from proofgate_evaluation.persistence import read_evaluation
from proofgate_execution.ledger import ExecutionStore, _inspect_layout, find_effect
from proofgate_graph.history import History, Ref
from proofgate_graph.outcomes import _check_index, _history_rows
from proofgate_graph.procurement import _action_target


_BUDGETS = {"max_nodes": 2000, "max_edges": 6000}


@dataclass(frozen=True)
class _ReadOnlyStore:
    _session_id: str
    connection: relate.Connection

    def _execute(self, query, parameters=None):
        return self.connection.execute(query, parameters)


class _SnapshotHistory(History):
    def read(self):
        # Nested history reads share the outer snapshot; the owner rolls back once.
        return nullcontext()


def _mode_info(history):
    runs = history.find("AgentRun", {"mode": "replay"})
    return {
        "mode": "replay" if runs else None,
        "run_id": runs[0]["run_id"] if len(runs) == 1 else None,
    }


@dataclass(frozen=True)
class _ReadBinding:
    session_id: str
    workspace_id: str | None
    path: Path
    directory: tuple[int, int]
    store: tuple[int, int, int, int, int]


def _store_stamp(info):
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise StoreSessionMismatch("The selected store is not an isolated regular file")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _binding(catalog, session_id):
    identity = catalog.active_id() if session_id is None else session_id
    if identity is None:
        raise FileNotFoundError("No active ProofGate session")
    path = catalog.store_path(identity, existing=True)
    root = catalog.root.stat(follow_symlinks=False)
    if not stat.S_ISDIR(root.st_mode):
        raise StoreSessionMismatch("The selected store directory changed")
    return _ReadBinding(identity, catalog.workspace_id(), path, (root.st_dev, root.st_ino),
                        _store_stamp(path.stat(follow_symlinks=False)))


def _confirm_binding(catalog, session_id, expected, stored):
    message = "The selected session changed while reading"
    try:
        observed = _binding(catalog, session_id)
        opened = _store_stamp(os.fstat(stored.fileno()))
    except (OSError, ValueError, WorkspaceMismatch) as error:
        raise StoreSessionMismatch(message) from error
    if observed != expected or opened != expected.store:
        raise StoreSessionMismatch(message)


def _read_session(data_dir, session_id, reader, *arguments):
    catalog = SessionCatalog(data_dir)
    if not (catalog.root / ".proofgate.lock").is_file():
        raise FileNotFoundError("No initialized ProofGate data directory")
    with catalog._read_existing_lease():
        binding = _binding(catalog, session_id)
        descriptor = os.open(binding.path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(descriptor, "rb") as stored:
            _confirm_binding(catalog, session_id, binding, stored)
            with ExecutionStore._open(binding.path, read_only=True) as connection:
                connection.autocommit = False
                try:
                    _confirm_binding(catalog, session_id, binding, stored)
                    _inspect_layout(connection.execute)
                    RelateStore.check_workspace(connection, binding.session_id, binding.workspace_id)
                    history = _SnapshotHistory(_ReadOnlyStore(binding.session_id, connection))
                    mode = _mode_info(history)
                    result = reader(history, *arguments)
                finally:
                    connection.rollback()
            digest = file_digest(stored, "sha256").hexdigest()
            _confirm_binding(catalog, session_id, binding, stored)
        return {"session_id": binding.session_id, "store_path": binding.path.name,
                "store_sha256": digest, **mode, **result}


def _with_owner(data_dir, session_id, reader, *arguments):
    with ThreadPoolExecutor(max_workers=1, thread_name_prefix="proofgate-inspect") as owner:
        return owner.submit(_read_session, data_dir, session_id, reader, *arguments).result()


def inspect_action(data_dir: Path, action_id: str, session_id: str | None = None) -> dict:
    """Read an exact action ID in the active or explicitly selected historical session."""
    return _with_owner(data_dir, session_id, _inspect, action_id)


def scenario_snapshot(data_dir: Path, session_id: str) -> dict:
    """Read the actual order states, receipt bindings, and checksum of the closed store."""
    return _with_owner(data_dir, session_id, _snapshot)


def _display_id(order_id):
    return f"OC-{order_id[2:]}" if order_id.startswith("OC") and order_id[2:].isdecimal() else order_id


def _action_summary(history, identity):
    action, proposal_ref = _action_target(history, Ref("Action", identity))
    proposal = history.require(proposal_ref)
    decisions = _history_rows(history, action)
    _check_index(action, decisions)
    receipt = find_effect(history, action)
    summary = {key: action[key] for key in ("action_id", "proposal_id", "action_revision", "payload_hash", "state")}
    summary.update({key: proposal[key] for key in ("order_id", "scope_id", "amount_cents")})
    summary.update(display_id=_display_id(proposal["order_id"]), current_decision_id=action.get("current_decision_id"),
                   receipt_id=receipt.receipt_id if receipt else None, receipt_count=int(receipt is not None))
    return summary, decisions, asdict(receipt) if receipt else None


def _inspect(history, identity):
    summary, decisions, receipt = _action_summary(history, identity)
    return {**summary, "decisions": [asdict(read_evaluation(history, row, _BUDGETS)) for row in decisions],
            "receipt": receipt}


def _snapshot(history):
    actions = {}
    receipts = []
    for row in history.find("Action", {}, order_by="action_id"):
        summary, _, receipt = _action_summary(history, row["action_id"])
        if summary["order_id"] in actions:
            raise CommandRejected("DUPLICATE_ORDER_IN_REPLAY")
        actions[summary["order_id"]] = summary
        if receipt is not None:
            receipts.append(receipt)
    counts = _ledger_counts(history)
    if counts != (len(receipts), len(receipts)):
        raise CommandRejected("EXECUTION_LEDGER_INTEGRITY")
    return {"actions": dict(sorted(actions.items())), "receipts": receipts,
            "receipt_count": counts[0], "simulated_effect_count": counts[1]}


def _ledger_counts(history):
    params = {"session": history.session_id}
    return tuple(history.query(
        f"MATCH (n:{label} {{session_id:$session}}) RETURN count(n) AS count", params,
    )[0]["count"] for label in ("ExecutionReceipt", "SimulatedExecution"))
