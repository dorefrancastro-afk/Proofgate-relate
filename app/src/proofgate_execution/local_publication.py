"""Private filesystem ledger for the local jury capability. Each release is one atomic directory."""

import fcntl
from contextlib import contextmanager
from datetime import UTC, datetime
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
from tempfile import TemporaryDirectory

from proofgate.commands import CommandRejected
from proofgate_resolution.storage import EvidenceReader


def digest(raw):
    return sha256(raw).hexdigest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _private_directory(path):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise CommandRejected("UNSAFE_DEMO_DIRECTORY")


@contextmanager
def owner_lock(root):
    _private_directory(root)
    fd = os.open(root, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        _private_directory(root / "release")
        yield
    finally:
        os.close(fd)


def read_private(path):
    fd = os.open(path, os.O_NONBLOCK | os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077
                or info.st_nlink != 1 or info.st_size > 2**20):
            raise CommandRejected("UNSAFE_DEMO_FILE")
        return source.read(2**20 + 1)


def _fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def _directory(root, effect_id):
    if not re.fullmatch("[0-9a-f]{64}", effect_id):
        raise CommandRejected("INVALID_EFFECT_ID")
    parent = root / "release"
    _private_directory(parent)
    return parent / effect_id


def read_publication(root, effect_id, filename):
    path = _directory(root, effect_id)
    try:
        _private_directory(path)
    except FileNotFoundError:
        return None
    if set(os.listdir(path)) != {filename, "receipt.json"}:
        raise CommandRejected("INCOMPLETE_PUBLICATION")
    raw = read_private(path / "receipt.json")
    receipt = json.loads(raw)
    if raw != canonical(receipt) + b"\n":
        raise CommandRejected("CORRUPT_PUBLICATION")
    if (type(receipt) is not dict or receipt.get("effect_id") != effect_id
            or receipt.get("file") != filename or receipt.get("format") != "proofgate-local-receipt-v1"):
        raise CommandRejected("MISBOUND_PUBLICATION")
    data = read_private(path / filename)
    if digest(data) != receipt.get("artifact_sha256"):
        raise CommandRejected("CORRUPT_PUBLICATION")
    return receipt


def history_proves(catalog, receipt):
    rows = catalog._execute(
        "MATCH (p:JuryPublicationAuthorization {session_id:$session,decision_id:$decision})"
        "-[:DEPENDS_ON]->(d:Decision {session_id:$session,decision_id:$decision}) "
        "WHERE d.status='VALIDATED' AND d.action_id=$action AND d.payload_hash=$payload "
        "RETURN p.receipt_json AS receipt, d.evaluation_contract_json AS proof",
        decision=receipt["decision_id"], action=receipt["action_id"], payload=receipt["payload_sha256"])
    if (len(rows) != 1 or canonical(receipt).decode() != rows[0]["receipt"]
            or digest(rows[0]["proof"].encode()) != receipt["decision_proof_sha256"]):
        raise CommandRejected("UNPROVEN_LOCAL_RECEIPT")


def corroborate(catalog, receipt):
    history_proves(catalog, receipt)
    rows = catalog._execute(
        "MATCH (r:JuryLocalReceipt {session_id:$session,effect_id:$eid}) "
        "OPTIONAL MATCH (r)-[:AUTHORIZED_BY]->(p) "
        "RETURN r.receipt_json AS receipt, r.receipt_id AS rid, p.decision_id AS decision, "
        "p.session_id AS session, labels(p) AS labels", eid=receipt["effect_id"])
    serialized = canonical(receipt).decode()
    expected = {"receipt": serialized, "rid": receipt["receipt_id"], "decision": receipt["decision_id"],
                "session": receipt["session_id"], "labels": ["JuryPublicationAuthorization"]}
    if rows and rows != [expected]:
        raise CommandRejected("UNPROVEN_LOCAL_RECEIPT")
    if not rows:
        catalog._execute(
            "MATCH (p:JuryPublicationAuthorization {session_id:$session,decision_id:$decision}) "
            "CREATE (r:JuryLocalReceipt {session_id:$session,effect_id:$eid,receipt_id:$rid,receipt_json:$ticket})"
            "-[:AUTHORIZED_BY]->(p) RETURN r.receipt_id AS id",
            decision=receipt["decision_id"], eid=receipt["effect_id"], rid=receipt["receipt_id"], ticket=serialized)


def _commit_publication(root, catalog, ticket, data):
    """Called by the native owner only, while it holds the catalog and local workspace lease."""
    if not (root / "native").samefile(catalog._store._path.parent):
        raise CommandRejected("LOCAL_WORKSPACE_MISMATCH")
    with catalog._store._read_transaction():
        history_proves(catalog, ticket)
        if (ticket["cutoff"] != EvidenceReader(catalog._store).cutoff()
                or datetime.now(UTC) >= datetime.fromisoformat(ticket["expires_at"])):
            raise CommandRejected("STALE_LOCAL_AUTHORIZATION")
    path = _directory(root, ticket["effect_id"])
    if os.path.lexists(path):
        raise CommandRejected("LOCAL_EFFECT_ALREADY_PRESENT")
    filename = {"devops": "artifact.json", "document": "document.txt"}[ticket["domain"]]
    if digest(data) != ticket["artifact_sha256"]:
        raise CommandRejected("ARTIFACT_MISMATCH")
    with TemporaryDirectory(prefix=".prepare-", dir=path.parent) as staging:
        stage = Path(staging)
        _write(stage / filename, data)
        _write(stage / "receipt.json", canonical(ticket) + b"\n")
        _fsync_dir(stage)
        # Renaming one populated directory exposes the verified bytes and receipt together.
        if datetime.now(UTC) >= datetime.fromisoformat(ticket["expires_at"]):
            raise CommandRejected("STALE_LOCAL_AUTHORIZATION")
        os.rename(stage, path)
        _fsync_dir(path.parent)
