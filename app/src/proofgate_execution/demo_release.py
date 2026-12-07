"""Owner-authorized capability for the fixed, isolated purchasing demonstration."""

from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import socket
import stat
from weakref import WeakValueDictionary

from proofgate.commands import CommandRejected

SCOPE = "OPERACIONES"
PACK = ("compras", 3, "8d8c5b8a5878d58e851a00ae69b9678c3020b4c1439f3099c4772fb5308a8a20")
ACTION = "purchase_order"
ADAPTER = ("simulated_purchase", 1)
OPERATOR = "demo-release-operator"
READ_SCOPES = (SCOPE, "SERVICIOS")
_reserved = WeakValueDictionary()
_issued = WeakValueDictionary()

# Transcription of the owner's explicit decision in this task. The pin attests
# the bytes retained by Codex, not a personal signature or independent review.
_RECORD = b'''{
  "adapter": "simulated_purchase@1",
  "base_commit": "034d00dae2a21be372276f21e9f0ee0142162793",
  "execute_orders": [
    "OC101",
    "OC102"
  ],
  "expires_at": "2026-12-18T08:00:00Z",
  "id": "proofgate-a1-compras-four-orders-2026-12-03",
  "identity": "dorefrancastro-afk",
  "identity_basis": "project owner declaration in the private Codex task",
  "mode": "demo-only",
  "no_external_effects": true,
  "not_before": "2026-12-04T01:30:00Z",
  "pack_sha256": "8d8c5b8a5878d58e851a00ae69b9678c3020b4c1439f3099c4772fb5308a8a20",
  "pg35_applicability": "no DevOps reports for this fictional purchase_order profile",
  "read_verify_orders": {
    "OC101": {
      "amount_cents": 45000,
      "payload_sha256": "01689a017e04db5c810778a5978d656c2b3dea00fdfb37ba2c1a83ef901e8013",
      "scope": "OPERACIONES"
    },
    "OC102": {
      "amount_cents": 25000,
      "payload_sha256": "676f8ab304c83ec5b176b3791f3fc360af497d5eac5d3bbabbfb07445daf73ac",
      "scope": "OPERACIONES"
    },
    "OC103": {
      "amount_cents": 30000,
      "payload_sha256": "345d4bedcadd01ece006eccf8bac1d8ba749012a663defa09b4fab2a3f4e8f34",
      "scope": "SERVICIOS"
    },
    "OC104": {
      "amount_cents": 38000,
      "payload_sha256": "b3f37f9acb36c0dd38917a89e3d2d9d16d00e83794ba42a68bcfacdb20465b16",
      "scope": "OPERACIONES"
    }
  },
  "read_verify_scopes": [
    "OPERACIONES",
    "SERVICIOS"
  ],
  "recorded_by": "Codex",
  "schema": 2,
  "scope": "OPERACIONES",
  "subject": "compras@3/purchase_order"
}'''
_RELEASE_SHA256 = "b4846cdce2bb3eb3c325e2098e7ccac8f34f436d9a58c302aa28d0b5d8d0ac75"


def release_record():
    if sha256(_RECORD).hexdigest() != _RELEASE_SHA256:
        raise CommandRejected("DEMO_RELEASE_PIN_MISMATCH")
    data = json.loads(_RECORD)
    now = datetime.now(timezone.utc)
    if not datetime.fromisoformat(data["not_before"]) <= now < datetime.fromisoformat(data["expires_at"]):
        raise CommandRejected("DEMO_RELEASE_OUTSIDE_VALIDITY")
    return data | {"sha256": _RELEASE_SHA256}


def _sandbox_facts():
    """Corroborate the live kernel environment without a caller-selected switch."""
    try:
        status = dict(line.partition(":")[::2] for line in Path("/proc/self/status").read_text().splitlines())
        network = os.readlink("/proc/self/ns/net")
        profile = Path("/proc/self/attr/current").read_text().strip()
        interfaces = socket.if_nameindex()
        ipv4 = Path("/proc/net/route").read_text().splitlines()[1:]
        ipv6_file = Path("/proc/net/ipv6_route")
        ipv6 = ipv6_file.read_text().splitlines() if ipv6_file.exists() else ()
        if (os.getuid() != os.geteuid() or os.geteuid() == 0 or status["NoNewPrivs"].strip() != "1"
                or any(int(status[key], 16) for key in ("CapEff", "CapPrm", "CapAmb"))
                or [name for _, name in interfaces] != ["lo"]
                or any(row.split()[0] != "lo" or row.split()[1] == "00000000" for row in ipv4)
                or any(row.split()[-1] != "lo" for row in ipv6)
                or not profile.endswith(" (enforce)") or "bwrap" not in profile):
            raise ValueError
        for descriptor in Path("/proc/self/fd").iterdir():
            try:
                target = os.readlink(descriptor)
            except FileNotFoundError:
                continue
            if target.startswith("socket:"):
                raise ValueError
        return {"namespace": network, "interfaces": [name for _, name in interfaces],
                "uid": os.geteuid(), "apparmor": profile, "no_new_privileges": True,
                "capabilities": {key: int(status[key], 16) for key in ("CapEff", "CapPrm", "CapAmb")},
                "egress_routes": False, "inherited_sockets": False}
    except (OSError, ValueError, KeyError, IndexError) as error:
        raise CommandRejected("DEMO_ISOLATION_REQUIRED") from error


def isolation():
    return _sandbox_facts()["namespace"]


def _identity(path, *, directory):
    try:
        info = path.lstat()
        correct_type = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
        if (not path.is_absolute() or path.resolve(strict=True) != path or not correct_type
                or info.st_uid != os.geteuid() or info.st_mode & 0o077
                or (not directory and info.st_nlink != 1)):
            raise ValueError
        return info.st_dev, info.st_ino
    except (OSError, ValueError) as error:
        raise CommandRejected("DEMO_STORE_NOT_PRIVATE") from error


@dataclass(frozen=True)
class _FreshRoot:
    path: Path
    identity: tuple[int, int]
    network: str


def _reserve(root):
    """Only the dedicated assembly reserves a fresh private store."""
    release_record()
    network = isolation()
    _identity(root.parent, directory=True)
    root.mkdir(mode=0o700)
    reserved = _FreshRoot(root, _identity(root, directory=True), network)
    _reserved[id(reserved)] = reserved
    return reserved


def _fictional_sources(catalog):
    rows = catalog._execute(
        "MATCH (s:SourceVersion {session_id:$session}) "
        "RETURN s.source_version_id AS id, s.origin AS origin, s.scope_id AS scope, "
        "s.content_hash AS digest, s.raw_content AS content ORDER BY id LIMIT 33",
    )
    if (not 0 < len(rows) <= 32 or len({row["id"] for row in rows}) != len(rows)
            or any(row["origin"] != "fictional_fixture" or row["scope"] not in (*READ_SCOPES, None)
                   or type(row["content"]) is not str
                   or sha256(row["content"].encode()).hexdigest() != row["digest"] for row in rows)):
        raise CommandRejected("DEMO_FICTIONAL_PROVENANCE_REQUIRED")
    return sha256(json.dumps(rows, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _action_key(action):
    return action.action_id, action.revision_id, action.action_revision, action.payload_hash


@dataclass(frozen=True)
class DemoPermit:
    """An in-process capability bound to a freshly provisioned Relate fixture."""

    root: _FreshRoot
    workspace: str
    session: str
    store_path: Path
    store_identity: tuple[int, int]
    sources_sha256: str
    actions: tuple
    read_actions: frozenset
    scope_revision: str

    def _disk(self):
        release_record()
        if (_issued.get(id(self)) is not self or isolation() != self.root.network
                or _identity(self.root.path, directory=True) != self.root.identity
                or self.store_path != self.root.path / f"{self.session}.rl"
                or _identity(self.store_path, directory=False) != self.store_identity):
            raise CommandRejected("DEMO_STORE_BINDING_MISMATCH")

    def owner_session(self, root, session):
        self._disk()
        if (root, session.workspace_id, session.session_id, session.store_path) != (
            self.root.path, self.workspace, self.session, self.store_path
        ):
            raise CommandRejected("DEMO_STORE_BINDING_MISMATCH")

    def require(self, catalog, action, principal, plan=None, adapter=ADAPTER):
        self._disk()
        if (catalog._store._path != self.store_path
                or catalog._context != {"workspace": self.workspace, "session": self.session}
                or (action.workspace_id, action.session_id, action.scope_id, action.action_type)
                != (self.workspace, self.session, SCOPE, ACTION)
                or (action.pack_id, action.pack_version, action.pack_digest) != PACK
                or _action_key(action) not in self.actions or principal != OPERATOR or adapter != ADAPTER
                or (plan is not None and (plan.pack_id, plan.pack_version, plan.pack_digest, plan.scope_id,
                                          plan.scope_revision, plan.action_type, plan.environment)
                    != (*PACK, SCOPE, self.scope_revision, ACTION, None))
                or _fictional_sources(catalog) != self.sources_sha256):
            raise CommandRejected("DEMO_RELEASE_SCOPE_MISMATCH")
        return self.proof()

    def proof(self):
        return {"profile": "demo-only", "release_sha256": _RELEASE_SHA256,
                "fictional_sources_sha256": self.sources_sha256}

    def rule(self):
        from .pack_admission import ExecutionApplicabilityRule

        return ExecutionApplicabilityRule(*PACK, ACTION, SCOPE, self.scope_revision, None, ())


def _authorized_actions(catalog, release):
    from proofgate_proposals.pack_actions import _canonical_body, read_action

    expected = release["read_verify_orders"]
    rows = catalog._execute(
        "MATCH (a:Action {session_id:$session}) "
        "RETURN a.action_id AS id, a.scope_id AS scope LIMIT 5",
    )
    if len(rows) != len(expected):
        raise CommandRejected("DEMO_RELEASE_SCOPE_MISMATCH")
    observed, originals = {}, {}
    for row in rows:
        action = read_action(catalog, row["id"], row["scope"])
        body = _canonical_body(action)
        order = body.get("order_id")
        if ((action.pack_id, action.pack_version, action.pack_digest) != PACK
                or action.action_type != ACTION or body.get("currency") != "USD"
                or order in observed):
            raise CommandRejected("DEMO_RELEASE_SCOPE_MISMATCH")
        observed[order] = {"scope": action.scope_id, "amount_cents": body.get("amount_cents"),
                           "payload_sha256": action.payload_hash}
        originals[order] = action
    if observed != expected:
        raise CommandRejected("DEMO_RELEASE_SCOPE_MISMATCH")
    return originals


def _seal(root, info, catalog, scope_revision):
    release = release_record()
    if (_reserved.pop(id(root), None) is not root or not scope_revision
            or info.store_path.parent != root.path or catalog._store._catalog_writable):
        raise CommandRejected("DEMO_STORE_BINDING_MISMATCH")
    originals = _authorized_actions(catalog, release)
    executables = tuple(originals[order] for order in release["execute_orders"])
    if any(action.scope_id != SCOPE for action in executables):
        raise CommandRejected("DEMO_RELEASE_SCOPE_MISMATCH")
    permit = DemoPermit(root, info.workspace_id, info.session_id, info.store_path,
                        _identity(info.store_path, directory=False), _fictional_sources(catalog),
                        tuple(_action_key(action) for action in executables),
                        frozenset((action.action_id, action.scope_id) for action in originals.values()),
                        scope_revision)
    _issued[id(permit)] = permit
    for action in executables:
        permit.require(catalog, action, OPERATOR)
    return permit


@dataclass(frozen=True)
class _DemoAccess:
    permit: DemoPermit
    store: object
    transaction: object

    def rule(self):
        return self.permit.rule()


def _demo_access(permit, catalog):
    permit._disk()
    store = catalog._store
    if store._transaction_token is None or store._path != permit.store_path:
        raise CommandRejected("DEMO_STORE_BINDING_MISMATCH")
    return _DemoAccess(permit, store, store._transaction_token)


def _release_proof(demo, catalog, action, principal, plan=None, adapter=ADAPTER):
    if demo is None:
        return None
    if (type(demo) is not _DemoAccess or type(demo.permit) is not DemoPermit or demo.store is not catalog._store
            or demo.transaction is None or demo.transaction is not catalog._store._transaction_token):
        raise CommandRejected("DEMO_RELEASE_REQUIRED")
    return demo.permit.require(catalog, action, principal, plan, adapter)
