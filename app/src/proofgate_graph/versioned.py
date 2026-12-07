"""Versioned v2 catalog stored natively under the existing coordinator owner."""

from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
import json
import re

from proofgate.commands import CommandRejected
from proofgate.storage import RelateStore, WorkspaceMismatch
from proofgate_execution import ledger

from .repository import GraphStore
from .schema import _READ_MARKERS
from .schema_v2 import CATALOG_RELATIONS, check_v2_layout, install_v2_layout, require_v2_marker


# A pack-qualified identity has two manifest IDs (64 characters each) and ':'.
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,128}\Z")
_CONTEXT = re.compile(r"[0-9a-f]{32}\Z")


@dataclass(frozen=True, order=True)
class CatalogRef:
    label: str
    logical_id: str
    version: int

    def __post_init__(self):
        if not isinstance(self.label, str) or self.label not in CATALOG_RELATIONS:
            raise CommandRejected("INVALID_CATALOG_KIND")
        if not isinstance(self.logical_id, str) or not _ID.fullmatch(self.logical_id):
            raise CommandRejected("INVALID_CATALOG_ID")
        if type(self.version) is not int or not 1 <= self.version < 2**63:
            raise CommandRejected("INVALID_CATALOG_VERSION")

    @property
    def identity(self):
        return f"{self.logical_id}@{self.version}"


@dataclass(frozen=True)
class CatalogVersion:
    ref: CatalogRef
    canonical: str
    sha256: str
    references: tuple[CatalogRef, ...]

    @property
    def document(self):
        return json.loads(self.canonical)


def _canonical(document):
    if type(document) is not dict:
        raise CommandRejected("INVALID_CATALOG_DOCUMENT")
    try:
        encoded = json.dumps(document, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
        size = len(encoded.encode("utf-8"))
    except (TypeError, ValueError, UnicodeError, RecursionError) as error:
        raise CommandRejected("INVALID_CATALOG_DOCUMENT") from error
    # A validated pack preserves up to 160 KiB of exact member bytes as JSON
    # strings. Escaped whitespace and quotes may exceed 256 KiB in storage.
    if size > 512 * 1024:
        raise CommandRejected("INVALID_CATALOG_DOCUMENT")
    return encoded


def _reference_document(references):
    return json.dumps([[ref.label, ref.logical_id, ref.version] for ref in references],
                      separators=(",", ":"), ensure_ascii=False)


class VersionedStore(GraphStore):
    """Open a v2 store explicitly. The default runtime continues to select v1."""

    _binding_capable = True

    def __init__(self, path, session_id):
        self._catalog_writable = False
        existing = path.exists()
        if existing:
            with self._open(path, read_only=True) as connection:
                check_v2_layout(connection.execute)
        RelateStore.__init__(self, path, session_id)
        if not existing:
            try:
                with self._transaction():
                    ledger._install(self, ledger._inspect_layout(self._execute))
                    install_v2_layout(self._execute)
                    check_v2_layout(self._execute)
            except BaseException:
                self.close()
                raise

    @contextmanager
    def _transaction(self):
        with super()._transaction():
            self._catalog_writable = True
            try:
                yield
            finally:
                self._catalog_writable = False

    def schema_version(self):
        return require_v2_marker(self._read(_READ_MARKERS))["version"]

    def versioned_catalog(self, workspace_id):
        if not isinstance(workspace_id, str) or not _CONTEXT.fullmatch(workspace_id):
            raise WorkspaceMismatch("Invalid catalog workspace")
        rows = self._read(
            "MATCH (s:ProofGateSession) RETURN s.id AS id, s.workspace_id AS workspace_id",
        )
        if rows != [{"id": self._session_id, "workspace_id": workspace_id}]:
            raise WorkspaceMismatch("Catalog connection belongs to another context")
        return VersionedCatalog(self, workspace_id)


class VersionedCatalog:
    """Context-scoped immutable versions. Calling services own authorization and transactions."""

    def __init__(self, store, workspace_id):
        self._store = store
        self._context = {"workspace": workspace_id, "session": store._session_id}

    def _execute(self, query, **params):
        return self._store._execute(query, self._context | params).data()

    def _match(self, ref):
        if type(ref) is not CatalogRef:
            raise CommandRejected("INVALID_CATALOG_REFERENCE")
        return f"(n:{ref.label} {{workspace_id:$workspace,session_id:$session,version_id:$identity}})"

    def _references(self, match, ref):
        rows = self._execute(
            f"MATCH {match}-[r]->(m) "
            "RETURN type(r) AS relationship, labels(m) AS labels, properties(m) AS fields",
            identity=ref.identity,
        )
        targets = []
        for row in rows:
            fields = row["fields"]
            if len(row["labels"]) != 1:
                raise CommandRejected("CATALOG_INTEGRITY")
            target = CatalogRef(row["labels"][0], fields.get("logical_id"), fields.get("version"))
            if (CATALOG_RELATIONS[ref.label].get(target.label) != row["relationship"]
                    or fields.get("workspace_id") != self._context["workspace"]
                    or fields.get("session_id") != self._context["session"]
                    or fields.get("version_id") != target.identity
                    or target in targets):
                raise CommandRejected("CATALOG_INTEGRITY")
            targets.append(target)
        return tuple(sorted(targets))

    def get(self, ref):
        if not self._store._in_transaction:
            raise CommandRejected("CATALOG_TRANSACTION_REQUIRED")
        match = self._match(ref)
        rows = self._execute(f"MATCH {match} RETURN properties(n) AS fields", identity=ref.identity)
        if not rows:
            return None
        if len(rows) != 1:
            raise CommandRejected("CATALOG_INTEGRITY")
        fields = rows[0]["fields"]
        canonical, digest = fields.get("canonical"), fields.get("sha256")
        if (fields.get("logical_id") != ref.logical_id or fields.get("version") != ref.version
                or not isinstance(canonical, str) or sha256(canonical.encode("utf-8")).hexdigest() != digest):
            raise CommandRejected("CATALOG_INTEGRITY")
        try:
            if _canonical(json.loads(canonical)) != canonical:
                raise ValueError("Noncanonical catalog record")
        except (ValueError, RecursionError) as error:
            raise CommandRejected("CATALOG_INTEGRITY") from error
        references = self._references(match, ref)
        if fields.get("references") != _reference_document(references):
            raise CommandRejected("CATALOG_INTEGRITY")
        return CatalogVersion(ref, canonical, digest, references)

    def put(self, ref, document, references=()):
        if not self._store._catalog_writable:
            raise CommandRejected("CATALOG_TRANSACTION_REQUIRED")
        match = self._match(ref)
        if type(references) is not tuple or any(type(target) is not CatalogRef for target in references):
            raise CommandRejected("INVALID_CATALOG_REFERENCE")
        references = tuple(sorted(references))
        if len(set(references)) != len(references):
            raise CommandRejected("INVALID_CATALOG_REFERENCE")
        canonical = _canonical(document)
        version = CatalogVersion(ref, canonical, sha256(canonical.encode("utf-8")).hexdigest(), references)
        existing = self.get(ref)
        if existing is not None:
            if existing != version:
                raise CommandRejected("VERSION_CONFLICT")
            return existing
        for target in references:
            if target.label not in CATALOG_RELATIONS[ref.label] or self.get(target) is None:
                raise CommandRejected("REFERENCE_MISSING")
        self._insert(match, version)
        return version

    def _insert(self, match, version):
        ref = version.ref
        self._execute(
            f"CREATE (n:{ref.label}) SET n += $fields",
            fields={"logical_id": ref.logical_id, "version_id": ref.identity, "version": ref.version,
                    "canonical": version.canonical, "sha256": version.sha256,
                    "references": _reference_document(version.references),
                    "workspace_id": self._context["workspace"], "session_id": self._context["session"]},
        )
        for target in version.references:
            relation = CATALOG_RELATIONS[ref.label][target.label]
            self._execute(
                f"MATCH {match}, "
                f"(m:{target.label} {{workspace_id:$workspace,session_id:$session,version_id:$target}}) "
                f"CREATE (n)-[:{relation}]->(m)",
                identity=ref.identity, target=target.identity,
            )
