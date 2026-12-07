"""Demonstrate packaged domain packs in a new private native workspace."""
from argparse import ArgumentParser
from datetime import datetime
from hashlib import sha256
import json
from pathlib import Path

from relate import Error as RelateError

from proofgate_graph import PublishSourceVersion
from proofgate_graph.context import ChangeEvent, _record_event
from proofgate_graph.history import History, Ref
from proofgate_graph.versioned import VersionedStore
from proofgate_resolution import AuthorityAnchor

from .api_protocol import TrustedContext
from .catalog import SessionCatalog
from .commands import CommandEnvelope, CommandRejected, ResultStatus
from .coordinator import CoordinatorConfig, Lifecycle, _SessionRuntime
from .workspace import canonical_root


_SCOPE = "OPERACIONES"
_PUBLISHER = "catalog-demo-publisher"
_AUTHORITY_ID = "catalog-demo-authority"
_BOOTSTRAP_ACTOR = "catalog-demo-bootstrap"
_BOOTSTRAP_OPERATION = "PUBLISH_SOURCE"
_PUBLISH = "PUBLISH_PACK"
_DISCOVER = "DISCOVER_PACKS"
_DEMO_AT = datetime.fromisoformat("2026-11-22T12:00:00Z")
_VALID_FROM = "2026-11-22T11:59:00Z"


def _new_root(requested):
    try:
        root = canonical_root(requested)
        root.mkdir(mode=0o700)
    except FileExistsError as error:
        raise CommandRejected("DATA_DIR_EXISTS") from error
    except (OSError, RuntimeError, ValueError) as error:
        raise CommandRejected("INVALID_DATA_DIR") from error
    return root


def _authority(source_id, actor_id, scope_id, operation):
    raw = json.dumps({"actor_id": actor_id, "operations": [operation]}, sort_keys=True, separators=(",", ":"))
    return PublishSourceVersion(
        source_id, f"{source_id}-v1", raw, sha256(raw.encode("utf-8")).hexdigest(),
        "AUTHORITY", scope_id, _VALID_FROM, "2026-11-22T12:01:00Z", "fictional_fixture",
    )


def _publish_authority(store, source, anchor, sequence):
    store.publish_source_version(source)
    event = ChangeEvent(
        f"catalog-demo-authority-{sequence}", _BOOTSTRAP_OPERATION, Ref("SourceVersion", source.source_version_id),
        _BOOTSTRAP_ACTOR, _VALID_FROM, _VALID_FROM, sequence,
        json.dumps({"authority_version_id": anchor.version_id}, separators=(",", ":")),
    )
    _record_event(History(store), event)


def _bootstrap(root, publisher):
    source = _authority(_BOOTSTRAP_ACTOR, _BOOTSTRAP_ACTOR, None, _BOOTSTRAP_OPERATION)
    anchor = AuthorityAnchor(source.source_version_id, source.content_hash)
    with SessionCatalog(root) as catalog:
        if catalog.active_id() is not None or catalog.workspace_id() is not None:
            raise CommandRejected("DATA_DIR_EXISTS")
        runtime = _SessionRuntime(catalog, VersionedStore)
        try:
            session = runtime.open()
            _publish_authority(runtime.store, source, anchor, 1)
            _publish_authority(runtime.store, publisher, anchor, 2)
            return session, anchor
        finally:
            runtime.close()


def _load_examples(version):
    from proofgate_packs import load_pack
    from proofgate_packs.manifest import validate_publication

    samples = Path(__file__).resolve().parents[2] / "fixtures" / "packs"
    packs = []
    for name in ("compras", "devops"):
        pack = load_pack(samples / name / str(version))
        if (pack.pack_id, pack.version) != (name, version):
            raise CommandRejected("CATALOG_FIXTURE_MISMATCH")
        validate_publication(pack)
        packs.append(pack)
    return tuple(packs)


def _parser():
    parser = ArgumentParser(
        prog="proofgate catalog-demo",
        description="Activar y descubrir dos packs ficticios en un directorio privado nuevo.",
    )
    parser.add_argument("--data-dir", required=True, type=Path,
                        help="Ruta que todavía no existe, con directorio padre existente.")
    parser.add_argument("--fixture-version", type=int, choices=(1, 3), default=1,
                        help="Versión incluida de ambos packs ficticios (por omisión: 1).")
    parser.add_argument("--serve-port", type=int, help="Servir el catálogo v2 de solo lectura en 127.0.0.1.")
    return parser


def _send(service, session, request_id, operation, payload):
    context = TrustedContext(session.workspace_id, session.session_id, _PUBLISHER, frozenset({_SCOPE}), operation)
    command = CommandEnvelope(request_id, session.session_id, payload)
    result = service.submit(command, context).result(timeout=30)
    if result.status is not ResultStatus.SUCCEEDED:
        raise CommandRejected(result.code or "CATALOG_COMMAND_FAILED")
    return result.value


def _activate_demo(root, packs):
    from proofgate_packs.catalog import ActivatePack, CatalogCoordinator, CatalogSettings, DiscoverPacks

    authority = _authority(_AUTHORITY_ID, _PUBLISHER, _SCOPE, _PUBLISH)
    session, anchor = _bootstrap(root, authority)
    settings = CatalogSettings(
        config=CoordinatorConfig(root),
        clock=lambda: _DEMO_AT,
        authority_sources={(_PUBLISHER, _SCOPE): authority.source_id},
        anchors=(anchor,),
    )
    service = CatalogCoordinator.start(settings)
    try:
        if service.state is not Lifecycle.READY:
            raise CommandRejected(service.startup_error or "OWNER_UNAVAILABLE")
        current = service.session
        if (current.workspace_id, current.session_id) != (session.workspace_id, session.session_id):
            raise CommandRejected("SESSION_CHANGED")
        activations = [
            _send(service, session, f"publish-{pack.pack_id}", _PUBLISH, ActivatePack(pack, _SCOPE, None))
            for pack in packs
        ]
        discoveries = _send(service, session, "discover", _DISCOVER, DiscoverPacks(_SCOPE))
        if tuple(activations) != discoveries:
            raise CommandRejected("CATALOG_DISCOVERY_MISMATCH")
    finally:
        service.shutdown()
    return session, settings, activations, discoveries


def _demonstrate(root, packs):
    session, _, activations, discoveries = _activate_demo(root, packs)
    return {
        "status": "passed", "mode": "catalog-demo", "evidence_origin": "fictional_fixture",
        "scope_id": _SCOPE, "workspace_id": session.workspace_id, "session_id": session.session_id,
        "store_path": session.store_path.name, "durability": session.durability,
        "activations": activations, "discoveries": discoveries,
    }


def _serve_demo(data_dir, packs, port):
    from .catalog_http import create_catalog_app
    from .local_server import serve_local

    def create_app():
        session, settings, _, _ = _activate_demo(_new_root(data_dir), packs)
        return create_catalog_app(settings, session, _SCOPE, port)

    serve_local(port, create_app)


def main(argv=None):
    args = _parser().parse_args(argv)
    try:
        packs = _load_examples(args.fixture_version)
        if args.serve_port is not None:
            _serve_demo(args.data_dir, packs, args.serve_port)
            return 0
        result = _demonstrate(_new_root(args.data_dir), packs)
    except CommandRejected as error:
        result = {"status": "error", "error": {"code": error.code}}
    except (OSError, RelateError, RuntimeError, ValueError):
        result = {"status": "error", "error": {"code": "CATALOG_DEMO_UNAVAILABLE"}}
    print(json.dumps(result, ensure_ascii=False, sort_keys=True, allow_nan=False))
    return 0 if result["status"] == "passed" else 1
