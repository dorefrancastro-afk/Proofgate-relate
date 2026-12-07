"""Route local replay, evidence, migration, benchmark and documentation commands."""

import sys


def _openapi_v2(argv):
    from argparse import ArgumentParser
    import json

    parser = ArgumentParser(prog="proofgate openapi-v2",
                            description="Mostrar el contrato v2 offline en la salida estándar.")
    parser.parse_args(argv)

    from .api_v2_contract import v2_openapi_contract

    print(json.dumps(v2_openapi_contract(), ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False))
    return 0


def _migration(argv):
    from argparse import ArgumentParser
    import json
    from pathlib import Path

    parser = ArgumentParser(
        prog="proofgate migrate-copy",
        description="Preparar una copia nativa de migración, sin activarla como almacén operativo.",
    )
    parser.add_argument("--input-bundle", type=Path, required=True)
    parser.add_argument("--manifest-sha256", required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output", type=Path)
    mode.add_argument("--verify-preview", type=Path, help="Cotejar una copia cerrada en solo lectura.")
    parser.add_argument("--report-sha256", help="Hash independiente del informe de una copia ya entregada.")
    args = parser.parse_args(argv)
    if (args.verify_preview is None) != (args.report_sha256 is None):
        parser.error("--report-sha256 solo se admite y es obligatorio con --verify-preview")

    from proofgate_evidence.integrity import EvidenceError
    from proofgate_graph.migration import migrate_closed_copy, verify_closed_preview

    try:
        if args.verify_preview is not None:
            report = verify_closed_preview(args.input_bundle, args.verify_preview,
                                           expected_manifest_sha256=args.manifest_sha256,
                                           expected_report_sha256=args.report_sha256)
        else:
            report = migrate_closed_copy(args.input_bundle, args.output, expected_manifest_sha256=args.manifest_sha256)
    except EvidenceError as error:
        print(json.dumps({"status": "error", "error": {"code": error.code}}, ensure_ascii=False))
        return 1
    except (OSError, RuntimeError, ValueError):
        print(json.dumps({"status": "error", "error": {"code": "MIGRATION_UNAVAILABLE"}}, ensure_ascii=False))
        return 1
    print(json.dumps(report, ensure_ascii=False, sort_keys=True, allow_nan=False))
    return 0


def dispatch(argv):
    if argv and argv[0] == "openapi-v2":
        return _openapi_v2(argv[1:])
    if argv and argv[0] == "catalog-validate":
        from .pack_draft_cli import main as validate_draft

        return validate_draft(argv[1:])
    if argv and argv[0] == "demo" and any(arg == "--pack" or arg.startswith("--pack=") for arg in argv[1:]):
        from .demo_v2 import main as run_document_demo

        return run_document_demo(argv[1:])
    if argv and argv[0] == "inspect-document":
        from .demo_v2_inspect import main as inspect_document

        return inspect_document(argv[1:])
    if argv and argv[0] == "benchmark":
        from .benchmark import main as run_benchmark
        return run_benchmark(argv[1:])
    if argv and argv[0] in {"export", "replay", "verify-dossier"}:
        from .evidence import dispatch as evidence
        return evidence(argv[0], argv[1:])
    if argv and argv[0] == "migrate-copy":
        return _migration(argv[1:])
    if argv and argv[0] == "catalog-demo":
        from .catalog_cli import main as run_catalog_demo
        return run_catalog_demo(argv[1:])
    if argv in (["--help"], ["-h"]):
        print("Contrato REST v2 offline: openapi-v2 --help")
        print("Comparación local: benchmark --help")
        print("Expedientes locales: verify-dossier --help, export --help, replay --help")
        print("Migración privada en copia: migrate-copy --help")
        print("Catálogo ficticio local: catalog-demo --help")
        print("Validación de borradores: catalog-validate --help")
        print("Recorrido documental: demo --pack fixture_document --help, inspect-document --help")
    from .cli import main

    return main(argv)


if __name__ == "__main__":
    raise SystemExit(dispatch(sys.argv[1:]))
