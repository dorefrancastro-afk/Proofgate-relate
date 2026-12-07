"""Validate a local declarative pack draft without a catalog or runtime."""

from argparse import ArgumentParser, SUPPRESS
import json
from pathlib import Path

from proofgate_packs import PackValidationError, load_pack
from proofgate_packs.draft_revalidation import prepare_draft_revalidation
from proofgate_packs.manifest import compare_rule_versions, validate_publication
from proofgate_packs.selection import describe_draft_selection


class _DraftArguments(ArgumentParser):
    def error(self, _message):
        self.exit(2, "proofgate catalog-validate: argumentos inválidos. Consultá --help.\n")


def _field_diagnostics(error):
    return [{"code": code, "path": path} for code, path in error.diagnostics]


def _load_draft(path):
    pack = load_pack(path, collect_rule_diagnostics=True)
    validate_publication(pack)
    return pack


def _compare_draft(pack, baseline_dir):
    report = {"authority": "NOT_CHECKED", "publication": "NOT_CHECKED"}
    try:
        if baseline_dir is None:
            raise PackValidationError("BASELINE_MISSING", "$")
        baseline = _load_draft(baseline_dir)
        rules = compare_rule_versions(baseline, pack)
    except PackValidationError as error:
        return report | {"status": "DRAFT_COMPARISON_INDETERMINATE", "rules": None,
                         "diagnostics": _field_diagnostics(error)}, 3, None

    conflict = any(rule["change"] == "RULE_VERSION_CONTENT_CONFLICT" for rule in rules)
    return report | {
        "status": "DRAFT_RULE_VERSION_CONFLICT" if conflict else "DRAFT_NO_RULE_VERSION_CONFLICT",
        "baseline_version": baseline.version,
        "baseline_manifest_sha256": baseline.digest,
        "diagnostics": [],
        "rules": rules,
    }, 1 if conflict else 0, baseline


def main(argv=None):
    parser = _DraftArguments(prog="proofgate catalog-validate", description="Validar solo la configuración de un borrador.")
    parser.add_argument("--pack-dir", type=Path, required=True, help="Directorio local del borrador que elegiste revisar.")
    parser.add_argument("--action-type", help="Tipo de acción declarado en el borrador.")
    parser.add_argument("--scope-id", help="Ámbito declarado que querés revisar.")
    parser.add_argument("--environment", help="Entorno declarado, cuando el selector lo requiera.")
    parser.add_argument("--compare-with", nargs="?", type=Path, default=SUPPRESS, metavar="BORRADOR_BASE",
                        help="Cotejar versiones de reglas con otro borrador anterior del mismo pack.")
    args = parser.parse_args(argv)
    has_context = args.action_type is not None
    if has_context != (args.scope_id is not None) or (args.environment is not None and not has_context):
        parser.error("incomplete selector arguments")
    try:
        pack = _load_draft(args.pack_dir)
    except PackValidationError as error:
        print(json.dumps({"status": "DRAFT_INVALID", "diagnostics": _field_diagnostics(error)},
                         sort_keys=True))
        return 1
    manifest = pack.manifest
    result = {
        "status": "DRAFT_VALIDATED", "diagnostics": [],
        "version": pack.version, "manifest_sha256": pack.digest,
        "counts": {"actions": len(manifest["action_types"]), "evidence_types": len(manifest["evidence_types"]),
                   "rules": len(pack.rule_order), "declared_scopes": len(pack.scopes)},
    }
    exit_code = 0
    if has_context:
        selection = describe_draft_selection(pack, action_type=args.action_type, scope_id=args.scope_id,
                                             environment=args.environment)
        result["selection"] = selection
        if selection["reasons"]:
            exit_code = 3
    if hasattr(args, "compare_with"):
        comparison, comparison_exit, baseline = _compare_draft(pack, args.compare_with)
        if has_context:
            comparison["revalidation_plan"] = prepare_draft_revalidation(
                baseline, pack, comparison, action_type=args.action_type,
                scope_id=args.scope_id, environment=args.environment,
            )
        result["comparison"] = comparison
        exit_code = comparison_exit or exit_code
    print(json.dumps(result, sort_keys=True))
    return exit_code
