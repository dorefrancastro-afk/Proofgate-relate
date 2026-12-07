"""Describe and dispatch the local fictional-document scenario."""

from argparse import ArgumentParser
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path

from proofgate_approvals.pack_ledger import ApprovePackAction
from proofgate_graph.commands import PublishSourceVersion
from proofgate_packs import load_pack
from proofgate_packs.catalog import ActivatePack, VerifyPackAction
from proofgate_packs.manifest import ValidatedPack
from proofgate_proposals.pack_actions import PackAction, _canonical_body
from proofgate_proposals.pack_intake import ProposePackAction, ReplacePackAction

from .commands import CommandRejected


_SCOPE = "DOCUMENTS"
_PACK = "fixture_document"
_ACTION = "verify_publication"
_DOCUMENT = "fixture-project-notice"
_SOURCE = "fixture-document-review"
_VALID_FROM = "2026-11-22T12:00:00Z"
_DRAFTS = (b"fictional document v1", b"fictional document v2")
_SEQUENCE = (
    "publish-baseline-reviews", "activate-pack", "verify-baseline-a-and-b",
    "replace-with-v2", "reject-v1-approval-for-v2", "verify-missing-both", "approve-v2",
    "verify-missing-review", "publish-review-v2", "impact", "revalidation",
    "verify-v2", "effect", "retry", "reopen-read-only",
)


def _canonical(data):
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


@dataclass(frozen=True)
class DocumentRevision:
    digest: str
    review_version: str
    document_id: str

    def fields(self):
        return {"document_id": self.document_id, "document_digest": self.digest, "review_version_id": self.review_version}


@dataclass(frozen=True)
class DocumentScenario:
    pack: ValidatedPack
    revisions: tuple[DocumentRevision, ...]
    source_id: str

    def activation(self):
        return ActivatePack(self.pack, _SCOPE, None)

    def review(self, revision):
        if type(revision) is not int or not 1 <= revision <= len(self.revisions):
            raise ValueError("Document revision is outside the fixture")
        material = self.revisions[revision - 1]
        raw = _canonical({"document_id": material.document_id, "reviewed_digest": material.digest})
        previous = self.revisions[revision - 2].review_version if revision > 1 else None
        return PublishSourceVersion(
            self.source_id, material.review_version, raw.decode(), sha256(raw).hexdigest(),
            "DOCUMENT_REVIEW", _SCOPE, _VALID_FROM, None, "fictional_fixture", previous,
        )

    def proposal(self):
        return ProposePackAction(_PACK, _SCOPE, _ACTION, _canonical(self.revisions[0].fields()))

    def _bound(self, action):
        if type(action) is not PackAction or (
            action.pack_id, action.scope_id, action.action_type, action.pack_digest
        ) != (_PACK, _SCOPE, _ACTION, self.pack.digest):
            raise CommandRejected("DEMO_ACTION_MISMATCH")
        number = action.action_revision
        if (type(number) is not int or not 1 <= number <= len(self.revisions)
                or _canonical_body(action) != self.revisions[number - 1].fields()):
            raise CommandRejected("DEMO_REVISION_MISMATCH")
        return action

    def replacement(self, original):
        action = self._bound(original)
        if action.action_revision != 1 or len(self.revisions) != 2:
            raise CommandRejected("DEMO_REVISION_MISMATCH")
        return ReplacePackAction(action.action_id, _SCOPE, 1, action.payload_hash,
                                 _canonical(self.revisions[1].fields()))

    def approval(self, observed):
        action = self._bound(observed)
        return ApprovePackAction(action.action_id, action.action_revision, action.payload_hash, _SCOPE)

    def stale_approval(self, original, replacement):
        old, current = self._bound(original), self._bound(replacement)
        if (old.action_revision, current.action_revision, current.previous_action_id) != (1, 2, old.action_id):
            raise CommandRejected("DEMO_REVISION_MISMATCH")
        return ApprovePackAction(current.action_id, 2, old.payload_hash, _SCOPE)

    def verify(self, observed):
        action = self._bound(observed)
        return VerifyPackAction(action.action_id, action.action_revision, action.payload_hash, _SCOPE)


def prepare_document_scenario():
    """Load the packaged verification-only fixture. Calls must be sent by an owner."""
    pack_root = Path(__file__).resolve().parents[2] / "fixtures" / "packs" / _PACK / "1"
    pack = load_pack(pack_root)
    entry = pack.manifest["action_types"].get(_ACTION, {})
    if (pack.pack_id, pack.version, entry.get("adapter"), entry.get("scopes")) != (
        _PACK, 1, {"id": "verification_only", "version": 1}, [_SCOPE],
    ):
        raise CommandRejected("DEMO_PACK_MISMATCH")
    return _document(pack, _DOCUMENT, _SOURCE, _DRAFTS)


def companion_document(pack):
    return _document(pack, "fixture-independent-notice", "fixture-independent-review",
                     (b"fictional independent document v1",))


def _document(pack, document_id, source_id, drafts):
    versions = tuple(DocumentRevision(sha256(body).hexdigest(), f"{source_id}-v{index}", document_id)
                     for index, body in enumerate(drafts, start=1))
    return DocumentScenario(pack, versions, source_id)


def main(argv=None, *, present=None):
    parser = ArgumentParser(prog="proofgate demo --pack fixture_document",
                            description="Recorrido local de un documento ficticio en Relate.")
    parser.add_argument("--pack", choices=(_PACK,), default=_PACK)
    parser.add_argument("--scenario", choices=("document-revision",), default="document-revision")
    parser.add_argument("--mode", choices=("plan", "replay"), default="plan")
    parser.add_argument("--view", choices=("report", "decision-center"), default="report",
                        help="Optional passive stdout view for replay.")
    parser.add_argument("--data-dir", type=Path, help="Para replay, directorio privado que aún no existe.")
    args = parser.parse_args(argv)
    if args.view != "report" and args.mode != "replay":
        parser.error("--view decision-center requires replay")
    if args.mode == "replay" and args.data_dir is None:
        parser.error("--data-dir es obligatorio en replay")
    try:
        plan = prepare_document_scenario()
    except (CommandRejected, OSError, ValueError) as error:
        print(json.dumps({"status": "ERROR", "code": getattr(error, "code", "PG16_FIXTURE_UNAVAILABLE")}))
        return 1
    if args.mode == "replay":
        from .demo_v2_run import replay_document

        report, exit_code = replay_document(plan, args.data_dir, view=args.view)
        if present is not None and args.view == "decision-center":
            present(report)
        else:
            print(json.dumps(report, ensure_ascii=False, sort_keys=True, allow_nan=False))
        return exit_code
    print(json.dumps({
        "status": "PLAN_ONLY", "pack": plan.pack.pack_id, "pack_version": plan.pack.version,
        "pack_digest": plan.pack.digest, "scenario": args.scenario, "mode": args.mode,
        "evidence_origin": "fictional_fixture", "planned_steps": _SEQUENCE,
    }, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
