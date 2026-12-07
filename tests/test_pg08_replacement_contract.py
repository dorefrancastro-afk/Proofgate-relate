"""Exercise the pre-write document replacement boundary with read-only doubles."""

from dataclasses import replace
from datetime import datetime, timezone
from unittest import TestCase
from unittest.mock import Mock, patch, sentinel

from proofgate.commands import CommandRejected
from proofgate.demo_v2 import prepare_document_scenario
from proofgate_packs import catalog, validate_pack
from proofgate_proposals import pack_actions
from proofgate_proposals.pack_actions import PackAction
from proofgate_proposals.pack_intake import ActivePackExpectation
from proofgate_proposals.pack_payload import canonicalize_pack_payload
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import WorkCut
from test_pg33_manifest import signed


_SCOPE = "DOCUMENTS"
_OLD_AT = "2026-11-22T11:00:00Z"
_NEW_AT = "2026-11-22T12:00:00Z"
_CUT = WorkCut(datetime(2026, 11, 22, 12, 0, 1, tzinfo=timezone.utc), 14)


class HistoricalReplacementContractTests(TestCase):
    def setUp(self):
        self.fixture = prepare_document_scenario()
        self.old_pack = self.fixture.pack
        command = self.fixture.proposal()
        payload = canonicalize_pack_payload(
            self.old_pack, action_type=command.action_type, scope_id=command.scope_id, payload=command.payload,
        )
        self.prior = PackAction(**vars(payload), workspace_id="fixture-workspace", session_id="fixture-session",
                                action_id="a" * 32, logical_proposal_id="b" * 32, revision_id="c" * 32,
                                action_revision=1, state="PROPOSED", previous_action_id=None)
        self.command = self.fixture.replacement(self.prior)
        self.mock_catalog = Mock()
        self.mock_catalog._context = {"workspace": self.prior.workspace_id, "session": self.prior.session_id}
        self.mock_catalog._execute.side_effect = self.publication_links
        self.reader = Mock(spec=EvidenceReader)
        self.reader.events.return_value = ()
        self.read = self.enterContext(patch.object(pack_actions, "read_action", return_value=self.prior))
        self.write = self.enterContext(patch.object(pack_actions, "replace_action", return_value=sentinel.writer))
        self.create = self.enterContext(patch.object(pack_actions, "create_action"))
        self.events = self.enterContext(patch.object(catalog, "_events"))
        self.stored = self.enterContext(patch.object(catalog, "_stored_pack", side_effect=self.read_pack))

    def read_pack(self, owner, row):
        self.assertIs(owner, self.mock_catalog)
        return self.available[row["version"]]

    def version(self, *, schema_version=None, adapter=None, restrict_document=False):
        manifest, docs = self.old_pack.manifest, self.old_pack.documents
        entry = manifest["action_types"][self.prior.action_type]
        if schema_version is not None:
            docs[entry["schema"]]["schema_version"] = schema_version
        if restrict_document:
            fields = docs[entry["schema"]]["payload"]["properties"]
            fields["document_id"]["enum"] = [self.fixture.revisions[0].document_id]
        if adapter is not None:
            entry["adapter"] = adapter
        manifest["version"] += 1
        manifest.pop("manifest_sha256")
        return validate_pack(*signed(manifest, docs))

    def published(self, pack, when):
        event_id = catalog._event_identity(
            self.prior.workspace_id, self.prior.session_id, _SCOPE, pack.pack_id, pack.version,
        )
        return {
            "event_id": event_id, "event_type": catalog._PUBLISH,
            "workspace_id": self.prior.workspace_id, "session_id": self.prior.session_id, "scope_id": _SCOPE,
            "pack_id": pack.pack_id, "version": pack.version, "digest": pack.digest,
            "effective_at": when, "recorded_sequence": pack.version,
        }

    def publication_links(self, query, *, cutoff, pack):
        self.assertIn("<-[:TARGETS]-(e:ChangeEvent)", query)
        self.assertEqual((cutoff, pack), (_CUT.recorded_sequence, self.old_pack.pack_id))
        return [self.link(row) for row in self.events.return_value.get(pack, ())]

    @staticmethod
    def link(event):
        pack, version = event["pack_id"], event["version"]
        return {"event": event, "target_pack": pack, "target_version": version, "target_id": f"{pack}@{version}"}

    def setup_visible_packs(self, active, history=None):
        entries = [self.published(active, _NEW_AT)]
        self.available = {self.old_pack.version: self.old_pack, active.version: active}
        if history is None:
            history = [self.published(self.old_pack, _OLD_AT)]
        self.events.return_value = {self.old_pack.pack_id: history + entries}

    def intake(self):
        return catalog._intake(self.mock_catalog, self.command, "fixture-author", "fixture-replace", _CUT,
                               self.reader, ())

    def reject_before_prepare(self, code):
        with patch.object(catalog, "prepare_pack_action", wraps=catalog.prepare_pack_action) as prepare:
            with self.assertRaises(CommandRejected) as raised:
                self.intake()
            self.assertEqual(raised.exception.code, code)
            prepare.assert_not_called()
        self.write.assert_not_called()
        self.create.assert_not_called()
        self.read.assert_called_once_with(self.mock_catalog, self.prior.action_id, _SCOPE)
        self.assertEqual(self.prior.state, "PROPOSED")

    def test_compatible_pack_version_preserves_the_existing_writer_contract(self):
        active = self.version()
        self.setup_visible_packs(active)
        self.assertIs(self.intake(), sentinel.writer)
        self.create.assert_not_called()
        self.assertEqual([call.args[1]["version"] for call in self.stored.call_args_list], [2, 1])
        owner, candidate, old_id, number, digest, request, actor, material = self.write.call_args.args
        self.assertIs(owner, self.mock_catalog)
        self.assertEqual((candidate.pack_version, candidate.pack_digest), (active.version, active.digest))
        self.assertEqual((old_id, number, digest), (self.prior.action_id, 1, self.prior.payload_hash))
        self.assertEqual((request, actor, material), ("fixture-replace", "fixture-author",
                                                      ("document_digest", "review_version_id")))
        self.assertIs(self.write.call_args.kwargs["cut"], _CUT)

    def test_same_pack_uses_its_already_verified_record(self):
        self.setup_visible_packs(self.old_pack, history=[])
        self.assertIs(self.intake(), sentinel.writer)
        self.stored.assert_called_once()

    def test_proposal_uses_the_active_pack_when_publication_links_agree(self):
        self.setup_visible_packs(self.old_pack, history=[])
        self.command = self.fixture.proposal()
        self.assertIs(self.intake(), self.create.return_value)
        self.stored.assert_called_once()
        self.write.assert_not_called()

    def test_proposal_matches_same_publication_at_a_later_owner_cut(self):
        self.setup_visible_packs(self.old_pack, history=[])
        [row] = self.events.return_value[self.old_pack.pack_id]
        self.assertLess(row["recorded_sequence"], _CUT.recorded_sequence)
        pin = ActivePackExpectation(self.old_pack.version, self.old_pack.digest, row["event_id"])
        self.command = replace(self.fixture.proposal(), catalog_expectation=pin)
        self.assertIs(self.intake(), self.create.return_value)
        _, proposal, request, _ = self.create.call_args.args
        self.assertEqual((proposal.pack_version, proposal.pack_digest, request),
                         (pin.version, pin.digest, "fixture-replace"))
        self.assertIs(self.create.call_args.kwargs["cut"], _CUT)

    def test_proposal_abstains_before_prepare_with_discordant_catalog_expectation(self):
        self.setup_visible_packs(self.old_pack, history=[])
        [row] = self.events.return_value[self.old_pack.pack_id]
        pin = ActivePackExpectation(self.old_pack.version, self.old_pack.digest, row["event_id"])
        for changed, code in (
            (replace(pin, digest="0" * 64), "VERSION_CONFLICT"),
            (replace(pin, publication_id="0" * 64), "VERSION_CONFLICT"),
            (replace(pin, version=True), "INVALID_COMMAND"),
        ):
            with self.subTest(expectation=changed):
                self.command = replace(self.fixture.proposal(), catalog_expectation=changed)
                with patch.object(catalog, "prepare_pack_action") as prepare:
                    with self.assertRaisesRegex(CommandRejected, code):
                        self.intake()
                    prepare.assert_not_called()
        self.create.assert_not_called()
        self.write.assert_not_called()

    def test_proposal_never_uses_a_successor_pack_for_an_old_catalog_expectation(self):
        active = self.version()
        self.setup_visible_packs(active)
        old, _ = self.events.return_value[self.old_pack.pack_id]
        pin = ActivePackExpectation(self.old_pack.version, self.old_pack.digest, old["event_id"])
        self.command = replace(self.fixture.proposal(), catalog_expectation=pin)
        with patch.object(catalog, "prepare_pack_action") as prepare:
            with self.assertRaisesRegex(CommandRejected, "VERSION_CONFLICT"):
                self.intake()
            prepare.assert_not_called()
        self.create.assert_not_called()
        self.write.assert_not_called()

    def test_empty_catalog_preserves_the_not_active_response(self):
        self.events.return_value = {}
        self.reject_before_prepare("CATALOG_NOT_ACTIVE")
        self.stored.assert_not_called()

    def test_intake_rejects_discordant_target_before_schema_selection(self):
        successor = self.version()
        self.setup_visible_packs(self.old_pack, history=[])
        [current] = self.events.return_value[successor.pack_id]
        event = self.published(successor, _NEW_AT) | {"scope_id": "OTHER"}
        self.mock_catalog._execute.side_effect = None
        self.mock_catalog._execute.return_value = [self.link(current), self.link(event)]

        for command in (self.fixture.proposal(), self.command):
            with self.subTest(command=type(command).__name__):
                self.command = command
                with patch.object(catalog, "prepare_pack_action", wraps=catalog.prepare_pack_action) as prepare:
                    with self.assertRaises(CommandRejected) as raised:
                        self.intake()
                    self.assertEqual(raised.exception.code, "CATALOG_INTEGRITY")
                    prepare.assert_not_called()

        self.stored.assert_not_called()
        self.write.assert_not_called()
        self.create.assert_not_called()

    def test_changed_schema_is_rejected_before_prepare_or_write(self):
        self.setup_visible_packs(self.version(schema_version=2))
        self.reject_before_prepare("ACTION_SCHEMA_MISMATCH")

    def test_changed_schema_content_without_id_or_version_change_is_rejected(self):
        self.setup_visible_packs(self.version(restrict_document=True))
        self.reject_before_prepare("ACTION_SCHEMA_MISMATCH")

    def test_changed_adapter_is_rejected_before_prepare_or_write(self):
        self.setup_visible_packs(self.version(adapter={"id": "simulated_deployment", "version": 1}))
        self.reject_before_prepare("ACTION_SCHEMA_MISMATCH")

    def test_missing_published_historical_version_does_not_select_the_active_pack(self):
        self.setup_visible_packs(self.version(), history=[])
        self.reject_before_prepare("REFERENCE_MISSING")
        self.stored.assert_called_once()

    def test_disagreeing_historical_digest_does_not_load_the_revision_as_compatible(self):
        row = self.published(self.old_pack, _OLD_AT) | {"digest": "0" * 64}
        self.setup_visible_packs(self.version(), history=[row])
        self.reject_before_prepare("CATALOG_INTEGRITY")
        self.stored.assert_called_once()

    def test_a_published_but_future_version_cannot_supply_evidence_for_the_revision(self):
        future = self.version()
        self.prior = replace(self.prior, pack_version=future.version, pack_digest=future.digest)
        self.read.return_value = self.prior
        self.available = {self.old_pack.version: self.old_pack, future.version: future}
        self.events.return_value = {self.old_pack.pack_id: [
            self.published(self.old_pack, _OLD_AT),
            self.published(future, "2026-11-22T12:00:02Z"),
        ]}
        self.reject_before_prepare("REFERENCE_MISSING")
        self.stored.assert_called_once()

    def test_historical_pack_body_unavailable_does_not_reinterpret_the_revision(self):
        self.setup_visible_packs(self.version())
        self.available[self.old_pack.version] = None
        self.reject_before_prepare("ACTION_SCHEMA_MISMATCH")

    def test_prior_action_retains_its_exact_schema_identity(self):
        active = self.version()
        self.setup_visible_packs(active)
        self.prior = replace(self.prior, schema_version=9)
        self.read.return_value = self.prior
        self.reject_before_prepare("ACTION_SCHEMA_MISMATCH")
