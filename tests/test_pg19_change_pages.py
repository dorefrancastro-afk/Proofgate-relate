"""Continue the existing change read over published, immutable fictional rows."""

from dataclasses import replace
from datetime import datetime
from pathlib import Path
from unittest import TestCase, skipUnless
from unittest.mock import patch

from proofgate.api_protocol import ApiRequest
from proofgate.api_schemas import Page
from proofgate.api_v2_responses import CatalogPageRequest
from proofgate.commands import CommandRejected
from proofgate.replay_inspect import _with_owner
from test_pg12_impact_read_cut import _FIXTURE, _SCOPES, _digest_files
import test_pg19_active_board_history as fixture_reader


@skipUnless(_FIXTURE, "retained fictional policy store not available")
class ChangePageTests(TestCase):
    def setUp(self):
        self.root = Path(_FIXTURE).resolve() / "policy"
        self.session = "ecc3218bcb3646c389a177bdf345e0d9"
        self.now = datetime.fromisoformat("2026-11-22T12:01:00Z")
        before = _digest_files(self.root)
        self.addCleanup(lambda: self.assertEqual(_digest_files(self.root), before))

    def read(self, payload, *, actor="reviewer", scopes=_SCOPES, session=None, operation="LIST_CHANGES", resource=None):
        request = ApiRequest(operation, actor, scopes, resource, payload, session or self.session, "fixture-change-page")
        return _with_owner(self.root, self.session, fixture_reader._read, request, self.now)["body"]

    def test_continuation_walks_the_exact_sealed_cut_and_preserves_impact_lookup(self):
        legacy = self.read(Page(page=1, page_size=100))
        self.assertNotIn("next_cursor", legacy)
        first = self.read(CatalogPageRequest(page_size=5))
        self.assertEqual(first["items"], legacy["items"][:5])
        self.assertEqual(first["knowledge_cutoff_sequence"], "28")
        self.assertTrue(first["has_more"])
        cursor = first["next_cursor"]
        observed = list(first["items"])
        for _ in range(4):
            with self.subTest(loaded=len(observed)):
                self.assertIsNotNone(cursor)
                page = self.read(CatalogPageRequest(page_size=5, cursor=cursor))
                self.assertEqual(page["knowledge_cutoff_sequence"], first["knowledge_cutoff_sequence"])
                self.assertEqual(page["has_more"], page["next_cursor"] is not None)
                observed.extend(page["items"])
                cursor = page["next_cursor"]
                self.assertLessEqual(len(observed), 25)
        self.assertIsNone(cursor)
        self.assertEqual(observed, legacy["items"])
        self.assertEqual(len({change["event_id"] for change in observed}), 25)
        self.assertEqual([change["recorded_sequence"] for change in observed], list(range(25, 0, -1)))
        impact = self.read(None, operation="GET_IMPACT", resource=observed[0]["event_id"])
        self.assertEqual(impact["read_cut"]["status"], "HISTORICAL")
        with self.assertRaisesRegex(CommandRejected, "IMPACT_UNAVAILABLE"):
            self.read(None, operation="GET_IMPACT", resource=observed[5]["event_id"])

    def test_cursor_is_rejected_after_scope_actor_size_session_or_cut_changes(self):
        first = self.read(CatalogPageRequest(page_size=5))
        payload = CatalogPageRequest(page_size=5, cursor=first["next_cursor"])
        for page, options in (
            (payload, {"actor": "agent"}),
            (payload, {"scopes": frozenset({"OPERACIONES"})}),
            (payload, {"session": "another-session"}),
            (CatalogPageRequest(page_size=4, cursor=payload.cursor), {}),
        ):
            with self.subTest(options=options, size=page.page_size):
                with self.assertRaisesRegex(CommandRejected, "REFERENCE_MISSING"):
                    self.read(page, **options)
        owner_cut = fixture_reader.owner_cut
        with patch.object(fixture_reader, "owner_cut", side_effect=lambda reader, clock:
                          replace(owner_cut(reader, clock), recorded_sequence=27)):
            with self.assertRaisesRegex(CommandRejected, "VERSION_CONFLICT"):
                self.read(payload)
