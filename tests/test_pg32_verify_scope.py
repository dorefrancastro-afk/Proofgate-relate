"""Defensive checks of the typed VERIFY admission queue with inert owners."""

from dataclasses import replace
from pathlib import Path
import unittest
from unittest.mock import patch

from proofgate.api_protocol import TrustedContext
from proofgate.commands import CommandEnvelope, ResultStatus
from proofgate.coordinator import Coordinator, CoordinatorConfig, Lifecycle, SessionInfo
from proofgate_packs.catalog import CatalogCoordinator, CatalogSettings, VerifyPackAction


class VerifyScopeAdmissionTests(unittest.TestCase):
    def owner(self, workspace):
        # Construct the real admission queue without starting a worker.
        # Neither the path nor the store factory can serve any data.
        def no_store(*args):
            self.fail("The inert admission check opened a store")

        path = Path(__file__).resolve()
        settings = CatalogSettings(CoordinatorConfig(path), None, {}, ())
        owner = CatalogCoordinator(settings, no_store)
        owner._state = Lifecycle.READY
        owner._session = SessionInfo("fixture-session", path, "full", 0, workspace)
        return owner

    @staticmethod
    def request(scope, identity="fixture-verify"):
        return CommandEnvelope(identity, "fixture-session",
                               VerifyPackAction("fictional-action", 1, "a" * 64, scope))

    def assert_rejected_before_queue(self, owner, request, context, reason):
        result = owner.submit(request, context).result(0)
        self.assertEqual((result.status, result.code, result.value), (ResultStatus.REJECTED, reason, None))
        self.assertEqual(len(owner._queue), 0)
        self.assertIsNone(owner.status(request.request_id))

    def test_unselected_scope_does_not_queue(self):
        for label in ("A", "B"):
            with self.subTest(owner=label):
                owner = self.owner(f"fictional-{label}")
                context = TrustedContext(owner.session.workspace_id, "fixture-session", "fictional-reviewer",
                                         frozenset({"selected-scope"}), "VERIFY")
                self.assert_rejected_before_queue(owner, self.request("unselected-scope"), context,
                                                  "UNAUTHORIZED")

    def test_workspace_and_session_match_the_inert_owner(self):
        owner = self.owner("fictional-A")
        request = self.request("DOCUMENTS")
        context = TrustedContext("fictional-A", "fixture-session", "fictional-reviewer",
                                 frozenset({"DOCUMENTS"}), "VERIFY")
        for mismatch in (replace(context, workspace_id="fictional-B"),
                         replace(context, session_id="unselected-session")):
            with self.subTest(context=mismatch):
                self.assert_rejected_before_queue(owner, request, mismatch, "SESSION_MISMATCH")
        self.assert_rejected_before_queue(owner, replace(request, session_id="unselected-session"), context,
                                          "SESSION_MISMATCH")

    def test_invalid_owner_coordinates_stop_before_generic_admission(self):
        owner = self.owner("fictional-A")
        request = self.request("DOCUMENTS")
        context = TrustedContext("fictional-A", "fixture-session", "fictional-reviewer",
                                 frozenset({"DOCUMENTS"}), "VERIFY")
        cases = (
            (request, replace(context, workspace_id="fictional-B"), "SESSION_MISMATCH"),
            (request, replace(context, session_id="previous-session"), "SESSION_MISMATCH"),
            (replace(request, session_id="previous-session"), context, "SESSION_MISMATCH"),
            (request, replace(context, scopes=frozenset({"OTHER"})), "UNAUTHORIZED"),
            (request, replace(context, operation="DISCOVER_PACKS"), "UNAUTHORIZED"),
        )
        # Instrument the boundary with an inert stub. No worker or request
        # bookkeeping is used in these context-validation checks.
        with patch.object(Coordinator, "_admission_error", return_value=None) as generic_admission:
            for envelope, authorized, reason in cases:
                with self.subTest(reason=reason, envelope=envelope, authorized=authorized):
                    self.assert_rejected_before_queue(owner, envelope, authorized, reason)
            generic_admission.assert_not_called()

    def test_valid_owner_context_preserves_duplicate_and_not_ready_results(self):
        owner = self.owner("fictional-A")
        request = self.request("DOCUMENTS")
        context = TrustedContext("fictional-A", "fixture-session", "fictional-reviewer",
                                 frozenset({"DOCUMENTS"}), "VERIFY")
        owner.submit(request, context)
        duplicate = owner.submit(request, context).result(0)
        self.assertEqual((duplicate.status, duplicate.code, len(owner._queue)),
                         (ResultStatus.REJECTED, "DUPLICATE_REQUEST", 1))

        owner._state = Lifecycle.STOPPED
        owner._session = None
        unavailable = owner.submit(replace(request, request_id="not-ready"), context).result(0)
        self.assertEqual((unavailable.status, unavailable.code, unavailable.value),
                         (ResultStatus.REJECTED, "NOT_READY", None))

    def test_local_requests_with_identical_logical_coordinates_queue_separately(self):
        request = self.request("DOCUMENTS")
        owner_a, owner_b = self.owner("fictional-A"), self.owner("fictional-B")
        for owner in (owner_a, owner_b):
            context = TrustedContext(owner.session.workspace_id, owner.session.session_id, "fictional-reviewer",
                                     frozenset({"DOCUMENTS"}), "VERIFY")
            handle = owner.submit(request, context)
            (queued,) = owner._queue
            self.assertIs(queued.handle, handle)
            self.assertEqual(queued.envelope.payload.command, request.payload)
            self.assertEqual(queued.envelope.payload.context, context)
        self.assertNotEqual(owner_a._queue[0].envelope.payload.context.workspace_id,
                            owner_b._queue[0].envelope.payload.context.workspace_id)
        self.assertIsNot(owner_a._queue[0].handle, owner_b._queue[0].handle)


if __name__ == "__main__":
    unittest.main()
