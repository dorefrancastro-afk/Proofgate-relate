"""Exercise the independent AT42 discovery client without a socket."""

import contextlib
import io
import json
import os
import unittest
from unittest.mock import patch

from scripts.at42_read import main


CAPABILITY = "x" * 43
ARGS = ["--port", "48261", "--session", "sealed-session", "--scope", "DOCUMENTS"]
REPLY = {"request_id": "discovery-1", "session_id": "sealed-session", "scope_id": "DOCUMENTS",
         "packs": [{"pack_id": "documents", "version": 1, "digest": "a" * 64, "status": "ACTIVE",
                    "publication_effective_at": "2026-11-27T00:00:00Z", "publication_sequence": 1,
                    "action_types": ["publish-document"]}]}


class At42ReadClientTests(unittest.TestCase):
    def run_client(self, status, reply, *, timeout=False, declared_length=None, options=(),
                   query="scope_id=DOCUMENTS"):
        with (patch("scripts.at42_read.HTTPConnection") as connection,
              patch.dict(os.environ, {"PROOFGATE_CAPABILITY": CAPABILITY}),
              contextlib.redirect_stdout(io.StringIO()) as out,
              contextlib.redirect_stderr(io.StringIO()) as err):
            client = connection.return_value
            if timeout:
                client.request.side_effect = TimeoutError(CAPABILITY)
            response = client.getresponse.return_value
            response.status = status
            response.length = len(reply) if declared_length is None else declared_length
            response.getheader.return_value = "application/json"
            response.read.return_value = reply
            code = main([*ARGS, *options])
            connection.assert_called_once()
            self.assertEqual(connection.call_args.args, ("127.0.0.1", 48261))
            client.request.assert_called_once_with(
                "GET", f"/v2/action-types?{query}",
                headers={"Accept": "application/json", "Authorization": f"Bearer {CAPABILITY}",
                         "X-ProofGate-Session": "sealed-session"},
            )
            client.close.assert_called_once()
            self.assertNotIn(CAPABILITY, out.getvalue() + err.getvalue())
            return code, out.getvalue(), err.getvalue()

    def test_exact_scope_and_session_are_returned(self):
        code, out, err = self.run_client(200, json.dumps(REPLY).encode())
        self.assertEqual((code, json.loads(out), err), (0, REPLY, ""))

    def test_paged_client_accepts_only_the_confirmed_next_offset(self):
        cursor = f"{'c' * 64}.{'a' * 64}.1"
        for reply, expected in (
            (REPLY | {"next_cursor": cursor}, 0),
            (REPLY | {"next_cursor": cursor[:-1] + "2"}, 2),
            (REPLY | {"next_cursor": cursor, "packs": []}, 2),
            (REPLY, 2),
        ):
            with self.subTest(expected=expected, keys=tuple(reply)):
                code, _, _ = self.run_client(200, json.dumps(reply).encode(),
                                             options=("--page-size", "1"), query="scope_id=DOCUMENTS&page_size=1")
                self.assertEqual(code, expected)

    def test_unbound_or_invalid_success_is_unconfirmed(self):
        for reply in (REPLY | {"scope_id": "OTHER"}, REPLY | {"session_id": "other"},
                      REPLY | {"packs": [{}]}, REPLY | {"request_id": CAPABILITY}):
            with self.subTest(keys=tuple(reply)):
                code, out, err = self.run_client(200, json.dumps(reply).encode())
                self.assertEqual((code, out), (2, ""))
                self.assertIn("RESPONSE_UNCONFIRMED", err)

    def test_catalogue_requires_one_version_and_active_action_types(self):
        pack = REPLY["packs"][0]
        cases = (
            ([pack, pack | {"version": 2, "publication_sequence": 2}], 2),
            ([pack | {"status": "REVIEW_REQUIRED"}], 2),
            ([pack | {"status": "SCHEDULED"}], 2),
            ([pack | {"status": "REVIEW_REQUIRED", "action_types": []}], 0),
            ([pack | {"status": "SCHEDULED", "action_types": []}], 0),
            ([pack | {"action_types": []}], 0),
        )
        for rows, expected in cases:
            with self.subTest(rows=rows):
                reply = REPLY | {"packs": rows}
                code, out, err = self.run_client(200, json.dumps(reply).encode())
                self.assertEqual(code, expected)
                if expected:
                    self.assertEqual((out, err), ("", "RESPONSE_UNCONFIRMED\n"))
                else:
                    self.assertEqual((json.loads(out), err), (reply, ""))

    def test_owner_unavailability_is_a_typed_error(self):
        code, out, err = self.run_client(503, b'{"request_id":null,"disposition":"UNAVAILABLE",'
            b'"recovery":null,"error":{"code":"OWNER_UNAVAILABLE","message":"detalle"}}')
        self.assertEqual((code, out), (1, ""))
        self.assertEqual(json.loads(err), {"status": 503, "code": "OWNER_UNAVAILABLE",
                                           "disposition": "UNAVAILABLE"})

    def test_redirect_and_timeout_are_unconfirmed_without_retry(self):
        for status, timeout in ((302, False), (200, True)):
            with self.subTest(status=status, timeout=timeout):
                code, out, err = self.run_client(status, b"", timeout=timeout)
                self.assertEqual((code, out), (2, ""))
                self.assertIn("RESPONSE_UNCONFIRMED", err)

    def test_truncated_http_body_is_unconfirmed_even_if_json_is_valid(self):
        reply = json.dumps(REPLY).encode()
        code, out, err = self.run_client(200, reply, declared_length=len(reply) + 1)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("RESPONSE_UNCONFIRMED", err)

    def test_no_connection_without_capability(self):
        with (patch("scripts.at42_read.HTTPConnection") as connection,
              patch.dict(os.environ, {}, clear=True),
              contextlib.redirect_stderr(io.StringIO()) as err):
            self.assertEqual(main(ARGS), 2)
            self.assertIn("INVALID_LOCAL_INPUT", err.getvalue())
            connection.assert_not_called()


VERIFY_ARGS = [
    "verify-wire", "--session", "sealed-session", "--scope", "DOCUMENTS", "--request-id", "verify-1",
    "--action-id", "a" * 32, "--revision-id", "b" * 32, "--revision", "1", "--payload-hash", "c" * 64,
]
VERIFY_REPLY = {
    "request_id": "verify-1", "session_id": "sealed-session", "scope_id": "DOCUMENTS",
    "action_id": "a" * 32, "revision_id": "b" * 32, "action_revision": 1, "payload_hash": "c" * 64,
    "decision_id": "d" * 32, "evaluation_operation": "VERIFY", "status": "REVIEW_REQUIRED",
    "effective_at": "2026-11-29T00:00:00Z", "knowledge_cutoff_sequence": 5,
    "coverage": {"status": "INCOMPLETE", "limitations": ["SOURCE_UNPROVEN"], "validated_path_count": 0},
    "checks": [{"outcome": "UNKNOWN", "reason_codes": ["SOURCE_UNPROVEN"]}],
    "obligation_codes": ["EVIDENCE_REQUIRED"],
}


class At42VerifyWireTests(unittest.TestCase):
    def invoke(self, *options, raw=b"", args=VERIFY_ARGS):
        with (patch("scripts.at42_read.HTTPConnection") as connection,
              patch.dict(os.environ, {}, clear=True),
              patch("sys.stdin", io.TextIOWrapper(io.BytesIO(raw), encoding="utf-8")),
              contextlib.redirect_stdout(io.StringIO()) as out,
              contextlib.redirect_stderr(io.StringIO()) as err):
            code = main([*args, *options])
            connection.assert_not_called()
            return code, out.getvalue(), err.getvalue()

    def test_prepares_exact_verify_request_without_credentials(self):
        code, output, error = self.invoke()
        self.assertEqual((code, error), (0, ""))
        self.assertEqual(json.loads(output), {
            "method": "POST", "path": "/v2/actions/" + "a" * 32 + "/verify",
            "body": {"request_id": "verify-1", "scope_id": "DOCUMENTS", "expected_revision": 1,
                     "expected_payload_hash": "c" * 64},
        })

    def test_correlates_only_the_expected_typed_verify_success(self):
        code, output, error = self.invoke("--response-status", "200", raw=json.dumps(VERIFY_REPLY).encode())
        self.assertEqual((code, json.loads(output), error), (0, VERIFY_REPLY, ""))
        cases = {
            "request_id": "verify-2", "session_id": "other-session", "scope_id": "OTHER",
            "action_id": "e" * 32, "revision_id": "e" * 32, "action_revision": True,
            "payload_hash": "e" * 64, "evaluation_operation": "EXECUTE",
            "knowledge_cutoff_sequence": True, "checks": [], "status": "VALIDATED",
        }
        for field, value in cases.items():
            with self.subTest(field=field):
                raw = json.dumps(VERIFY_REPLY | {field: value}).encode()
                self.assertEqual(self.invoke("--response-status", "200", raw=raw),
                                 (2, "", "RESPONSE_UNCONFIRMED\n"))

    def test_verify_owner_uncertainty_retains_recovery_without_raw_message(self):
        error = {"request_id": "verify-1", "error": {"code": "OUTCOME_UNKNOWN", "message": "raw detail"},
                 "disposition": "UNKNOWN", "recovery": "INSPECT_BEFORE_RETRY"}
        code, output, diagnostic = self.invoke("--response-status", "503", raw=json.dumps(error).encode())
        self.assertEqual((code, output), (1, ""))
        self.assertEqual(json.loads(diagnostic), {"status": 503, "code": "OUTCOME_UNKNOWN",
                                                 "disposition": "UNKNOWN", "recovery": "INSPECT_BEFORE_RETRY"})
        for body in (error | {"request_id": "different"}, error | {"recovery": None}):
            self.assertEqual(self.invoke("--response-status", "503", raw=json.dumps(body).encode()),
                             (2, "", "RESPONSE_UNCONFIRMED\n"))

    def test_verify_rejects_duplicate_and_extra_response_fields(self):
        duplicate = json.dumps(VERIFY_REPLY).encode()[:-1] + b',"request_id":"verify-1"}'
        extra = json.dumps(VERIFY_REPLY | {"authority": "unrequested"}).encode()
        for raw in (duplicate, extra):
            with self.subTest(raw=raw):
                self.assertEqual(self.invoke("--response-status", "200", raw=raw),
                                 (2, "", "RESPONSE_UNCONFIRMED\n"))
