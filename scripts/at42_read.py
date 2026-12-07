"""Read an authorized local catalog or check a recorded VERIFY exchange offline."""

import argparse
from dataclasses import dataclass
from datetime import datetime
from http.client import HTTPConnection, HTTPException
import json
import os
import re
import sys
from urllib.parse import urlencode


# Allow the bounded catalog even when non-ASCII identifiers are JSON-escaped.
_MAX_BODY = 16 * 1024 * 1024
_MAX_INT = 2**63 - 1
_ERRORS = {
    400: "INVALID_REQUEST", 401: "INVALID_CAPABILITY", 403: "UNAUTHORIZED",
    404: "REFERENCE_MISSING", 409: "VERSION_CONFLICT", 413: "BODY_TOO_LARGE",
    422: "INVALID_COMMAND", 503: "OWNER_UNAVAILABLE",
}
_PACK_FIELDS = frozenset({
    "pack_id", "version", "digest", "status", "publication_effective_at",
    "publication_sequence", "action_types",
})


def _identifier(value):
    return (type(value) is str and 0 < len(value) <= 128 and value not in {".", ".."}
            and value.isprintable() and not re.search(r"[\s/\\]", value))


def _json_object(pairs):
    result = dict(pairs)
    if len(pairs) != len(result):
        raise ValueError("Duplicate JSON field")
    return result


def _utc_timestamp(value):
    if type(value) is not str or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z", value,
    ):
        return False
    datetime.fromisoformat(value)
    return True


def _validate_pack(pack):
    if type(pack) is not dict or pack.keys() != _PACK_FIELDS:
        raise ValueError("Invalid pack shape")
    types = pack["action_types"]
    if (not _identifier(pack["pack_id"])
            or type(pack["digest"]) is not str or not re.fullmatch(r"[0-9a-f]{64}", pack["digest"])
            or pack["status"] not in ("ACTIVE", "SCHEDULED", "REVIEW_REQUIRED")
            or not _utc_timestamp(pack["publication_effective_at"])
            or type(types) is not list or len(types) > 100 or not all(map(_identifier, types))
            or len(set(types)) != len(types) or (pack["status"] != "ACTIVE" and types)):
        raise ValueError("Invalid pack fields")
    for field in ("version", "publication_sequence"):
        if type(pack[field]) is not int or not 1 <= pack[field] <= _MAX_INT:
            raise ValueError("Invalid pack sequence or version")


def _cursor_parts(cursor, page_size):
    if type(cursor) is not str or not re.fullmatch(r"[0-9a-f]{64}\.[0-9a-f]{64}\.[1-9][0-9]{0,18}", cursor):
        raise ValueError("Invalid cursor")
    context, catalog, offset = cursor.split(".")
    offset = int(offset)
    if offset % page_size:
        raise ValueError("Invalid page offset")
    return context, catalog, offset


def _validate_discovery(body, session, scope, *, page_size=None, cursor=None):
    fields = {"request_id", "session_id", "scope_id", "packs"}
    if page_size is not None:
        fields.add("next_cursor")
    if (body.keys() != fields
            or not _identifier(body["request_id"]) or (body["session_id"], body["scope_id"]) != (session, scope)
            or type(body["packs"]) is not list or len(body["packs"]) > (page_size or 100)):
        raise ValueError("Invalid discovery reply")
    for pack in body["packs"]:
        _validate_pack(pack)
    pack_ids = {pack["pack_id"] for pack in body["packs"]}
    if len(pack_ids) != len(body["packs"]):
        raise ValueError("Multiple versions of a pack")
    if page_size is not None:
        if sorted(pack_ids) != [pack["pack_id"] for pack in body["packs"]] or (cursor and not body["packs"]):
            raise ValueError("Invalid catalog page")
        following = body["next_cursor"]
        if following is not None:
            context, catalog, offset = _cursor_parts(following, page_size)
            previous = _cursor_parts(cursor, page_size) if cursor else (context, catalog, 0)
            if (len(body["packs"]) != page_size
                    or (context, catalog, offset) != (*previous[:2], previous[2] + page_size)):
                raise ValueError("Unconfirmed catalog continuation")


def _checked_error(status, body):
    error = body.get("error")
    disposition = "UNAVAILABLE" if status == 503 else "REJECTED"
    request = body.get("request_id")
    if (body.keys() != {"request_id", "error", "disposition", "recovery"}
            or (request is not None and not _identifier(request))
            or type(error) is not dict or error.keys() != {"code", "message"}
            or error["code"] != _ERRORS[status] or type(error["message"]) is not str
            or not 0 < len(error["message"]) <= 160
            or body["disposition"] != disposition or body["recovery"] is not None):
        raise ValueError("Invalid error envelope")
    return {"status": status, "code": _ERRORS[status], "disposition": disposition}


def _read_catalog(port, session, scope, capability, *, page_size=None, cursor=None):
    # A direct connection uses one fixed loopback host with no proxies or redirects.
    connection = HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        parameters = {"scope_id": scope}
        if page_size is not None:
            parameters["page_size"] = page_size
        if cursor is not None:
            parameters["cursor"] = cursor
        query = urlencode(parameters)
        connection.request("GET", f"/v2/action-types?{query}", headers={
            "Accept": "application/json", "Authorization": f"Bearer {capability}",
            "X-ProofGate-Session": session,
        })
        response = connection.getresponse()
        content_type = (response.getheader("Content-Type") or "").split(";", 1)[0].strip().lower()
        if (response.status != 200 and response.status not in _ERRORS) or content_type != "application/json":
            raise ValueError("Unexpected HTTP reply")
        expected_size = response.length
        raw = response.read(_MAX_BODY + 1)
        if len(raw) > _MAX_BODY or (expected_size is not None and len(raw) != expected_size):
            raise ValueError("Incomplete or oversized response")
        body = json.loads(raw.decode("utf-8"), object_pairs_hook=_json_object)
        if type(body) is not dict or capability in json.dumps(body, ensure_ascii=False):
            raise ValueError("Unexpected response body")
        return response.status, body
    finally:
        connection.close()


@dataclass(frozen=True)
class VerifyWireTarget:
    request_id: str
    session_id: str
    scope_id: str
    action_id: str
    action_revision: int
    payload_hash: str
    revision_id: str | None = None

    def __post_init__(self):
        if (not all(map(_identifier, (self.request_id, self.session_id, self.scope_id)))
                or not self.session_id.isascii() or not _hex(self.action_id, 32)
                or not _integer(self.action_revision, minimum=1) or not _hex(self.payload_hash, 64)
                or (self.revision_id is not None and not _hex(self.revision_id, 32))):
            raise ValueError("Invalid VERIFY target")


def _hex(value, length):
    return type(value) is str and len(value) == length and re.fullmatch(r"[0-9a-f]+", value) is not None


def _integer(value, *, minimum=0):
    return type(value) is int and minimum <= value <= _MAX_INT


def prepare_verify_wire(target: VerifyWireTarget):
    """Describe the existing VERIFY request without sending it."""
    return {
        "method": "POST", "path": f"/v2/actions/{target.action_id}/verify",
        "body": {"request_id": target.request_id, "scope_id": target.scope_id,
                 "expected_revision": target.action_revision, "expected_payload_hash": target.payload_hash},
    }


_VERIFY_REPLY_FIELDS = {
    "request_id", "session_id", "scope_id", "action_id", "revision_id", "action_revision", "payload_hash",
    "decision_id", "evaluation_operation", "status", "effective_at", "knowledge_cutoff_sequence",
    "coverage", "checks", "obligation_codes",
}


def _codes(value):
    return type(value) is list and len(value) <= 100 and all(map(_identifier, value))


def _verify_coverage(coverage):
    return (type(coverage) is dict and coverage.keys() == {"status", "limitations", "validated_path_count"}
            and coverage["status"] in ("COMPLETE", "INCOMPLETE") and _codes(coverage["limitations"])
            and _integer(coverage["validated_path_count"]))


def _verify_checks(checks):
    return type(checks) is list and 0 < len(checks) <= 100 and all(
        type(check) is dict and check.keys() == {"outcome", "reason_codes"}
        and check["outcome"] in ("PASS", "FAIL", "UNKNOWN") and _codes(check["reason_codes"])
        for check in checks
    )


def _verify_success(body, target):
    if body.keys() != _VERIFY_REPLY_FIELDS:
        raise ValueError("Invalid VERIFY reply shape")
    fields = ("request_id", "session_id", "scope_id", "action_id", "action_revision", "payload_hash")
    if any(body[field] != getattr(target, field) for field in fields):
        raise ValueError("Uncorrelated VERIFY reply")
    if (not _integer(body["action_revision"], minimum=1) or not _hex(body["revision_id"], 32)
            or (target.revision_id is not None and body["revision_id"] != target.revision_id)
            or not _hex(body["decision_id"], 32) or body["evaluation_operation"] != "VERIFY"
            or body["status"] not in ("VALIDATED", "BLOCKED", "REVIEW_REQUIRED")
            or not _utc_timestamp(body["effective_at"]) or not _integer(body["knowledge_cutoff_sequence"])
            or not _verify_coverage(body["coverage"]) or not _verify_checks(body["checks"])
            or not _codes(body["obligation_codes"])):
        raise ValueError("Invalid VERIFY reply fields")
    if body["status"] == "VALIDATED" and (
        body["coverage"]["status"] != "COMPLETE" or any(check["outcome"] != "PASS" for check in body["checks"])
    ):
        raise ValueError("Incomplete VERIFY validation")
    return body


def _verify_error(status, body, target):
    if body.get("request_id") not in (None, target.request_id):
        raise ValueError("Uncorrelated VERIFY error")
    error = body.get("error")
    code = error.get("code") if type(error) is dict else None
    if status != 503 or code not in ("OUTCOME_UNKNOWN", "V2_OPERATION_UNAVAILABLE"):
        return _checked_error(status, body)
    unknown = code == "OUTCOME_UNKNOWN"
    disposition, recovery = ("UNKNOWN", "INSPECT_BEFORE_RETRY") if unknown else ("UNAVAILABLE", None)
    if (body.keys() != {"request_id", "error", "disposition", "recovery"}
            or error.keys() != {"code", "message"}
            or type(error["message"]) is not str or not 0 < len(error["message"]) <= 160
            or (body["disposition"], body["recovery"]) != (disposition, recovery)
            or (unknown and body["request_id"] != target.request_id)):
        raise ValueError("Unconfirmed VERIFY error")
    return {"status": status, "code": code, "disposition": disposition, "recovery": recovery}


def correlate_verify_wire(target: VerifyWireTarget, status: int, raw: bytes):
    """Check supplied wire bytes against the expected VERIFY request."""
    if (type(status) is not int or (status != 200 and status not in _ERRORS)
            or type(raw) is not bytes or not 0 < len(raw) <= _MAX_BODY):
        raise ValueError("Unconfirmed VERIFY response")
    body = json.loads(raw.decode("utf-8"), object_pairs_hook=_json_object)
    if type(body) is not dict:
        raise ValueError("Invalid VERIFY response")
    return _verify_success(body, target) if status == 200 else _verify_error(status, body, target)


def _verify_wire_cli(argv):
    parser = argparse.ArgumentParser(description="Prepare VERIFY or check a recorded reply offline.")
    for name in ("session", "scope", "request-id", "action-id", "payload-hash"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--revision", type=int, required=True)
    parser.add_argument("--revision-id", help="Exact revision ID from the proposal, when available.")
    parser.add_argument("--response-status", type=int, help="Correlate a response JSON from stdin.")
    args = parser.parse_args(argv)
    try:
        target = VerifyWireTarget(args.request_id, args.session, args.scope, args.action_id, args.revision,
                                  args.payload_hash, args.revision_id)
    except ValueError:
        print("INVALID_LOCAL_INPUT", file=sys.stderr)
        return 2
    status = args.response_status
    if status is None:
        print(json.dumps(prepare_verify_wire(target)))
        return 0
    try:
        report = correlate_verify_wire(target, status, sys.stdin.buffer.read(_MAX_BODY + 1))
    except (OSError, ValueError, RecursionError):
        print("RESPONSE_UNCONFIRMED", file=sys.stderr)
        return 2
    print(json.dumps(report), file=sys.stdout if status == 200 else sys.stderr)
    return 0 if status == 200 else 1


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "verify-wire":
        return _verify_wire_cli(argv[1:])
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog="Supply PROOFGATE_CAPABILITY from the authorized host. Offline mode: verify-wire --help.",
    )
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--session", required=True)
    parser.add_argument("--scope", required=True)
    parser.add_argument("--page-size", type=int, help="Request one page of 1–100 packs.")
    parser.add_argument("--cursor", help="Continue with a next_cursor and the same page size.")
    args = parser.parse_args(argv)
    capability = os.environ.get("PROOFGATE_CAPABILITY", "")
    if (not 1 <= args.port <= 65535 or not _identifier(args.scope)
            or not _identifier(args.session) or not args.session.isascii()
            or not re.fullmatch(r"[A-Za-z0-9_-]{43}", capability)
            or (args.page_size is not None and not 1 <= args.page_size <= 100)
            or (args.cursor is not None and args.page_size is None)):
        print("INVALID_LOCAL_INPUT", file=sys.stderr)
        return 2
    try:
        if args.cursor is not None:
            _cursor_parts(args.cursor, args.page_size)
    except ValueError:
        print("INVALID_LOCAL_INPUT", file=sys.stderr)
        return 2
    try:
        status, body = _read_catalog(args.port, args.session, args.scope, capability,
                                     page_size=args.page_size, cursor=args.cursor)
        if status != 200:
            print(json.dumps(_checked_error(status, body)), file=sys.stderr)
            return 1
        _validate_discovery(body, args.session, args.scope, page_size=args.page_size, cursor=args.cursor)
    except (HTTPException, OSError, ValueError, RecursionError):
        print("RESPONSE_UNCONFIRMED", file=sys.stderr)
        return 2
    print(json.dumps(body))
    return 0


if __name__ == "__main__":
    sys.exit(main())
