"""Private subprocess for replay on the verified, disposable local native store."""

import json
import os
from pathlib import Path
import sys

from proofgate.storage import RelateStore

from .integrity import EvidenceError, STORE


def main(argv):
    from .historical import replay

    if len(argv) != 1:
        return 2
    work = Path(argv[0])
    try:
        expected = json.loads((work / "input.json").read_bytes())
        meta = expected["metadata"]
        with RelateStore._open(work / STORE, read_only=True) as connection:
            RelateStore.check_workspace(connection, meta["session_id"], expected.get("workspace_id"))
            result = replay(connection, meta["session_id"], meta["decision_id"], expected)
        result["process_id"] = os.getpid()
    except EvidenceError as error:
        print(json.dumps({"error": {"code": error.code}}))
        return 1
    except (ValueError, TypeError, OSError, RuntimeError):
        print(json.dumps({"error": {"code": "HISTORICAL_WORKER_FAILED"}}))
        return 1
    print(json.dumps(result, ensure_ascii=False, sort_keys=True, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
