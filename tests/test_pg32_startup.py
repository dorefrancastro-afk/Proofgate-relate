"""PG-32 process tests for the four supported local server launchers."""

from http.client import HTTPConnection
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
import unittest

ROOT = Path(__file__).resolve().parents[1]
HOST = "127.0.0.1"
MODULES = ("api", "webapp", "export_api", "experiment_api")


def _launch(module, data, port):
    return [
        sys.executable, "-B", "-m", f"proofgate.{module}",
        "--data-dir", str(data), "--port", str(port), "--fixture-clock",
    ]


def _child_env(temporary):
    return {
        "PATH": os.defpath,
        "LC_ALL": "C.UTF-8",
        "PYTHONPATH": str(ROOT / "app/src"),
        "TMPDIR": str(temporary),
    }


def _health(port):
    connection = HTTPConnection(HOST, port, timeout=0.25)
    try:
        connection.request("GET", "/health")
        response = connection.getresponse()
        return response.status, json.loads(response.read())
    finally:
        connection.close()


def _wait_for_health(process, port):
    deadline = monotonic() + 12
    while process.poll() is None and monotonic() < deadline:
        try:
            return _health(port)
        except OSError:
            sleep(0.05)
    raise AssertionError("The local server did not report health")


def _stop(process):
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=8)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)
        raise AssertionError("The local server did not stop after SIGTERM") from None


class PG32StartupTests(unittest.TestCase):
    def test_occupied_port_is_rejected_before_creating_data_directory(self):
        with TemporaryDirectory(prefix="proofgate-pg32-") as temp:
            root = Path(temp)
            with socket.create_server((HOST, 0)) as listener:
                port = listener.getsockname()[1]
                for module in MODULES:
                    with self.subTest(module=module):
                        data = root / module
                        result = subprocess.run(
                            _launch(module, data, port), cwd=ROOT, env=_child_env(root),
                            capture_output=True, text=True, timeout=15,
                        )
                        self.assertNotEqual(result.returncode, 0)
                        self.assertFalse(
                            data.exists(),
                            f"{module} touched its data directory before rejecting the occupied port",
                        )
                        self.assertIn("PORT_IN_USE", result.stderr)

    def test_documented_experiment_server_serves_health_with_real_owner(self):
        with TemporaryDirectory(prefix="proofgate-pg32-") as temp:
            root = Path(temp)
            data = root / "data"
            with socket.create_server((HOST, 0)) as listener:
                port = listener.getsockname()[1]
            log_path = root / "server.log"
            with log_path.open("w", encoding="utf-8") as log:
                with subprocess.Popen(
                    _launch("experiment_api", data, port), cwd=ROOT, env=_child_env(root),
                    stdout=subprocess.DEVNULL, stderr=log,
                ) as process:
                    try:
                        status, health = _wait_for_health(process, port)
                    except AssertionError as error:
                        self.fail(f"{error}:\n{log_path.read_text(encoding='utf-8')}")
                    finally:
                        _stop(process)
            self.assertEqual((status, health), (200, {"status": "ready"}))
            active = json.loads((data / "active.json").read_text(encoding="utf-8"))
            self.assertGreater((data / f"{active['session_id']}.rl").stat().st_size, 0)


if __name__ == "__main__":
    unittest.main()
