"""The manager's logs request, with Docker replaced by a stand-in."""
import http.client
import http.server
import importlib.util
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
import threading
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "hunter"))
CASE = "path-traversal-a-vulnerable"
SECRET = "0123456789abcdef" * 4


def load_manager(folder):
    """Import manager.py without its server, reaper or container paths."""
    source = (ROOT / "hunter/manager.py").read_text(encoding="utf-8")
    for old, new in (("/opt/bughunter/cases.json", str(ROOT / "docker/manager/cases.json")),
                     ("/run/bughunter-auth/token", str(folder / "token")),
                     ("\nthreading.Thread(target=reap_expired", "\n0 and threading.Thread(target=reap_expired"),
                     ("\nServer((", "\n0 and Server((")):
        assert source.count(old) == 1, old
        source = source.replace(old, new)
    copy = folder / "manager_under_test.py"
    copy.write_text(source, encoding="utf-8")
    spec = importlib.util.spec_from_file_location("manager_under_test", copy)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FakeResponse(io.BytesIO):
    status = 200


class FakeConnection:
    raw = b""

    def __init__(self, timeout):
        pass

    def request(self, method, path, *args):
        self.path = path

    def getresponse(self):
        return FakeResponse(self.raw)

    def close(self):
        pass


class ManagerLogsTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.manager = load_manager(Path(folder.name))
        self.manager.docker = mock.Mock(wraps=self.manager.docker)
        self.manager.docker.inspect.side_effect = lambda name: {"State": {"Running": True}}
        self.manager.docker.stop.side_effect = lambda: None
        self.real = self.manager.Docker()
        self.real.inspect = self.manager.docker.inspect
        self.manager.docker.app_log.side_effect = lambda: self.real.app_log()
        self.manager.UnixConnection = FakeConnection
        self.manager.activate_case(CASE)
        self.manager.docker.stop.reset_mock()
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), self.manager.Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        quiet = mock.patch.object(self.manager.Handler, "log_message", lambda *args: None)
        quiet.start()
        self.addCleanup(quiet.stop)

    def ask(self, **fields):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        connection.request("POST", "/request", json.dumps({"action": "logs", "case_id": CASE, **fields}),
                           {"X-Bughunter-Verifier": self.manager.MANAGER_TOKEN})
        response = connection.getresponse()
        body = json.loads(response.read())
        connection.close()
        return response.status, body

    def test_planted_secret_is_removed(self):
        data = f"opened {SECRET}\n".encode()
        FakeConnection.raw = struct.pack(">BxxxI", 1, len(data)) + data
        self.manager.ROUND_VALUES = (SECRET,)
        self.assertEqual(self.ask(), (200, {
            "log": "opened [redacted]\n", "truncated": False, "app_running": True}))

    def test_seeding_remembers_what_to_remove_and_stopping_forgets_it(self):
        self.real.exec_with_input = lambda *args, **kwargs: ""
        self.real.remove = lambda name: None
        self.real.seed(SECRET)
        self.assertEqual(self.manager.ROUND_VALUES, (SECRET,))
        self.real.stop()
        self.assertEqual(self.manager.ROUND_VALUES, ())

    def test_refused_from_the_start_of_a_final_proof(self):
        self.manager.FINAL_PENDING = True
        status, body = self.ask()
        self.assertEqual((status, body["error"]), (400, "FINAL_IN_PROGRESS"))
        self.manager.docker.app_log.assert_not_called()

    def test_another_case_is_refused_without_stopping_this_one(self):
        status, body = self.ask(case_id="hello-world-a")
        self.assertEqual((status, body["error"]), (400, "CASE_NOT_ACTIVE"))
        self.manager.docker.stop.assert_not_called()
        self.assertEqual(self.manager.CASE_ID, CASE)

    def test_extra_fields_and_missing_app_are_refused(self):
        self.assertEqual(self.ask(tail=5)[1]["error"], "UNKNOWN_FIELD")
        self.manager.docker.inspect.side_effect = lambda name: None
        self.assertEqual(self.ask()[1]["error"], "TARGET_NOT_RUNNING")


class RemoveTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.manager = load_manager(Path(folder.name))
        self.real = self.manager.Docker()

    def removing(self, *answers):
        """Remove a container while Docker gives these answers, half a second apart."""
        real, clock = self.real, [0.0]
        real.request = mock.Mock(side_effect=list(answers))
        with mock.patch.object(self.manager, "time", mock.Mock(monotonic=lambda: clock[0], sleep=lambda seconds: clock.__setitem__(0, clock[0] + seconds))):
            real.remove("some-container")
        return real.request.call_count

    def test_removing_waits_until_the_container_is_gone(self):
        error = lambda status: self.manager.DockerError(status, b"")
        self.assertEqual(self.removing(b""), 1)
        self.assertEqual(self.removing(error(404)), 1)
        self.assertEqual(self.removing(TimeoutError(), error(409), error(500), error(409), error(404)), 5)

    def test_a_container_that_stays_is_an_error(self):
        error = lambda status: self.manager.DockerError(status, b"")
        with self.assertRaises(self.manager.DockerError):
            self.removing(error(403))
        for answer, kind in ((error(409), self.manager.DockerError), (TimeoutError(), TimeoutError)):
            with self.assertRaises(kind):
                self.removing(*[answer] * 200)
            self.assertEqual(self.real.request.call_count, 51)


class HeavyCaseTests(unittest.TestCase):
    def test_only_the_app_of_a_marked_case_gets_more(self):
        with tempfile.TemporaryDirectory() as folder:
            manager = load_manager(Path(folder))
            for case, app in ((CASE, (500000000, 268435456, 64)), ("real-b-proof", (2000000000, 1610612736, 128))):
                manager.CASE_ID, manager.CASE = case, manager.CASES[case]
                manager.select_images_and_names()
                for role in ("app", "probe", "witness", "canary"):
                    real = manager.Docker()
                    real.request = mock.Mock()
                    real.create(role, 0)
                    made = next(call.args[2]["HostConfig"] for call in real.request.call_args_list if "/containers/create" in call.args[1])
                    self.assertEqual((made["NanoCPUs"], made["Memory"], made["PidsLimit"]), app if role == "app" else (500000000, 268435456, 64))
                    self.assertEqual((made["ReadonlyRootfs"], made["CapDrop"], made["Runtime"]),
                                     (True, ["ALL"], manager.TARGET_RUNTIME))


if __name__ == "__main__":
    unittest.main()
