import importlib.util
import io
from pathlib import Path
import unittest
from unittest.mock import patch


MODULE_PATH = Path(__file__).resolve().parents[1] / "tests" / "real_a_smoke.py"
SPEC = importlib.util.spec_from_file_location("real_a_smoke", MODULE_PATH)
smoke = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(smoke)


class FakeResponse:
    def __init__(self, status, body):
        self.status = status
        self.body = body

    def read(self, length):
        return self.body[:length]


class FakeConnection:
    status = 200
    body = b"OK"

    def __init__(self, host, port, timeout):
        self.host = host
        self.port = port
        self.timeout = timeout

    def request(self, method, path):
        self.method = method
        self.path = path

    def getresponse(self):
        return FakeResponse(self.status, self.body)

    def close(self):
        pass


class SmokeTests(unittest.TestCase):
    def setUp(self):
        FakeConnection.status = 200
        FakeConnection.body = b"OK"

    def test_config_and_json_validation(self):
        with patch.dict(smoke.os.environ, {}, clear=True):
            with self.assertRaises(ValueError):
                smoke.load_config()
        smoke.check_json(
            b'{"enabled": true, "name": "ok"}',
            {"enabled": {"value": True}, "name": {"type": "string"}},
        )
        with self.assertRaises(RuntimeError):
            smoke.check_json(b'{"enabled": false}', {"enabled": {"value": True}})
        with self.assertRaises(ValueError):
            smoke.check_json(b'not-json', {"enabled": {"value": True}})

    def test_200_returns_bounded_body(self):
        with patch.object(smoke.http.client, "HTTPConnection", FakeConnection), patch("sys.stdout", new=io.StringIO()):
            self.assertEqual(smoke.request("/health"), b"OK")

    def test_non_200_and_oversize_fail(self):
        for status, body in ((503, b"no"), (200, b"x" * 65537)):
            FakeConnection.status = status
            FakeConnection.body = body
            with self.subTest(status=status, size=len(body)), patch.object(smoke.http.client, "HTTPConnection", FakeConnection), patch("sys.stdout", new=io.StringIO()):
                with self.assertRaises(RuntimeError):
                    smoke.request("/health")


if __name__ == "__main__":
    unittest.main()
