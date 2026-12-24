import hashlib
from email.message import Message
import importlib.util
import io
import json
from pathlib import Path
import sys
import threading
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "docker/common"))


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


witness = load_module("bughunter_witness", ROOT / "docker/witness/server.py")
witness_log = load_module("bughunter_witness_log", ROOT / "hunter/witness_log.py")


class FakeResponse:
    status = 200

    def __init__(self, body=b"ok"):
        self.body = body

    def read(self, limit):
        return self.body

    def getheaders(self):
        return []


class ImmediateConnection:
    def __init__(self):
        self.sent = False

    def request(self, method, path, body, headers):
        self.sent = True

    def getresponse(self):
        assert self.sent
        return FakeResponse()

    def close(self):
        pass


class SlowConnection(ImmediateConnection):
    def __init__(self, entered, release):
        super().__init__()
        self.entered = entered
        self.release = release

    def getresponse(self):
        assert self.sent
        self.entered.set()
        assert self.release.wait(2)
        return FakeResponse()


class FakeHandler(witness.Handler):
    def __init__(self, path):
        self.command = "GET"
        self.path = path
        self.headers = Message()
        self.headers["Host"] = "app"
        self.rfile = io.BytesIO(b"")
        self.wfile = io.BytesIO()
        self.received = False
        self.completed = False
        self.request_number = None
        self.reply_record_counts = []

    def send_response(self, status):
        self.reply_record_counts.append(len(self.records))

    def send_header(self, name, value):
        pass

    def end_headers(self):
        pass


class WitnessTests(unittest.TestCase):
    def setUp(self):
        self.records = []
        self.original_emit = witness.emit
        self.original_connection = witness.http.client.HTTPConnection
        witness.emit = self.records.append
        FakeHandler.records = self.records

    def tearDown(self):
        witness.emit = self.original_emit
        witness.http.client.HTTPConnection = self.original_connection

    def log_text(self):
        return "\n".join(json.dumps(record, separators=(",", ":")) for record in self.records)

    def test_raw_query_segments_distinguish_equivalent_decoding(self):
        handler = FakeHandler("/?a=1&a=%31&payload=x%2By&empty=")
        handler.write_received()
        record = self.records[0]
        self.assertEqual(record["event"], "received")
        self.assertNotIn("target", record)
        self.assertEqual([part["name"] for part in record["query"]], ["a", "a", "payload", "empty"])
        first, second, payload, empty = record["query"]
        self.assertEqual(first["value_sha256"], second["value_sha256"])
        self.assertNotEqual(first["segment_sha256"], second["segment_sha256"])
        self.assertEqual(first["segment_sha256"], hashlib.sha256(b"a=1").hexdigest())
        self.assertEqual(second["segment_sha256"], hashlib.sha256(b"a=%31").hexdigest())
        self.assertEqual(payload["segment_sha256"], hashlib.sha256(b"payload=x%2By").hexdigest())
        self.assertEqual(empty["segment_sha256"], hashlib.sha256(b"empty=").hexdigest())
        self.assertNotIn("x%2By", json.dumps(record))

    def test_completed_record_precedes_reply(self):
        handler = FakeHandler("/")
        handler.reply(200, b"ok", [], b"")
        self.assertEqual([record["event"] for record in self.records], ["received", "completed"])
        self.assertEqual(self.records[1]["response_status"], 200)
        self.assertEqual(self.records[0]["request"], self.records[1]["request"])
        self.assertEqual(handler.reply_record_counts, [2])
        self.assertNotIn("ok", self.log_text())

    def test_parser_marks_received_without_completed_incomplete(self):
        handler = FakeHandler("/slow")
        handler.write_received()
        records, error = witness_log.parse_witness_log(self.log_text())
        self.assertFalse(error)
        self.assertEqual(len(records), 1)
        self.assertFalse(records[0]["complete"])
        self.assertTrue(records[0]["incomplete"])
        self.assertNotIn("response_status", records[0])

    def test_slow_second_request_is_visible_when_client_does_not_wait(self):
        first_connection = ImmediateConnection()
        entered = threading.Event()
        release = threading.Event()
        second_connection = SlowConnection(entered, release)
        connections = iter([first_connection, second_connection])
        witness.http.client.HTTPConnection = lambda *args, **kwargs: next(connections)

        first = FakeHandler("/first")
        first.proxy()
        second = FakeHandler("/second")
        thread = threading.Thread(target=second.proxy)
        thread.start()
        try:
            self.assertTrue(entered.wait(1))
            records, error = witness_log.parse_witness_log(self.log_text())
            self.assertFalse(error)
            by_route = {record["route"]: record for record in records}
            self.assertTrue(by_route["/first"]["complete"])
            self.assertFalse(by_route["/second"]["complete"])
            self.assertTrue(by_route["/second"]["incomplete"])
            self.assertNotEqual(by_route["/first"]["request"], by_route["/second"]["request"])
        finally:
            release.set()
            thread.join(1)
        self.assertFalse(thread.is_alive())
        records, error = witness_log.parse_witness_log(self.log_text())
        self.assertFalse(error)
        by_route = {record["route"]: record for record in records}
        self.assertTrue(by_route["/second"]["complete"])
        self.assertEqual(by_route["/second"]["response_status"], 200)
        self.assertEqual(second.reply_record_counts, [4])

    def test_orphan_or_duplicate_completion_is_a_log_error(self):
        orphan = {"schema": 1, "event": "completed", "request": 999, "response_status": 200}
        records, error = witness_log.parse_witness_log(json.dumps(orphan))
        self.assertTrue(error)
        self.assertEqual(records, [])


if __name__ == "__main__":
    unittest.main()
