import io
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "hunter"))
from app_log import LIMIT, MARGIN, REDACTED, tail

SECRET = "ab12" * 16
PASSWORD = "p/w+d &long-enough=="


def frame(data, stream=1):
    return struct.pack(">BxxxI", stream, len(data)) + data


class Drip(io.BytesIO):
    """A socket may return fewer bytes than were asked for."""
    def read(self, size=-1):
        return super().read(min(size, 7) if size > 0 else size)


class AppLogTests(unittest.TestCase):
    def test_empty_log(self):
        self.assertEqual(tail(io.BytesIO(b"")), ("", False))

    def test_output_and_errors_keep_their_order(self):
        raw = frame(b"one\n") + frame(b"two\n", 2) + frame(b"three\n")
        self.assertEqual(tail(io.BytesIO(raw)), ("one\ntwo\nthree\n", False))
        self.assertEqual(tail(Drip(raw)), ("one\ntwo\nthree\n", False))

    def test_only_the_end_is_returned(self):
        raw = b"".join(frame(b"line %06d\n" % n) for n in range(20000))
        text, truncated = tail(io.BytesIO(raw))
        self.assertTrue(truncated)
        self.assertEqual(len(text), LIMIT)
        self.assertTrue(text.endswith("line 019999\n"))

    def test_one_huge_line_is_bounded(self):
        text, truncated = tail(io.BytesIO(frame(b"x" * (5 * 1024 * 1024) + b"END")))
        self.assertTrue(truncated)
        self.assertEqual(len(text), LIMIT)
        self.assertTrue(text.endswith("END"))

    def test_a_log_just_over_the_limit_is_trimmed(self):
        text, truncated = tail(io.BytesIO(frame(b"y" * (LIMIT + 1))))
        self.assertEqual((len(text), truncated), (LIMIT, True))
        text, truncated = tail(io.BytesIO(frame(b"y" * LIMIT)))
        self.assertEqual((len(text), truncated), (LIMIT, False))

    def test_planted_values_are_removed(self):
        raw = frame(f"got {SECRET} for {PASSWORD}\n".encode())
        raw += frame(b"GET /?p=p%2Fw%2Bd%20%26long-enough%3D%3D\n", 2)
        text, _ = tail(io.BytesIO(raw), (SECRET, PASSWORD, None))
        self.assertEqual(text, f"got {REDACTED} for {REDACTED}\nGET /?p={REDACTED}\n")

    def test_a_value_split_between_frames_is_removed(self):
        raw = frame(SECRET[:20].encode()) + frame(SECRET[20:].encode())
        self.assertEqual(tail(io.BytesIO(raw), (SECRET,))[0], REDACTED)

    def test_no_part_of_a_value_survives_at_the_cut(self):
        for shift in range(len(SECRET) + 2):
            for size in (LIMIT, LIMIT + MARGIN):
                raw = frame(b"z" * 50000 + SECRET.encode() + b"." * (size - shift))
                text, _ = tail(io.BytesIO(raw), (SECRET,))
                self.assertNotIn(SECRET[-4:], text)

    def test_broken_streams_are_refused(self):
        for raw in (b"\x01\0\0", frame(b"abc")[:-1], b"plain text log\n"):
            with self.assertRaisesRegex(ValueError, "BAD_LOG"):
                tail(io.BytesIO(raw))


if __name__ == "__main__":
    unittest.main()
