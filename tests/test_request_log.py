import os
import tempfile
import time
import unittest

from dnsproxy.request_log import RequestLog, format_log_line
from dnsproxy.resolver import Result


class RequestLogTests(unittest.TestCase):
    def test_format(self):
        ts = time.mktime((2026, 10, 25, 14, 30, 1, 0, 0, -1))
        self.assertEqual(format_log_line(Result("ads.example.com", "AD_BLOCK", "OK", "0.0.0.0", 60), ts),
                         "2026-10-25 14:30:01 | ads.example.com | AD_BLOCK | OK | 0.0.0.0 | 60")
        self.assertEqual(format_log_line(Result("", "NONE", "INVALID_INPUT"), ts),
                         "2026-10-25 14:30:01 | (empty) | NONE | INVALID_INPUT | - | -")

    def test_appends_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "log.txt")
            log = RequestLog(path)
            log.write(Result("a.example.net", "UPSTREAM", "OK", "198.51.100.7", 5))
            log.write(Result("missing.example.net", "UPSTREAM", "NOT_FOUND"))
            with open(path, encoding="utf-8") as handle:
                lines = handle.read().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[1].endswith("| missing.example.net | UPSTREAM | NOT_FOUND | - | -"))

    def test_write_failure_warns_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            warnings = []
            log = RequestLog(tmp, warn=warnings.append)  # a directory cannot be opened as a file
            log.write(Result("a", "NONE", "INVALID_INPUT"))
            log.write(Result("b", "NONE", "INVALID_INPUT"))
        self.assertEqual(len(warnings), 1)


if __name__ == "__main__":
    unittest.main()
