"""Request log file (bonus B4).

For every domain request (control commands such as exit, stats, reload and
cache are NOT logged) one line is appended to the log file:

    2026-10-25 14:30:01 | ads.example.com | AD_BLOCK | OK | 0.0.0.0 | 60

Columns: timestamp | normalized domain or (empty) | Source | Status | IP or - | TTL or -
"""

import time


def format_log_line(result, timestamp):
    return " | ".join([
        time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(timestamp)),
        result.domain if result.domain else "(empty)",
        result.source,
        result.status,
        result.ip if result.ip is not None else "-",
        str(result.ttl) if result.ttl is not None else "-",
    ])


class RequestLog:
    def __init__(self, path, clock=time.time, warn=print):
        self.path = path
        self._clock = clock
        self._warn = warn
        self._warned = False

    def write(self, result):
        """Append one line. A write failure is reported once and never crashes the proxy."""
        line = format_log_line(result, self._clock())
        try:
            # The file is opened per line so every entry is on disk immediately,
            # even if the program is killed.
            with open(self.path, "a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        except OSError as exc:
            if not self._warned:
                self._warn("Warning: cannot write log file {} ({})".format(self.path, exc))
                self._warned = True
