#!/usr/bin/env python3
"""End-to-end acceptance tests T1-T13 (spec section 8), with real processes.

What it does:
  * copies the project to a temporary folder (so T13 can use its own
    config.txt without touching yours),
  * starts upstream_mock.py and dns_proxy.py as real processes,
  * types the inputs of section 8, waits the required seconds, stops the
    Upstream for T11, restarts both programs with a changed config for T13,
  * checks every result block and every "Request #N" line of the Upstream,
  * writes the full console transcript to test_results.txt.

Usage (from the project folder; port 5354 must be free):
    python tests/run_acceptance.py            # writes test_results.txt
    python tests/run_acceptance.py --stdout   # print only, do not write
"""

import argparse
import os
import queue
import shutil
import subprocess
import sys
import tempfile
import threading
import time

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROMPT = "Enter domain (or exit): "
PROJECT_FILES = ["dns_proxy.py", "upstream_mock.py", "config.txt", "ad_list.txt",
                 "sanction_list.txt"]
PROJECT_DIRS = ["dnsproxy"]
TEST_CONFIG = {
    "upstream_ip": "127.0.0.1",
    "upstream_port": "5354",
    "upstream_timeout_sec": "2",
    "sinkhole_ip": "0.0.0.0",
    "proxy_ip": "192.0.2.10",
    "local_ttl": "60",
    "ad_list_file": "ad_list.txt",
    "sanction_list_file": "sanction_list.txt",
    "cache_enabled": "true",
}


# --------------------------------------------------------------- processes
class Process:
    """A child process whose stdout is collected by a background thread."""

    def __init__(self, args, cwd):
        env = dict(os.environ, PYTHONUNBUFFERED="1", PYTHONIOENCODING="utf-8")
        self.proc = subprocess.Popen(
            [sys.executable, "-u"] + args, cwd=cwd, env=env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", bufsize=0)
        self.chunks = queue.Queue()
        self.buffer = ""
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self):
        while True:
            ch = self.proc.stdout.read(1)
            if not ch:
                self.chunks.put(None)
                return
            self.chunks.put(ch)

    def _drain(self, block_for=0.0):
        try:
            ch = self.chunks.get(timeout=block_for) if block_for else self.chunks.get_nowait()
        except queue.Empty:
            return False
        if ch is None:
            self.chunks.put(None)
            return False
        self.buffer += ch
        return True

    def read_until(self, marker, timeout=15):
        """Return everything up to and including *marker* (or until EOF/timeout)."""
        deadline = time.monotonic() + timeout
        while marker not in self.buffer:
            if time.monotonic() > deadline:
                raise TimeoutError("did not see {!r}; got {!r}".format(marker, self.buffer))
            if not self._drain(0.05) and self.proc.poll() is not None and self.chunks.empty():
                break
        index = self.buffer.find(marker)
        cut = len(self.buffer) if index == -1 else index + len(marker)
        text, self.buffer = self.buffer[:cut], self.buffer[cut:]
        return text

    def new_lines(self, settle=0.3):
        """Lines printed since the last call (waits *settle* seconds first)."""
        time.sleep(settle)
        while self._drain():
            pass
        if "\n" not in self.buffer:
            return []
        cut = self.buffer.rfind("\n") + 1
        text, self.buffer = self.buffer[:cut], self.buffer[cut:]
        return [line for line in text.splitlines() if line.strip()]

    def send(self, line):
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()


# ------------------------------------------------------------------ session
class Session:
    """One fresh run of the Upstream mock plus the DNS Proxy."""

    def __init__(self, workdir, transcript, mock_args=()):
        self.transcript = transcript
        self.workdir = workdir
        self.mock = Process(["upstream_mock.py"] + list(mock_args), workdir)
        self.mock.read_until("\n")          # "Upstream mock listening ..."
        self.proxy = Process(["dns_proxy.py"], workdir)
        banner = self.proxy.read_until(PROMPT)
        self.transcript.extend(banner[:-len(PROMPT)].rstrip("\n").split("\n"))
        self.transcript.append("")

    def ask(self, text):
        """Type *text* and return (parsed result dict, elapsed seconds)."""
        start = time.monotonic()
        self.proxy.send(text)
        output = self.proxy.read_until(PROMPT, timeout=30)
        elapsed = time.monotonic() - start
        body = output[:-len(PROMPT)] if output.endswith(PROMPT) else output
        self.transcript.append(PROMPT + text)
        self.transcript.extend(body.rstrip("\n").split("\n"))
        self.transcript.append("")
        result = {}
        for line in body.splitlines():
            if " : " in line:
                key, value = line.split(" : ", 1)
                result[key.strip()] = value.strip()
        return result, elapsed

    def command(self, text):
        """Type a control command (bonus part) and return its output lines."""
        self.proxy.send(text)
        output = self.proxy.read_until(PROMPT, timeout=30)
        body = output[:-len(PROMPT)]
        self.transcript.append(PROMPT + text)
        lines = body.rstrip("\n").split("\n")
        self.transcript.extend(lines)
        self.transcript.append("")
        return [l for l in lines if l.strip()]

    def upstream_lines(self):
        lines = self.mock.new_lines()
        if lines:
            for line in lines:
                self.transcript.append("[note] Upstream console prints: " + line)
        else:
            self.transcript.append("[note] Upstream console: nothing new was printed.")
        return lines

    def note(self, text):
        self.transcript.append("[note] " + text)

    def exit(self):
        self.proxy.send("exit")
        tail = self.proxy.read_until("Bye.")
        self.transcript.append(PROMPT + "exit")
        self.transcript.append(tail.strip())
        self.proxy.proc.wait(timeout=5)
        self.mock.stop()

    def stop(self):
        self.proxy.stop()
        self.mock.stop()


def prepare_workdir(config_overrides=None):
    workdir = tempfile.mkdtemp(prefix="dns_proxy_acceptance_")
    for name in PROJECT_FILES:
        shutil.copy(os.path.join(PROJECT_DIR, name), workdir)
    for name in PROJECT_DIRS:
        shutil.copytree(os.path.join(PROJECT_DIR, name), os.path.join(workdir, name),
                        ignore=shutil.ignore_patterns("__pycache__"))
    values = dict(TEST_CONFIG)
    values.update(config_overrides or {})
    with open(os.path.join(workdir, "config.txt"), "w", encoding="utf-8") as handle:
        for key, value in values.items():
            handle.write("{}={}\n".format(key, value))
    with open(os.path.join(workdir, "ad_list.txt"), "w", encoding="utf-8") as handle:
        handle.write("# ad_list.txt\nads.example.com\ntracker.example.net\nboth.example.com\n")
    with open(os.path.join(workdir, "sanction_list.txt"), "w", encoding="utf-8") as handle:
        handle.write("# sanction_list.txt\nservice.example.org\nboth.example.com\n")
    return workdir


# -------------------------------------------------------------------- checks
class Checker:
    def __init__(self):
        self.rows = []

    def expect(self, test_id, result, source, status, ip, ttl, upstream_lines=None,
               expected_upstream=None, extra_ok=True, note=""):
        got = (result.get("Source"), result.get("Status"), result.get("IP"), result.get("TTL"))
        ok = got[0] == source and got[1] == status and got[2] == ip and extra_ok
        if ttl is not None:
            ok = ok and (ttl(got[3]) if callable(ttl) else got[3] == ttl)
        if expected_upstream is not None:
            ok = ok and len(upstream_lines or []) == expected_upstream
        self.rows.append((test_id, ok, " / ".join(str(g) for g in got), note))
        return ok

    def add(self, test_id, ok, observed, note=""):
        self.rows.append((test_id, ok, observed, note))

    def summary(self):
        lines = ["", "=" * 72, "Summary", "=" * 72]
        for test_id, ok, observed, note in self.rows:
            lines.append("{:<5} {:<5} {}{}".format(test_id, "PASS" if ok else "FAIL", observed,
                                                   "   ({})".format(note) if note else ""))
        passed = sum(1 for row in self.rows if row[1])
        lines.append("-" * 72)
        lines.append("{} / {} checks passed".format(passed, len(self.rows)))
        return lines

    @property
    def all_passed(self):
        return all(row[1] for row in self.rows)


def in_range(low, high):
    return lambda value: value is not None and value.isdigit() and low <= int(value) <= high


# ----------------------------------------------------------------- scenarios
def run_t1_to_t12(transcript, check):
    workdir = prepare_workdir()
    session = Session(workdir, transcript)
    try:
        # T1-T3
        r, _ = session.ask("ads.example.com")
        check.expect("T1", r, "AD_BLOCK", "OK", "0.0.0.0", "60")
        r, _ = session.ask("sub.ads.example.com")
        check.expect("T2", r, "AD_BLOCK", "OK", "0.0.0.0", "60")
        r, _ = session.ask("ADS.Example.COM.")
        up = session.upstream_lines()
        check.expect("T3", r, "AD_BLOCK", "OK", "0.0.0.0", "60", up, 0,
                     extra_ok=r.get("Domain") == "ads.example.com", note="Domain normalized")

        # T4-T6
        r, _ = session.ask("notads.example.com")
        up = session.upstream_lines()
        check.expect("T4", r, "UPSTREAM", "OK", "198.51.100.7", "5", up, 1)
        r, _ = session.ask("service.example.org")
        r2, _ = session.ask("both.example.com")
        up = session.upstream_lines()
        check.expect("T5", r, "SANCTION", "OK", "192.0.2.10", "60", up, 0)
        check.expect("T6", r2, "AD_BLOCK", "OK", "0.0.0.0", "60", up, 0)

        # T7-T9
        r, _ = session.ask("normal.example.net")
        t7 = time.monotonic()
        up = session.upstream_lines()
        check.expect("T7", r, "UPSTREAM", "OK", "198.51.100.7", "5", up, 1)
        session.note("wait 2 seconds")
        time.sleep(max(0.0, t7 + 2.0 - time.monotonic()))
        r, _ = session.ask("normal.example.net")
        up = session.upstream_lines()
        check.expect("T8", r, "CACHE", "OK", "198.51.100.7", in_range(1, 5), up, 0,
                     note="TTL between 1 and 5")
        session.note("wait until at least 6 seconds have passed since the first request")
        time.sleep(max(0.0, t7 + 6.2 - time.monotonic()))
        r, _ = session.ask("normal.example.net")
        up = session.upstream_lines()
        check.expect("T9", r, "UPSTREAM", "OK", "198.51.100.7", "5", up, 1, note="cache expired")

        # T10
        r1, _ = session.ask("missing.example.net")
        r2, _ = session.ask("missing.example.net")
        up = session.upstream_lines()
        ok = all(r.get("Source") == "UPSTREAM" and r.get("Status") == "NOT_FOUND"
                 and r.get("IP") == "-" and r.get("TTL") == "-" for r in (r1, r2)) and len(up) == 2
        check.add("T10", ok, "UPSTREAM / NOT_FOUND / - / - (x2), Upstream lines: {}".format(len(up)))

        # T11
        session.note("now close the Upstream program")
        session.mock.stop()
        r, elapsed = session.ask("other.example.net")
        transcript.insert(len(transcript) - 6,
                          "[note] the result appeared after {:.1f} seconds (upstream_timeout_sec)"
                          .format(elapsed))
        r2, _ = session.ask("ads.example.com")
        ok = (r.get("Source"), r.get("Status"), r.get("IP"), r.get("TTL")) == \
            ("UPSTREAM", "SERVER_ERROR", "-", "-") and 1.5 <= elapsed <= 3.5
        check.add("T11", ok, "UPSTREAM / SERVER_ERROR / - / - after {:.1f}s".format(elapsed))
        check.expect("T11b", r2, "AD_BLOCK", "OK", "0.0.0.0", "60", note="still works")

        # T12
        r1, _ = session.ask("")
        r2, _ = session.ask("bad domain.com")
        ok = r1.get("Domain") == "(empty)" and all(
            (r.get("Source"), r.get("Status"), r.get("IP"), r.get("TTL")) ==
            ("NONE", "INVALID_INPUT", "-", "-") for r in (r1, r2))
        check.add("T12", ok, "NONE / INVALID_INPUT / - / - (x2), program continues")
        session.exit()
    finally:
        session.stop()
        shutil.rmtree(workdir, ignore_errors=True)


def run_t13(transcript, check):
    workdir = prepare_workdir({"sinkhole_ip": "10.0.0.1", "cache_enabled": "false"})
    session = Session(workdir, transcript)
    try:
        r, _ = session.ask("ads.example.com")
        check.expect("T13a", r, "AD_BLOCK", "OK", "10.0.0.1", "60", note="new sinkhole_ip")
        r1, _ = session.ask("normal.example.net")
        r2, _ = session.ask("normal.example.net")
        up = session.upstream_lines()
        ok = all((r.get("Source"), r.get("Status"), r.get("IP"), r.get("TTL")) ==
                 ("UPSTREAM", "OK", "198.51.100.7", "5") for r in (r1, r2)) and len(up) == 2
        check.add("T13b", ok, "UPSTREAM / OK / 198.51.100.7 / 5 (x2), Upstream lines: {}"
                  .format(len(up)), "cache is off")
        session.exit()
    finally:
        session.stop()
        shutil.rmtree(workdir, ignore_errors=True)


def header(title):
    return ["", "=" * 72, title, "=" * 72, ""]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--stdout", action="store_true", help="do not write test_results.txt")
    args = parser.parse_args(argv)

    check = Checker()
    transcript = ["DNS Proxy - acceptance test results (spec section 8)",
                  "Generated by tests/run_acceptance.py on {}".format(
                      time.strftime("%Y-%m-%d %H:%M:%S")),
                  "Python {}".format(sys.version.split()[0])]
    transcript += header("Run 1: T1 - T12 (test configuration of section 8)")
    run_t1_to_t12(transcript, check)
    transcript += header("Run 2: T13 (sinkhole_ip=10.0.0.1, cache_enabled=false)")
    run_t13(transcript, check)
    transcript += check.summary()

    text = "\n".join(transcript) + "\n"
    print(text)
    if not args.stdout:
        path = os.path.join(PROJECT_DIR, "test_results.txt")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        print("Written to {}".format(path))
    return 0 if check.all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
