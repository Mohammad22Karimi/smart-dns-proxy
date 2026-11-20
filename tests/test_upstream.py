import socket
import threading
import time
import unittest

from dnsproxy.upstream import (STATUS_NOT_FOUND, STATUS_OK, STATUS_SERVER_ERROR,
                               parse_reply, query_text_upstream)


class ParseReplyTests(unittest.TestCase):
    def test_ok(self):
        answer = parse_reply("OK 198.51.100.7 5\n")
        self.assertEqual((answer.status, answer.ip, answer.ttl), (STATUS_OK, "198.51.100.7", 5))

    def test_not_found(self):
        self.assertEqual(parse_reply("NOT_FOUND").status, STATUS_NOT_FOUND)

    def test_garbage_is_server_error(self):
        for text in ["", "OK", "OK 1.2.3 5", "OK 1.2.3.4 -5", "OK 1.2.3.4 x", "HELLO",
                     "NOT_FOUND extra", "ok 1.2.3.4 5"]:
            self.assertEqual(parse_reply(text).status, STATUS_SERVER_ERROR, text)


class FakeUpstream(threading.Thread):
    """Answers each datagram with a canned reply (or never, if reply is None)."""

    def __init__(self, reply):
        super().__init__(daemon=True)
        self.reply = reply
        self.received = []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]

    def run(self):
        try:
            while True:
                data, addr = self.sock.recvfrom(4096)
                self.received.append(data.decode())
                if self.reply is not None:
                    self.sock.sendto(self.reply.encode(), addr)
        except OSError:
            pass

    def close(self):
        self.sock.close()


class QueryTests(unittest.TestCase):
    def test_round_trip(self):
        server = FakeUpstream("OK 198.51.100.7 5")
        server.start()
        try:
            answer = query_text_upstream("normal.example.net", "127.0.0.1", server.port, 1)
        finally:
            server.close()
        self.assertEqual(answer.status, STATUS_OK)
        self.assertEqual(server.received, ["QUERY normal.example.net"])

    def test_timeout_without_retry(self):
        server = FakeUpstream(None)
        server.start()
        start = time.monotonic()
        try:
            answer = query_text_upstream("x.example.net", "127.0.0.1", server.port, 0.5)
        finally:
            server.close()
        self.assertEqual(answer.status, STATUS_SERVER_ERROR)
        self.assertGreaterEqual(time.monotonic() - start, 0.45)
        self.assertEqual(len(server.received), 1)

    def test_closed_port(self):
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        self.assertEqual(query_text_upstream("x.example.net", "127.0.0.1", port, 0.3).status,
                         STATUS_SERVER_ERROR)


if __name__ == "__main__":
    unittest.main()
