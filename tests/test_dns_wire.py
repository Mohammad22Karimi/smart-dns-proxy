"""Tests for the binary DNS client (bonus B6) against a local fake DNS server."""

import socket
import struct
import threading
import unittest

from dnsproxy.dns_wire import (DnsFormatError, build_query, encode_name, parse_response,
                               query_real_dns, read_name)


def make_response(query, rcode=0, answers=(), id_override=None, tc=False):
    """Build a response to *query*. *answers* is a list of (type, ttl, rdata)."""
    qid = struct.unpack_from("!H", query, 0)[0] if id_override is None else id_override
    flags = 0x8180 | rcode | (0x0200 if tc else 0)
    question = query[12:]
    out = struct.pack("!HHHHHH", qid, flags, 1, len(answers), 0, 0) + question
    owner = b"\xc0\x0c"                      # compression pointer to the question name
    for rtype, ttl, rdata in answers:
        out += owner + struct.pack("!HHIH", rtype, 1, ttl, len(rdata)) + rdata
    return out


class WireFormatTests(unittest.TestCase):
    def test_encode_name(self):
        self.assertEqual(encode_name("www.example.com"), b"\x03www\x07example\x03com\x00")
        with self.assertRaises(DnsFormatError):
            encode_name("a" * 64 + ".com")

    def test_build_query(self):
        packet = build_query("google.com", 0x1234)
        self.assertEqual(packet[:12], b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        self.assertEqual(packet[12:], b"\x06google\x03com\x00\x00\x01\x00\x01")

    def test_a_record(self):
        query = build_query("google.com", 7)
        resp = make_response(query, answers=[(1, 245, socket.inet_aton("142.250.185.46"))])
        answer = parse_response(resp, 7)
        self.assertEqual((answer.status, answer.ip, answer.ttl), ("OK", "142.250.185.46", 245))

    def test_cname_then_a(self):
        query = build_query("www.example.com", 9)
        cname = encode_name("example.com")
        resp = make_response(query, answers=[(5, 300, cname),
                                             (1, 120, socket.inet_aton("93.184.216.34"))])
        answer = parse_response(resp, 9)
        self.assertEqual((answer.status, answer.ip, answer.ttl), ("OK", "93.184.216.34", 120))

    def test_nxdomain_and_noanswer(self):
        query = build_query("nonexistent-domain-99999.invalid", 1)
        self.assertEqual(parse_response(make_response(query, rcode=3), 1).status, "NOT_FOUND")
        self.assertEqual(parse_response(make_response(query), 1).status, "NOT_FOUND")

    def test_servfail_and_truncated(self):
        query = build_query("example.com", 1)
        self.assertEqual(parse_response(make_response(query, rcode=2), 1).status, "SERVER_ERROR")
        self.assertEqual(parse_response(make_response(query, tc=True), 1).status, "SERVER_ERROR")

    def test_malformed(self):
        query = build_query("example.com", 1)
        good = make_response(query, answers=[(1, 5, socket.inet_aton("1.2.3.4"))])
        for bad in [b"", good[:10], good[:-2]]:
            with self.assertRaises(DnsFormatError):
                parse_response(bad, 1)
        with self.assertRaises(DnsFormatError):
            parse_response(good, 2)            # wrong transaction ID

    def test_pointer_loop_is_rejected(self):
        packet = b"\x00" * 12 + b"\xc0\x0c"
        with self.assertRaises(DnsFormatError):
            read_name(packet, 12)


class FakeDnsServer(threading.Thread):
    def __init__(self, handler):
        super().__init__(daemon=True)
        self.handler = handler
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]

    def run(self):
        try:
            while True:
                data, addr = self.sock.recvfrom(512)
                for reply in self.handler(data):
                    self.sock.sendto(reply, addr)
        except OSError:
            pass


class ClientTests(unittest.TestCase):
    def run_server(self, handler, name="google.com", timeout=1.0):
        server = FakeDnsServer(handler)
        server.start()
        try:
            return query_real_dns(name, "127.0.0.1", server.port, timeout)
        finally:
            server.sock.close()

    def test_round_trip_ignores_wrong_id(self):
        def handler(query):
            wrong = make_response(query, answers=[(1, 1, socket.inet_aton("6.6.6.6"))],
                                  id_override=struct.unpack_from("!H", query)[0] ^ 0xFFFF)
            right = make_response(query, answers=[(1, 245, socket.inet_aton("142.250.185.46"))])
            return [wrong, right]
        answer = self.run_server(handler)
        self.assertEqual((answer.status, answer.ip, answer.ttl), ("OK", "142.250.185.46", 245))

    def test_timeout(self):
        self.assertEqual(self.run_server(lambda q: [], timeout=0.3).status, "SERVER_ERROR")

    def test_unencodable_name(self):
        self.assertEqual(self.run_server(lambda q: [], name="a" * 70 + ".com").status, "SERVER_ERROR")


if __name__ == "__main__":
    unittest.main()
