import unittest

from dnsproxy.cache import DnsCache
from dnsproxy.config import Config
from dnsproxy.domain_list import DomainList
from dnsproxy.resolver import Resolver, format_result
from dnsproxy.upstream import UpstreamAnswer


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


class FakeUpstream:
    """Behaves like upstream_mock.py and counts requests."""

    def __init__(self):
        self.requests = []
        self.down = False

    def __call__(self, domain):
        self.requests.append(domain)
        if self.down:
            return UpstreamAnswer("SERVER_ERROR")
        if domain == "missing.example.net":
            return UpstreamAnswer("NOT_FOUND")
        return UpstreamAnswer("OK", "198.51.100.7", 5)


def make_config(**overrides):
    values = dict(upstream_ip="127.0.0.1", upstream_port=5354, upstream_timeout_sec=2.0,
                  sinkhole_ip="0.0.0.0", proxy_ip="192.0.2.10", local_ttl=60,
                  ad_list_file="ad_list.txt", sanction_list_file="sanction_list.txt",
                  cache_enabled=True)
    values.update(overrides)
    return Config(**values)


class ResolverTests(unittest.TestCase):
    """Acceptance tests T1-T13 of section 8, without real sockets or waiting."""

    def setUp(self, **overrides):
        self.clock = FakeClock()
        self.upstream = FakeUpstream()
        self.resolver = Resolver(
            make_config(**overrides),
            DomainList({"ads.example.com", "tracker.example.net", "both.example.com"}),
            DomainList({"service.example.org", "both.example.com"}),
            DnsCache(clock=self.clock),
            self.upstream,
        )

    def check(self, text, domain, source, status, ip, ttl):
        result = self.resolver.resolve(text)
        self.assertEqual((result.domain, result.source, result.status, result.ip, result.ttl),
                         (domain, source, status, ip, ttl), text)

    def test_t1_t3_ad_block(self):
        self.check("ads.example.com", "ads.example.com", "AD_BLOCK", "OK", "0.0.0.0", 60)
        self.check("sub.ads.example.com", "sub.ads.example.com", "AD_BLOCK", "OK", "0.0.0.0", 60)
        self.check("ADS.Example.COM.", "ads.example.com", "AD_BLOCK", "OK", "0.0.0.0", 60)
        self.assertEqual(self.upstream.requests, [])

    def test_t4_t6(self):
        self.check("notads.example.com", "notads.example.com", "UPSTREAM", "OK", "198.51.100.7", 5)
        self.check("service.example.org", "service.example.org", "SANCTION", "OK", "192.0.2.10", 60)
        self.check("both.example.com", "both.example.com", "AD_BLOCK", "OK", "0.0.0.0", 60)
        self.assertEqual(self.upstream.requests, ["notads.example.com"])

    def test_t7_t9_cache(self):
        self.check("normal.example.net", "normal.example.net", "UPSTREAM", "OK", "198.51.100.7", 5)
        self.clock.now = 2.1
        self.check("normal.example.net", "normal.example.net", "CACHE", "OK", "198.51.100.7", 3)
        self.clock.now = 6.0
        self.check("normal.example.net", "normal.example.net", "UPSTREAM", "OK", "198.51.100.7", 5)
        self.assertEqual(len(self.upstream.requests), 2)

    def test_t10_not_found_is_not_cached(self):
        for _ in range(2):
            self.check("missing.example.net", "missing.example.net", "UPSTREAM", "NOT_FOUND", None, None)
        self.assertEqual(len(self.upstream.requests), 2)

    def test_t11_upstream_down(self):
        self.upstream.down = True
        self.check("other.example.net", "other.example.net", "UPSTREAM", "SERVER_ERROR", None, None)
        self.check("ads.example.com", "ads.example.com", "AD_BLOCK", "OK", "0.0.0.0", 60)

    def test_t12_invalid_input(self):
        self.check("", "", "NONE", "INVALID_INPUT", None, None)
        self.check("bad domain.com", "bad domain.com", "NONE", "INVALID_INPUT", None, None)
        self.assertEqual(self.upstream.requests, [])

    def test_t13_cache_disabled(self):
        self.setUp(sinkhole_ip="10.0.0.1", cache_enabled=False)
        self.check("ads.example.com", "ads.example.com", "AD_BLOCK", "OK", "10.0.0.1", 60)
        for _ in range(2):
            self.check("normal.example.net", "normal.example.net", "UPSTREAM", "OK", "198.51.100.7", 5)
        self.assertEqual(len(self.upstream.requests), 2)

    def test_upstream_exception_does_not_crash(self):
        def broken(_domain):
            raise RuntimeError("boom")
        self.resolver.upstream_query = broken
        self.check("x.example.net", "x.example.net", "UPSTREAM", "SERVER_ERROR", None, None)

    def test_format(self):
        block = format_result(self.resolver.resolve(""))
        self.assertEqual(block, "Domain : (empty)\nSource : NONE\nStatus : INVALID_INPUT\nIP : -\nTTL : -")


if __name__ == "__main__":
    unittest.main()
