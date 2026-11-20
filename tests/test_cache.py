import unittest

from dnsproxy.cache import DnsCache


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class CacheTests(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.cache = DnsCache(clock=self.clock)

    def test_hit_with_remaining_ttl(self):
        self.cache.put("normal.example.net", "198.51.100.7", 5)
        self.clock.now += 2.3
        self.assertEqual(self.cache.get("normal.example.net"), ("198.51.100.7", 3))

    def test_expiry(self):
        self.cache.put("normal.example.net", "198.51.100.7", 5)
        self.clock.now += 4.9
        self.assertEqual(self.cache.get("normal.example.net"), ("198.51.100.7", 1))
        self.clock.now += 0.2  # 5.1 s elapsed -> remaining 0 -> expired
        self.assertIsNone(self.cache.get("normal.example.net"))
        self.assertEqual(len(self.cache), 0)

    def test_zero_ttl_not_cached(self):
        self.assertFalse(self.cache.put("a.example.net", "198.51.100.7", 0))
        self.assertIsNone(self.cache.get("a.example.net"))

    def test_replace_entry(self):
        self.cache.put("a.example.net", "198.51.100.7", 5)
        self.clock.now += 10
        self.cache.put("a.example.net", "198.51.100.8", 5)
        self.assertEqual(self.cache.get("a.example.net"), ("198.51.100.8", 5))

    def test_entries_lists_valid_and_purges_expired(self):
        self.cache.put("old.example.net", "198.51.100.7", 2)
        self.cache.put("normal.example.net", "198.51.100.7", 5)
        self.clock.now += 1
        self.assertEqual(self.cache.entries(), [("old.example.net", "198.51.100.7", 1),
                                                ("normal.example.net", "198.51.100.7", 4)])
        self.clock.now += 1
        self.assertEqual(self.cache.entries(), [("normal.example.net", "198.51.100.7", 3)])
        self.assertEqual(len(self.cache), 1)

    def test_fifo_capacity_spec_example(self):
        cache = DnsCache(max_entries=2, clock=self.clock)
        for name in ["site1.example.net", "site2.example.net", "site3.example.net"]:
            cache.put(name, "198.51.100.7", 30)
            self.clock.now += 1
        self.assertIsNone(cache.get("site1.example.net"))
        self.assertEqual([e[0] for e in cache.entries()], ["site2.example.net", "site3.example.net"])
        cache.put("site1.example.net", "198.51.100.7", 30)
        self.assertEqual([e[0] for e in cache.entries()], ["site3.example.net", "site1.example.net"])

    def test_capacity_prefers_dropping_expired(self):
        cache = DnsCache(max_entries=2, clock=self.clock)
        cache.put("long.example.net", "198.51.100.7", 100)
        cache.put("short.example.net", "198.51.100.7", 1)
        self.clock.now += 2
        cache.put("new.example.net", "198.51.100.7", 100)
        self.assertEqual([e[0] for e in cache.entries()], ["long.example.net", "new.example.net"])


if __name__ == "__main__":
    unittest.main()
