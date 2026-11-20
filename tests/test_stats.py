import unittest

from dnsproxy.resolver import Result
from dnsproxy.stats import Stats


class StatsTests(unittest.TestCase):
    def test_spec_example(self):
        stats = Stats()
        stats.record(Result("ads.example.com", "AD_BLOCK", "OK", "0.0.0.0", 60))
        stats.record(Result("normal.example.net", "UPSTREAM", "OK", "198.51.100.7", 5))
        self.assertEqual(stats.format(),
                         "Total: 2 | AD_BLOCK: 1 | SANCTION: 0 | CACHE: 0 | UPSTREAM: 1 | ERRORS: 0")

    def test_buckets_add_up(self):
        stats = Stats()
        for result in [Result("a", "SANCTION", "OK"), Result("b", "CACHE", "OK"),
                       Result("c", "UPSTREAM", "NOT_FOUND"), Result("d", "UPSTREAM", "SERVER_ERROR"),
                       Result("", "NONE", "INVALID_INPUT")]:
            stats.record(result)
        self.assertEqual(stats.format(),
                         "Total: 5 | AD_BLOCK: 0 | SANCTION: 1 | CACHE: 1 | UPSTREAM: 1 | ERRORS: 2")
        self.assertEqual(sum(stats.counts.values()), stats.total)


if __name__ == "__main__":
    unittest.main()
