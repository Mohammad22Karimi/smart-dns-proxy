import unittest

from dnsproxy.domain_utils import (domain_matches, is_valid_domain,
                                   normalize_domain, parent_suffixes)


class ValidationTests(unittest.TestCase):
    def test_valid_names(self):
        for name in ["example.com", "ADS.Example.COM.", "a-b.c1.net", "localhost", "x"]:
            self.assertTrue(is_valid_domain(name), name)

    def test_invalid_names(self):
        for name in ["", "bad domain.com", ".example.com", "a..b.com", "example.com..",
                     "*.example.com", "exa_mple.com", "مثال.com", "a/b"]:
            self.assertFalse(is_valid_domain(name), name)


class NormalizationTests(unittest.TestCase):
    def test_lowercase_and_trailing_dot(self):
        self.assertEqual(normalize_domain("ADS.Example.COM."), "ads.example.com")
        self.assertEqual(normalize_domain("example.com"), "example.com")


class MatchingTests(unittest.TestCase):
    # Table of section 4.1 of the specification.
    CASES = [
        ("example.com", "example.com", True),
        ("example.com", "b.example.com", True),
        ("example.com", normalize_domain("EXAMPLE.COM."), True),
        ("example.com", "notexample.com", False),
        ("example.com", "example.com.org", False),
        ("a.example.com", "example.com", False),
    ]

    def test_spec_table(self):
        for entry, name, expected in self.CASES:
            self.assertEqual(domain_matches(name, entry), expected, (entry, name))

    def test_suffixes_agree_with_rule(self):
        for entry, name, expected in self.CASES:
            self.assertEqual(entry in set(parent_suffixes(name)), expected, (entry, name))

    def test_parent_suffixes(self):
        self.assertEqual(list(parent_suffixes("a.b.com")), ["a.b.com", "b.com", "com"])


if __name__ == "__main__":
    unittest.main()
