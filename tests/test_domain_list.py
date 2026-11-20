import os
import tempfile
import unittest

from dnsproxy.domain_list import DomainList, ListFileError


class DomainListTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "ad_list.txt")

    def tearDown(self):
        self.tmp.cleanup()

    def load(self, text):
        with open(self.path, "w", encoding="utf-8") as handle:
            handle.write(text)
        warnings = []
        return DomainList.from_file(self.path, warn=warnings.append), warnings

    def test_loading_and_matching(self):
        lst, warnings = self.load("# ads\n  ADS.Example.COM.  \n\ntracker.example.net\n")
        self.assertEqual(warnings, [])
        self.assertEqual(len(lst), 2)
        self.assertTrue(lst.matches("ads.example.com"))
        self.assertTrue(lst.matches("sub.ads.example.com"))
        self.assertFalse(lst.matches("notads.example.com"))
        self.assertFalse(lst.matches("example.com"))

    def test_bad_lines_are_warned_and_skipped(self):
        lst, warnings = self.load("good.example.com\nbad domain.com\n*.example.org\n")
        self.assertEqual(len(lst), 1)
        self.assertEqual(warnings, [
            "Warning: bad line in ad_list.txt: bad domain.com",
            "Warning: bad line in ad_list.txt: *.example.org",
        ])

    def test_missing_file(self):
        with self.assertRaises(ListFileError):
            DomainList.from_file(os.path.join(self.tmp.name, "nope.txt"))


if __name__ == "__main__":
    unittest.main()
