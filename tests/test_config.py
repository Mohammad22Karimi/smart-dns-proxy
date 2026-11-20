import os
import tempfile
import unittest

from dnsproxy.config import ConfigError, is_valid_ipv4, load_config

VALID = """# comment
upstream_ip=127.0.0.1
upstream_port=5354
upstream_timeout_sec=2
sinkhole_ip=0.0.0.0
proxy_ip=192.0.2.10

local_ttl=60
ad_list_file=ad_list.txt
sanction_list_file=sanction_list.txt
cache_enabled=true
"""


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "config.txt")

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, text):
        with open(self.path, "w", encoding="utf-8") as handle:
            handle.write(text)

    def test_valid_file(self):
        self.write(VALID)
        cfg = load_config(self.path)
        self.assertEqual(cfg.upstream_ip, "127.0.0.1")
        self.assertEqual(cfg.upstream_port, 5354)
        self.assertEqual(cfg.upstream_timeout_sec, 2.0)
        self.assertEqual(cfg.local_ttl, 60)
        self.assertTrue(cfg.cache_enabled)
        self.assertEqual(cfg.ad_list_file, os.path.join(self.tmp.name, "ad_list.txt"))

    def test_defaults(self):
        text = "\n".join(l for l in VALID.splitlines()
                         if not l.startswith(("upstream_timeout_sec", "local_ttl", "cache_enabled")))
        self.write(text)
        cfg = load_config(self.path)
        self.assertEqual(cfg.upstream_timeout_sec, 2.0)
        self.assertEqual(cfg.local_ttl, 60)
        self.assertTrue(cfg.cache_enabled)

    def test_bonus_keys(self):
        self.write(VALID)
        cfg = load_config(self.path)
        self.assertIsNone(cfg.cache_max_entries)
        self.assertFalse(cfg.real_dns_enabled)
        self.assertEqual(cfg.log_file, os.path.join(self.tmp.name, "log.txt"))
        self.write(VALID + "cache_max_entries=2\n")
        self.assertEqual(load_config(self.path).cache_max_entries, 2)
        self.write(VALID + "real_dns_enabled=true\n")
        self.assertTrue(load_config(self.path).real_dns_enabled)
        for bad in ["0", "-3", "two"]:
            self.write(VALID + "cache_max_entries={}\n".format(bad))
            with self.assertRaises(ConfigError, msg=bad):
                load_config(self.path)

    def test_missing_file(self):
        with self.assertRaises(ConfigError):
            load_config(self.path)

    def test_missing_required_key(self):
        self.write(VALID.replace("proxy_ip=192.0.2.10\n", ""))
        with self.assertRaisesRegex(ConfigError, "proxy_ip"):
            load_config(self.path)

    def test_invalid_values(self):
        bad = [
            ("upstream_ip=127.0.0.1", "upstream_ip=127.0.0.300"),
            ("upstream_port=5354", "upstream_port=70000"),
            ("upstream_port=5354", "upstream_port=abc"),
            ("upstream_timeout_sec=2", "upstream_timeout_sec=0"),
            ("local_ttl=60", "local_ttl=-1"),
            ("cache_enabled=true", "cache_enabled=yes"),
            ("sinkhole_ip=0.0.0.0", "sinkhole_ip=0.0.0"),
        ]
        for old, new in bad:
            self.write(VALID.replace(old, new))
            with self.assertRaises(ConfigError, msg=new):
                load_config(self.path)

    def test_malformed_and_unknown_lines(self):
        for extra in ["this line has no equals", "colour=blue", "upstream_ip=127.0.0.1"]:
            self.write(VALID + extra + "\n")
            with self.assertRaises(ConfigError, msg=extra):
                load_config(self.path)

    def test_ipv4_validator(self):
        self.assertTrue(is_valid_ipv4("192.0.2.10"))
        for bad in ["", "1.2.3", "1.2.3.4.5", "256.1.1.1", "a.b.c.d", "1..2.3"]:
            self.assertFalse(is_valid_ipv4(bad), bad)


if __name__ == "__main__":
    unittest.main()
