"""Unit tests for web_ui.py (verifies HTTP API and dnsproxy/ reuse)."""

import json
import os
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from dnsproxy.config import Config
from dnsproxy.upstream import (
    SERVER_ERROR,
    STATUS_NOT_FOUND,
    STATUS_OK,
    UpstreamAnswer,
)
from web_ui import create_server


class WebUiTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.ad_path = os.path.join(self.tmpdir.name, "ad_list.txt")
        self.sanction_path = os.path.join(self.tmpdir.name, "sanction_list.txt")
        self.log_path = os.path.join(self.tmpdir.name, "log.txt")

        with open(self.ad_path, "w", encoding="utf-8") as fh:
            fh.write("# ads\nads.example.com\nboth.example.com\n")
        with open(self.sanction_path, "w", encoding="utf-8") as fh:
            fh.write("# sanctions\nservice.example.org\nboth.example.com\n")

        self.upstream_calls = []

        def fake_upstream(domain):
            self.upstream_calls.append(domain)
            if domain == "missing.example.net":
                return UpstreamAnswer(STATUS_NOT_FOUND)
            if domain == "broken.example.net":
                return SERVER_ERROR
            return UpstreamAnswer(STATUS_OK, "198.51.100.7", 30)

        self.config = Config(
            upstream_ip="127.0.0.1",
            upstream_port=5354,
            upstream_timeout_sec=2.0,
            sinkhole_ip="0.0.0.0",
            proxy_ip="192.0.2.10",
            local_ttl=60,
            ad_list_file=self.ad_path,
            sanction_list_file=self.sanction_path,
            cache_enabled=True,
            log_file=self.log_path,
            cache_max_entries=10,
            real_dns_enabled=False,
        )

        self.server = create_server(
            self.config, host="127.0.0.1", port=0, upstream_query=fake_upstream, quiet=True
        )
        self.port = self.server.server_address[1]
        self.base_url = "http://127.0.0.1:{}".format(self.port)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.tmpdir.cleanup()

    def _get(self, path):
        with urlopen(self.base_url + path, timeout=5) as resp:
            return resp.status, resp.headers.get("Content-Type", ""), resp.read().decode("utf-8")

    def _get_json(self, path):
        status, _, body = self._get(path)
        return status, json.loads(body)

    def _post_json(self, path, payload):
        data = json.dumps(payload).encode("utf-8")
        req = Request(
            self.base_url + path,
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))

    def test_index_serves_html(self):
        status, content_type, body = self._get("/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", content_type)
        self.assertIn("Smart DNS Proxy", body)
        self.assertIn("Domain Lookup", body)

    def test_config_and_initial_state(self):
        status, state = self._get_json("/api/state")
        self.assertEqual(status, 200)
        cfg = state["config"]
        self.assertEqual(cfg["upstream_ip"], "127.0.0.1")
        self.assertEqual(cfg["upstream_port"], 5354)
        self.assertTrue(cfg["cache_enabled"])
        self.assertFalse(cfg["real_dns_enabled"])
        self.assertEqual(cfg["cache_max_entries"], 10)
        self.assertEqual(state["stats"]["total"], 0)
        self.assertEqual(state["cache"]["entries"], [])
        self.assertEqual(state["lists"]["ad_list"]["domains"], ["ads.example.com", "both.example.com"])
        self.assertEqual(
            state["lists"]["sanction_list"]["domains"],
            ["both.example.com", "service.example.org"],
        )

    def test_full_pipeline_stats_cache_and_logging(self):
        # 1. AD_BLOCK (and precedence over sanction via both.example.com)
        _, res = self._post_json("/api/resolve", {"domain": "ADS.Example.COM."})
        self.assertEqual(res["result"]["domain"], "ads.example.com")
        self.assertEqual(res["result"]["source"], "AD_BLOCK")
        self.assertEqual(res["result"]["status"], "OK")
        self.assertEqual(res["result"]["ip"], "0.0.0.0")
        self.assertEqual(res["result"]["ttl"], 60)
        self.assertEqual(res["pipeline"][2]["status"], "handled")
        self.assertEqual(res["pipeline"][3]["status"], "skipped")

        # 2. SANCTION
        _, res = self._post_json("/api/resolve", {"domain": "sub.service.example.org"})
        self.assertEqual(res["result"]["source"], "SANCTION")
        self.assertEqual(res["result"]["ip"], "192.0.2.10")
        self.assertEqual(res["pipeline"][3]["status"], "handled")

        # 3. UPSTREAM OK -> populates cache
        _, res = self._post_json("/api/resolve", {"domain": "normal.example.net"})
        self.assertEqual(res["result"]["source"], "UPSTREAM")
        self.assertEqual(res["result"]["status"], "OK")
        self.assertEqual(res["result"]["ip"], "198.51.100.7")
        self.assertEqual(res["pipeline"][4]["status"], "miss")
        self.assertEqual(res["pipeline"][5]["status"], "handled")
        self.assertEqual(len(res["cache"]["entries"]), 1)
        self.assertEqual(res["cache"]["entries"][0]["domain"], "normal.example.net")

        # 4. CACHE hit on second request (no second upstream call)
        _, res = self._post_json("/api/resolve", {"domain": "normal.example.net"})
        self.assertEqual(res["result"]["source"], "CACHE")
        self.assertEqual(res["result"]["status"], "OK")
        self.assertEqual(res["pipeline"][4]["status"], "handled")
        self.assertEqual(res["pipeline"][5]["status"], "skipped")
        self.assertEqual(self.upstream_calls, ["normal.example.net"])

        # 5. UPSTREAM NOT_FOUND
        _, res = self._post_json("/api/resolve", {"domain": "missing.example.net"})
        self.assertEqual(res["result"]["source"], "UPSTREAM")
        self.assertEqual(res["result"]["status"], "NOT_FOUND")
        self.assertIsNone(res["result"]["ip"])
        self.assertEqual(res["pipeline"][5]["status"], "warning")

        # 6. UPSTREAM SERVER_ERROR
        _, res = self._post_json("/api/resolve", {"domain": "broken.example.net"})
        self.assertEqual(res["result"]["source"], "UPSTREAM")
        self.assertEqual(res["result"]["status"], "SERVER_ERROR")
        self.assertEqual(res["pipeline"][5]["status"], "error")

        # 7. INVALID_INPUT
        _, res = self._post_json("/api/resolve", {"domain": "bad..domain"})
        self.assertEqual(res["result"]["source"], "NONE")
        self.assertEqual(res["result"]["status"], "INVALID_INPUT")
        self.assertEqual(res["pipeline"][0]["status"], "error")
        self.assertEqual(res["pipeline"][1]["status"], "skipped")

        # Verify stats buckets add up to total (B1)
        _, stats = self._get_json("/api/stats")
        self.assertEqual(stats["total"], 7)
        self.assertEqual(stats["counts"], {
            "AD_BLOCK": 1,
            "SANCTION": 1,
            "CACHE": 1,
            "UPSTREAM": 2,
            "ERRORS": 2,
        })

        # Verify request log file was written and /api/logs returns newest first (B4)
        _, logs = self._get_json("/api/logs?limit=10")
        self.assertTrue(logs["exists"])
        self.assertEqual(logs["total_lines"], 7)
        self.assertEqual(logs["entries"][0]["domain"], "bad..domain")
        self.assertEqual(logs["entries"][0]["status"], "INVALID_INPUT")
        self.assertEqual(logs["entries"][-1]["domain"], "ads.example.com")

    def test_reload_lists_and_failure_keeps_previous(self):
        # Update ad_list.txt with a new domain and a bad line
        with open(self.ad_path, "w", encoding="utf-8") as fh:
            fh.write("newad.example.com\nbad domain line\n")

        _, reload_res = self._post_json("/api/reload", {})
        self.assertTrue(reload_res["ok"])
        self.assertEqual(reload_res["lists"]["ad_list"]["domains"], ["newad.example.com"])
        self.assertEqual(len(reload_res["warnings"]), 1)

        # Newly loaded domain is now blocked without restarting
        _, lookup = self._post_json("/api/resolve", {"domain": "newad.example.com"})
        self.assertEqual(lookup["result"]["source"], "AD_BLOCK")

        # Remove file -> reload fails gracefully and keeps previous lists
        os.remove(self.ad_path)
        _, failed = self._post_json("/api/reload", {})
        self.assertFalse(failed["ok"])
        self.assertIn("previous lists are kept", failed["message"])
        self.assertEqual(failed["lists"]["ad_list"]["domains"], ["newad.example.com"])

    def test_invalid_json_returns_400(self):
        req = Request(
            self.base_url + "/api/resolve",
            data=b"not-json",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(HTTPError) as ctx:
            urlopen(req, timeout=5)
        self.assertEqual(ctx.exception.code, 400)


if __name__ == "__main__":
    unittest.main()
