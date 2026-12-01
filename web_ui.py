#!/usr/bin/env python3
"""Smart DNS Proxy — Local Web UI (zero external dependencies).

Run:
    python3 upstream_mock.py   # in another terminal (when using the mock)
    python3 web_ui.py          # serves http://127.0.0.1:8080 by default

Reuses the existing core logic inside dnsproxy/ directly so every lookup
follows the exact same 6-step decision pipeline, TTL cache, stats buckets,
domain list reload behavior, and request logging to log.txt.
"""

import argparse
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import sys
import threading
from urllib.parse import parse_qs, urlparse

from dnsproxy.cache import DnsCache
from dnsproxy.config import CONFIG_FILE_NAME, ConfigError, load_config
from dnsproxy.dns_wire import query_real_dns
from dnsproxy.domain_list import DomainList, ListFileError
from dnsproxy.request_log import RequestLog
from dnsproxy.resolver import (
    Resolver,
    SOURCE_AD_BLOCK,
    SOURCE_CACHE,
    SOURCE_NONE,
    SOURCE_SANCTION,
    SOURCE_UPSTREAM,
    STATUS_INVALID_INPUT,
    format_result,
)
from dnsproxy.stats import BUCKETS, Stats
from dnsproxy.upstream import (
    STATUS_NOT_FOUND,
    STATUS_OK,
    STATUS_SERVER_ERROR,
    query_text_upstream,
)

PROGRAM_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8080
MAX_REQUEST_BODY_BYTES = 65536
DEFAULT_LOG_LIMIT = 100
MAX_LOG_LIMIT = 500


def build_pipeline_trace(result, cache_enabled):
    """Map a Resolver Result to the 6-step decision pipeline of Figure 1."""
    stages = [
        {"step": 1, "id": "validate", "label": "Validate", "status": "skipped", "detail": "Not reached"},
        {"step": 2, "id": "normalize", "label": "Normalize", "status": "skipped", "detail": "Not reached"},
        {"step": 3, "id": "ad_list", "label": "Ad List", "status": "skipped", "detail": "Not reached"},
        {"step": 4, "id": "sanction_list", "label": "Sanction List", "status": "skipped", "detail": "Not reached"},
        {"step": 5, "id": "cache", "label": "TTL Cache", "status": "skipped", "detail": "Not reached"},
        {"step": 6, "id": "upstream", "label": "Upstream", "status": "skipped", "detail": "Not reached"},
    ]

    if result.status == STATUS_INVALID_INPUT or result.source == SOURCE_NONE:
        stages[0]["status"] = "error"
        stages[0]["detail"] = "Invalid syntax"
        return stages

    stages[0]["status"] = "passed"
    stages[0]["detail"] = "Valid"
    stages[1]["status"] = "passed"
    stages[1]["detail"] = result.domain

    if result.source == SOURCE_AD_BLOCK:
        stages[2]["status"] = "handled"
        stages[2]["detail"] = "Blocked -> {}".format(result.ip)
        return stages

    stages[2]["status"] = "passed"
    stages[2]["detail"] = "No match"

    if result.source == SOURCE_SANCTION:
        stages[3]["status"] = "handled"
        stages[3]["detail"] = "Redirect -> {}".format(result.ip)
        return stages

    stages[3]["status"] = "passed"
    stages[3]["detail"] = "No match"

    if result.source == SOURCE_CACHE:
        stages[4]["status"] = "handled"
        stages[4]["detail"] = "Hit ({}s left)".format(result.ttl)
        return stages

    if cache_enabled:
        stages[4]["status"] = "miss"
        stages[4]["detail"] = "Miss"
    else:
        stages[4]["status"] = "disabled"
        stages[4]["detail"] = "Disabled"

    if result.source == SOURCE_UPSTREAM:
        if result.status == STATUS_OK:
            stages[5]["status"] = "handled"
            if cache_enabled and result.ttl is not None and result.ttl > 0:
                stages[5]["detail"] = "OK & cached ({}s)".format(result.ttl)
            else:
                stages[5]["detail"] = "OK ({}s)".format(result.ttl)
        elif result.status == STATUS_NOT_FOUND:
            stages[5]["status"] = "warning"
            stages[5]["detail"] = "NOT_FOUND"
        else:
            stages[5]["status"] = "error"
            stages[5]["detail"] = STATUS_SERVER_ERROR

    return stages


def parse_log_line(raw_line):
    """Parse a pipe-delimited line produced by dnsproxy.request_log."""
    parts = [part.strip() for part in raw_line.split("|")]
    if len(parts) == 6:
        return {
            "timestamp": parts[0],
            "domain": parts[1],
            "source": parts[2],
            "status": parts[3],
            "ip": parts[4],
            "ttl": parts[5],
            "raw": raw_line,
        }
    return {
        "timestamp": "",
        "domain": "",
        "source": "",
        "status": "",
        "ip": "",
        "ttl": "",
        "raw": raw_line,
    }


def _utc_now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


class WebProxyState:
    """Thread-safe service wrapping the existing dnsproxy/ components."""

    def __init__(self, config, upstream_query=None):
        self.config = config
        self._lock = threading.RLock()
        self._upstream_override = upstream_query

        ad_list, sanction_list, ad_warnings, sanction_warnings = self._load_lists()
        self._ad_warnings = ad_warnings
        self._sanction_warnings = sanction_warnings
        self._last_reload_at = _utc_now_iso()

        self.cache = DnsCache(max_entries=config.cache_max_entries)
        self.resolver = Resolver(config, ad_list, sanction_list, self.cache, self.query_upstream)
        self.stats = Stats()
        self.request_log = RequestLog(config.log_file)

    def _load_lists(self):
        ad_warnings = []
        sanction_warnings = []
        ad_list = DomainList.from_file(self.config.ad_list_file, warn=ad_warnings.append)
        sanction_list = DomainList.from_file(
            self.config.sanction_list_file, warn=sanction_warnings.append
        )
        return ad_list, sanction_list, ad_warnings, sanction_warnings

    def query_upstream(self, domain):
        """Follow the exact same upstream selection logic as dns_proxy.py."""
        if self._upstream_override is not None:
            return self._upstream_override(domain)
        cfg = self.config
        query = query_real_dns if cfg.real_dns_enabled else query_text_upstream
        return query(domain, cfg.upstream_ip, cfg.upstream_port, cfg.upstream_timeout_sec)

    def resolve_domain(self, raw_domain):
        """Run one domain lookup through Resolver, record Stats, and append to log.txt."""
        text = raw_domain.strip() if isinstance(raw_domain, str) else ""
        with self._lock:
            result = self.resolver.resolve(text)
            self.stats.record(result)
            self.request_log.write(result)
            return {
                "result": {
                    "domain": result.domain,
                    "display_domain": result.domain if result.domain else "(empty)",
                    "source": result.source,
                    "status": result.status,
                    "ip": result.ip,
                    "ttl": result.ttl,
                    "formatted": format_result(result),
                },
                "pipeline": build_pipeline_trace(result, self.config.cache_enabled),
                "stats": self.get_stats(),
                "cache": self.get_cache(),
                "logs": self.get_logs(),
            }

    def get_config(self):
        cfg = self.config
        return {
            "upstream_ip": cfg.upstream_ip,
            "upstream_port": cfg.upstream_port,
            "upstream_timeout_sec": cfg.upstream_timeout_sec,
            "sinkhole_ip": cfg.sinkhole_ip,
            "proxy_ip": cfg.proxy_ip,
            "local_ttl": cfg.local_ttl,
            "cache_enabled": cfg.cache_enabled,
            "real_dns_enabled": cfg.real_dns_enabled,
            "cache_max_entries": cfg.cache_max_entries,
            "ad_list_file": os.path.basename(cfg.ad_list_file),
            "sanction_list_file": os.path.basename(cfg.sanction_list_file),
            "log_file": os.path.basename(cfg.log_file),
        }

    def get_stats(self):
        with self._lock:
            return {
                "total": self.stats.total,
                "buckets": list(BUCKETS),
                "counts": dict(self.stats.counts),
                "formatted": self.stats.format(),
            }

    def get_cache(self):
        with self._lock:
            raw_entries = self.cache.entries()
            items = []
            internal = getattr(self.cache, "_entries", {})
            for name, ip, remaining in raw_entries:
                entry_obj = internal.get(name)
                initial_ttl = entry_obj.ttl if entry_obj is not None else remaining
                items.append({
                    "domain": name,
                    "ip": ip,
                    "remaining_ttl": remaining,
                    "initial_ttl": max(initial_ttl, remaining, 1),
                })
            return {
                "enabled": self.config.cache_enabled,
                "max_entries": self.config.cache_max_entries,
                "count": len(items),
                "entries": items,
            }

    def get_lists(self):
        with self._lock:
            ad_domains = sorted(getattr(self.resolver.ad_list, "_entries", ()))
            sanction_domains = sorted(getattr(self.resolver.sanction_list, "_entries", ()))
            return {
                "ad_list": {
                    "file": os.path.basename(self.config.ad_list_file),
                    "count": len(ad_domains),
                    "domains": ad_domains,
                    "warnings": list(self._ad_warnings),
                },
                "sanction_list": {
                    "file": os.path.basename(self.config.sanction_list_file),
                    "count": len(sanction_domains),
                    "domains": sanction_domains,
                    "warnings": list(self._sanction_warnings),
                },
                "last_reload_at": self._last_reload_at,
            }

    def reload_lists(self):
        """Re-read both list files without restarting; keep previous lists on failure."""
        with self._lock:
            try:
                ad_list, sanction_list, ad_warnings, sanction_warnings = self._load_lists()
            except ListFileError as exc:
                return {
                    "ok": False,
                    "message": "Reload failed: {} (previous lists are kept)".format(exc),
                    "warnings": [],
                    "lists": self.get_lists(),
                }
            self.resolver.ad_list = ad_list
            self.resolver.sanction_list = sanction_list
            self._ad_warnings = ad_warnings
            self._sanction_warnings = sanction_warnings
            self._last_reload_at = _utc_now_iso()
            warnings = ad_warnings + sanction_warnings
            return {
                "ok": True,
                "message": "Lists reloaded.",
                "warnings": warnings,
                "lists": self.get_lists(),
            }

    def get_logs(self, limit=DEFAULT_LOG_LIMIT):
        capped = max(1, min(int(limit), MAX_LOG_LIMIT))
        with self._lock:
            path = self.config.log_file
            if not os.path.exists(path):
                return {
                    "file": os.path.basename(path),
                    "exists": False,
                    "total_lines": 0,
                    "entries": [],
                }
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as handle:
                    lines = [line.rstrip("\r\n") for line in handle if line.strip()]
            except OSError as exc:
                return {
                    "file": os.path.basename(path),
                    "exists": False,
                    "total_lines": 0,
                    "entries": [],
                    "error": str(exc),
                }
            recent = lines[-capped:]
            entries = [parse_log_line(line) for line in reversed(recent)]
            return {
                "file": os.path.basename(path),
                "exists": True,
                "total_lines": len(lines),
                "entries": entries,
            }

    def get_full_state(self):
        with self._lock:
            return {
                "config": self.get_config(),
                "stats": self.get_stats(),
                "cache": self.get_cache(),
                "lists": self.get_lists(),
                "logs": self.get_logs(),
            }


HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Smart DNS Proxy — Local Resolver Console</title>
  <meta name="description" content="Local Web UI for inspecting Smart DNS Proxy resolution, cache TTLs, ad/sanction lists, statistics, and request logs." />
  <style>
    :root {
      --bg: #f4f6f9;
      --surface: #ffffff;
      --surface-subtle: #f8fafc;
      --surface-hover: #f1f5f9;
      --border: #e2e8f0;
      --border-strong: #cbd5e1;
      --text: #0f172a;
      --text-secondary: #475569;
      --text-muted: #64748b;

      --accent: #1d4ed8;
      --accent-hover: #1e40af;
      --accent-soft: #eff6ff;

      --ad-fg: #b91c1c;
      --ad-bg: #fef2f2;
      --ad-bar: #dc2626;

      --sanction-fg: #b45309;
      --sanction-bg: #fffbeb;
      --sanction-bar: #d97706;

      --cache-fg: #047857;
      --cache-bg: #ecfdf5;
      --cache-bar: #059669;

      --upstream-fg: #1d4ed8;
      --upstream-bg: #eff6ff;
      --upstream-bar: #2563eb;

      --error-fg: #991b1b;
      --error-bg: #fef2f2;
      --error-bar: #b91c1c;

      --warn-fg: #9a3412;
      --warn-bg: #fff7ed;

      --neutral-fg: #334155;
      --neutral-bg: #f1f5f9;

      --radius-sm: 6px;
      --radius-md: 10px;
      --radius-lg: 14px;
      --shadow-sm: 0 1px 2px rgba(15, 23, 42, 0.05);
      --shadow-md: 0 4px 12px rgba(15, 23, 42, 0.05), 0 1px 3px rgba(15, 23, 42, 0.04);

      --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
      --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
    }

    *, *::before, *::after {
      box-sizing: border-box;
    }

    body {
      margin: 0;
      font-family: var(--font-sans);
      background-color: var(--bg);
      color: var(--text);
      line-height: 1.5;
      -webkit-font-smoothing: antialiased;
    }

    /* Top Header & Config Status Bar */
    .topbar {
      position: sticky;
      top: 0;
      z-index: 20;
      background: rgba(255, 255, 255, 0.92);
      backdrop-filter: blur(10px);
      border-bottom: 1px solid var(--border);
    }

    .topbar-inner {
      max-width: 1260px;
      margin: 0 auto;
      padding: 12px 24px;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px 20px;
    }

    .brand {
      display: flex;
      align-items: center;
      gap: 11px;
    }

    .brand-mark {
      width: 34px;
      height: 34px;
      border-radius: 9px;
      background: var(--text);
      color: #ffffff;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
      box-shadow: var(--shadow-sm);
    }

    .brand h1 {
      margin: 0;
      font-size: 16px;
      font-weight: 700;
      letter-spacing: -0.02em;
      line-height: 1.2;
    }

    .brand-sub {
      display: block;
      font-size: 12px;
      color: var(--text-muted);
      font-weight: 400;
    }

    .config-bar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
    }

    .config-pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 5px 10px;
      border-radius: 999px;
      background: var(--surface-subtle);
      border: 1px solid var(--border);
      font-size: 12px;
      color: var(--text-secondary);
      white-space: nowrap;
    }

    .config-pill strong {
      font-family: var(--font-mono);
      font-weight: 600;
      color: var(--text);
      font-size: 11.5px;
    }

    .dot {
      width: 7px;
      height: 7px;
      border-radius: 50%;
      flex-shrink: 0;
    }

    .dot-on { background: #10b981; }
    .dot-off { background: #94a3b8; }
    .dot-info { background: #2563eb; }

    /* Main Container */
    .container {
      max-width: 1260px;
      margin: 0 auto;
      padding: 22px 24px 48px;
      display: flex;
      flex-direction: column;
      gap: 20px;
    }

    /* Card Primitive */
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      box-shadow: var(--shadow-md);
      overflow: hidden;
    }

    .card-header {
      padding: 15px 20px;
      border-bottom: 1px solid var(--border);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
    }

    .card-title-group {
      display: flex;
      align-items: baseline;
      gap: 9px;
      flex-wrap: wrap;
    }

    .card-title {
      margin: 0;
      font-size: 14.5px;
      font-weight: 650;
      letter-spacing: -0.01em;
      color: var(--text);
    }

    .card-meta {
      font-size: 12px;
      color: var(--text-muted);
      font-family: var(--font-mono);
    }

    .card-body {
      padding: 20px;
    }

    /* Buttons */
    .btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      border: 1px solid transparent;
      border-radius: var(--radius-sm);
      font-family: var(--font-sans);
      font-size: 13px;
      font-weight: 600;
      padding: 8px 14px;
      cursor: pointer;
      transition: background-color 140ms ease, border-color 140ms ease, color 140ms ease, transform 80ms ease;
      white-space: nowrap;
    }

    .btn:active:not(:disabled) {
      transform: translateY(1px);
    }

    .btn:disabled {
      opacity: 0.6;
      cursor: not-allowed;
    }

    .btn-primary {
      background: var(--accent);
      color: #ffffff;
      padding: 10px 20px;
      font-size: 13.5px;
      border-radius: var(--radius-md);
    }

    .btn-primary:hover:not(:disabled) {
      background: var(--accent-hover);
    }

    .btn-secondary {
      background: var(--surface);
      color: var(--text-secondary);
      border-color: var(--border-strong);
      padding: 6px 11px;
      font-size: 12.5px;
    }

    .btn-secondary:hover:not(:disabled) {
      background: var(--surface-hover);
      color: var(--text);
    }

    /* Lookup Hero */
    .lookup-form {
      display: flex;
      gap: 10px;
      align-items: stretch;
    }

    .input-wrap {
      position: relative;
      flex: 1;
      min-width: 0;
    }

    .domain-input {
      width: 100%;
      height: 44px;
      padding: 0 38px 0 14px;
      border: 1px solid var(--border-strong);
      border-radius: var(--radius-md);
      font-family: var(--font-mono);
      font-size: 14.5px;
      color: var(--text);
      background: var(--surface);
      outline: none;
      transition: border-color 140ms ease, box-shadow 140ms ease;
    }

    .domain-input:focus {
      border-color: var(--accent);
      box-shadow: 0 0 0 3px rgba(29, 78, 216, 0.12);
    }

    .domain-input::placeholder {
      color: #94a3b8;
      font-family: var(--font-sans);
      font-size: 13.5px;
    }

    .clear-input-btn {
      position: absolute;
      right: 8px;
      top: 50%;
      transform: translateY(-50%);
      width: 26px;
      height: 26px;
      border: none;
      border-radius: 50%;
      background: transparent;
      color: var(--text-muted);
      cursor: pointer;
      display: none;
      align-items: center;
      justify-content: center;
      font-size: 15px;
      line-height: 1;
    }

    .clear-input-btn:hover {
      background: var(--surface-hover);
      color: var(--text);
    }

    .clear-input-btn.visible {
      display: inline-flex;
    }

    .quick-tests {
      margin-top: 12px;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 7px;
    }

    .quick-label {
      font-size: 12px;
      font-weight: 600;
      color: var(--text-muted);
      margin-right: 3px;
    }

    .quick-chip {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      padding: 4px 9px;
      border-radius: 999px;
      border: 1px solid var(--border);
      background: var(--surface-subtle);
      color: var(--text);
      font-family: var(--font-mono);
      font-size: 11.5px;
      cursor: pointer;
      transition: background-color 120ms ease, border-color 120ms ease;
    }

    .quick-chip:hover {
      background: var(--surface-hover);
      border-color: var(--border-strong);
    }

    .quick-tag {
      font-family: var(--font-sans);
      font-size: 10.5px;
      font-weight: 600;
      color: var(--text-muted);
      text-transform: uppercase;
      letter-spacing: 0.03em;
    }

    /* 6-Step Visual Pipeline */
    .pipeline-section {
      margin-top: 20px;
      padding-top: 18px;
      border-top: 1px solid var(--border);
    }

    .section-eyebrow {
      font-size: 11.5px;
      font-weight: 650;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--text-muted);
      margin: 0 0 11px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }

    .pipeline-track {
      display: grid;
      grid-template-columns: repeat(6, minmax(0, 1fr));
      gap: 8px;
    }

    .stage {
      position: relative;
      padding: 10px 11px;
      border-radius: var(--radius-md);
      border: 1px solid var(--border);
      background: var(--surface-subtle);
      transition: background-color 180ms ease, border-color 180ms ease, opacity 180ms ease;
    }

    .stage-top {
      display: flex;
      align-items: center;
      gap: 7px;
      margin-bottom: 4px;
    }

    .stage-num {
      width: 20px;
      height: 20px;
      border-radius: 50%;
      font-size: 11px;
      font-weight: 700;
      font-family: var(--font-mono);
      display: inline-flex;
      align-items: center;
      justify-content: center;
      background: var(--border);
      color: var(--text-secondary);
      flex-shrink: 0;
    }

    .stage-name {
      font-size: 12.5px;
      font-weight: 650;
      color: var(--text);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .stage-detail {
      font-size: 11.5px;
      font-family: var(--font-mono);
      color: var(--text-muted);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .stage[data-status="idle"] {
      opacity: 0.85;
    }

    .stage[data-status="skipped"] {
      opacity: 0.45;
      background: var(--surface-subtle);
    }

    .stage[data-status="passed"] {
      background: var(--surface);
      border-color: var(--border-strong);
    }

    .stage[data-status="passed"] .stage-num {
      background: #e2e8f0;
      color: #1e293b;
    }

    .stage[data-status="miss"],
    .stage[data-status="disabled"] {
      background: var(--surface);
      border-style: dashed;
      border-color: var(--border-strong);
    }

    .stage[data-status="handled"] {
      background: var(--cache-bg);
      border-color: #a7f3d0;
    }

    .stage[data-status="handled"] .stage-num {
      background: var(--cache-bar);
      color: #ffffff;
    }

    .stage[data-status="handled"] .stage-detail {
      color: var(--cache-fg);
      font-weight: 600;
    }

    .stage[data-stage-id="ad_list"][data-status="handled"] {
      background: var(--ad-bg);
      border-color: #fecaca;
    }

    .stage[data-stage-id="ad_list"][data-status="handled"] .stage-num {
      background: var(--ad-bar);
      color: #ffffff;
    }

    .stage[data-stage-id="ad_list"][data-status="handled"] .stage-detail {
      color: var(--ad-fg);
    }

    .stage[data-stage-id="sanction_list"][data-status="handled"] {
      background: var(--sanction-bg);
      border-color: #fde68a;
    }

    .stage[data-stage-id="sanction_list"][data-status="handled"] .stage-num {
      background: var(--sanction-bar);
      color: #ffffff;
    }

    .stage[data-stage-id="sanction_list"][data-status="handled"] .stage-detail {
      color: var(--sanction-fg);
    }

    .stage[data-stage-id="upstream"][data-status="handled"] {
      background: var(--upstream-bg);
      border-color: #bfdbfe;
    }

    .stage[data-stage-id="upstream"][data-status="handled"] .stage-num {
      background: var(--upstream-bar);
      color: #ffffff;
    }

    .stage[data-stage-id="upstream"][data-status="handled"] .stage-detail {
      color: var(--upstream-fg);
    }

    .stage[data-status="warning"] {
      background: var(--warn-bg);
      border-color: #fed7aa;
    }

    .stage[data-status="warning"] .stage-num {
      background: #ea580c;
      color: #ffffff;
    }

    .stage[data-status="warning"] .stage-detail {
      color: var(--warn-fg);
      font-weight: 600;
    }

    .stage[data-status="error"] {
      background: var(--error-bg);
      border-color: #fecaca;
    }

    .stage[data-status="error"] .stage-num {
      background: var(--error-bar);
      color: #ffffff;
    }

    .stage[data-status="error"] .stage-detail {
      color: var(--error-fg);
      font-weight: 600;
    }

    /* 5-Line Result Panel */
    .result-grid {
      margin-top: 16px;
      display: grid;
      grid-template-columns: 1.35fr 1fr;
      gap: 14px;
      align-items: stretch;
    }

    .result-fields {
      border: 1px solid var(--border);
      border-radius: var(--radius-md);
      background: var(--surface-subtle);
      padding: 12px 16px;
      display: grid;
      grid-template-columns: 92px 1fr;
      row-gap: 8px;
      column-gap: 12px;
      align-items: center;
    }

    .result-label {
      font-size: 12px;
      font-weight: 600;
      color: var(--text-muted);
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }

    .result-value {
      font-family: var(--font-mono);
      font-size: 13.5px;
      font-weight: 600;
      color: var(--text);
      word-break: break-all;
    }

    .raw-result-box {
      border: 1px solid var(--border);
      border-radius: var(--radius-md);
      background: #0f172a;
      color: #e2e8f0;
      padding: 12px 14px;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      gap: 8px;
    }

    .raw-result-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: #94a3b8;
    }

    .copy-btn {
      background: rgba(255, 255, 255, 0.08);
      color: #e2e8f0;
      border: 1px solid rgba(255, 255, 255, 0.14);
      border-radius: 5px;
      padding: 2px 8px;
      font-size: 11px;
      font-weight: 600;
      cursor: pointer;
    }

    .copy-btn:hover {
      background: rgba(255, 255, 255, 0.16);
    }

    .raw-result-pre {
      margin: 0;
      font-family: var(--font-mono);
      font-size: 12px;
      line-height: 1.55;
      white-space: pre-wrap;
      word-break: break-word;
      color: #f8fafc;
    }

    /* Semantic Badges */
    .badge {
      display: inline-flex;
      align-items: center;
      padding: 2px 8px;
      border-radius: 999px;
      font-family: var(--font-mono);
      font-size: 11.5px;
      font-weight: 700;
      letter-spacing: 0.02em;
      line-height: 1.45;
      white-space: nowrap;
    }

    .badge-AD_BLOCK { background: var(--ad-bg); color: var(--ad-fg); }
    .badge-SANCTION { background: var(--sanction-bg); color: var(--sanction-fg); }
    .badge-CACHE { background: var(--cache-bg); color: var(--cache-fg); }
    .badge-UPSTREAM { background: var(--upstream-bg); color: var(--upstream-fg); }
    .badge-NONE { background: var(--neutral-bg); color: var(--neutral-fg); }

    .badge-OK { background: var(--cache-bg); color: var(--cache-fg); }
    .badge-NOT_FOUND { background: var(--warn-bg); color: var(--warn-fg); }
    .badge-SERVER_ERROR,
    .badge-INVALID_INPUT { background: var(--error-bg); color: var(--error-fg); }

    /* Stats Grid (B1) */
    .stats-grid {
      display: grid;
      grid-template-columns: repeat(6, minmax(0, 1fr));
      gap: 12px;
    }

    .stat-card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-md);
      padding: 14px 16px 12px;
      box-shadow: var(--shadow-sm);
      display: flex;
      flex-direction: column;
      gap: 6px;
    }

    .stat-label {
      font-size: 11.5px;
      font-weight: 650;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--text-muted);
    }

    .stat-row {
      display: flex;
      align-items: baseline;
      justify-content: space-between;
      gap: 6px;
    }

    .stat-value {
      font-family: var(--font-mono);
      font-variant-numeric: tabular-nums;
      font-size: 24px;
      font-weight: 700;
      line-height: 1.1;
      color: var(--text);
    }

    .stat-pct {
      font-family: var(--font-mono);
      font-size: 11.5px;
      color: var(--text-muted);
    }

    .stat-bar-track {
      height: 4px;
      border-radius: 999px;
      background: var(--surface-hover);
      overflow: hidden;
    }

    .stat-bar-fill {
      height: 100%;
      width: 0%;
      border-radius: 999px;
      transition: width 240ms ease;
    }

    .stat-card[data-bucket="TOTAL"] .stat-bar-fill { background: var(--text); }
    .stat-card[data-bucket="AD_BLOCK"] .stat-bar-fill { background: var(--ad-bar); }
    .stat-card[data-bucket="SANCTION"] .stat-bar-fill { background: var(--sanction-bar); }
    .stat-card[data-bucket="CACHE"] .stat-bar-fill { background: var(--cache-bar); }
    .stat-card[data-bucket="UPSTREAM"] .stat-bar-fill { background: var(--upstream-bar); }
    .stat-card[data-bucket="ERRORS"] .stat-bar-fill { background: var(--error-bar); }

    /* Workspace Two-Column Grid */
    .workspace-grid {
      display: grid;
      grid-template-columns: minmax(0, 1.85fr) minmax(290px, 1fr);
      gap: 20px;
      align-items: start;
    }

    .workspace-main {
      display: flex;
      flex-direction: column;
      gap: 20px;
      min-width: 0;
    }

    /* Tables */
    .table-wrap {
      width: 100%;
      overflow-x: auto;
    }

    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 13px;
    }

    th {
      text-align: left;
      padding: 10px 16px;
      font-size: 11.5px;
      font-weight: 650;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--text-muted);
      background: var(--surface-subtle);
      border-bottom: 1px solid var(--border);
      white-space: nowrap;
    }

    td {
      padding: 10px 16px;
      border-bottom: 1px solid var(--border);
      vertical-align: middle;
    }

    .log-table th,
    .log-table td {
      padding: 9px 11px;
      font-size: 12.25px;
    }

    .log-table th:first-child,
    .log-table td:first-child {
      padding-left: 16px;
    }

    .log-table th:last-child,
    .log-table td:last-child {
      padding-right: 16px;
      text-align: right;
    }

    tbody tr:last-child td {
      border-bottom: none;
    }

    tbody tr:hover {
      background: var(--surface-subtle);
    }

    .mono {
      font-family: var(--font-mono);
      font-variant-numeric: tabular-nums;
    }

    .ttl-cell {
      display: flex;
      align-items: center;
      gap: 10px;
      min-width: 120px;
    }

    .ttl-bar {
      flex: 1;
      height: 5px;
      border-radius: 999px;
      background: var(--surface-hover);
      overflow: hidden;
      min-width: 48px;
    }

    .ttl-bar-fill {
      height: 100%;
      background: var(--cache-bar);
      border-radius: 999px;
      transition: width 300ms linear;
    }

    .ttl-num {
      font-family: var(--font-mono);
      font-variant-numeric: tabular-nums;
      font-weight: 600;
      color: var(--cache-fg);
      min-width: 34px;
      text-align: right;
    }

    .empty-state {
      padding: 28px 20px;
      text-align: center;
      color: var(--text-muted);
      font-size: 13.5px;
    }

    /* Lists & Reload Panel (B2) */
    .reload-feedback {
      margin-bottom: 14px;
      padding: 9px 12px;
      border-radius: var(--radius-sm);
      font-size: 12.5px;
      display: none;
    }

    .reload-feedback.visible {
      display: block;
    }

    .reload-feedback.ok {
      background: var(--cache-bg);
      color: var(--cache-fg);
      border: 1px solid #a7f3d0;
    }

    .reload-feedback.err {
      background: var(--error-bg);
      color: var(--error-fg);
      border: 1px solid #fecaca;
    }

    .list-block + .list-block {
      margin-top: 16px;
      padding-top: 16px;
      border-top: 1px solid var(--border);
    }

    .list-block-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      margin-bottom: 10px;
    }

    .list-file-name {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      font-family: var(--font-mono);
      font-size: 13px;
      font-weight: 650;
      color: var(--text);
    }

    .count-pill {
      padding: 2px 8px;
      border-radius: 999px;
      background: var(--neutral-bg);
      color: var(--text-secondary);
      font-family: var(--font-mono);
      font-size: 11.5px;
      font-weight: 600;
    }

    .domain-list {
      list-style: none;
      margin: 0;
      padding: 0;
      display: flex;
      flex-direction: column;
      gap: 5px;
      max-height: 210px;
      overflow-y: auto;
    }

    .domain-list-item {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding: 7px 10px;
      border-radius: var(--radius-sm);
      background: var(--surface-subtle);
      border: 1px solid var(--border);
      font-family: var(--font-mono);
      font-size: 12.5px;
      color: var(--text);
    }

    .domain-test-link {
      border: none;
      background: transparent;
      color: var(--accent);
      font-family: var(--font-sans);
      font-size: 11.5px;
      font-weight: 600;
      cursor: pointer;
      padding: 2px 6px;
      border-radius: 4px;
    }

    .domain-test-link:hover {
      background: var(--accent-soft);
    }

    .warning-list {
      margin: 8px 0 0;
      padding: 8px 10px;
      border-radius: var(--radius-sm);
      background: var(--warn-bg);
      color: var(--warn-fg);
      font-family: var(--font-mono);
      font-size: 11.5px;
      list-style: none;
    }

    /* Logs Viewer */
    .log-scroll {
      max-height: 360px;
      overflow-y: auto;
    }

    .log-time {
      color: var(--text-muted);
      font-size: 12px;
      white-space: nowrap;
    }

    .error-banner {
      display: none;
      padding: 10px 14px;
      border-radius: var(--radius-md);
      background: var(--error-bg);
      color: var(--error-fg);
      border: 1px solid #fecaca;
      font-size: 13px;
    }

    .error-banner.visible {
      display: block;
    }

    /* Responsive Breakpoints */
    @media (max-width: 1060px) {
      .pipeline-track {
        grid-template-columns: repeat(3, minmax(0, 1fr));
      }
      .stats-grid {
        grid-template-columns: repeat(3, minmax(0, 1fr));
      }
      .workspace-grid {
        grid-template-columns: 1fr;
      }
    }

    @media (max-width: 720px) {
      .topbar-inner, .container {
        padding-left: 16px;
        padding-right: 16px;
      }
      .lookup-form {
        flex-direction: column;
      }
      .result-grid {
        grid-template-columns: 1fr;
      }
      .pipeline-track {
        grid-template-columns: repeat(2, minmax(0, 1fr));
      }
      .stats-grid {
        grid-template-columns: repeat(2, minmax(0, 1fr));
      }
    }
  </style>
</head>
<body>
  <header class="topbar">
    <div class="topbar-inner">
      <div class="brand">
        <span class="brand-mark" aria-hidden="true">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <circle cx="12" cy="12" r="9"></circle>
            <path d="M3.6 9h16.8"></path>
            <path d="M3.6 15h16.8"></path>
            <path d="M12 3a14.5 14.5 0 0 0 0 18"></path>
            <path d="M12 3a14.5 14.5 0 0 1 0 18"></path>
          </svg>
        </span>
        <div>
          <h1>Smart DNS Proxy</h1>
          <span class="brand-sub">6-Step Local Resolution Console</span>
        </div>
      </div>

      <div id="config-status-bar" class="config-bar" aria-label="Configuration status">
        <span class="config-pill"><span class="dot dot-info"></span>Loading config...</span>
      </div>
    </div>
  </header>

  <main class="container">
    <div id="global-error" class="error-banner" role="alert"></div>

    <!-- Domain Lookup & Pipeline Card -->
    <section class="card" aria-labelledby="lookup-heading">
      <div class="card-header">
        <div class="card-title-group">
          <h2 id="lookup-heading" class="card-title">Domain Lookup</h2>
          <span class="card-meta" id="lookup-policy-hint">Validate &rarr; Normalize &rarr; Ad List &rarr; Sanction &rarr; Cache &rarr; Upstream</span>
        </div>
      </div>
      <div class="card-body">
        <form id="lookup-form" class="lookup-form" novalidate>
          <div class="input-wrap">
            <input
              id="domain-input"
              class="domain-input"
              type="text"
              autocomplete="off"
              spellcheck="false"
              placeholder="Enter domain name (e.g. normal.example.net, ads.example.com)"
              aria-label="Domain name"
            />
            <button id="clear-input-btn" class="clear-input-btn" type="button" title="Clear input" aria-label="Clear input">&times;</button>
          </div>
          <button id="resolve-btn" class="btn btn-primary" type="submit">Resolve</button>
        </form>

        <div class="quick-tests" aria-label="Quick test domains">
          <span class="quick-label">Quick test:</span>
          <button type="button" class="quick-chip" data-domain="ads.example.com">
            ads.example.com <span class="quick-tag">Ad</span>
          </button>
          <button type="button" class="quick-chip" data-domain="service.example.org">
            service.example.org <span class="quick-tag">Sanction</span>
          </button>
          <button type="button" class="quick-chip" data-domain="normal.example.net">
            normal.example.net <span class="quick-tag">Upstream / Cache</span>
          </button>
          <button type="button" class="quick-chip" data-domain="missing.example.net">
            missing.example.net <span class="quick-tag">Not Found</span>
          </button>
          <button type="button" class="quick-chip" data-domain="both.example.com">
            both.example.com <span class="quick-tag">Priority</span>
          </button>
          <button type="button" class="quick-chip" data-domain="invalid..domain">
            invalid..domain <span class="quick-tag">Invalid</span>
          </button>
        </div>

        <div class="pipeline-section">
          <div class="section-eyebrow">
            <span>Decision Pipeline</span>
            <span id="pipeline-summary" class="card-meta">Ready for lookup</span>
          </div>
          <div id="pipeline-track" class="pipeline-track" aria-label="6-step decision pipeline"></div>
        </div>

        <div id="result-panel" class="result-grid">
          <div class="result-fields" aria-label="Resolution result">
            <span class="result-label">Domain</span>
            <span id="res-domain" class="result-value">-</span>

            <span class="result-label">Source</span>
            <span id="res-source" class="result-value">-</span>

            <span class="result-label">Status</span>
            <span id="res-status" class="result-value">-</span>

            <span class="result-label">IP</span>
            <span id="res-ip" class="result-value">-</span>

            <span class="result-label">TTL</span>
            <span id="res-ttl" class="result-value">-</span>
          </div>

          <div class="raw-result-box">
            <div class="raw-result-header">
              <span>5-Line Output</span>
              <button id="copy-result-btn" type="button" class="copy-btn">Copy</button>
            </div>
            <pre id="res-raw" class="raw-result-pre">Domain : -
Source : -
Status : -
IP : -
TTL : -</pre>
          </div>
        </div>
      </div>
    </section>

    <!-- Live Stats Panel (B1) -->
    <section aria-label="Live request statistics">
      <div id="stats-grid" class="stats-grid">
        <div class="stat-card" data-bucket="TOTAL">
          <span class="stat-label">Total</span>
          <div class="stat-row"><span class="stat-value" id="stat-TOTAL">0</span><span class="stat-pct" id="pct-TOTAL">100%</span></div>
          <div class="stat-bar-track"><div class="stat-bar-fill" id="bar-TOTAL"></div></div>
        </div>
        <div class="stat-card" data-bucket="AD_BLOCK">
          <span class="stat-label">AD_BLOCK</span>
          <div class="stat-row"><span class="stat-value" id="stat-AD_BLOCK">0</span><span class="stat-pct" id="pct-AD_BLOCK">0%</span></div>
          <div class="stat-bar-track"><div class="stat-bar-fill" id="bar-AD_BLOCK"></div></div>
        </div>
        <div class="stat-card" data-bucket="SANCTION">
          <span class="stat-label">SANCTION</span>
          <div class="stat-row"><span class="stat-value" id="stat-SANCTION">0</span><span class="stat-pct" id="pct-SANCTION">0%</span></div>
          <div class="stat-bar-track"><div class="stat-bar-fill" id="bar-SANCTION"></div></div>
        </div>
        <div class="stat-card" data-bucket="CACHE">
          <span class="stat-label">CACHE</span>
          <div class="stat-row"><span class="stat-value" id="stat-CACHE">0</span><span class="stat-pct" id="pct-CACHE">0%</span></div>
          <div class="stat-bar-track"><div class="stat-bar-fill" id="bar-CACHE"></div></div>
        </div>
        <div class="stat-card" data-bucket="UPSTREAM">
          <span class="stat-label">UPSTREAM</span>
          <div class="stat-row"><span class="stat-value" id="stat-UPSTREAM">0</span><span class="stat-pct" id="pct-UPSTREAM">0%</span></div>
          <div class="stat-bar-track"><div class="stat-bar-fill" id="bar-UPSTREAM"></div></div>
        </div>
        <div class="stat-card" data-bucket="ERRORS">
          <span class="stat-label">ERRORS</span>
          <div class="stat-row"><span class="stat-value" id="stat-ERRORS">0</span><span class="stat-pct" id="pct-ERRORS">0%</span></div>
          <div class="stat-bar-track"><div class="stat-bar-fill" id="bar-ERRORS"></div></div>
        </div>
      </div>
    </section>

    <!-- Main Two-Column Workspace -->
    <div class="workspace-grid">
      <div class="workspace-main">
        <!-- Live Cache Table (B3) -->
        <section id="cache-panel" class="card" aria-labelledby="cache-heading">
          <div class="card-header">
            <div class="card-title-group">
              <h2 id="cache-heading" class="card-title">Live TTL Cache</h2>
              <span id="cache-meta" class="card-meta">0 entries</span>
            </div>
            <button id="cache-refresh-btn" type="button" class="btn btn-secondary">Refresh</button>
          </div>
          <div id="cache-content"></div>
        </section>

        <!-- Request Log Viewer (B4) -->
        <section id="logs-panel" class="card" aria-labelledby="logs-heading">
          <div class="card-header">
            <div class="card-title-group">
              <h2 id="logs-heading" class="card-title">Request Log</h2>
              <span id="logs-meta" class="card-meta">log.txt</span>
            </div>
            <button id="logs-refresh-btn" type="button" class="btn btn-secondary">Refresh</button>
          </div>
          <div id="logs-content" class="log-scroll"></div>
        </section>
      </div>

      <!-- Lists & Reload Panel (B2) -->
      <aside id="lists-panel" class="card" aria-labelledby="lists-heading">
        <div class="card-header">
          <div class="card-title-group">
            <h2 id="lists-heading" class="card-title">Domain Lists</h2>
            <span id="lists-meta" class="card-meta">Hot reload</span>
          </div>
          <button id="reload-lists-btn" type="button" class="btn btn-secondary">Reload Lists</button>
        </div>
        <div class="card-body">
          <div id="reload-feedback" class="reload-feedback" role="status"></div>

          <div class="list-block">
            <div class="list-block-header">
              <span class="list-file-name">
                <span class="badge badge-AD_BLOCK">AD_BLOCK</span>
                <span id="ad-file-name">ad_list.txt</span>
              </span>
              <span id="ad-count" class="count-pill">0</span>
            </div>
            <ul id="ad-domains" class="domain-list"></ul>
            <ul id="ad-warnings" class="warning-list" style="display:none;"></ul>
          </div>

          <div class="list-block">
            <div class="list-block-header">
              <span class="list-file-name">
                <span class="badge badge-SANCTION">SANCTION</span>
                <span id="sanction-file-name">sanction_list.txt</span>
              </span>
              <span id="sanction-count" class="count-pill">0</span>
            </div>
            <ul id="sanction-domains" class="domain-list"></ul>
            <ul id="sanction-warnings" class="warning-list" style="display:none;"></ul>
          </div>
        </div>
      </aside>
    </div>
  </main>

  <script>
    (function () {
      const DEFAULT_PIPELINE = [
        { step: 1, id: "validate", label: "Validate", status: "idle", detail: "Syntax check" },
        { step: 2, id: "normalize", label: "Normalize", status: "idle", detail: "Lowercase" },
        { step: 3, id: "ad_list", label: "Ad List", status: "idle", detail: "Sinkhole" },
        { step: 4, id: "sanction_list", label: "Sanction List", status: "idle", detail: "Proxy IP" },
        { step: 5, id: "cache", label: "TTL Cache", status: "idle", detail: "Local hit" },
        { step: 6, id: "upstream", label: "Upstream", status: "idle", detail: "UDP query" },
      ];

      let cacheSnapshot = { enabled: true, max_entries: null, count: 0, entries: [], fetchedAt: Date.now() };
      let cacheSyncInFlight = false;
      let latestRawText = "";

      const el = {
        globalError: document.getElementById("global-error"),
        configBar: document.getElementById("config-status-bar"),
        lookupForm: document.getElementById("lookup-form"),
        domainInput: document.getElementById("domain-input"),
        clearInputBtn: document.getElementById("clear-input-btn"),
        resolveBtn: document.getElementById("resolve-btn"),
        pipelineTrack: document.getElementById("pipeline-track"),
        pipelineSummary: document.getElementById("pipeline-summary"),
        resDomain: document.getElementById("res-domain"),
        resSource: document.getElementById("res-source"),
        resStatus: document.getElementById("res-status"),
        resIp: document.getElementById("res-ip"),
        resTtl: document.getElementById("res-ttl"),
        resRaw: document.getElementById("res-raw"),
        copyResultBtn: document.getElementById("copy-result-btn"),
        cacheMeta: document.getElementById("cache-meta"),
        cacheContent: document.getElementById("cache-content"),
        cacheRefreshBtn: document.getElementById("cache-refresh-btn"),
        logsMeta: document.getElementById("logs-meta"),
        logsContent: document.getElementById("logs-content"),
        logsRefreshBtn: document.getElementById("logs-refresh-btn"),
        reloadListsBtn: document.getElementById("reload-lists-btn"),
        reloadFeedback: document.getElementById("reload-feedback"),
        listsMeta: document.getElementById("lists-meta"),
        adFileName: document.getElementById("ad-file-name"),
        adCount: document.getElementById("ad-count"),
        adDomains: document.getElementById("ad-domains"),
        adWarnings: document.getElementById("ad-warnings"),
        sanctionFileName: document.getElementById("sanction-file-name"),
        sanctionCount: document.getElementById("sanction-count"),
        sanctionDomains: document.getElementById("sanction-domains"),
        sanctionWarnings: document.getElementById("sanction-warnings"),
      };

      function escapeHtml(value) {
        return String(value == null ? "" : value)
          .replace(/&/g, "&amp;")
          .replace(/</g, "&lt;")
          .replace(/>/g, "&gt;")
          .replace(/"/g, "&quot;")
          .replace(/'/g, "&#39;");
      }

      function badgeHtml(value) {
        const safe = escapeHtml(value || "-");
        return '<span class="badge badge-' + safe + '">' + safe + "</span>";
      }

      function showGlobalError(msg) {
        if (!msg) {
          el.globalError.textContent = "";
          el.globalError.classList.remove("visible");
          return;
        }
        el.globalError.textContent = msg;
        el.globalError.classList.add("visible");
      }

      async function apiFetch(url, options) {
        const response = await fetch(url, Object.assign({
          headers: { "Content-Type": "application/json" },
        }, options || {}));
        const data = await response.json().catch(function () { return {}; });
        if (!response.ok) {
          throw new Error(data.error || ("HTTP " + response.status));
        }
        return data;
      }

      function renderConfig(cfg) {
        const pills = [];
        const upstreamTitle = "Timeout: " + cfg.upstream_timeout_sec + "s | Sinkhole: " + cfg.sinkhole_ip + " | Proxy: " + cfg.proxy_ip + " | Local TTL: " + cfg.local_ttl + "s";
        pills.push(
          '<span class="config-pill" title="' + escapeHtml(upstreamTitle) + '">' +
            '<span class="dot dot-info"></span>Upstream <strong>' +
            escapeHtml(cfg.upstream_ip + ":" + cfg.upstream_port) +
          "</strong></span>"
        );
        pills.push(
          '<span class="config-pill">' +
            '<span class="dot ' + (cfg.cache_enabled ? "dot-on" : "dot-off") + '"></span>Cache <strong>' +
            (cfg.cache_enabled ? "ON" : "OFF") +
          "</strong></span>"
        );
        pills.push(
          '<span class="config-pill">' +
            '<span class="dot ' + (cfg.real_dns_enabled ? "dot-on" : "dot-off") + '"></span>Real DNS <strong>' +
            (cfg.real_dns_enabled ? "ON" : "OFF") +
          "</strong></span>"
        );
        if (cfg.cache_max_entries !== null && cfg.cache_max_entries !== undefined) {
          pills.push(
            '<span class="config-pill">' +
              'Max Cache <strong>' + escapeHtml(cfg.cache_max_entries) + " (FIFO)</strong>" +
            "</span>"
          );
        }
        el.configBar.innerHTML = pills.join("");
      }

      function renderPipeline(stages, summaryText) {
        el.pipelineSummary.textContent = summaryText || "Ready for lookup";
        el.pipelineTrack.innerHTML = stages.map(function (st) {
          return (
            '<div class="stage" data-stage-id="' + escapeHtml(st.id) + '" data-status="' + escapeHtml(st.status) + '">' +
              '<div class="stage-top">' +
                '<span class="stage-num">' + escapeHtml(st.step) + "</span>" +
                '<span class="stage-name">' + escapeHtml(st.label) + "</span>" +
              "</div>" +
              '<div class="stage-detail" title="' + escapeHtml(st.detail) + '">' + escapeHtml(st.detail) + "</div>" +
            "</div>"
          );
        }).join("");
      }

      function renderResult(result) {
        el.resDomain.textContent = result.display_domain;
        el.resSource.innerHTML = badgeHtml(result.source);
        el.resStatus.innerHTML = badgeHtml(result.status);
        el.resIp.textContent = result.ip !== null && result.ip !== undefined ? result.ip : "-";
        el.resTtl.textContent = result.ttl !== null && result.ttl !== undefined ? (result.ttl + "s") : "-";
        latestRawText = result.formatted;
        el.resRaw.textContent = result.formatted;
      }

      function renderStats(stats) {
        const total = stats.total || 0;
        const setCard = function (key, val) {
          const valEl = document.getElementById("stat-" + key);
          const pctEl = document.getElementById("pct-" + key);
          const barEl = document.getElementById("bar-" + key);
          if (!valEl) return;
          valEl.textContent = String(val);
          const pct = total > 0 ? Math.round((val / total) * 100) : 0;
          pctEl.textContent = (key === "TOTAL" ? (total > 0 ? "100%" : "0%") : (pct + "%"));
          barEl.style.width = (key === "TOTAL" ? (total > 0 ? "100%" : "0%") : (pct + "%"));
        };
        setCard("TOTAL", total);
        ["AD_BLOCK", "SANCTION", "CACHE", "UPSTREAM", "ERRORS"].forEach(function (bucket) {
          setCard(bucket, (stats.counts && stats.counts[bucket]) || 0);
        });
      }

      function setCacheSnapshot(cacheData) {
        cacheSnapshot = {
          enabled: cacheData.enabled,
          max_entries: cacheData.max_entries,
          count: cacheData.count,
          entries: (cacheData.entries || []).map(function (e) { return Object.assign({}, e); }),
          fetchedAt: Date.now(),
        };
        renderCache();
      }

      function renderCache() {
        const elapsed = Math.floor((Date.now() - cacheSnapshot.fetchedAt) / 1000);
        const liveEntries = [];
        let needsSync = false;

        cacheSnapshot.entries.forEach(function (entry) {
          const rem = entry.remaining_ttl - elapsed;
          if (rem >= 1) {
            liveEntries.push({
              domain: entry.domain,
              ip: entry.ip,
              remaining_ttl: rem,
              initial_ttl: entry.initial_ttl || entry.remaining_ttl || 1,
            });
          } else {
            needsSync = true;
          }
        });

        const capLabel = cacheSnapshot.max_entries != null
          ? (liveEntries.length + " / " + cacheSnapshot.max_entries + " (FIFO)")
          : (liveEntries.length + (liveEntries.length === 1 ? " entry" : " entries") + " (unlimited)");
        el.cacheMeta.textContent = cacheSnapshot.enabled ? capLabel : "Cache disabled";

        if (liveEntries.length === 0) {
          el.cacheContent.innerHTML = '<div class="empty-state">Cache is empty.</div>';
        } else {
          const rows = liveEntries.map(function (item) {
            const pct = Math.max(4, Math.min(100, Math.round((item.remaining_ttl / item.initial_ttl) * 100)));
            return (
              "<tr>" +
                '<td class="mono">' + escapeHtml(item.domain) + "</td>" +
                '<td class="mono">' + escapeHtml(item.ip) + "</td>" +
                '<td><div class="ttl-cell">' +
                  '<div class="ttl-bar"><div class="ttl-bar-fill" style="width:' + pct + '%"></div></div>' +
                  '<span class="ttl-num">' + escapeHtml(item.remaining_ttl) + "s</span>" +
                "</div></td>" +
              "</tr>"
            );
          }).join("");
          el.cacheContent.innerHTML =
            '<div class="table-wrap"><table>' +
              "<thead><tr><th>Domain</th><th>IP</th><th>Remaining TTL</th></tr></thead>" +
              "<tbody>" + rows + "</tbody>" +
            "</table></div>";
        }

        if (needsSync && !cacheSyncInFlight) {
          refreshCache();
        }
      }

      function renderDomainList(listData, nameEl, countEl, ulEl, warnEl) {
        nameEl.textContent = listData.file;
        countEl.textContent = String(listData.count);
        if (!listData.domains || listData.domains.length === 0) {
          ulEl.innerHTML = '<li class="domain-list-item" style="color:var(--text-muted)">No entries loaded.</li>';
        } else {
          ulEl.innerHTML = listData.domains.map(function (domain) {
            return (
              '<li class="domain-list-item">' +
                "<span>" + escapeHtml(domain) + "</span>" +
                '<button type="button" class="domain-test-link" data-domain="' + escapeHtml(domain) + '">Test</button>' +
              "</li>"
            );
          }).join("");
        }
        if (listData.warnings && listData.warnings.length > 0) {
          warnEl.style.display = "block";
          warnEl.innerHTML = listData.warnings.map(function (w) {
            return "<li>" + escapeHtml(w) + "</li>";
          }).join("");
        } else {
          warnEl.style.display = "none";
          warnEl.innerHTML = "";
        }
      }

      function renderLists(lists) {
        renderDomainList(lists.ad_list, el.adFileName, el.adCount, el.adDomains, el.adWarnings);
        renderDomainList(lists.sanction_list, el.sanctionFileName, el.sanctionCount, el.sanctionDomains, el.sanctionWarnings);
        if (lists.last_reload_at) {
          el.listsMeta.textContent = "Loaded " + lists.last_reload_at.replace(" UTC", "Z");
        }
      }

      function renderLogs(logs) {
        const countText = logs.total_lines === 1 ? "1 line" : (logs.total_lines + " lines");
        el.logsMeta.textContent = logs.file + " (" + countText + ")";
        if (!logs.entries || logs.entries.length === 0) {
          el.logsContent.innerHTML = '<div class="empty-state">No entries in ' + escapeHtml(logs.file) + " yet.</div>";
          return;
        }
        const rows = logs.entries.map(function (entry) {
          if (!entry.source) {
            return '<tr><td colspan="6" class="mono">' + escapeHtml(entry.raw) + "</td></tr>";
          }
          return (
            "<tr>" +
              '<td class="mono log-time">' + escapeHtml(entry.timestamp) + "</td>" +
              '<td class="mono">' + escapeHtml(entry.domain) + "</td>" +
              "<td>" + badgeHtml(entry.source) + "</td>" +
              "<td>" + badgeHtml(entry.status) + "</td>" +
              '<td class="mono">' + escapeHtml(entry.ip) + "</td>" +
              '<td class="mono">' + escapeHtml(entry.ttl) + "</td>" +
            "</tr>"
          );
        }).join("");
        el.logsContent.innerHTML =
          '<div class="table-wrap"><table class="log-table">' +
            "<thead><tr><th>Timestamp</th><th>Domain</th><th>Source</th><th>Status</th><th>IP</th><th>TTL</th></tr></thead>" +
            "<tbody>" + rows + "</tbody>" +
          "</table></div>";
      }

      async function resolveDomain(domainText) {
        showGlobalError("");
        el.resolveBtn.disabled = true;
        el.resolveBtn.textContent = "Resolving...";
        try {
          const data = await apiFetch("/api/resolve", {
            method: "POST",
            body: JSON.stringify({ domain: domainText }),
          });
          renderResult(data.result);
          renderPipeline(
            data.pipeline,
            data.result.source + " / " + data.result.status
          );
          renderStats(data.stats);
          setCacheSnapshot(data.cache);
          renderLogs(data.logs);
        } catch (err) {
          showGlobalError("Lookup failed: " + err.message);
        } finally {
          el.resolveBtn.disabled = false;
          el.resolveBtn.textContent = "Resolve";
        }
      }

      async function refreshCache() {
        cacheSyncInFlight = true;
        try {
          const data = await apiFetch("/api/cache");
          setCacheSnapshot(data);
        } catch (err) {
          showGlobalError("Cache refresh failed: " + err.message);
        } finally {
          cacheSyncInFlight = false;
        }
      }

      async function refreshLogs() {
        try {
          const data = await apiFetch("/api/logs");
          renderLogs(data);
        } catch (err) {
          showGlobalError("Log refresh failed: " + err.message);
        }
      }

      async function reloadLists() {
        el.reloadListsBtn.disabled = true;
        el.reloadListsBtn.textContent = "Reloading...";
        try {
          const data = await apiFetch("/api/reload", { method: "POST", body: "{}" });
          renderLists(data.lists);
          el.reloadFeedback.className = "reload-feedback visible " + (data.ok ? "ok" : "err");
          let msg = data.message;
          if (data.warnings && data.warnings.length > 0) {
            msg += " (" + data.warnings.length + " warning" + (data.warnings.length === 1 ? "" : "s") + ")";
          }
          el.reloadFeedback.textContent = msg;
        } catch (err) {
          el.reloadFeedback.className = "reload-feedback visible err";
          el.reloadFeedback.textContent = "Reload request failed: " + err.message;
        } finally {
          el.reloadListsBtn.disabled = false;
          el.reloadListsBtn.textContent = "Reload Lists";
        }
      }

      async function loadInitialState() {
        try {
          const state = await apiFetch("/api/state");
          renderConfig(state.config);
          renderStats(state.stats);
          setCacheSnapshot(state.cache);
          renderLists(state.lists);
          renderLogs(state.logs);
        } catch (err) {
          showGlobalError("Unable to load initial state: " + err.message);
        }
      }

      function syncClearButton() {
        el.clearInputBtn.classList.toggle("visible", el.domainInput.value.length > 0);
      }

      el.domainInput.addEventListener("input", syncClearButton);
      el.clearInputBtn.addEventListener("click", function () {
        el.domainInput.value = "";
        syncClearButton();
        el.domainInput.focus();
      });

      el.lookupForm.addEventListener("submit", function (event) {
        event.preventDefault();
        resolveDomain(el.domainInput.value);
      });

      document.querySelectorAll(".quick-chip").forEach(function (btn) {
        btn.addEventListener("click", function () {
          const domain = btn.getAttribute("data-domain") || "";
          el.domainInput.value = domain;
          syncClearButton();
          resolveDomain(domain);
        });
      });

      el.listsMeta.closest("aside").addEventListener("click", function (event) {
        const target = event.target.closest(".domain-test-link");
        if (!target) return;
        const domain = target.getAttribute("data-domain") || "";
        el.domainInput.value = domain;
        syncClearButton();
        resolveDomain(domain);
      });

      el.copyResultBtn.addEventListener("click", function () {
        const text = latestRawText || el.resRaw.textContent;
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(function () {
            el.copyResultBtn.textContent = "Copied";
            setTimeout(function () { el.copyResultBtn.textContent = "Copy"; }, 1200);
          }).catch(function () {});
        }
      });

      el.cacheRefreshBtn.addEventListener("click", refreshCache);
      el.logsRefreshBtn.addEventListener("click", refreshLogs);
      el.reloadListsBtn.addEventListener("click", reloadLists);

      // Initialize UI and live 1-second cache TTL countdown.
      renderPipeline(DEFAULT_PIPELINE, "Ready for lookup");
      loadInitialState();
      setInterval(function () {
        if (cacheSnapshot.entries.length > 0) {
          renderCache();
        }
      }, 1000);
    })();
  </script>
</body>
</html>
"""


class SmartDnsHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address, handler_class, proxy_state, quiet=False):
        self.proxy_state = proxy_state
        self.quiet = quiet
        super().__init__(server_address, handler_class)


class SmartDnsRequestHandler(BaseHTTPRequestHandler):
    def log_message(self, format_str, *args):
        if getattr(self.server, "quiet", False):
            return
        super().log_message(format_str, *args)

    def _send_bytes(self, status, content_type, body_bytes):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body_bytes)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body_bytes)

    def _send_json(self, status, payload):
        body = json.dumps(payload).encode("utf-8")
        self._send_bytes(status, "application/json; charset=utf-8", body)

    def _read_json_body(self):
        raw_length = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_length)
        except ValueError:
            return None, (HTTPStatus.BAD_REQUEST, "Invalid Content-Length header")
        if length < 0 or length > MAX_REQUEST_BODY_BYTES:
            return None, (HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Request body too large")
        if length == 0:
            return {}, None
        raw = self.rfile.read(length)
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None, (HTTPStatus.BAD_REQUEST, "Request body must be valid JSON")
        if not isinstance(parsed, dict):
            return None, (HTTPStatus.BAD_REQUEST, "JSON body must be an object")
        return parsed, None

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        state = self.server.proxy_state

        if path in ("/", "/index.html"):
            self._send_bytes(HTTPStatus.OK, "text/html; charset=utf-8", HTML_PAGE.encode("utf-8"))
            return
        if path == "/api/state":
            self._send_json(HTTPStatus.OK, state.get_full_state())
            return
        if path == "/api/config":
            self._send_json(HTTPStatus.OK, state.get_config())
            return
        if path == "/api/stats":
            self._send_json(HTTPStatus.OK, state.get_stats())
            return
        if path == "/api/cache":
            self._send_json(HTTPStatus.OK, state.get_cache())
            return
        if path == "/api/lists":
            self._send_json(HTTPStatus.OK, state.get_lists())
            return
        if path == "/api/logs":
            query = parse_qs(parsed.query)
            limit = DEFAULT_LOG_LIMIT
            if "limit" in query and query["limit"]:
                try:
                    limit = int(query["limit"][0])
                except ValueError:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "limit must be an integer"})
                    return
            self._send_json(HTTPStatus.OK, state.get_logs(limit=limit))
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        state = self.server.proxy_state

        if path == "/api/resolve":
            body, err = self._read_json_body()
            if err is not None:
                status, message = err
                self._send_json(status, {"error": message})
                return
            domain = body.get("domain", "")
            if not isinstance(domain, str):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "domain must be a string"})
                return
            payload = state.resolve_domain(domain)
            self._send_json(HTTPStatus.OK, payload)
            return

        if path == "/api/reload":
            _, err = self._read_json_body()
            if err is not None:
                status, message = err
                self._send_json(status, {"error": message})
                return
            payload = state.reload_lists()
            self._send_json(HTTPStatus.OK, payload)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})


def create_server(config, host=DEFAULT_HOST, port=DEFAULT_PORT, upstream_query=None, quiet=False):
    """Build a configured SmartDnsHTTPServer without starting its serve loop."""
    state = WebProxyState(config, upstream_query=upstream_query)
    return SmartDnsHTTPServer((host, port), SmartDnsRequestHandler, state, quiet=quiet)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="Smart DNS Proxy — Local Web UI")
    parser.add_argument("--host", default=DEFAULT_HOST, help="Bind address (default: %(default)s)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Listening port (default: %(default)s)")
    parser.add_argument(
        "--config",
        default=os.path.join(PROGRAM_DIR, CONFIG_FILE_NAME),
        help="Path to config.txt (default: %(default)s)",
    )
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    try:
        config = load_config(args.config)
        server = create_server(config, host=args.host, port=args.port)
    except (ConfigError, ListFileError) as exc:
        print("Config error: {}".format(exc))
        return 1
    except OSError as exc:
        print("Cannot listen on {}:{} ({})".format(args.host, args.port, exc))
        return 1

    actual_host, actual_port = server.server_address
    print("Smart DNS Proxy Web UI listening on http://{}:{}".format(actual_host, actual_port), flush=True)
    print("Using config: {}".format(os.path.abspath(args.config)), flush=True)
    print("Press Ctrl+C to stop.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nWeb UI stopped.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
