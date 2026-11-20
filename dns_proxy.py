#!/usr/bin/env python3
"""Smart DNS Proxy — console program (Computer Networks project, phase 1).

Run:  python dns_proxy.py
(start upstream_mock.py in another console first). The program reads
config.txt from its own folder; it takes no command-line arguments.
"""

import os
import sys

from dnsproxy.cache import DnsCache
from dnsproxy.config import CONFIG_FILE_NAME, ConfigError, load_config
from dnsproxy.dns_wire import query_real_dns
from dnsproxy.domain_list import DomainList, ListFileError
from dnsproxy.request_log import RequestLog
from dnsproxy.resolver import Resolver, format_result
from dnsproxy.stats import Stats
from dnsproxy.upstream import query_text_upstream

PROMPT = "Enter domain (or exit): "
PROGRAM_DIR = os.path.dirname(os.path.abspath(__file__))


class DnsProxyApp:
    def __init__(self, config):
        self.config = config
        ad_list, sanction_list = self.load_lists()
        self.cache = DnsCache(max_entries=config.cache_max_entries)
        self.resolver = Resolver(config, ad_list, sanction_list, self.cache, self.query_upstream)
        self.stats = Stats()
        self.request_log = RequestLog(config.log_file)
        # Control commands (bonus part). They are matched case-insensitively
        # and are never processed as domain names.
        self.commands = {
            "stats": self.cmd_stats,
            "reload": self.cmd_reload,
            "cache": self.cmd_cache,
        }

    def load_lists(self):
        return (DomainList.from_file(self.config.ad_list_file),
                DomainList.from_file(self.config.sanction_list_file))

    def query_upstream(self, domain):
        """Step 7 of Figure 1: text protocol to the mock, or real DNS (B6)."""
        cfg = self.config
        query = query_real_dns if cfg.real_dns_enabled else query_text_upstream
        return query(domain, cfg.upstream_ip, cfg.upstream_port, cfg.upstream_timeout_sec)

    # ------------------------------------------------------------ commands
    def cmd_stats(self):
        """B1: request statistics split by decision."""
        print(self.stats.format())

    def cmd_reload(self):
        """B2: re-read both list files from disk without restarting."""
        try:
            ad_list, sanction_list = self.load_lists()
        except ListFileError as exc:
            print("Reload failed: {} (previous lists are kept)".format(exc))
            return
        self.resolver.ad_list = ad_list
        self.resolver.sanction_list = sanction_list
        print("Lists reloaded.")

    def cmd_cache(self):
        """B3: show valid cache entries (expired ones are removed first)."""
        entries = self.cache.entries()
        if not entries:
            print("Cache is empty.")
            return
        for name, ip, remaining in entries:
            print("{} | {} | {}".format(name, ip, remaining))

    # ---------------------------------------------------------------- loop
    def handle_line(self, line):
        """Process one console line. Returns False when the program must stop."""
        text = line.strip()
        command = text.lower()
        if command == "exit":
            print("Bye.")
            return False
        if command in self.commands:
            self.commands[command]()
            print()
            return True
        result = self.resolver.resolve(text)
        self.stats.record(result)
        self.request_log.write(result)
        print(format_result(result))
        print()
        return True

    def run(self):
        print("DNS Proxy ready.")
        print()
        while True:
            try:
                line = input(PROMPT)
                if not self.handle_line(line):
                    return
            except (EOFError, KeyboardInterrupt):
                # Ctrl+D / Ctrl+Z or Ctrl+C: leave as politely as with "exit".
                print()
                print("Bye.")
                return
            except Exception as exc:  # last line of defence: never crash (M8)
                print("Error: {}".format(exc))
                print()


def main():
    try:
        config = load_config(os.path.join(PROGRAM_DIR, CONFIG_FILE_NAME))
        app = DnsProxyApp(config)
    except (ConfigError, ListFileError) as exc:
        print("Config error: {}".format(exc))
        return 1
    app.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
