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
from dnsproxy.domain_list import DomainList, ListFileError
from dnsproxy.resolver import Resolver, format_result
from dnsproxy.upstream import query_text_upstream

PROMPT = "Enter domain (or exit): "
PROGRAM_DIR = os.path.dirname(os.path.abspath(__file__))


class DnsProxyApp:
    def __init__(self, config):
        self.config = config
        ad_list = DomainList.from_file(config.ad_list_file)
        sanction_list = DomainList.from_file(config.sanction_list_file)
        self.resolver = Resolver(config, ad_list, sanction_list, DnsCache(), self.query_upstream)

    def query_upstream(self, domain):
        cfg = self.config
        return query_text_upstream(domain, cfg.upstream_ip, cfg.upstream_port,
                                   cfg.upstream_timeout_sec)

    def handle_line(self, line):
        """Process one console line. Returns False when the program must stop."""
        text = line.strip()
        if text.lower() == "exit":
            print("Bye.")
            return False
        print(format_result(self.resolver.resolve(text)))
        print()
        return True

    def run(self):
        print("DNS Proxy ready.")
        print()
        while True:
            try:
                line = input(PROMPT)
            except (EOFError, KeyboardInterrupt):
                print()
                print("Bye.")
                return
            if not self.handle_line(line):
                return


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
