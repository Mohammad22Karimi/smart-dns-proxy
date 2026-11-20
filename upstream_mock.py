#!/usr/bin/env python3
"""Mock Upstream server for the DNS Proxy project (text protocol over UDP).

Protocol (one UDP datagram per message):
    Proxy -> Upstream : QUERY <domain>
    Upstream -> Proxy : OK <ip> <ttl>   |   NOT_FOUND

Rules required by the project specification:
    * missing.example.net  -> NOT_FOUND
    * any other domain     -> OK 198.51.100.7 5
    * every received message is printed as
          Request #N: <domain> -> <reply>
      (N starts at 1), so it is visible whether the proxy contacted us.

The listening port is fixed at 5354 (allowed by the specification for this
program only). Two optional flags exist purely to make extra demos possible
and do not change the default behaviour:
    --ttl SECONDS   TTL put in OK replies (default 5; e.g. 30 for the B5 demo)
    --delay SECONDS wait before replying (to demonstrate the proxy timeout)
"""

import argparse
import socket
import sys
import time

LISTEN_IP = "127.0.0.1"
LISTEN_PORT = 5354
ANSWER_IP = "198.51.100.7"
DEFAULT_TTL = 5
NOT_FOUND_DOMAINS = {"missing.example.net"}
BUFFER_SIZE = 4096


def build_reply(message, ttl):
    """Return (domain_for_log, reply_text) for one received message."""
    parts = message.strip().split()
    if len(parts) != 2 or parts[0] != "QUERY":
        return message.strip() or "(empty)", "ERROR bad request"
    domain = parts[1]
    if domain in NOT_FOUND_DOMAINS:
        return domain, "NOT_FOUND"
    return domain, "OK {} {}".format(ANSWER_IP, ttl)


def parse_args(argv):
    parser = argparse.ArgumentParser(description="Mock Upstream for the DNS Proxy project")
    parser.add_argument("--ttl", type=int, default=DEFAULT_TTL,
                        help="TTL returned in OK replies (default: %(default)s)")
    parser.add_argument("--delay", type=float, default=0.0,
                        help="seconds to wait before each reply (default: 0)")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind((LISTEN_IP, LISTEN_PORT))
    except OSError as exc:
        print("Cannot listen on {}:{} ({})".format(LISTEN_IP, LISTEN_PORT, exc))
        return 1

    print("Upstream mock listening on {}:{} (UDP). Press Ctrl+C to stop.".format(
        LISTEN_IP, LISTEN_PORT), flush=True)
    counter = 0
    try:
        while True:
            try:
                data, client = sock.recvfrom(BUFFER_SIZE)
            except ConnectionResetError:
                # Windows reports ICMP "port unreachable" from an old reply here.
                continue
            counter += 1
            text = data.decode("utf-8", errors="replace")
            domain, reply = build_reply(text, args.ttl)
            if args.delay > 0:
                time.sleep(args.delay)
            try:
                sock.sendto(reply.encode("utf-8"), client)
            except OSError:
                pass
            print("Request #{}: {} -> {}".format(counter, domain, reply), flush=True)
    except KeyboardInterrupt:
        print("\nUpstream mock stopped.")
    finally:
        sock.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
