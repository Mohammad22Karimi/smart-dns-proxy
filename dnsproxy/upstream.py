"""Talking to the Upstream with the text protocol over UDP (spec section 6.2).

    1. create a UDP socket
    2. set its timeout to upstream_timeout_sec
    3. send "QUERY <domain>" to (upstream_ip, upstream_port)
    4. wait for the reply; on timeout or any error -> SERVER_ERROR (no retry)
    5. "OK <ip> <ttl>" or "NOT_FOUND"; anything else counts as SERVER_ERROR
"""

import re
import socket
import time
from dataclasses import dataclass
from typing import Optional

from .config import is_valid_ipv4

STATUS_OK = "OK"
STATUS_NOT_FOUND = "NOT_FOUND"
STATUS_SERVER_ERROR = "SERVER_ERROR"

_TTL = re.compile(r"^[0-9]+$")
BUFFER_SIZE = 4096


@dataclass
class UpstreamAnswer:
    status: str
    ip: Optional[str] = None
    ttl: Optional[int] = None


SERVER_ERROR = UpstreamAnswer(STATUS_SERVER_ERROR)


def parse_reply(text):
    """Turn the Upstream reply text into an UpstreamAnswer."""
    parts = text.strip().split()
    if len(parts) == 3 and parts[0] == "OK" and is_valid_ipv4(parts[1]) and _TTL.match(parts[2]):
        return UpstreamAnswer(STATUS_OK, parts[1], int(parts[2]))
    if parts == ["NOT_FOUND"]:
        return UpstreamAnswer(STATUS_NOT_FOUND)
    return SERVER_ERROR


def exchange_udp(payload, server, timeout, accept=None):
    """Send one datagram to *server* and return the first reply from it.

    Returns None on timeout or socket error. Exactly one send, no retries.
    Replies from any other address are ignored, and on Windows the
    ConnectionResetError caused by an ICMP "port unreachable" (Upstream not
    running) is ignored as well, so a closed Upstream always results in the
    configured timeout, the same on every operating system.
    A fresh socket is used per request, so a late reply to an earlier
    (timed-out) request can never be mistaken for the current answer.
    *accept(data)* may reject packets that are not the expected answer
    (used by the binary DNS client to check the transaction ID).
    """
    deadline = time.monotonic() + timeout
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.sendto(payload, server)
            while True:
                left = deadline - time.monotonic()
                if left <= 0:
                    return None
                sock.settimeout(left)
                try:
                    data, sender = sock.recvfrom(BUFFER_SIZE)
                except ConnectionResetError:
                    continue
                if sender[0] == server[0] and sender[1] == server[1]:
                    if accept is None or accept(data):
                        return data
    except socket.timeout:
        return None
    except OSError:
        return None


def query_text_upstream(domain, ip, port, timeout):
    """Ask the (mock) Upstream about *domain* using "QUERY <domain>"."""
    data = exchange_udp("QUERY {}".format(domain).encode("ascii"), (ip, port), timeout)
    if data is None:
        return SERVER_ERROR
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return SERVER_ERROR
    return parse_reply(text)
