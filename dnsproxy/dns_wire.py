"""Real DNS over UDP with hand-built binary packets (bonus B6, RFC 1035).

Used only when real_dns_enabled=true. No third-party library is needed: the
query packet is built and the answer is parsed here with the struct module.

Query packet:
    Header (12 bytes): ID | flags (RD=1) | QDCOUNT=1 | ANCOUNT=0 | NSCOUNT=0 | ARCOUNT=0
    Question         : QNAME (length-prefixed labels, ending with 0) | QTYPE=A(1) | QCLASS=IN(1)

Answer handling:
    RCODE 0 and an A record in the Answer section -> OK <first IPv4> <its real TTL>
    RCODE 3 (NXDOMAIN) or RCODE 0 without any A    -> NOT_FOUND
    timeout, other RCODE, malformed/truncated reply -> SERVER_ERROR
"""

import secrets
import socket
import struct

from .upstream import (SERVER_ERROR, STATUS_NOT_FOUND, STATUS_OK, UpstreamAnswer,
                       exchange_udp)

TYPE_A = 1
TYPE_CNAME = 5
CLASS_IN = 1

FLAG_QR = 0x8000          # this message is a response
FLAG_TC = 0x0200          # truncated
FLAG_RD = 0x0100          # recursion desired
RCODE_MASK = 0x000F
RCODE_NOERROR = 0
RCODE_NXDOMAIN = 3

_HEADER = struct.Struct("!HHHHHH")
_QUESTION_TAIL = struct.Struct("!HH")
_RR_FIXED = struct.Struct("!HHIH")    # TYPE, CLASS, TTL, RDLENGTH

MAX_LABEL = 63
MAX_NAME = 253
MAX_POINTER_JUMPS = 32


class DnsFormatError(ValueError):
    """The packet (or the name to encode) is not valid DNS."""


# ------------------------------------------------------------------ encoding
def encode_name(name):
    """example.com -> b'\\x07example\\x03com\\x00'"""
    if len(name) > MAX_NAME:
        raise DnsFormatError("name too long")
    out = bytearray()
    for label in name.split("."):
        raw = label.encode("ascii")
        if not 1 <= len(raw) <= MAX_LABEL:
            raise DnsFormatError("bad label length: {!r}".format(label))
        out.append(len(raw))
        out += raw
    out.append(0)
    return bytes(out)


def build_query(name, query_id, qtype=TYPE_A):
    header = _HEADER.pack(query_id, FLAG_RD, 1, 0, 0, 0)
    return header + encode_name(name) + _QUESTION_TAIL.pack(qtype, CLASS_IN)


# ------------------------------------------------------------------ decoding
def read_name(packet, offset):
    """Read a (possibly compressed) name. Returns (name, offset after the name)."""
    labels = []
    jumps = 0
    end_offset = None
    while True:
        if offset >= len(packet):
            raise DnsFormatError("name runs past end of packet")
        length = packet[offset]
        if length & 0xC0 == 0xC0:                       # compression pointer
            if offset + 1 >= len(packet):
                raise DnsFormatError("truncated pointer")
            jumps += 1
            if jumps > MAX_POINTER_JUMPS:
                raise DnsFormatError("pointer loop")
            if end_offset is None:
                end_offset = offset + 2
            offset = ((length & 0x3F) << 8) | packet[offset + 1]
            continue
        if length & 0xC0:
            raise DnsFormatError("unsupported label type")
        offset += 1
        if length == 0:
            break
        if offset + length > len(packet):
            raise DnsFormatError("label runs past end of packet")
        labels.append(packet[offset:offset + length].decode("ascii", errors="replace"))
        offset += length
    return ".".join(labels), (end_offset if end_offset is not None else offset)


def parse_response(packet, query_id):
    """Turn a DNS response into an UpstreamAnswer (see module docstring)."""
    if len(packet) < _HEADER.size:
        raise DnsFormatError("packet shorter than header")
    rid, flags, qdcount, ancount, _nscount, _arcount = _HEADER.unpack_from(packet, 0)
    if rid != query_id or not flags & FLAG_QR:
        raise DnsFormatError("not a response to our query")

    rcode = flags & RCODE_MASK
    if rcode == RCODE_NXDOMAIN:
        return UpstreamAnswer(STATUS_NOT_FOUND)
    if rcode != RCODE_NOERROR:
        return SERVER_ERROR

    offset = _HEADER.size
    for _ in range(qdcount):                            # skip the echoed question
        _, offset = read_name(packet, offset)
        offset += _QUESTION_TAIL.size

    for _ in range(ancount):
        _, offset = read_name(packet, offset)
        if offset + _RR_FIXED.size > len(packet):
            raise DnsFormatError("truncated resource record")
        rtype, rclass, ttl, rdlength = _RR_FIXED.unpack_from(packet, offset)
        offset += _RR_FIXED.size
        if offset + rdlength > len(packet):
            raise DnsFormatError("truncated rdata")
        if rtype == TYPE_A and rclass == CLASS_IN and rdlength == 4:
            ip = socket.inet_ntoa(packet[offset:offset + 4])
            if ttl & 0x80000000:                        # RFC 2181: treat as zero
                ttl = 0
            return UpstreamAnswer(STATUS_OK, ip, ttl)
        offset += rdlength                              # e.g. a CNAME before the A

    if flags & FLAG_TC:
        return SERVER_ERROR                             # answer did not fit in UDP
    return UpstreamAnswer(STATUS_NOT_FOUND)             # NOERROR but no A (NoAnswer)


# -------------------------------------------------------------------- client
def query_real_dns(domain, server_ip, server_port, timeout):
    """Ask a real DNS server (e.g. 8.8.8.8:53) for the A record of *domain*."""
    query_id = secrets.randbits(16)
    try:
        packet = build_query(domain, query_id)
    except (DnsFormatError, UnicodeEncodeError):
        return SERVER_ERROR

    def is_our_answer(data):
        return len(data) >= 2 and struct.unpack_from("!H", data, 0)[0] == query_id

    data = exchange_udp(packet, (server_ip, server_port), timeout, accept=is_our_answer)
    if data is None:
        return SERVER_ERROR
    try:
        return parse_response(data, query_id)
    except (DnsFormatError, struct.error):
        return SERVER_ERROR
