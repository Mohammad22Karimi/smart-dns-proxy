"""The decision pipeline of Figure 1 and the 5-line result block (sections 3 and 6.1).

Order of checks (the first one that applies decides; later stages never
override an earlier one):
    1. valid input?        no  -> NONE / INVALID_INPUT
    2. normalize name
    3. in ad list?         yes -> AD_BLOCK / OK / sinkhole_ip / local_ttl
    4. in sanction list?   yes -> SANCTION / OK / proxy_ip / local_ttl
    5. valid cache entry?  yes -> CACHE / OK / cached ip / remaining seconds
    6. ask Upstream        -> UPSTREAM / OK | NOT_FOUND | SERVER_ERROR
       (OK answers are stored in the cache when cache_enabled=true)
"""

from dataclasses import dataclass
from typing import Optional

from .domain_utils import is_valid_domain, normalize_domain
from .upstream import STATUS_NOT_FOUND, STATUS_OK, STATUS_SERVER_ERROR

SOURCE_AD_BLOCK = "AD_BLOCK"
SOURCE_SANCTION = "SANCTION"
SOURCE_CACHE = "CACHE"
SOURCE_UPSTREAM = "UPSTREAM"
SOURCE_NONE = "NONE"

STATUS_INVALID_INPUT = "INVALID_INPUT"


@dataclass
class Result:
    domain: str
    source: str
    status: str
    ip: Optional[str] = None
    ttl: Optional[int] = None


def format_result(result):
    """The exact 5-line block of section 6.1 (missing IP/TTL are printed as '-')."""
    return "\n".join([
        "Domain : {}".format(result.domain if result.domain else "(empty)"),
        "Source : {}".format(result.source),
        "Status : {}".format(result.status),
        "IP : {}".format(result.ip if result.ip is not None else "-"),
        "TTL : {}".format(result.ttl if result.ttl is not None else "-"),
    ])


class Resolver:
    def __init__(self, config, ad_list, sanction_list, cache, upstream_query):
        """*upstream_query(domain)* must return an upstream.UpstreamAnswer."""
        self.config = config
        self.ad_list = ad_list
        self.sanction_list = sanction_list
        self.cache = cache
        self.upstream_query = upstream_query

    def resolve(self, text):
        """Process one (already stripped) console line that is not a command."""
        if not is_valid_domain(text):
            return Result(text, SOURCE_NONE, STATUS_INVALID_INPUT)

        name = normalize_domain(text)
        cfg = self.config

        if self.ad_list.matches(name):
            return Result(name, SOURCE_AD_BLOCK, STATUS_OK, cfg.sinkhole_ip, cfg.local_ttl)

        if self.sanction_list.matches(name):
            return Result(name, SOURCE_SANCTION, STATUS_OK, cfg.proxy_ip, cfg.local_ttl)

        if cfg.cache_enabled:
            hit = self.cache.get(name)
            if hit is not None:
                ip, remaining = hit
                return Result(name, SOURCE_CACHE, STATUS_OK, ip, remaining)

        try:
            answer = self.upstream_query(name)
        except Exception:  # never crash because of the network (M8)
            answer = None

        if answer is not None and answer.status == STATUS_OK:
            if cfg.cache_enabled:
                self.cache.put(name, answer.ip, answer.ttl)
            return Result(name, SOURCE_UPSTREAM, STATUS_OK, answer.ip, answer.ttl)
        if answer is not None and answer.status == STATUS_NOT_FOUND:
            return Result(name, SOURCE_UPSTREAM, STATUS_NOT_FOUND)
        return Result(name, SOURCE_UPSTREAM, STATUS_SERVER_ERROR)
