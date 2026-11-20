"""Request statistics for the `stats` command (bonus B1).

Every processed domain request (not control commands) falls into exactly one
bucket, so the buckets always add up to Total:
    AD_BLOCK  - answered from the ad list
    SANCTION  - answered from the sanction list
    CACHE     - answered from the local cache
    UPSTREAM  - answered by Upstream (OK or NOT_FOUND)
    ERRORS    - SERVER_ERROR (Upstream unreachable / bad reply) or INVALID_INPUT
"""

from .resolver import (SOURCE_AD_BLOCK, SOURCE_CACHE, SOURCE_SANCTION,
                       SOURCE_UPSTREAM, STATUS_INVALID_INPUT)
from .upstream import STATUS_SERVER_ERROR

BUCKETS = ("AD_BLOCK", "SANCTION", "CACHE", "UPSTREAM", "ERRORS")


class Stats:
    def __init__(self):
        self.total = 0
        self.counts = dict.fromkeys(BUCKETS, 0)

    def record(self, result):
        self.total += 1
        if result.status in (STATUS_SERVER_ERROR, STATUS_INVALID_INPUT):
            bucket = "ERRORS"
        elif result.source in (SOURCE_AD_BLOCK, SOURCE_SANCTION, SOURCE_CACHE, SOURCE_UPSTREAM):
            bucket = result.source
        else:
            bucket = "ERRORS"
        self.counts[bucket] += 1

    def format(self):
        parts = ["Total: {}".format(self.total)]
        parts += ["{}: {}".format(name, self.counts[name]) for name in BUCKETS]
        return " | ".join(parts)
