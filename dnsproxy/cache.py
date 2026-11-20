"""Local TTL cache (spec section 6.3).

* Key: the normalized domain name.
* Only OK answers from Upstream whose TTL is greater than zero are stored,
  together with the IP, the TTL and the moment they were received.
* remaining = TTL - whole seconds elapsed since storing. An entry is valid
  while remaining >= 1; otherwise it is expired, is never used, and the next
  request goes to Upstream again and replaces it.
"""

import time
from dataclasses import dataclass


@dataclass
class CacheEntry:
    ip: str
    ttl: int
    stored_at: float

    def remaining(self, now):
        return self.ttl - int(now - self.stored_at)


class DnsCache:
    def __init__(self, clock=time.monotonic):
        self._clock = clock
        self._entries = {}

    def __len__(self):
        return len(self._entries)

    def get(self, name):
        """Return (ip, remaining_ttl) for a valid entry, or None (miss/expired)."""
        entry = self._entries.get(name)
        if entry is None:
            return None
        remaining = entry.remaining(self._clock())
        if remaining < 1:
            del self._entries[name]
            return None
        return entry.ip, remaining

    def put(self, name, ip, ttl):
        """Store an OK answer. Answers with TTL <= 0 are not cached."""
        if ttl <= 0:
            return False
        self._entries[name] = CacheEntry(ip, ttl, self._clock())
        return True
