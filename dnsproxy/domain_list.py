"""Ad / sanction list files (spec section 5.2).

* One domain per line; leading/trailing spaces are removed.
* Blank lines and lines starting with # are ignored.
* Every entry is normalized; subdomains match automatically ('*' is not supported).
* An invalid line is skipped with "Warning: bad line in <file>: <line>".
"""

import os

from .domain_utils import is_valid_domain, normalize_domain, parent_suffixes


class ListFileError(Exception):
    """Raised when a list file cannot be read at all."""


class DomainList:
    def __init__(self, entries=()):
        self._entries = set(entries)

    def __len__(self):
        return len(self._entries)

    def __contains__(self, name):
        return self.matches(name)

    def matches(self, name):
        """True if the normalized *name* equals an entry or is a subdomain of one."""
        return any(suffix in self._entries for suffix in parent_suffixes(name))

    @classmethod
    def from_file(cls, path, warn=print):
        """Load a list file. *warn* receives one message per bad line."""
        try:
            with open(path, "r", encoding="utf-8") as handle:
                lines = handle.readlines()
        except FileNotFoundError:
            raise ListFileError("list file not found: {}".format(path))
        except (OSError, UnicodeDecodeError) as exc:
            raise ListFileError("cannot read list file {} ({})".format(path, exc))

        file_name = os.path.basename(path)
        entries = set()
        for raw in lines:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if not is_valid_domain(line):
                warn("Warning: bad line in {}: {}".format(file_name, line))
                continue
            entries.add(normalize_domain(line))
        return cls(entries)
