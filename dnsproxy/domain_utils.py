"""Domain name validation, normalization and matching (spec sections 4 and 6)."""

import string

# Only English letters, digits, hyphen and dot are allowed.
_ALLOWED_CHARS = frozenset(string.ascii_letters + string.digits + "-.")


def is_valid_domain(text):
    """Return True if *text* is a valid domain according to the specification.

    A valid input:
      * is not empty,
      * contains only English letters, digits, '-' and '.',
      * does not start with a dot,
      * has no two consecutive dots (so only a single trailing dot is allowed).
    """
    if not text:
        return False
    if any(ch not in _ALLOWED_CHARS for ch in text):
        return False
    if text.startswith("."):
        return False
    if ".." in text:
        return False
    return True


def normalize_domain(text):
    """Lower-case the name and remove one trailing dot (ADS.Example.COM. -> ads.example.com)."""
    name = text.lower()
    if name.endswith("."):
        name = name[:-1]
    return name


def domain_matches(name, entry):
    """Matching rule of section 4 (both arguments must already be normalized).

    match = (name == entry) OR (name ends with "." + entry)

    The comparison is done on whole labels, so notexample.com does NOT match
    example.com, but a.example.com does.
    """
    return name == entry or name.endswith("." + entry)


def parent_suffixes(name):
    """Yield the name itself and every parent domain of it.

    a.b.example.com -> a.b.example.com, b.example.com, example.com, com

    A name matches a list entry exactly when one of these suffixes is equal
    to that entry, which lets lists use O(1) set lookups instead of scanning
    every entry.
    """
    current = name
    while True:
        yield current
        dot = current.find(".")
        if dot == -1:
            return
        current = current[dot + 1:]
