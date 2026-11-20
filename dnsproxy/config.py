"""Reading and validating config.txt (spec section 5.1).

Every value the program needs comes from this file; nothing (IP, port, path)
is hard-coded elsewhere. Any problem raises ConfigError, which the main
program prints as "Config error: ..." before stopping.
"""

import os
import re
from dataclasses import dataclass
from typing import Optional

CONFIG_FILE_NAME = "config.txt"

_IPV4_PART = re.compile(r"^[0-9]{1,3}$")
_INTEGER = re.compile(r"^[0-9]+$")
_NUMBER = re.compile(r"^[0-9]+(\.[0-9]+)?$")


class ConfigError(Exception):
    """Raised when config.txt is missing or contains an invalid value."""


@dataclass
class Config:
    upstream_ip: str
    upstream_port: int
    upstream_timeout_sec: float
    sinkhole_ip: str
    proxy_ip: str
    local_ttl: int
    ad_list_file: str
    sanction_list_file: str
    cache_enabled: bool
    log_file: str = "log.txt"
    cache_max_entries: Optional[int] = None
    real_dns_enabled: bool = False


# ---------------------------------------------------------------- validators
def is_valid_ipv4(text):
    parts = text.split(".")
    if len(parts) != 4:
        return False
    return all(_IPV4_PART.match(p) and int(p) <= 255 for p in parts)


def _parse_ipv4(key, value):
    if not is_valid_ipv4(value):
        raise ConfigError("{} must be an IPv4 address (got '{}')".format(key, value))
    return value


def _parse_port(key, value):
    if not _INTEGER.match(value) or not 1 <= int(value) <= 65535:
        raise ConfigError("{} must be a port number 1-65535 (got '{}')".format(key, value))
    return int(value)


def _parse_positive_seconds(key, value):
    if not _NUMBER.match(value) or float(value) <= 0:
        raise ConfigError("{} must be a positive number of seconds (got '{}')".format(key, value))
    return float(value)


def _parse_non_negative_int(key, value):
    if not _INTEGER.match(value):
        raise ConfigError("{} must be a non-negative integer (got '{}')".format(key, value))
    return int(value)


def _parse_positive_int(key, value):
    if not _INTEGER.match(value) or int(value) < 1:
        raise ConfigError("{} must be a positive integer (got '{}')".format(key, value))
    return int(value)


def _parse_bool(key, value):
    lowered = value.lower()
    if lowered not in ("true", "false"):
        raise ConfigError("{} must be true or false (got '{}')".format(key, value))
    return lowered == "true"


def _parse_path(key, value):
    if not value:
        raise ConfigError("{} must not be empty".format(key))
    return value


# key -> (parser, default). A default of _REQUIRED means the key is mandatory.
_REQUIRED = object()
SCHEMA = {
    "upstream_ip": (_parse_ipv4, _REQUIRED),
    "upstream_port": (_parse_port, _REQUIRED),
    "upstream_timeout_sec": (_parse_positive_seconds, 2.0),
    "sinkhole_ip": (_parse_ipv4, _REQUIRED),
    "proxy_ip": (_parse_ipv4, _REQUIRED),
    "local_ttl": (_parse_non_negative_int, 60),
    "ad_list_file": (_parse_path, _REQUIRED),
    "sanction_list_file": (_parse_path, _REQUIRED),
    "cache_enabled": (_parse_bool, True),
    "log_file": (_parse_path, "log.txt"),                 # bonus B4
    "cache_max_entries": (_parse_positive_int, None),     # bonus B5 (None = unlimited)
    "real_dns_enabled": (_parse_bool, False),             # bonus B6
}


# ------------------------------------------------------------------ loading
def read_key_values(path):
    """Read key=value lines; blank lines and lines starting with # are skipped."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            lines = handle.readlines()
    except FileNotFoundError:
        raise ConfigError("{} not found ({})".format(os.path.basename(path), path))
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError("cannot read {} ({})".format(path, exc))

    values = {}
    for number, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ConfigError("line {} is not in key=value form: {}".format(number, line))
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip()
        if not key:
            raise ConfigError("line {} has an empty key: {}".format(number, line))
        if key in values:
            raise ConfigError("key '{}' is defined more than once (line {})".format(key, number))
        values[key] = value
    return values


def load_config(path):
    """Load and validate the configuration file at *path*.

    Relative file paths are resolved against the folder of config.txt,
    so the program works no matter which directory it is started from.
    """
    raw = read_key_values(path)
    base_dir = os.path.dirname(os.path.abspath(path))

    unknown = sorted(set(raw) - set(SCHEMA))
    if unknown:
        raise ConfigError("unknown key(s): {}".format(", ".join(unknown)))

    parsed = {}
    for key, (parser, default) in SCHEMA.items():
        if key in raw:
            parsed[key] = parser(key, raw[key])
        elif default is _REQUIRED:
            raise ConfigError("required key '{}' is missing".format(key))
        else:
            parsed[key] = default

    for key in ("ad_list_file", "sanction_list_file", "log_file"):
        if not os.path.isabs(parsed[key]):
            parsed[key] = os.path.join(base_dir, parsed[key])

    return Config(**parsed)
