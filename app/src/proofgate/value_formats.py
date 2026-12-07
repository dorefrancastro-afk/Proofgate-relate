"""Primitive value formats shared by packs and graph bindings."""

import re
from datetime import datetime, timezone


def utc_time(value: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise ValueError("UTC timestamp required")
    instant = datetime.fromisoformat(value)
    if instant.tzinfo != timezone.utc:
        raise ValueError("UTC timestamp required")
    return instant


def hex_digest(value, size):
    if type(value) is not str or re.fullmatch(r"[0-9a-f]{%d}" % size, value) is None:
        raise ValueError("An evidence digest has invalid hexadecimal length or characters")
