"""Shared closed/open validity window for sources and grants."""
from datetime import datetime

from proofgate_graph.commands import SourceVersionRecord
from proofgate_graph.validation import utc_time


def interval(version: SourceVersionRecord) -> tuple[datetime, datetime | None]:
    start = utc_time(version.valid_from)
    end = utc_time(version.valid_to) if version.valid_to is not None else None
    if end is not None and end <= start:
        raise ValueError("Invalid validity interval")
    return start, end
