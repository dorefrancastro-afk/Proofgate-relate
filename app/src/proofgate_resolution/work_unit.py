"""Capture logical time and persisted knowledge in the owner's transaction."""

from dataclasses import dataclass
from datetime import datetime, timezone

from proofgate.commands import CommandRejected


def _trusted_time(clock):
    instant = clock()
    if not isinstance(instant, datetime) or instant.utcoffset() is None:
        raise ValueError("Logical clock is unavailable")
    return instant.astimezone(timezone.utc)


@dataclass(frozen=True)
class WorkCut:
    effective_at: datetime
    recorded_sequence: int


def owner_cut(reader, clock) -> WorkCut:
    # The first native query establishes the transaction snapshot before the clock.
    sequence = reader.cutoff()
    try:
        effective_at = _trusted_time(clock)
    except Exception as error:
        raise CommandRejected("CLOCK_UNAVAILABLE") from error
    return WorkCut(effective_at, sequence)
