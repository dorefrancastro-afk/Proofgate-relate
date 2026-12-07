"""Load the sealed PG-04 envelope for local simulation only."""

from dataclasses import dataclass
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path


_PLAN_SHA = '8fd0b944c48f82d8b5aa3b2ebe2fa7b4fc82e89fb446ebb82eacbb230fdb023c'


@dataclass(frozen=True)
class OfflinePlan:
    digest: str
    max_runs: int
    max_generations: int
    max_total_generations: int
    max_tools: int
    seconds: int
    max_estimated_input: int
    max_accounted_input: int
    max_output: int
    reserve_microusd: int
    cap_microusd: int


def load_plan():
    path = Path(__file__).resolve().parents[3] / 'pg04' / 'decision.json'
    raw = path.read_bytes()
    if sha256(raw).hexdigest() != _PLAN_SHA:
        raise ValueError('OFFLINE_PLAN_MISMATCH')
    decision = json.loads(raw)
    limits = decision['limits']
    rates = decision['recommended']['long_context_usd_per_million']
    reserve = (Decimal(rates['input']) * limits['reserved_input_tokens']
               + Decimal(rates['output']) * limits['max_output_tokens_including_reasoning'])
    cap = Decimal(decision['budget']['proposed_usd_ceiling_total']) * 1_000_000
    return OfflinePlan(
        _PLAN_SHA, limits['max_runs'], limits['max_generations_per_run'],
        limits['max_generations_total'], limits['max_tools_per_run'], limits['max_seconds_per_run'],
        limits['max_estimated_input_tokens'], limits['reserved_input_tokens'],
        limits['max_output_tokens_including_reasoning'], int(reserve), int(cap),
    )
