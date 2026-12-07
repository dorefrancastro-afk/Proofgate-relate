"""Count shared evaluator calls during isolated serial benchmark samples."""

from contextlib import ExitStack, contextmanager
from functools import wraps
from threading import Lock
from unittest.mock import patch

from proofgate_evaluation import planning as evaluation
from proofgate_revalidation import planning as revalidation, retention


_RULES = (*evaluation._SOURCE_CHECKS, "payload", "distinct_approvals", "operation")
_PHASES = {"instrumentation": "baseline", "review": "review", "final_control": "final_control"}
_SERIAL = Lock()


def _wrapped(original, rule, sample):
    @wraps(original)
    def counted(*args, **kwargs):
        phase = _PHASES[sample["active_phase"]]
        sample["predicate_calls_by_phase"][phase][rule] += 1
        return original(*args, **kwargs)

    return counted


def _bindings():
    return (
        (evaluation, "check_amount", "payload"),
        (revalidation, "check_amount", "payload"),
        (evaluation, "_approval_check", "distinct_approvals"),
        (retention, "_approval_check", "distinct_approvals"),
        (evaluation, "_operation_check", "operation"),
    )


@contextmanager
def count_checks(sample):
    """Apply identical per-call instrumentation to the native worker of each strategy."""
    sample["predicate_calls_by_phase"] = {phase: dict.fromkeys(_RULES, 0) for phase in _PHASES.values()}
    with _SERIAL, ExitStack() as stack:
        # PG11, PG13 and retention share the existing map. Preserve that object and restore its entries.
        sources = {rule: _wrapped(function, rule, sample) for rule, function in evaluation._SOURCE_CHECKS.items()}
        stack.enter_context(patch.dict(evaluation._SOURCE_CHECKS, sources))
        for module, name, rule in _bindings():
            stack.enter_context(patch.object(module, name, _wrapped(getattr(module, name), rule, sample)))
        try:
            yield
        finally:
            sample["recalculated_checks"] = sum(sample["predicate_calls_by_phase"]["review"].values())
