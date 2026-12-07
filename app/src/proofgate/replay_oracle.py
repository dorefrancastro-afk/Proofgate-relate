"""Compare observed replay phases with the independent PG-03 expectations."""

from collections.abc import Iterable, Mapping


_SCHEMA = "proofgate.fixture.expected.v1"
_PHASES = frozenset({"baseline", "v2-pending", "v2-revalidated", "alfa-pending", "alfa-revalidated"})


class ScenarioMismatch(ValueError):
    def __init__(self, phase, differences, *, expected=None, observed=None):
        self.phase = phase
        self.differences = differences
        self.expected = {} if expected is None else expected
        self.observed = {} if observed is None else observed
        fields = ", ".join(sorted(differences))
        super().__init__(f"El replay de {phase} difiere del oráculo en {fields}.")


def _phase_data(oracle, phase):
    if not isinstance(phase, str) or phase not in _PHASES:
        raise ScenarioMismatch(phase, {"phase": "fase desconocida"})
    if not isinstance(oracle, Mapping) or oracle.get("schema_version") != _SCHEMA:
        raise ScenarioMismatch(phase, {"schema_version": "versión de oráculo inválida"})
    observations = oracle.get("observations")
    data = observations.get(phase) if isinstance(observations, Mapping) else None
    if not isinstance(data, Mapping):
        raise ScenarioMismatch(phase, {"phase": "fase ausente en el oráculo"})
    return data


def _text(phase, field, value):
    if not isinstance(value, str) or not value.strip():
        raise ScenarioMismatch(phase, {field: "se requiere texto no vacío"})
    return value


def _names(phase, field, values):
    if not isinstance(values, Iterable) or isinstance(values, (str, bytes, Mapping)):
        raise ScenarioMismatch(phase, {field: "se requiere una colección de identificadores"})
    names = [_text(phase, field, value) for value in values]
    if len(names) != len(set(names)):
        raise ScenarioMismatch(phase, {field: "hay identificadores duplicados"})
    return sorted(names)


def _by_order(phase, field, values, normalize):
    if not isinstance(values, Mapping):
        raise ScenarioMismatch(phase, {field: "se requiere un mapa por orden"})
    records = {
        _text(phase, field, order): normalize(phase, field, value)
        for order, value in values.items()
    }
    return dict(sorted(records.items()))


def _coverage(phase, raw, coverage, *, compares_impact):
    if coverage is None and not compares_impact:
        return {}, {}
    field = "coverage"
    expected = {field: _text(phase, field, raw.get(field))}
    observed = {field: coverage}
    if expected != observed or (compares_impact and coverage != "COMPLETE"):
        details = {field: {"expected": expected[field], "observed": coverage}}
        raise ScenarioMismatch(phase, details, expected=expected, observed=observed)
    return expected, observed


def _expected_observed(raw, phase, statuses, impact_orders, coverage, reason_codes):
    expected, observed = _coverage(phase, raw, coverage, compares_impact=impact_orders is not None)
    expected["statuses"] = _by_order(phase, "statuses", raw.get("statuses"), _text)
    observed["statuses"] = _by_order(phase, "statuses", statuses, _text)
    if impact_orders is not None:
        field = "impacted_order_ids"
        expected[field] = _names(phase, field, raw.get(field))
        observed[field] = _names(phase, field, impact_orders)
    if reason_codes is not None:
        field = "reason_codes"
        expected[field] = _by_order(phase, field, raw.get("reason_codes_required"), _names)
        observed[field] = _by_order(phase, field, reason_codes, _names)
    return expected, observed


def _missing_reasons(expected, observed):
    missing = {}
    for order, codes in expected.items():
        absent = set(codes).difference(observed.get(order, ()))
        if absent:
            missing[order] = sorted(absent)
    return missing


def _differences(expected, observed):
    differences = {
        field: {"expected": target, "observed": observed[field]}
        for field, target in expected.items()
        if field != "reason_codes" and target != observed[field]
    }
    if "reason_codes" in expected:
        if missing := _missing_reasons(expected["reason_codes"], observed["reason_codes"]):
            differences["reason_codes"] = missing
        if unknown := sorted(observed["reason_codes"].keys() - expected["statuses"].keys()):
            differences["reason_order_ids"] = unknown
    return differences


def compare_phase(oracle, phase, *, statuses, impact_orders=None, coverage=None, reason_codes=None):
    """Assert supplied per-order facts and return a JSON-ready comparison record."""
    raw = _phase_data(oracle, phase)
    expected, observed = _expected_observed(raw, phase, statuses, impact_orders, coverage, reason_codes)
    if differences := _differences(expected, observed):
        raise ScenarioMismatch(phase, differences, expected=expected, observed=observed)
    return {"phase": phase, "matched": True, "expected": expected, "observed": observed}
