"""Field-level condition matchers.

Each operator is a small, total function of (event value, target) -> bool. Kept
deliberately explicit and auditable — a detection engineer should be able to read
exactly why a rule fired, the same reason an accreditor accepts a lexical rule
over an opaque model.
"""
from __future__ import annotations

import re
from typing import Any


def _s(v: Any) -> str:
    return "" if v is None else str(v)


OPS = {
    "eq":        lambda v, t: _s(v).lower() == _s(t).lower(),
    "ne":        lambda v, t: _s(v).lower() != _s(t).lower(),
    "contains":  lambda v, t: _s(t) in _s(v),
    "icontains": lambda v, t: _s(t).lower() in _s(v).lower(),
    "startswith": lambda v, t: _s(v).lower().startswith(_s(t).lower()),
    "endswith":  lambda v, t: _s(v).lower().endswith(_s(t).lower()),
    "regex":     lambda v, t: re.search(t, _s(v), re.IGNORECASE) is not None,
    "in":        lambda v, t: _s(v).lower() in {_s(x).lower() for x in t},
    "gt":        lambda v, t: _num(v) is not None and _num(v) > float(t),
    "lt":        lambda v, t: _num(v) is not None and _num(v) < float(t),
    "exists":    lambda v, t: (v is not None) == bool(t),
}


def _num(v: Any) -> float | None:
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def match_condition(event: dict, cond: dict) -> bool:
    """Evaluate one field condition: {field, op, value}."""
    op = cond.get("op", "eq")
    if op not in OPS:
        raise ValueError(f"unknown operator: {op!r}")
    return OPS[op](event.get(cond["field"]), cond.get("value"))
