"""Detection engine: evaluate an event stream against rules.

Two rule kinds:
  * stateless — the event alone decides (process/command-line/network signatures).
  * aggregation — a sliding time window over grouped events crosses a threshold
    (e.g. >=5 failed logons per (user, host) in 120s -> brute force).

Events are assumed roughly time-ordered; the engine keeps per-group timestamp
deques and evicts anything older than the window. This is O(events x rules) with
O(window) memory per active group — fine to high event rates, and the shape a
real SIEM correlation layer takes before a stateful stream processor.
"""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

from .rules import Rule, load_rules


@dataclass
class Detection:
    event_id: str
    rule_id: str
    technique: str
    tactic: str
    severity: str
    title: str


def _ts(event: dict) -> float:
    raw = event.get("ts")
    if raw is None:
        return 0.0
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00")).timestamp()
    except (ValueError, AttributeError):
        return 0.0


class Engine:
    def __init__(self, rules: list[Rule]) -> None:
        self.rules = rules
        # per (rule_id, group_key) -> deque[timestamp] for aggregation rules
        self._windows: dict[tuple, deque] = defaultdict(deque)

    @classmethod
    def from_dir(cls, rules_dir: Path) -> Engine:
        return cls(load_rules(rules_dir))

    def _group_key(self, rule: Rule, event: dict) -> tuple:
        return tuple(event.get(k) for k in rule.aggregation.group_by)

    def evaluate(self, event: dict) -> list[Detection]:
        hits: list[Detection] = []
        now = _ts(event)
        for rule in self.rules:
            if not rule.matches(event):
                continue
            if rule.aggregation is None:
                hits.append(self._detection(rule, event))
                continue
            # aggregation: push into the group's window, evict stale, test threshold
            key = (rule.id, self._group_key(rule, event))
            win = self._windows[key]
            win.append(now)
            horizon = now - rule.aggregation.window_seconds
            while win and win[0] < horizon:
                win.popleft()
            if len(win) >= rule.aggregation.threshold:
                hits.append(self._detection(rule, event))
                win.clear()  # fire once per burst, not once per subsequent event
        return hits

    def run(self, events: list[dict]) -> list[Detection]:
        out: list[Detection] = []
        for e in events:
            out.extend(self.evaluate(e))
        return out

    @staticmethod
    def _detection(rule: Rule, event: dict) -> Detection:
        return Detection(
            event_id=event.get("id", "?"),
            rule_id=rule.id,
            technique=rule.technique,
            tactic=rule.tactic,
            severity=rule.severity,
            title=rule.title,
        )


def detection_dicts(dets: list[Detection]) -> list[dict]:
    return [asdict(d) for d in dets]
