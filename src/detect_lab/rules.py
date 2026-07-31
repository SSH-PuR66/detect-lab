"""Rule model + YAML loader.

A rule maps a detection expression to a MITRE ATT&CK technique. Detection is an
AND of the `all` list and an OR of the `any` list (both optional). Rules with an
`aggregation` block are stateful (sliding-window threshold), e.g. brute force.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .matchers import match_condition


@dataclass
class Aggregation:
    group_by: list[str]
    window_seconds: int
    threshold: int


@dataclass
class Rule:
    id: str
    title: str
    tactic: str
    technique: str
    severity: str
    detection: dict
    aggregation: Aggregation | None = None
    references: list[str] = field(default_factory=list)

    def matches(self, event: dict) -> bool:
        """True if the event satisfies the (stateless) detection expression."""
        det = self.detection
        ok = True
        if "all" in det:
            ok = ok and all(match_condition(event, c) for c in det["all"])
        if "any" in det:
            ok = ok and any(match_condition(event, c) for c in det["any"])
        if "all" not in det and "any" not in det:
            raise ValueError(f"rule {self.id}: detection needs 'all' and/or 'any'")
        return ok


def load_rule(data: dict) -> Rule:
    agg = data.get("aggregation")
    return Rule(
        id=data["id"],
        title=data["title"],
        tactic=data["tactic"],
        technique=data["technique"],
        severity=data.get("severity", "medium"),
        detection=data["detection"],
        aggregation=Aggregation(**agg) if agg else None,
        references=data.get("references", []),
    )


def load_rules(rules_dir: Path) -> list[Rule]:
    rules = []
    for path in sorted(Path(rules_dir).glob("*.yml")) + sorted(Path(rules_dir).glob("*.yaml")):
        doc = yaml.safe_load(path.read_text())
        rules.append(load_rule(doc))
    if not rules:
        raise ValueError(f"no rules found in {rules_dir}")
    return rules
