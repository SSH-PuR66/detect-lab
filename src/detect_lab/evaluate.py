"""Detection quality eval: precision / recall / F1 against labeled events.

Ground truth maps event_id -> the technique(s) that event should trigger. We
score at the (event, technique) level: a detection is a true positive if that
event is labeled with that technique, a false positive otherwise; a labeled pair
with no detection is a false negative. Reported overall and per technique, and
threshold-gated in CI — the same "measure it or it isn't real" discipline the
rest of the stack uses.
"""
from __future__ import annotations

import json
from pathlib import Path

from .engine import Engine


def evaluate(engine: Engine, events: list[dict], labels: dict[str, list[str]]) -> dict:
    dets = engine.run(events)
    predicted = {(d.event_id, d.technique) for d in dets}
    truth = {(eid, t) for eid, techs in labels.items() for t in techs}

    tp = predicted & truth
    fp = predicted - truth
    fn = truth - predicted

    def prf(tp_n, fp_n, fn_n):
        p = tp_n / (tp_n + fp_n) if (tp_n + fp_n) else 1.0
        r = tp_n / (tp_n + fn_n) if (tp_n + fn_n) else 1.0
        f = 2 * p * r / (p + r) if (p + r) else 0.0
        return round(p, 4), round(r, 4), round(f, 4)

    p, r, f = prf(len(tp), len(fp), len(fn))

    per_tech: dict[str, dict] = {}
    techs = {t for _, t in truth | predicted}
    for t in sorted(techs):
        tpn = sum(1 for (_, tt) in tp if tt == t)
        fpn = sum(1 for (_, tt) in fp if tt == t)
        fnn = sum(1 for (_, tt) in fn if tt == t)
        pp, rr, ff = prf(tpn, fpn, fnn)
        per_tech[t] = {"precision": pp, "recall": rr, "f1": ff, "tp": tpn, "fp": fpn, "fn": fnn}

    return {
        "events": len(events),
        "detections": len(dets),
        "precision": p, "recall": r, "f1": f,
        "true_positives": len(tp), "false_positives": len(fp), "false_negatives": len(fn),
        "false_positive_pairs": sorted(fp),
        "false_negative_pairs": sorted(fn),
        "per_technique": per_tech,
    }


def load_events(path: Path) -> list[dict]:
    return [json.loads(line) for line in Path(path).read_text().splitlines() if line.strip()]


def load_labels(path: Path) -> dict[str, list[str]]:
    return json.loads(Path(path).read_text())
