"""CLI: run detections or evaluate against labels."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .engine import Engine, detection_dicts
from .evaluate import evaluate, load_events, load_labels


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="detect-lab", description="ATT&CK detection lab")
    sub = ap.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="run rules over an event log")
    r.add_argument("--rules", default="rules")
    r.add_argument("--events", default="data/events.jsonl")

    e = sub.add_parser("eval", help="evaluate detections against labels")
    e.add_argument("--rules", default="rules")
    e.add_argument("--events", default="data/events.jsonl")
    e.add_argument("--labels", default="eval/labels.json")
    e.add_argument("--min-f1", type=float, default=0.0, help="exit non-zero below this F1")

    args = ap.parse_args(argv)
    engine = Engine.from_dir(Path(args.rules))
    events = load_events(Path(args.events))

    if args.cmd == "run":
        dets = engine.run(events)
        print(json.dumps(detection_dicts(dets), indent=2))
        print(f"\n{len(dets)} detections across {len(events)} events", flush=True)
        return 0

    report = evaluate(engine, events, load_labels(Path(args.labels)))
    summary = {k: v for k, v in report.items() if k not in ("per_technique",)}
    print(json.dumps(summary, indent=2))
    print("\nper-technique:")
    for tech, m in report["per_technique"].items():
        print(f"  {tech:<12} P={m['precision']:.2f} R={m['recall']:.2f} "
              f"F1={m['f1']:.2f}  (tp={m['tp']} fp={m['fp']} fn={m['fn']})")
    if report["f1"] < args.min_f1:
        print(f"\nF1 {report['f1']} below gate {args.min_f1}", flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
