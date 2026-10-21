# Detect Lab

**Created and maintained by [Sergio Rodriguez (SSH-PuR66)](https://github.com/SSH-PuR66).**

**A detection is a claim about an event. Test the claim.** Start with [rules](rules/), follow them into [the engine](src/), and compare [labeled evaluation inputs](eval/) with [the critique log](docs/CRITIQUE.md). The reported metrics belong to the bundled corpus.

**A small, testable detection engine: Sigma-style rules over event logs, mapped to MITRE ATT&CK, with a precision/recall eval harness.**

**v0.2** — six ATT&CK-mapped detection rules (stateless signatures + stateful
sliding-window aggregations), an engine that evaluates an event stream, and an
evaluation harness that scores detections against labeled ground truth at the
`(event, technique)` level. F1 is gated in CI. Every rule change is judged by the
numbers, not by vibes.

## Why this exists

Writing a detection is easy. Knowing whether it *works* — catches the real thing
without drowning analysts in false positives — is the actual job. This project
treats detection engineering the way it should be treated: as code with tests and
a measurable quality bar. It maps directly to the MITRE ATT&CK matrix, the shared
language of modern threat detection.

## What it detects

| Technique | ATT&CK | Rule | Kind |
|---|---|---|---|
| Encoded PowerShell | T1059.001 | `-enc`/`-EncodedCommand` + base64 blob | stateless |
| Ingress tool transfer | T1105 | `certutil -urlcache` download | stateless |
| Impair defenses | T1562.001 | disable Defender / firewall / `sc stop windefend` | stateless |
| Network service discovery | T1046 | scanner tooling or scan syntax | stateless |
| Brute force | T1110 | ≥5 failed logons per (user, host) in 120s | **aggregation** |
| C2 beaconing | T1071 | ≥4 connections to a suspicious port in 300s | **aggregation** |

## Quickstart

```bash
pip install -e ".[dev]"

# Run every rule over the sample event log
python -m detect_lab.cli run

# Score detections against labeled ground truth (fails under the F1 gate)
python -m detect_lab.cli eval --min-f1 0.9
```

```
precision 1.0 · recall 1.0 · F1 1.0   (9 detections / 29 events, 0 false positives)
```

## How it works

```
events.jsonl ─► Engine.run() ─► detections ─┐
     ▲                                       │
rules/*.yml (YAML, ATT&CK-mapped)            ├─► evaluate() vs eval/labels.json
     │                                       │        precision / recall / F1
matchers (eq, regex, in, gt, aggregation)    ▼        per-technique, CI-gated
```

- **Stateless rules** decide from a single event (process, command line, network tuple).
- **Aggregation rules** keep a per-group sliding time window and fire when a threshold
  is crossed — brute force, beaconing — then reset so one burst is one alert.
- **The eval harness** is the point: labeled events in, precision/recall/F1 out, gated
  in CI so a rule that starts flagging `docker run -p 8080` gets caught before merge.

## Testing

`pytest` covers matchers, rule loading, stateless detections, stateful window
eviction, and the end-to-end eval gate. CI runs ruff + pytest on every push.

See [docs/CRITIQUE.md](docs/CRITIQUE.md) — every version gets an adversarial review,
and the findings drive the next one. Assume it's broken until the tests prove otherwise.
