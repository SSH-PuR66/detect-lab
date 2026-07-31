# Engineering Critique Log

Detection engineering lives or dies on false positives. A rule that fires on every
`docker run -p 8080` is worse than no rule — it trains analysts to ignore the alert.
So every version of this engine gets an adversarial review, and the findings drive
the next version. Assume it's broken until the eval harness proves otherwise.

## v0.1 findings → fixed in v0.2

| # | Severity | Finding | Fix |
|---|---|---|---|
| 1 | **High** | The T1046 (network service discovery) rule flagged *any* command with a `-p<port>` flag as a port scan. That's every `docker run -p 8080:80`, every `kubectl port-forward -p 9090`. On the eval set, T1046 precision was **0.82** with two false positives. | A bare `-p 8080` is a service *bind*, not a scan. The rule now fires only on scanner tooling (`nmap`/`masscan`) or unambiguous scan syntax — SYN/version/ping scans, or a port **range/list** like `-p 1-1024`. Precision back to **1.00**. Locked by `test_discovery_ignores_bare_port_flag`. |
| 2 | Medium | Brute-force detection had no test proving the *time window* actually mattered — only that a count did. | Added `test_brute_force_window_evicts_stale`: 5 failures spread over 10 minutes (outside the 120s window) must **not** fire. Caught that the eviction horizon was correct. |
| 3 | Low | The first eval run scored a perfect 1.0 — which is meaningless if the benign set is trivial. | Added benign lookalikes that *should* tempt each rule: `certutil -hashfile` (not a download), `Set-MpPreference -ExclusionPath` (not disabling realtime), base64 strings without `-enc`, under-threshold logon failures, traffic to normal ports. The 1.0 now means something. |

### Bug caught by the tests during v0.2 development

- **Window test timestamps were wrong, not the engine.** The first brute-force test
  spaced 5 failures 60s apart — 240s total, outside the 120s window — so it never
  fired, and the test failed. The *test* was broken, not the detection. Fixed the
  timestamps to fall inside the window. (A reminder that eval sets need review too.)

## Known remaining weaknesses (v0.2 — be honest)

1. **Rule expressiveness is shallow.** `all`/`any` of field conditions covers a lot,
   but not everything — no nested boolean groups, no cross-event correlation beyond
   simple count thresholds (no "process A *then* network B"). Real Sigma has more;
   a sequence/graph correlation layer is the next rung.
2. **The corpus is synthetic and small** (31 events, 6 techniques). The numbers are
   honest for what they measure, but real precision only shows up against real
   telemetry with real benign noise. This is a framework and a method, not a
   validated ruleset.
3. **Aggregation state is unbounded across groups.** One window deque per active
   `(rule, group)` — fine for a demo, needs eviction of idle groups at scale.
4. **No detokenization of obfuscation.** `powershell.exe` renamed to `pwsh_copy.exe`,
   or command lines split with carets/backticks, would evade the stateless rules.
   Normalization/AMSI-style unwrapping is out of scope here and named so on purpose.
5. **Labels are author-written.** Gold truth should come from analysts; expert review
   of the eval set is the honest next step.
