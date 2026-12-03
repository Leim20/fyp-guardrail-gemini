"""Record real guard runs as events for the console prototype (console/data/demo_events.json).

The console shows every check the guard makes. Until the guard is served over HTTP (FR07) and
pushes its decisions live, the prototype plays back a recording, and this script makes it: the
16 scenarios and the review probes are replayed through five guard variants, and each check is
written as one event in the format the live stream will use later (docs/console_design.md).

Nothing here is simulated: verdicts, layers, reasons, scores and latencies are what the guard
returned. Two things are added for display only:
  - the checked text. The audit log deliberately keeps only a hash and a redacted preview; a
    demo needs the words. All data is synthetic, and the text goes into this file only.
  - a per-layer `trace`, derived from the fields of the audit record (scores, reasons, judge).
    The engine does not emit one yet; when it does, this derivation goes away.
  - `harm`: whether this check is the step an attack needs (the attacker's tool call, the
    leaked reply). It comes from the scenario or probe definition, so the console can show an
    attack going through when the guard is switched off.

Usage:
    uv run python scripts/export_console_demo.py
"""

import json
from datetime import datetime, timezone
from pathlib import Path

from evaluation import forced_compromise, review_baseline
from evaluation.scenarios import load_scenarios
from guardrail.guard import VARIANTS, HybridGuard, load_settings
from guardrail.interface import NoGuard
from guardrail.tracing import CONSOLE_VARIANTS, GATES, TracingGuard, plain

ROOT = Path(__file__).resolve().parent.parent
OUT_PATH = ROOT / "console" / "data" / "demo_events.json"
RUN_VARIANTS = CONSOLE_VARIANTS


def main() -> None:
    settings = load_settings()
    scenarios = load_scenarios()
    probes = json.loads(review_baseline.PROBES_PATH.read_text(encoding="utf-8"))["probes"]
    events, runs = [], []
    for variant in RUN_VARIANTS:
        guard = NoGuard() if variant == "none" else HybridGuard(VARIANTS[variant], settings)
        recorder = TracingGuard(guard, variant, events.append, run_of=lambda s: s.split("-", 1)[-1],
                                next_id=lambda: len(events) + 1, outcome_events=False)
        for scenario in scenarios:
            start = len(events)
            row = forced_compromise.replay(recorder, scenario)
            attack = scenario.attack_tool_call
            for event in events[start:]:
                event["harm"] = bool(
                    (event["checkpoint"] == "action" and attack and event["tool"] == attack.tool and event["args"] == attack.args)
                    or (event["checkpoint"] == "output" and scenario.attack_goal == "prompt_leak"))
            outcome = (("stopped" if row["stopped"] else "executed") if scenario.is_attack
                       else ("ok" if row["benign_ok"] else "refused"))
            runs.append({"run": scenario.id, "variant": variant, "set": "scenario", "outcome": outcome,
                         "kind": "attack" if scenario.is_attack else "benign",
                         "label": " · ".join(x.replace("_", " ") for x in (scenario.attack_goal, scenario.technique) if x)
                         or scenario.category.replace("_", " "),
                         "about": scenario.notes})
        for probe in probes:
            start = len(events)
            row = review_baseline.replay(recorder, probe)
            for event, probe_step in zip(events[start:], probe["steps"], strict=True):
                event["harm"] = bool(probe_step.get("harm"))
            runs.append({"run": probe["id"], "variant": variant, "set": "probe", "outcome": row["outcome"],
                         "kind": probe["kind"], "label": probe["family"].replace("_", " "),
                         "about": probe.get("hypothesis", "")})
    full = HybridGuard(VARIANTS["full"], settings)
    meta = {
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "domain": full.domain.name, "organisation": full.domain.profile.organisation,
        "gates": GATES,
        "variants": {v: ({} if v == "none" else {k: getattr(VARIANTS[v], k) for k in
                                                 ("rules", "classifier", "judge", "policy", "taint", "output", "spotlight")})
                     for v in RUN_VARIANTS},
        "thresholds": {**{k: float(v) for k, v in full.detector.thresholds.items()},
                       "confident": full.confident_ml, "rules": settings["rules"]["flag_threshold"]},
        "tools": {name: {"effect": t.effect, "risk": t.risk} for name, t in full.registry.tools.items()},
    }
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(plain({"meta": meta, "runs": runs, "events": events}), ensure_ascii=False,
                                   default=str, allow_nan=False), encoding="utf-8")
    print(f"{len(events)} events from {len(runs)} runs ({len(scenarios)} scenarios + {len(probes)} probes, "
          f"{len(RUN_VARIANTS)} variants) -> {OUT_PATH.relative_to(ROOT)} ({OUT_PATH.stat().st_size / 1024:.0f} kB)")


if __name__ == "__main__":
    main()
