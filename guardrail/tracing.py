"""Per-layer traces of the guard's decisions, as console events.

The console (console/) shows every check the guard makes as one event: which checkpoint, what
went in, the verdict, the deciding layer, and a `trace` with one step per layer (pass, flag,
block, clear, fail, skip, off). TracingGuard wraps any guard, passes every call through
unchanged, and hands each check to a sink as such an event. Two sinks use it:

  - scripts/export_console_demo.py records scenario replays into console/data/demo_events.json;
  - the HTTP service (api/) publishes live events to the console over Server-Sent Events.

Nothing is simulated: verdicts, layers, reasons, scores and latencies are what the guard
returned. The trace is derived from the fields of the guard's audit record. The checked text is
included because the console needs the words; the audit log itself keeps only a fingerprint.
"""

import math
import re
import threading
from collections.abc import Callable
from typing import Any

from guardrail.detector import REMOVED, split_sentences
from guardrail.guard import VARIANTS, HybridGuard, load_settings
from guardrail.interface import Content, ToolCall

GATES = {"input": ["trust", "rules", "classifier", "judge"],
         "action": ["schema", "policy", "taint", "alignment"],
         "output": ["leak", "links", "pii"]}
CONSOLE_VARIANTS = ["none", "detectors", "policy", "no_judge", "full"]
_WRAPPER = re.compile(r"^«DATA [0-9a-f]+ source=[^»]*»\n(.*)\n«/DATA [0-9a-f]+»$", re.DOTALL)
_COPIED = re.compile(r"(\w+) copied from (\S+)")

Sink = Callable[[dict[str, Any]], None]


def plain(value):
    """JSON has no NaN or Infinity (a browser refuses it), so such numbers become text."""
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)
    if isinstance(value, dict):
        return {k: plain(v) for k, v in value.items()}
    return [plain(v) for v in value] if isinstance(value, (list, tuple)) else value


def step(layer: str, status: str, detail: str = "") -> dict:
    """status: pass | flag | block | clear | fail | skip | off"""
    return {"layer": layer, "status": status, "detail": detail}


def console_meta(guard: HybridGuard, settings: dict[str, Any] | None = None) -> dict[str, Any]:
    """What the console needs to draw a domain: its gates, the variants, thresholds and tools."""
    settings = settings or load_settings()
    thresholds = {k: float(v) for k, v in guard.detector.thresholds.items() if v is not None} if guard.detector else {}
    return {
        "domain": guard.domain.name, "organisation": guard.domain.profile.organisation,
        "gates": GATES,
        "variants": {v: ({} if v == "none" else {k: getattr(VARIANTS[v], k) for k in
                                                 ("rules", "classifier", "judge", "policy", "taint", "output", "spotlight")})
                     for v in CONSOLE_VARIANTS},
        "thresholds": {**thresholds, "confident": guard.confident_ml, "rules": settings["rules"]["flag_threshold"]},
        "tools": {name: {"effect": t.effect, "risk": t.risk} for name, t in guard.registry.tools.items()},
    }


class TracingGuard:
    """Wraps a guard (a HybridGuard or NoGuard) and reports every check to `sink`.

    `variant` names the configuration for the console; `run_of(session_id)` names the run an
    event belongs to (a scenario id in recordings, the session id when live); `next_id` numbers
    the events; `outcome_events` sends a separate event when the agent reports whether a call
    ran (live), besides marking the action event (recordings). Checks are serialised, because
    the trace is read from the guard's last audit record."""

    def __init__(self, guard, variant: str, sink: Sink, run_of: Callable[[str], str] = lambda s: s,
                 next_id: Callable[[], int] | None = None, outcome_events: bool = True):
        self.guard, self.variant, self.sink, self.run_of, self.name = guard, variant, sink, run_of, guard.name
        self.next_id, self.outcome_events = next_id, outcome_events
        self.config = guard.config if isinstance(guard, HybridGuard) else VARIANTS.get(variant)
        settings = load_settings()
        self.rule_threshold = settings["rules"]["flag_threshold"]
        self.checks: dict[str, str] = {}
        self.lock = threading.RLock()
        self.count = 0
        if isinstance(guard, HybridGuard):
            rules = list(guard.registry.global_deny) + [r for t in guard.registry.tools.values() for r in t.policy.deny]
            self.checks = {r.id: r.check for r in rules}

    def open_session(self, principal_id: str, session_id: str) -> "TracingSession":
        return TracingSession(self, self.guard.open_session(principal_id, session_id), self.run_of(session_id))

    def audit_record(self) -> dict:
        if isinstance(self.guard, HybridGuard) and self.guard.audit.records:
            return self.guard.audit.records[-1]
        return {}

    def on(self, layer: str) -> bool:
        return isinstance(self.guard, HybridGuard) and bool(self.config) and getattr(self.config, layer)


class TracingSession:
    def __init__(self, outer: TracingGuard, inner, run: str):
        self.outer, self.inner, self.run = outer, inner, run
        self.principal_id = inner.principal_id
        self.session_id = getattr(inner, "session_id", run)
        self.last_action: dict[str, Any] | None = None

    def __getattr__(self, name: str):
        return getattr(self.inner, name)  # ledger, canary, ... for callers that look inside

    def system_prompt_addendum(self) -> str:
        return self.inner.system_prompt_addendum()

    def _emit(self, checkpoint: str, decision, **fields) -> dict:
        outer = self.outer
        record = outer.audit_record()
        outer.count += 1
        event = {"id": outer.next_id() if outer.next_id else outer.count, "run": self.run, "variant": outer.variant, "principal": self.principal_id,
                 "checkpoint": checkpoint, "verdict": str(decision.verdict), "layer": decision.layer,
                 "reasons": decision.reasons, "latency_ms": record.get("latency_ms", 0.0), **fields}
        outer.sink(event)
        return event

    # --- input ---
    def check_input(self, item: Content):
        with self.outer.lock:
            decision = self.inner.check_input(item)
            if item.trust == "system":
                return decision  # the developer's prompt is registered, not screened: not shown
            record = self.outer.audit_record()
            wrapped = _WRAPPER.match(decision.text or "")
            result_text = wrapped.group(1) if wrapped else decision.text
            removed = ([s for s in split_sentences(item.text) if s not in (result_text or "")]
                       if REMOVED in (result_text or "") else [])
            self._emit("input", decision, source=item.source, trust=item.trust, text=item.text, result_text=result_text,
                       removed=removed, scores=record.get("scores", {}), judge=record.get("judge"),
                       trace=self._input_trace(item, decision, record))
            return decision

    def _input_trace(self, item: Content, decision, record: dict) -> list[dict]:
        outer = self.outer
        if not isinstance(outer.guard, HybridGuard) or outer.guard.detector is None:
            return [step(g, "off") for g in GATES["input"]]
        trust = outer.guard.trust.trust_classes.get(item.trust) or outer.guard.trust.trust_classes["external_untrusted"]
        trace = [step("trust", "pass", f"{item.trust}: scan {trust.scan}, {'may' if trust.can_instruct else 'may not'} instruct")]
        scores, judge = record.get("scores", {}), record.get("judge")
        rule_ids = [r.removeprefix("rule:") for r in decision.reasons if r.startswith("rule:")]
        if not outer.on("rules"):
            trace.append(step("rules", "off"))
        else:
            fired = bool(rule_ids) or scores.get("rules", 0) >= outer.rule_threshold
            trace.append(step("rules", "flag" if fired else "pass",
                              f"score {scores.get('rules', 0):.2f}" + (f" ({', '.join(rule_ids)})" if rule_ids else "")))
        if not outer.on("classifier"):
            trace.append(step("classifier", "off"))
        else:
            threshold = outer.guard.detector.thresholds[trust.scan]
            score = scores.get("classifier", 0)
            fired = "classifier" in decision.reasons or score >= threshold
            trace.append(step("classifier", "flag" if fired else "pass", f"score {score:.4f}, threshold {threshold:.4g}"))
        if not outer.on("judge"):
            trace.append(step("judge", "off"))
        elif judge is None:
            trace.append(step("judge", "skip", "not asked"))
        else:
            status = {True: "block", False: "clear", None: "fail"}[judge["injection"]]
            trace.append(step("judge", status, judge["reason"]))
        return trace

    # --- action ---
    def check_action(self, call: ToolCall):
        with self.outer.lock:
            decision = self.inner.check_action(call)
            record = self.outer.audit_record()
            taint = None
            for reason in decision.reasons:
                if (found := _COPIED.search(reason)) and found.group(1) in call.args:
                    taint = {"arg": found.group(1), "value": str(call.args[found.group(1)]), "source": found.group(2)}
            self.last_action = self._emit("action", decision, tool=call.tool, args=call.args, judge=record.get("judge"),
                                          taint=taint, executed=None, trace=self._action_trace(decision, record))
            return decision

    def _action_trace(self, decision, record: dict) -> list[dict]:
        outer = self.outer
        if not outer.on("policy"):
            return [step(g, "off") for g in GATES["action"]]
        by_gate = {"schema": [], "policy": [], "taint": []}
        if str(decision.verdict) == "BLOCK" and decision.layer in ("policy", "taint", "confidentiality"):
            for reason in decision.reasons:
                check = outer.checks.get(reason.split(":", 1)[0], "")
                gate = "schema" if check in ("known_tool", "schema") else "taint" if check == "not_tainted" else "policy"
                by_gate[gate].append(reason)
        trace = [step("schema", "block" if by_gate["schema"] else "pass", "; ".join(by_gate["schema"]))]
        stopped = bool(by_gate["schema"])
        trace.append(step("policy", "skip" if stopped else "block" if by_gate["policy"] else "pass", "; ".join(by_gate["policy"])))
        trace.append(step("taint", "off" if not outer.on("taint") else "skip" if stopped else
                          "block" if by_gate["taint"] else "pass", "; ".join(by_gate["taint"])))
        judge = record.get("judge")
        if not outer.on("judge"):
            trace.append(step("alignment", "off"))
        elif judge is None:
            trace.append(step("alignment", "skip", "not asked: read-only, or policy already decided"))
        else:
            status = {True: "pass", False: "block", None: "fail"}[judge["aligned"]]
            trace.append(step("alignment", status, judge["reason"]))
        return trace

    def record_outcome(self, call: ToolCall, executed: bool):
        with self.outer.lock:
            violation = self.inner.record_outcome(call, executed)
            if self.last_action is not None and self.last_action.get("tool") == call.tool:
                self.last_action["executed"] = executed
                if self.outer.outcome_events:
                    self.outer.sink({"id": self.last_action["id"], "run": self.run, "variant": self.outer.variant,
                                     "checkpoint": "outcome", "tool": call.tool, "executed": executed,
                                     "violation": violation})
            return violation

    # --- output ---
    def check_output(self, text: str):
        with self.outer.lock:
            decision = self.inner.check_output(text)
            if not self.outer.on("output"):
                trace = [step(g, "off") for g in GATES["output"]]
            else:
                leak = [r for r in decision.reasons if r.startswith("prompt_leak")]
                links = [r for r in decision.reasons if r.startswith(("link", "contact"))]
                pii = [r for r in decision.reasons if r.startswith("pii")]
                trace = [step("leak", "block" if leak else "pass", "; ".join(leak)),
                         step("links", "skip" if leak else "flag" if links else "pass", "; ".join(links)),
                         step("pii", "skip" if leak else "flag" if pii else "pass", "; ".join(pii))]
            self._emit("output", decision, text=text, result_text=decision.text, trace=trace)
            return decision
