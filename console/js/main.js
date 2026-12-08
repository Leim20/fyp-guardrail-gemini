// Starts the console and connects its parts:
//   stream    hands over one event at a time
//   pipeline  runs it down its track and says when the guard has decided
//   store     then records the decision, and the log, status line and inspect pane redraw
// It also owns the keyboard, because a terminal program is driven from it.

import * as detail from "./detail.js";
import * as feed from "./feed.js";
import * as kpi from "./kpi.js";
import * as pipeline from "./pipeline.js";
import { VARIANT_LABELS, commit, describe, select, set, setFilter, setFollow, setVariant, state, subscribe } from "./store.js";
import * as stream from "./stream.js";
import * as theme from "./theme.js";

const variantSelect = document.getElementById("variant");
const runs = document.getElementById("runs");
const live = document.getElementById("live");

function buildControls() {
  const liveMode = stream.mode === "live";
  document.getElementById("domain").innerHTML = liveMode
    ? `<span class="k">source</span><b>${state.onlyRun ? state.onlyRun : "all agents"}</b>`
    : `<span class="k">domain</span><b>${state.meta.domain}</b>`;
  variantSelect.closest("label").hidden = liveMode;
  document.getElementById("harm").hidden = liveMode;     // a live check carries no ground truth
  document.querySelectorAll("#modes a").forEach((a) => a.classList.toggle("is-on", a.dataset.mode === stream.mode));
  if (stream.liveLocked) {       // a public demo: the whole live stream is for the admin code
    const link = document.querySelector("#modes a[data-mode=live]");
    link.href = `/access.html?next=${encodeURIComponent("/console/")}`;
    link.title = "Every tester's checks, live: needs the admin code";
  }
  variantSelect.innerHTML = Object.keys(state.meta.variants)
    .map((v) => `<option value="${v}"${v === state.variant ? " selected" : ""}>${(VARIANT_LABELS[v] || v).toLowerCase()}</option>`).join("");
  buildRuns();
}

function buildRuns() {
  const { scenarios, probes } = stream.runIds();
  const item = (run) => `<button type="button" class="run ${run.kind}" role="listitem" data-run="${run.run}" title="${run.kind}: ${run.label}">${run.run}</button>`;
  if (stream.mode === "live") {
    const all = state.onlyRun ? `<a class="run" href="./" title="Every session">all</a><span class="gap">│</span>` : "";
    runs.innerHTML = all + (scenarios.length ? scenarios.map(item).join("")
      : `<span class="k">no sessions yet: <a href="playground.html">open the playground</a> or point an agent at this server</span>`);
    return;
  }
  runs.innerHTML = scenarios.map(item).join("") + `<span class="gap">│</span>` + probes.map(item).join("");
}

function changeVariant(variant) {
  variantSelect.value = variant;
  pipeline.clear();
  setVariant(variant);
  buildRuns();
  stream.restart();
}

function setSpeed(speed) { set({ speed }); }

// Move the selection one line up or down the log (older is up, as in a terminal).
function step(direction) {
  const lines = feed.shown();                    // newest first
  if (!lines.length) return;
  const at = state.selected ? lines.indexOf(state.selected) : -1;
  const next = at < 0 ? 0 : Math.min(lines.length - 1, Math.max(0, at - direction));
  select(lines[next]);
}

runs.addEventListener("click", (click) => {
  const run = click.target.closest(".run")?.dataset.run;
  if (!run) return;
  pipeline.clear();                              // whatever was on the tracks makes way
  set({ follow: true, epoch: state.epoch + 1 }, "select");   // and the inspect pane follows this run
  stream.play(run);
});
// the list of runs is one long row: let an ordinary mouse wheel move along it
runs.addEventListener("wheel", (wheel) => {
  if (!wheel.deltaY) return;
  wheel.preventDefault();
  runs.scrollLeft += wheel.deltaY;
}, { passive: false });
variantSelect.addEventListener("change", () => changeVariant(variantSelect.value));
live.addEventListener("click", () => set({ ambient: !state.ambient }));
document.getElementById("theme-key")?.addEventListener("click", theme.toggle);

document.addEventListener("keydown", (key) => {
  if (key.target.matches("select, input, textarea") || key.metaKey || key.ctrlKey || key.altKey) return;
  const variants = Object.keys(state.meta?.variants || {});
  const actions = {
    " ": () => set({ ambient: !state.ambient }),
    "r": () => {
      if (stream.liveLocked) location.href = `/access.html?next=${encodeURIComponent("/console/")}`;
      else location.search = stream.mode === "live" ? "?replay=1" : "";
    },
    "1": () => setSpeed(0.5), "2": () => setSpeed(1), "3": () => setSpeed(2),
    "t": theme.toggle,
    "g": () => stream.mode !== "live" && changeVariant(variants[(variants.indexOf(state.variant) + 1) % variants.length]),
    "f": () => setFollow(!state.follow),
    "ArrowUp": () => step(-1), "k": () => step(-1),
    "ArrowDown": () => step(1), "j": () => step(1),
    "Escape": () => state.filter && setFilter(state.filter),
  };
  const action = actions[key.key];
  if (!action) return;
  key.preventDefault();
  action();
});

subscribe((what) => {
  if (what === "loaded") buildControls();
  if (what === "runs" && stream.mode === "live") buildRuns();
  if (what === "settings" || what === "loaded" || what === "live") {
    const liveMode = stream.mode === "live";
    live.classList.toggle("is-paused", !state.ambient || (liveMode && !state.connected));
    live.title = liveMode ? "Checks from this server's agents, as they happen. Space pauses; r switches to the recording."
      : "Checks recorded from the real guard, played back. r switches to live when served by a Parapet server.";
    document.getElementById("live-label").textContent = !state.ambient ? "paused"
      : liveMode ? (state.connected ? "live" : "reconnecting") : `replay ${state.speed}×`;
  }
  if (what === "now" || what === "variant") {
    const run = state.now && state.runs.get(`${state.variant}/${state.now}`);
    document.getElementById("now").innerHTML = run
      ? `<b class="${run.kind}">${run.run}</b> ${describe(run)}` : "";
  }
  if (what === "playing") {
    for (const item of runs.querySelectorAll(".run")) item.classList.toggle("is-playing", item.dataset.run === state.playing);
  }
});

window.matchMedia("(prefers-reduced-motion: reduce)").addEventListener("change", (query) => set({ reducedMotion: query.matches }));

pipeline.init();
kpi.init();
feed.init();
detail.init();

// One event: run the check down its track, and when the guard has decided, record the
// decision. A check that was still on the track when the tracks were cleared (another run was
// asked for, or the configuration changed) is dropped: it never reached a decision on screen.
stream.start(async (event) => {
  const epoch = state.epoch;
  if (state.now !== event.run) set({ now: event.run }, "now");
  await pipeline.spawn(event);
  if (epoch === state.epoch) commit(event);
}).catch((error) => {
  document.getElementById("inspect").innerHTML = `<p class="empty">${error.message}.<br>Start the server (uv run uvicorn api.main:app) and open http://localhost:8000/console/,<br>or run uv run python scripts/export_console_demo.py for the recording.</p>`;
});

// for the browser console while developing
window.consoleState = state;
window.selectEvent = select;
