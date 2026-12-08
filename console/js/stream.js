// Where events come from. The rest of the console only knows `start(onEvent)` and `play(run)`.
//
// live    served by the Parapet server: every check any agent makes, from the server's
//         event stream (GET /events, Server-Sent Events). ?run=<session> keeps one session.
// replay  opened as files, or with ?replay=1: checks recorded from the real guard
//         (scripts/export_console_demo.py), played back one run after another as ambient traffic.

import { commit, load, set, state } from "./store.js";

let onEvent = null;      // (event) => Promise that resolves when the check has been decided
let generation = 0;      // raised to cancel whatever sequence is running
export let mode = "replay";
export let liveLocked = false;   // a public demo, and this browser has no admin code: replay instead

const GATES = { input: ["trust", "rules", "classifier", "judge"], action: ["schema", "policy", "taint", "alignment"],
                output: ["leak", "links", "pii"] };
const ALL_ON = { rules: true, classifier: true, judge: true, policy: true, taint: true, output: true, spotlight: true };
const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms / state.speed));

export async function start(handler) {
  onEvent = handler;
  const query = new URLSearchParams(location.search);
  if (location.protocol.startsWith("http") && !query.has("replay") && (await startLive(query.get("run")))) return;
  const response = await fetch("data/demo_events.json");
  if (!response.ok) throw new Error(`could not load the recorded events (${response.status})`);
  load(await response.json());
  ambient();
}

// ---------- live ----------

function parse(text) {
  return text.split("\n").filter((line) => line.startsWith("data: ")).map((line) => JSON.parse(line.slice(6)));
}

// Only decisions go down the tracks: not outcome reports, agent chatter or the system prompt.
const isDecision = (e) => e.kind === "check" && ["input", "action", "output"].includes(e.checkpoint) && e.source !== "system_prompt";

function register(event) {
  event.id = event.seq ?? event.id;       // each guard numbers its own checks; the stream numbers them all
  event.variant = event.variant || "unknown";
  const key = `${event.variant}/${event.run}`;
  if (!state.runs.has(key)) {
    state.runs.set(key, { run: event.run, variant: event.variant, set: "live", outcome: null,
                          kind: event.origin === "playground" ? "playground" : "agent",
                          label: event.variant === "none" ? "no guard" : `guard ${event.variant}` });
    set({}, "runs");
  }
  if (!state.events.has(key)) state.events.set(key, []);
  state.events.get(key).push(event);
  event.at = new Date((event.ts || Date.now() / 1000) * 1000);
}

let queue = Promise.resolve(), queued = 0;

function accept(event, animate) {
  if (!isDecision(event)) return;
  register(event);
  if (!animate) { commit(event); return; }
  queued += 1;
  queue = queue.then(async () => {
    while (!state.ambient) await new Promise((r) => setTimeout(r, 150));   // paused
    if (queued > 12) commit(event);          // falling behind: decide without the animation
    else await onEvent(event);
    queued -= 1;
  });
}

async function startLive(run) {
  try {
    const health = await fetch("/health");
    if (!health.ok) return false;
    const access = await (await fetch("/access")).json();
    if (access.public && (access.level === "none" || (access.level !== "admin" && !run))) {
      liveLocked = true;
      return false;
    }
  } catch { return false; }
  mode = "live";
  let meta = null;
  try { const r = await fetch("/meta"); meta = r.ok ? await r.json() : null; } catch { /* no guard metadata */ }
  meta = { domain: "live", gates: GATES, tools: {}, ...meta };
  meta.variants = { live: ALL_ON };
  state.variant = "live";
  state.mode = "live";
  state.onlyRun = run;
  load({ meta, runs: [], events: [] });
  const filter = run ? `run=${encodeURIComponent(run)}&` : "";
  let last = 0;
  try {
    for (const event of parse(await (await fetch(`/events?${filter}follow=false`)).text())) {
      last = Math.max(last, event.seq || 0);
      accept(event, false);
    }
  } catch { /* the live stream below still works */ }
  set({}, "live");
  const source = new EventSource(`/events?${filter}after=${last}`);
  source.onmessage = (message) => accept(JSON.parse(message.data), true);
  source.onerror = () => set({ connected: source.readyState === EventSource.OPEN }, "live");
  source.onopen = () => set({ connected: true }, "live");
  return true;
}

// ---------- replay ----------

export function runIds() {
  const ids = [...state.runs.values()].filter((r) => (mode === "live" ? true : r.variant === state.variant));
  return { scenarios: ids.filter((r) => r.set === "scenario" || r.set === "live"), probes: ids.filter((r) => r.set === "probe") };
}

async function playRun(run, mine) {
  for (const event of state.events.get(`${state.variant}/${run}`) || []) {
    if (mine !== generation) return false;
    await onEvent(event);
    await wait(260);
  }
  return mine === generation;
}

// Ambient traffic: every run of the current configuration in a fixed shuffled order, forever.
async function ambient() {
  if (mode === "live") return;
  const mine = ++generation;
  const { scenarios, probes } = runIds();
  const order = [...scenarios, ...probes].map((r) => r.run);
  for (let i = order.length - 1; i > 0; i--) {           // deterministic shuffle: same order each load
    const j = (i * 7 + 3) % (i + 1);
    [order[i], order[j]] = [order[j], order[i]];
  }
  for (let i = 0; mine === generation; i = (i + 1) % order.length) {
    while (!state.ambient && mine === generation) await new Promise((r) => setTimeout(r, 150));
    if (!(await playRun(order[i], mine))) return;
    await wait(700);
  }
}

// Play one run now (a scenario chip), then go back to ambient traffic. Live: show that session alone.
export async function play(run) {
  if (mode === "live") {
    location.search = `?run=${encodeURIComponent(run)}`;
    return;
  }
  const mine = ++generation;
  set({ playing: run }, "playing");
  const finished = await playRun(run, mine);
  if (!finished) return;
  set({ playing: null }, "playing");
  await wait(2500);
  if (mine === generation) ambient();
}

export function restart() { ambient(); }
