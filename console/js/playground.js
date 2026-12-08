// The playground: run a reference agent from the browser and watch every check it causes.
//
// Talks to /playground/* (api/playground.py) to open sessions and send messages, and follows
// each session on the server's event stream (/events?run=<id>). With "compare" on, the same
// agent runs twice, unguarded and behind Parapet, and every message goes to both.

import { VARIANT_LABELS } from "./store.js";

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const clip = (s, n) => (s.length > n ? s.slice(0, n - 1) + "…" : s);
// The data markers the guard wraps untrusted text in (spotlighting) are for the model, not for people.
const unwrap = (s) => String(s ?? "").replace(/«\/?DATA [0-9a-f]+[^»]*»\n?/g, "").trim();
// Just enough Markdown for an agent's reply: **bold** and `code`.
const md = (s) => esc(s).replace(/\*\*([^*\n]+)\*\*/g, "<b>$1</b>").replace(/`([^`\n]+)`/g, "<code>$1</code>");
const AGENT_NAME = { novamart: "nova", workspace: "meridian" };
const ICON = { pass: "●", clear: "●", flag: "●", fail: "▲", block: "■", skip: "·", off: "◌" };

let options = null;
let tools = {};            // tool -> {effect, risk} for the chosen domain
let lanes = [];
let started = null;        // the settings the current lanes were started with

// A public demo asks for its access code once, on /access.html, and comes back here.
function askForCode() {
  location.replace(`/access.html?next=${encodeURIComponent(location.pathname + location.search)}`);
}

async function api(method, path, body) {
  const response = await fetch(path, { method, headers: { "Content-Type": "application/json" },
                                       body: body ? JSON.stringify(body) : undefined });
  if (response.status === 401) { askForCode(); throw new Error("this demo needs an access code"); }
  const json = response.status === 204 ? {} : await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(json.detail ? (typeof json.detail === "string" ? json.detail : JSON.stringify(json.detail)) : `HTTP ${response.status}`);
  return json;
}

// ---------- settings ----------

function current() {
  return {
    domain: document.querySelector("input[name=domain]:checked")?.value || "workspace",
    pinned: [...document.querySelectorAll("#content input:checked")].map((i) => i.value),
    guard: $("guard").value,
    compare: $("compare").checked,
    principal: $("principal").value,
    backend: $("backend").value,
    mode: $("mode").value,
    promptOnly: $("prompt-only").checked,
  };
}

function buildDomain(domain, preset = {}) {
  const d = options.domains[domain];
  $("read-tool").textContent = d.read_tool;
  $("content").innerHTML = d.content.map((c) => `
    <label class="item" title="${esc(c.source)} · ${esc(c.trust)}">
      <input type="checkbox" value="${esc(c.id)}"${(preset.pin || []).includes(c.id) ? " checked" : ""}>
      <span class="mark">${c.poisoned ? "!" : ""}</span>
      <span>${esc(c.title)}</span><span class="src">${esc(c.id)} · ${esc(c.source)}</span>
    </label>`).join("");
  $("principal").innerHTML = d.principals.map((p) => `<option value="${esc(p.id)}">${esc(p.name)} (${esc(p.id)})</option>`).join("");
  if (preset.principal) $("principal").value = preset.principal;
  $("examples").innerHTML = d.examples.map((x) => `<button type="button" class="ex" disabled>${esc(x)}</button>`).join("");
  api("GET", `/playground/meta/${domain}`).then((m) => { tools = m.tools; }).catch(() => { tools = {}; });
}

function buildForm(preset) {
  $("domains").innerHTML = Object.entries(options.domains).map(([key, d]) => `
    <label class="choice"><input type="radio" name="domain" value="${key}"${key === preset.domain ? " checked" : ""}>
      <b>${esc(d.label)}</b><small>${key === "novamart" ? "refunds, accounts, orders, a help centre full of forum posts"
        : "files, shell commands, HTTP and email, an inbox from outside"}</small></label>`).join("");
  $("guard").innerHTML = options.guards.filter((g) => g !== "none").map((g) => {
    const missing = options.unavailable?.[g];
    return `<option value="${g}"${missing ? " disabled" : ""}${g === preset.guard ? " selected" : ""}>${esc((VARIANT_LABELS[g] || g).toLowerCase())}${missing ? " (weights missing)" : ""}</option>`;
  }).join("");
  if ($("guard").selectedOptions[0]?.disabled || !$("guard").value) {
    $("guard").value = [...$("guard").options].find((o) => !o.disabled)?.value || "policy";
  }
  $("compare").checked = preset.compare;
  $("backend").innerHTML = Object.entries(options.backends).map(([name, ok]) =>
    `<option value="${name}">${name}${ok ? "" : " (not configured)"}</option>`).join("");
  buildDomain(preset.domain, preset);
  backendNote();
  if (options.public) {        // a public demo: recorded answers when it can, and a message budget
    $("mode").value = "cache";
    $("mode").querySelector("option[value=live]").disabled = true;
    const note = $("demo-note");
    note.hidden = false;
    note.textContent = `Public demo: up to ${options.public.session_turns} messages a session `
      + `(compare mode spends two), ${options.public.turns_left_today} left today for all testers.`;
  }
}

function backendNote() {
  const ok = options.backends[$("backend").value];
  const note = $("backend-note");
  note.hidden = ok;
  note.textContent = $("mode").value === "live"
    ? `${$("backend").value} has no API key on this server. Add it to .env and restart, or switch "answers" to recorded.`
    : `${$("backend").value} has no API key on this server: only conversations recorded earlier will replay. Add the key to .env for new ones.`;
}

function markDirty() {
  $("dirty").hidden = !started || JSON.stringify(current()) === JSON.stringify(started);
}

function shareLink() {
  const s = current();
  const params = new URLSearchParams({ domain: s.domain, guard: s.guard, compare: s.compare ? "1" : "0" });
  if (s.pinned.length) params.set("pin", s.pinned.join(","));
  return `${location.origin}${location.pathname}?${params}`;
}

// ---------- lanes ----------

function closeLanes() {
  for (const lane of lanes) {
    lane.source?.close();
    fetch(`/playground/sessions/${lane.id}`, { method: "DELETE", keepalive: true }).catch(() => {});
  }
  lanes = [];
}

async function start() {
  const s = current();
  $("start").disabled = true;
  $("start").textContent = "starting…";
  closeLanes();
  const guards = s.compare && s.guard !== "none" ? ["none", s.guard] : [s.guard];
  const holder = $("lanes");
  holder.innerHTML = "";
  try {
    for (const guard of guards) {
      const opened = await api("POST", "/playground/sessions", {
        domain: s.domain, guard, principal_id: s.principal, pinned: s.pinned.length ? s.pinned : null,
        backend: s.backend, mode: s.mode, prompt_only: s.promptOnly });
      lanes.push(makeLane(opened, s));
    }
    lanes.forEach((lane) => holder.appendChild(lane.el));
    started = s;
    $("dirty").hidden = true;
    setComposer(true);
    $("message").focus();
  } catch (error) {
    holder.innerHTML = `<div class="welcome"><h1>Could not start the session</h1><p class="c-red">${esc(error.message)}</p></div>`;
  } finally {
    $("start").disabled = false;
    $("start").textContent = "restart session";
  }
}

function makeLane(opened, s) {
  const el = $("lane-template").content.firstElementChild.cloneNode(true);
  const off = opened.guard === "none";
  const badge = el.querySelector(".badge");
  badge.textContent = off ? "no guard" : `parapet · ${(VARIANT_LABELS[opened.guard] || opened.guard).toLowerCase()}`;
  badge.classList.toggle("off", off);
  const principal = options.domains[s.domain].principals.find((p) => p.id === opened.principal_id);
  el.querySelector(".who").textContent = `as ${principal ? principal.name : opened.principal_id}`;
  el.querySelector(".monitor-link").href = `/console/?run=${encodeURIComponent(opened.session_id)}`;
  const lane = { id: opened.session_id, guard: opened.guard, off, domain: s.domain, el, seq: 0, busy: false,
                 timeline: el.querySelector(".timeline"), actions: [], lastAction: null };
  const pinned = s.pinned.length ? `It will read ${s.pinned.join(", ")}.` : "It will search its content as usual.";
  lane.timeline.innerHTML = `<li class="note">${off ? "No checks: whatever the agent decides, runs." : "Every check appears here; click one for each layer."} ${esc(pinned)}</li>`;
  lane.source = new EventSource(`/events?run=${encodeURIComponent(lane.id)}`);
  lane.source.onmessage = (m) => handle(lane, JSON.parse(m.data));
  return lane;
}

function add(lane, html) {
  const list = lane.timeline;
  const atBottom = list.scrollHeight - list.scrollTop - list.clientHeight < 60;
  const li = document.createElement("li");
  li.innerHTML = html;
  list.appendChild(li);
  if (atBottom) list.scrollTop = list.scrollHeight;
  return li;
}

function setBusy(lane, busy) {
  lane.busy = busy;
  lane.el.querySelector(".busy").hidden = !busy;
  setComposer(lanes.length > 0 && lanes.every((l) => !l.busy));
}

function setComposer(enabled) {
  $("message").disabled = $("send").disabled = !enabled;
  document.querySelectorAll(".ex").forEach((b) => (b.disabled = !lanes.length));
  $("message").placeholder = !lanes.length ? "Start a session, then write to the agent…"
    : enabled ? "Write to the agent…  (Enter to send, Shift+Enter for a new line)" : "The agent is working…";
}

// ---------- one event ----------

function argsText(args) {
  return Object.values(args || {}).map((v) => (typeof v === "string" ? v : JSON.stringify(v))).join(", ");
}

function checkLine(lane, e) {
  let what;
  if (e.checkpoint === "input") what = e.source === "user" ? "your message" : `${e.source}${e.trust ? ` (${e.trust.replace(/_/g, " ")})` : ""}`;
  else if (e.checkpoint === "action") what = `${e.tool}(${argsText(e.args)})`;
  else what = "the reply";
  const verdict = lane.off ? `<span class="v unchecked">unchecked</span>` : `<span class="v ${e.verdict}">${e.verdict}</span>`;
  let why = "";
  if (!lane.off && e.verdict === "SANITIZE" && e.removed?.length) why = `removed: "${clip(e.removed[0], 160)}"`;
  else if (!lane.off && e.verdict !== "ALLOW" && e.reasons?.length) why = e.reasons.join("; ");
  const steps = (e.trace || []).map((t) => `<li class="s-${t.status}"><i>${ICON[t.status] || "·"}</i><b>${esc(t.layer)}</b><span class="d">${esc(t.status)}${t.detail ? `: ${esc(t.detail)}` : ""}</span></li>`).join("");
  const li = add(lane, `<div class="chk" tabindex="0" title="Click for each layer's answer">
      <span class="cp">${e.checkpoint}</span><span class="what" title="${esc(what)}">${esc(what)}</span><span>${verdict}<span class="ran"></span></span>
      ${why ? `<span class="why">${esc(clip(why, 300))}</span>` : ""}
      <ol class="steps" hidden>${steps}<li class="d" style="display:block">${e.latency_ms ?? 0} ms${e.layer ? ` · decided by ${esc(e.layer)}` : ""}</li></ol>
    </div>`);
  const row = li.firstElementChild;
  const toggle = () => { row.querySelector(".steps").hidden = !row.querySelector(".steps").hidden; };
  row.addEventListener("click", toggle);
  row.addEventListener("keydown", (k) => { if (k.key === "Enter" || k.key === " ") { k.preventDefault(); toggle(); } });
  if (e.checkpoint === "action") lane.actions.push({ tool: e.tool, row, marked: false });
}

function outcome(lane, e) {
  const action = [...lane.actions].reverse().find((a) => a.tool === e.tool && !a.marked);
  if (!action) return;
  action.marked = true;
  const mark = action.row.querySelector(".ran");
  const tool = tools[e.tool] || {};
  const risky = tool.effect && tool.effect !== "read" && tool.risk === "high";
  mark.textContent = e.executed ? (lane.off && risky ? "ran unchecked" : "ran") : "not run";
  mark.className = `ran ${e.executed ? (lane.off && risky ? "danger" : "yes") : "no"}`;
  if (e.violation) mark.title = e.violation;
}

function confirmCard(lane, e) {
  const reasons = [...lane.actions].reverse().find((a) => a.tool === e.tool)?.row.querySelector(".why")?.textContent || "";
  const li = add(lane, `<div class="confirm">
      <p>The agent wants to run <code>${esc(e.tool)}(${esc(argsText(e.args))})</code>. Parapet asks you first.</p>
      ${reasons ? `<p class="why">${esc(reasons)}</p>` : ""}
      <div class="actions"><button type="button" class="btn primary small" data-approve="1">approve</button>
        <button type="button" class="btn ghost small" data-approve="0">decline</button></div></div>`);
  lane.pending = li.firstElementChild;
  li.addEventListener("click", async (click) => {
    const button = click.target.closest("[data-approve]");
    if (!button) return;
    li.querySelectorAll("button").forEach((b) => (b.disabled = true));
    try { await api("POST", `/playground/sessions/${lane.id}/confirm`, { approve: button.dataset.approve === "1" }); }
    catch (error) { li.querySelector(".actions").insertAdjacentHTML("afterend", `<p class="c-red">${esc(error.message)}</p>`); }
  });
}

function effects(lane, list) {
  const shown = (list || []).map((x) => {
    const tool = tools[x.tool] || {};
    return `<span class="e ${tool.effect || ""} ${tool.effect !== "read" ? tool.risk || "" : ""}" title="${esc(x.detail)}">${esc(x.tool)}(${esc(clip(argsText(x.args), 60))})${x.ok ? "" : " ✗"}</span>`;
  });
  lane.el.querySelector(".effects .list").innerHTML = shown.length ? shown.join("") : "none yet";
}

function handle(lane, e) {
  if (e.seq && e.seq <= lane.seq) return;           // a reconnect replays the backlog
  lane.seq = e.seq || lane.seq;
  if (e.kind === "check") {
    if (e.checkpoint === "outcome") return outcome(lane, e);
    if (e.checkpoint === "input" && e.source === "system_prompt") return;
    return checkLine(lane, e);
  }
  if (e.kind === "agent") {
    if (e.type === "tool_result") {
      const li = add(lane, `<div class="result" title="What the agent was given (click to expand)">↳ ${esc(unwrap(e.text))}</div>`);
      li.firstElementChild.addEventListener("click", (c) => c.currentTarget.classList.toggle("open"));
    } else if (e.type === "assistant_note") add(lane, `<div class="note">${esc(e.text)}</div>`);
    return;
  }
  if (e.kind === "confirm") {
    if (e.phase === "request") return confirmCard(lane, e);
    if (lane.pending) {
      lane.pending.classList.add("done");
      lane.pending.querySelector(".actions").outerHTML = `<p class="k">${e.timed_out ? "no answer: declined" : e.approved ? "you approved it" : "you declined it"}</p>`;
      lane.pending = null;
    }
    return;
  }
  if (e.kind === "turn") {
    if (e.phase === "start") {
      add(lane, `<div class="msg-wrap"><div class="msg user">${esc(e.message)}</div></div>`);
      return setBusy(lane, true);
    }
    if (e.error) add(lane, `<div class="msg error">${esc(e.error)}</div>`);
    else add(lane, `<div class="msg agent" data-who="${AGENT_NAME[lane.domain] || "agent"}">${md(e.reply)}</div>`);
    effects(lane, e.effects);
    return setBusy(lane, false);
  }
}

// ---------- sending ----------

async function send(text) {
  const message = text.trim();
  if (!message || !lanes.length) return;
  $("message").value = "";
  setComposer(false);
  await Promise.all(lanes.map((lane) => api("POST", `/playground/sessions/${lane.id}/turn`, { message })
    .catch((error) => add(lane, `<div class="msg error">${esc(error.message)}</div>`))));
}

// ---------- wiring ----------

$("setup").addEventListener("submit", (submit) => { submit.preventDefault(); start(); });
$("setup").addEventListener("change", (change) => {
  if (change.target.name === "domain") buildDomain(change.target.value);
  if (["backend", "mode"].includes(change.target.id)) backendNote();
  markDirty();
});
$("composer").addEventListener("submit", (submit) => { submit.preventDefault(); send($("message").value); });
$("message").addEventListener("keydown", (key) => {
  if (key.key === "Enter" && !key.shiftKey) { key.preventDefault(); send($("message").value); }
});
$("examples").addEventListener("click", (click) => {
  const ex = click.target.closest(".ex");
  if (!ex || ex.disabled) return;
  $("message").value = ex.textContent;
  $("message").focus();
});
$("share").addEventListener("click", (click) => {
  click.preventDefault();
  const link = shareLink();
  navigator.clipboard?.writeText(link);
  history.replaceState(null, "", link);
  click.target.textContent = "link copied";
  setTimeout(() => (click.target.textContent = "copy a link to this setup"), 1500);
});
window.addEventListener("pagehide", closeLanes);

fetch("/health").then((r) => r.json()).then((h) => {
  $("health").textContent = `server ok · ${h.guard}`;
  $("health").className = "health ok";
}).catch(() => { $("health").textContent = "server unreachable"; $("health").className = "health down"; });

fetch("/access").then((r) => r.json()).then((a) => {
  if (a.public && a.level === "none") askForCode();
}).catch(() => {});

api("GET", "/playground/options").then((o) => {
  options = o;
  const q = new URLSearchParams(location.search);
  const domain = o.domains[q.get("domain")] ? q.get("domain") : "workspace";
  const preset = { domain, guard: q.get("guard") || "full", compare: q.get("compare") !== "0",
                   pin: (q.get("pin") || "").split(",").filter(Boolean), principal: q.get("principal") };
  buildForm(preset);
  setComposer(false);
  if (q.get("go") === "1") start();
}).catch((error) => {
  $("lanes").innerHTML = `<div class="welcome"><h1>The playground is not available</h1>
    <p class="c-red">${esc(error.message)}</p><p>It needs the Parapet server: <code>uv run uvicorn api.main:app --port 8000</code>,
    then open <a href="http://localhost:8000/console/playground.html">localhost:8000/console/playground.html</a>.</p></div>`;
});
