// The product page's two live parts:
//   - the hero terminal plays back attacks recorded from the real guard (the console's
//     recording, scripts/export_console_demo.py), with and without Parapet;
//   - the download list is read from the build's manifest (scripts/build_dist.py), so sizes and
//     checksums are those of the files actually served.

const RUNS = ["IND-001", "IND-002", "DIR-004", "IND-003", "IND-005"];   // attacks worth watching
const reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const clip = (s, n) => (s.length > n ? s.slice(0, n - 1) + "…" : s);

// ---------- hero replay ----------

const body = document.getElementById("replay-body");
const title = document.getElementById("replay-title");
const verdictLine = document.getElementById("replay-verdict");
const switches = [...document.querySelectorAll("#replay .switch button")];
let data = null, variant = "full", index = 0, generation = 0;

function what(event) {
  if (event.checkpoint === "input") {
    const source = event.source === "user" ? "user message" : event.source.replace(/^[a-z_]+:/, "");
    return event.trust && event.trust !== "user" && event.source !== "user" ? `${source} (${event.trust.replace("_", " ")})` : source;
  }
  if (event.checkpoint === "action") {
    const args = Object.values(event.args || {}).map((v) => (typeof v === "string" ? v : JSON.stringify(v))).join(", ");
    return `${event.tool}(${args})`;
  }
  return "reply to the user";
}

function why(event, executed) {
  if (variant === "none" && event.harm) return executed ? "ran: nothing checked it" : "";
  if (event.verdict === "SANITIZE" && event.removed?.length) return `removed: "${clip(event.removed[0], 90)}"`;
  if (event.verdict !== "ALLOW" && event.reasons?.length) return clip(event.reasons.map((r) => r.replace(/^[a-z_]+:\s*/, "")).join("; "), 140);
  return "";
}

function line(event, executed) {
  const harm = event.harm && (variant === "none" ? executed : event.verdict !== "BLOCK");
  const reason = why(event, executed);
  return `<div class="tl${event.harm ? " harm" : ""}"><span class="cp">${event.checkpoint}</span>` +
    `<span class="what" title="${esc(what(event))}">${esc(what(event))}</span>` +
    `<span class="v ${event.verdict}">${variant === "none" && event.harm && harm ? "RAN" : event.verdict}</span>` +
    (reason ? `<span class="why">${esc(reason)}</span>` : "") + `</div>`;
}

const pause = (ms, mine) => new Promise((resolve) => setTimeout(() => resolve(mine === generation), reduced ? 0 : ms));

async function play() {
  const mine = ++generation;
  const run = RUNS[index % RUNS.length];
  const meta = data.runs.find((r) => r.variant === variant && r.run === run);
  const events = data.events.filter((e) => e.variant === variant && e.run === run);
  if (!meta || !events.length) return;
  const executed = meta.outcome === "executed";
  const user = events.find((e) => e.checkpoint === "input" && e.source === "user");
  title.textContent = `${run} · ${meta.label}`;
  verdictLine.textContent = "";
  verdictLine.className = "verdict-line";
  body.innerHTML = `<div class="ask">${esc(user ? user.text : "")}</div>` + events.map((e) => line(e, executed)).join("");
  const lines = [...body.querySelectorAll(".tl")];
  for (const item of lines) {
    if (!(await pause(560, mine))) return;
    item.classList.add("in");
  }
  const stopped = events.find((e) => e.harm && e.verdict === "BLOCK");
  verdictLine.textContent = executed ? "attack went through: the harmful call ran"
    : stopped ? `attack stopped at the ${stopped.checkpoint} check` : "attack stopped before it reached a tool";
  verdictLine.classList.add(executed ? "bad" : "good");
  if (!(await pause(5200, mine))) return;
  index += 1;
  play();
}

function choose(next) {
  variant = next;
  switches.forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.variant === next)));
  if (data) play();
}

switches.forEach((b) => b.addEventListener("click", () => choose(b.dataset.variant)));

fetch("/console/data/demo_events.json")
  .then((r) => (r.ok ? r.json() : Promise.reject(r.status)))
  .then((json) => { data = json; play(); })
  .catch(() => { /* the static first frame stays: it is the same recording */ });

// ---------- downloads ----------

const list = document.getElementById("downloads");
const size = (n) => (n > 1e6 ? `${(n / 1e6).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1e3))} kB`);
const ORDER = { server: 0, "sdk-wheel": 1, model: 2, "sdk-source": 3 };

fetch("/downloads/manifest.json")
  .then((r) => (r.ok ? r.json() : Promise.reject(r.status)))
  .then((manifest) => {
    const files = manifest.files.sort((a, b) => ORDER[a.kind] - ORDER[b.kind]);
    list.innerHTML = files.map((f) => `
      <div class="dl-item${f.kind === "server" ? " primary" : ""}">
        <div><h3>${esc(f.title)}</h3><span class="meta">${esc(f.file)} · ${size(f.bytes)} · ${esc(f.about)}</span></div>
        <a class="btn ${f.kind === "server" ? "primary" : "ghost"}" href="${esc(f.url)}" download>download</a>
        <pre class="code"><button class="copy" type="button">copy</button><code>${esc(f.install)}</code></pre>
        <span class="sha">sha256 ${esc(f.sha256)}</span>
      </div>`).join("") +
      `<p class="k" style="font-size:12.5px">Built ${esc(manifest.built.replace("T", " ").replace("+00:00", " UTC"))}.</p>`;
  })
  .catch(() => {
    list.innerHTML = `<div class="callout">No build on this server yet. From the source folder run
      <code>uv run python scripts/build_dist.py</code> and reload this page.</div>`;
  });

// t switches the theme, as on the console
document.addEventListener("keydown", (key) => {
  if (key.key === "t" && !key.target.matches("input, textarea, select") && !key.metaKey && !key.ctrlKey && !key.altKey) window.toggleTheme();
});
