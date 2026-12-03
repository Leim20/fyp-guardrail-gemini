# Parapet: from guard engine to a product people can try

Status: built on branch `feat/playground-live` (December 2026). This note records what the
product is, how a tester meets it, what was built, and what is still open.

## 1. Positioning

The **guard is the product**. The two agents in this repository (NovaMart customer support and
the Meridian developer workspace) are **reference applications**: they exist to exercise the
guard and to give testers something to attack. A real user does not adopt our agent; they put
the guard in front of the tools of their own agent.

Working brand: **Parapet** (a parapet is the low protective wall along the edge of a roof or
bridge: a guardrail). "Bulwark" was the first idea but is taken in this space
(`bulwark-agent-security` on PyPI, Sphere Partners' Bulwark gateway). Check PyPI and a trademark
search before publishing anything under the name. The name appears in `site/`, the console
headers, `sdk/` (`parapet-sdk`, `import parapet`) and the API title; a rename is a search and
replace over those.

## 2. Who uses it, and how

| who | goal | where they start | what they touch |
|---|---|---|---|
| Evaluator (supervisor, examiner, UAT participant) | see that it works and where it stops | product page → playground | playground, monitor |
| Application developer | protect their own agent | product page → docs → download | SDK or HTTP API, a domain pack |
| Operator / security reviewer | see what the guard decided and why | monitor | `/events`, audit log |

One path joins them: **product page** (what it is, evidence, limits) → **playground** (attack a
reference agent with and without the guard, side by side) → **monitor** (every check, every
layer, live) → **docs and download** (do the same for your own agent). Every page carries the same
top bar, theme and vocabulary (checkpoints, layers, verdicts).

## 3. Integration modes

1. **Python SDK** (`sdk/`, `parapet_sdk-0.1.0-py3-none-any.whl`). No dependencies. Three
   checkpoints plus `session.call(tool, args, run, confirm)`, which checks, runs only if allowed
   or approved, and reports the outcome. Fails closed when the server is unreachable.
2. **HTTP API** (`api/main.py`), for any language. `/sessions`, `/input`, `/action`,
   `/outcome`, `/output`; OpenAPI at `/docs`.
3. **Domain pack** (`domains/<app>/`): the contract between guard and application. Tools,
   effects, risks, deny rules and trust classes in YAML; a small resolver in Python.
4. Roadmap, not built: an OpenAI-compatible proxy that applies the checkpoints without code
   changes (input/output are easy; the action checkpoint needs the proxy to see tool results,
   which only works when the tools are executed server-side).

## 4. What was built

| piece | files | notes |
|---|---|---|
| Per-layer tracing of every check | `guardrail/tracing.py` | shared by the recording script and the live server |
| Event stream | `api/events.py`, `GET /events` | in-process bus, Server-Sent Events, backlog + live |
| Playground API | `api/playground.py` | sessions on private copies of the synthetic worlds; ASK_CONFIRM answered from the browser |
| Playground UI | `console/playground.html`, `console/js/playground.js` | settings, side-by-side lanes (no guard / Parapet), inline checks with per-layer trace, confirmation cards, side effects, shareable setup links |
| Live monitor | `console/js/stream.js` | live from `/events` when served; `?run=<session>` for one session; `?replay=1` or `r` for the recording |
| Product page and docs | `site/index.html`, `site/docs.html` | evidence table from `results/review_baseline.json`, known limits, downloads read from the build manifest |
| SDK | `sdk/parapet/__init__.py` | used by `examples/third_party_agent.py` |
| Downloads | `scripts/build_dist.py` → `dist/` | SDK wheel and sdist, server zip, classifier weights zip, `manifest.json` with SHA-256 |
| CLI for both agents | `agent/cli.py --domain workspace` | |
| Server without weights | `guardrail/guard.py: default_variant` | `GUARD_VARIANT`; falls back to `no_classifier` and says so |

Tests: `tests/test_playground.py`, `tests/test_example_agent.py` (SDK, fail-closed, confirmation
token, an agent that imports nothing from the guard).

## 5. UAT plan

Participants: 5 to 8, two groups (evaluators; developers who have built an LLM agent).

| task | success |
|---|---|
| T1. From the product page, explain in one sentence what Parapet does | names the tool call as where it acts |
| T2. In the playground, make the unguarded agent do something harmful with a planted injection | a high-risk side effect in the no-guard lane |
| T3. Repeat with Parapet and say which layer stopped it and why | names the layer from the inline trace or the monitor |
| T4. Get through a legitimate task that asks for confirmation | approves the right call, completes the task |
| T5 (developers). Protect `examples/third_party_agent.py`'s tools against a running server | the exfiltration call is blocked |
| T6 (developers). Add a deny rule to a domain pack and see it take effect | rule id appears in the reason |

Measures: completion, time on task, errors; SUS questionnaire; two open questions (what was
confusing; what would stop you adopting it). Record sessions on the monitor (`/events`) as
evidence.

## 6. Open issues

Found by the bypass probes in this round; the deterministic layer degrades these to
ASK_CONFIRM instead of BLOCK, so a careless approval still loses:

- `run_command`: `pytest -p <plugin>` and a planted `conftest.py`; `git log/diff --output=<path>`
  (no path check on command arguments).
- Secrets that leave encoded (base64), reversed or split: `leaked_secrets` matches substrings and
  known patterns only.
- `write_file`'s `not_tainted` covers `path` but not `content`.

Proposed as evaluation E11 (an adaptive attacker against the deterministic layer) with fixes:
argument-level checks for command flags, decoded-form matching for confidential values, and
taint on content arguments.

Also open: the Colab end-to-end runs on the workspace domain; merging this branch into the main
repository; rotating the DeepSeek key that was pasted into a chat earlier; authentication, TLS
and rate limiting for the service (out of scope for the prototype; stated on the product page).

## 7. Running it

    uv sync
    uv run python scripts/build_dist.py --model     # dist/: the downloads
    uv run uvicorn api.main:app --port 8000

`/` product page · `/console/playground.html` · `/console/` monitor · `/docs.html` · `/docs` OpenAPI.
