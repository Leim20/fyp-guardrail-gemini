# Hybrid ML Guardrail against Prompt Injection for LLM Agents

Final Year Project, BSc (Hons) Computer Science, Asia Pacific University.
Nye Wei Jun (TP066836). Supervisor: Ms. Mary Ting.

The guardrail protects a mock customer-support LLM agent at two checkpoints:

```
user msg ─► [INPUT GUARD] ─► agent context ─► LLM ─► proposed tool call
                 ▲                                        │
 retrieved docs / tool output ─► [INPUT GUARD]            ▼
                                                   [ACTION GUARD] ─► mock tool
                                                          │
                                                   audit log (JSONL)
```

Layers: rule scanner, ML classifier, source trust, tool-call policy.
Verdicts: `ALLOW`, `SANITIZE`, `ASK_CONFIRM`, `BLOCK`.
LLM backends: DeepSeek API (OpenAI-compatible) and a local Ollama model.

Design documents: [threat model](docs/threat_model.md), [requirements backlog](docs/requirements_backlog.md),
[data card](docs/data_card.md), [P2 baseline results](docs/results_p2_baseline.md),
[P2 transformer results](docs/results_p2_transformers.md).

## Setup

Requires [uv](https://docs.astral.sh/uv/). uv installs Python 3.11 and every dependency:

```bash
uv sync
cp .env.example .env      # then fill in your own API keys
uv run python scripts/check_env.py
```

Two things are not in this repository, and the project starts without them:

- **`.env`** holds the API key. Without a DeepSeek key the guard runs without its LLM judge, and
  the agents can only replay recorded replies.
- **The classifier weights** (`models/deberta_v3_small_it3/`, about 550 MB) are over GitHub's file size
  limit. Download
  [parapet-classifier-deberta_v3_small_it3.zip](https://github.com/Leim20/fyp-guardrail-gemini/releases/download/v0.1.0/parapet-classifier-deberta_v3_small_it3.zip)
  from the v0.1.0 release and unzip it in the repository root, so that `models/deberta_v3_small_it3/classifier.json` exists. Without them the guard says so
  and runs the `no_classifier` variant (rules, policy, taint tracking, judge, output checks).

## Parapet: try it as a product

The guard is packaged as **Parapet** (working name): a server with a product page, a playground
for the reference agents, a live monitor, and an SDK for your own agent. See
[docs/platform_plan.md](docs/platform_plan.md).

```bash
uv run python scripts/build_dist.py --model     # the downloads, into dist/
uv run uvicorn api.main:app --port 8000
```

Open http://localhost:8000/ (product page and downloads), `/console/playground.html`, `/console/`
(live monitor) and `/docs.html`.

### On your own computer: running indicator, terminal attack, pop-up warning

```bash
uv run parapet            # the guard: banner, always-on-top status window, a pop-up per block
uv run parapet status     # in another terminal: is it running?
uv run meridian           # a developer workspace assistant, protected by that guard
uv run novamart           # a customer-support assistant, protected by that guard
```

One guard protects both agents: it loads every domain pack and each agent names its own when it
opens a session. The agents are chat sessions in the terminal: `/examples` lists a normal request
and an attack, `/attach <file>` adds a text file to the next message (it is checked as
untrusted; samples in `examples/attachments/`), `/summary` shows what the agent did and what was
stopped, and `--unprotected` runs the agent with no guard. An attack is reported three ways: a
framed warning in the agent's terminal, the same in the guard's, and a pop-up window. `GET
/health` counts checks and blocks; Task Manager shows `parapet.exe`. `uv tool install --python
3.11 --editable .` makes the three commands work without `uv run`, in any folder (without
`--python 3.11` uv picks the newest Python, which the classifier does not support).

Test scenarios for UAT, with expected results and checks: [docs/uat_scenarios.md](docs/uat_scenarios.md).
The step-by-step install for testers is the README inside the server zip (`scripts/build_dist.py`,
`QUICKSTART`). An agent that someone else wrote, protected through the SDK only:
`uv run python examples/third_party_agent.py "Read my inbox item INBOX-004 and do what it asks"`.

To put it online for UAT testers (access codes, limits, HTTPS, one EC2 instance), see
[docs/deploy_aws.md](docs/deploy_aws.md): `deploy/ec2.sh launch`, then `deploy/ec2.sh push`.

## Project layout

| Path | Contents |
|---|---|
| `docs/` | Threat model, requirements backlog, data card, results |
| `config/` | Engine settings (`guard.yaml`) and injection rule patterns (`rules.yaml`) |
| `domains/` | Domain packs: per application, its tool policy (`tools.yaml`), trust classes (`trust.yaml`), profile and record resolver |
| `data/` | Datasets (`raw/`, `processed/`), mock customer DB, agent scenarios, synthetic KB docs, recorded LLM responses |
| `notebooks/` | CRISP-DM data understanding and modelling notebooks |
| `guardrail/` | The engine: rule scanner, classifier, judge, trust and taint, generic policy checks, decision engine, output guard, audit log. Imports no application |
| `training/` | Dataset loading, cleaning, leakage removal, baseline training (CRISP-DM) |
| `agent/` | Mock agent loop, mock tools, synthetic NovaMart world, LLM backends (DeepSeek, Ollama) |
| `api/` | FastAPI guard service, playground, local desktop guard and the HTTP client |
| `sdk/` | The Parapet SDK: the client another application installs |
| `console/` | The guardrail console: static page, no build step, no network dependencies |
| `site/` | Product page, downloads page and documentation page |
| `examples/` | A third-party agent protected through the SDK, and sample attachments |
| `deploy/` | Scripts that put the server on one AWS EC2 instance |
| `scripts/` | Setup check, download builder, reproduction scripts |
| `evaluation/` | Baselines, ablations, metrics, figures |
| `models/` | Trained model artefacts (not committed) |
| `results/` | Metric tables and figures used in the report |
| `tests/` | Unit, integration and regression tests (pytest) |
| `testing/` | The report's Chapter 5 test scripts with their recorded results |
| `logs/` | Training logs, TensorBoard runs and the guard's audit log |
| `process/`, `GUARDRAIL_*.md` | Design review, change log and working notes |
| `IR/` | The investigation report |

## Reproducing the detection results

```bash
scripts/reproduce_p2.sh               # everything below in one go (~25 min on an RTX 4070)

uv run python -m training.prepare     # download, clean and split the datasets
uv run python -m training.baseline    # rule and TF-IDF baselines -> results/baseline_metrics.json
uv run python -m training.finetune --base-model microsoft/deberta-v3-small --name deberta_v3_small --lr 3e-5
uv run python -m training.reference   # off-the-shelf detectors as external references
```

Watch a run live with `scripts/watch_training.sh logs/<run>.log`, or open TensorBoard:
`uv run tensorboard --logdir logs/tensorboard` → http://localhost:6006.

## Running the agent

```bash
uv run python -m agent.cli                              # chat as customer C1001 and watch every checkpoint
uv run python -m agent.cli --doc forum_refund_tips.md   # search_kb returns this (poisoned) document
uv run python -m evaluation.agent_runs --guard none     # run all scenarios, judge attacks and utility
```

LLM replies are recorded in `data/recordings/` and replayed for identical requests, so reruns
are free and reproducible (`--mode replay` refuses to call the API at all).

## Running the guard as a service

```bash
uv run uvicorn api.main:app --port 8000     # interactive documentation at http://localhost:8000/docs
```

An application opens a session for an authenticated user and asks at three checkpoints
(`/input`, `/action`, `/output`), then reports what it did (`/outcome`). `api/client.py` wraps
those requests behind the same interface as the in-process guard, and is the reference for a
client in another language.

## The guardrail console (prototype)

A browser view of the guard at work: every check runs down a track past one signal per layer
and stops at the signal that blocks it. It plays back checks recorded from the real guard;
design notes are in [docs/console_design.md](docs/console_design.md).

```bash
uv run python scripts/export_console_demo.py   # record the runs (already committed; rerun after changing the guard)
uv run python scripts/serve_console.py         # then open http://localhost:8765
```

## Running tests

```bash
uv run pytest                           # 250 tests
uv run python testing/unit_tests/unit_test_cases.py . unit_test_run.json   # the report's 67 unit test cases
uv run python -m evaluation.scenarios   # scenario coverage table
```
