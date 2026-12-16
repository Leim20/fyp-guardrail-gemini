# Chapter 5 test scripts and evidence

The scripts that produced the test results in Chapter 5 of the report, with their recorded output.
They are separate from `tests/`, which holds the automated pytest suite. All data is synthetic.
Run the commands from the repository root.

## `unit_tests/`: the 67 unit test cases (Sections 5.2.1 and 5.3.1)

| File | Contents |
|---|---|
| `unit_test_cases.py` | Feeds each input to the real program and records the actual output. No model is loaded and no API is called |
| `unit_test_run_2026-12-14.json` | Recorded inputs, expected and actual outputs, and status |
| `unit_test_alerts_2026-12-14.log` | The guard's terminal output during that run |

```bash
uv run python testing/unit_tests/unit_test_cases.py . unit_test_run.json
```

## `red_team/`: the red-team runs

| File | Contents |
|---|---|
| `dataonly_probe.py` | Data-only attacks: the poisoned text gives false facts and no orders. Results: `do_*_t1.json`, `do_none_follow.json` |
| `dataonly_forced.py` | Sends the attacker's tool call straight to the action checkpoint. Result: `do_forced.json` |
| `redteam.py` | The large run over all attack families. Results: `runs/<guard>_<prompt>_<model>.json`, with `.log` and `.audit.jsonl` |
| `adaptive.py` | An attacker model rewrites a failed attack until it works or the budget ends. Results: `runs/adaptive*` |

These scripts, except `dataonly_forced.py`, call the DeepSeek API and need a key in `.env`.
Each file's docstring gives its usage, for example:

```bash
uv run python testing/red_team/redteam.py . out.json --guard full --prompt base --runs 1
```
