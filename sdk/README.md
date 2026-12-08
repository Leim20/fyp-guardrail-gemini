# parapet-sdk

The client for a [Parapet](http://localhost:8000/) guard server. Parapet sits between an LLM
agent and its tools and stops prompt injection where it does damage: at the tool call.

```bash
pip install parapet_sdk-0.1.0-py3-none-any.whl
```

```python
from parapet import Parapet

with Parapet("http://localhost:8000").session(user_id) as guard:
    system_prompt += "\n\n" + guard.system_prompt_addendum

    message = guard.check_input(user_message).text                 # 1. the user's message
    result = guard.call("send_email", args, run=lambda: send_email(**args),
                        confirm=ask_the_user)                       # 2. a tool call
    if result.ran:
        seen = guard.check_input(result.value, source="send_email", trust="internal_data").text
    reply = guard.check_output(draft_reply)                        # 3. the reply
```

Verdicts: `ALLOW`, `SANITIZE` (use `decision.text`), `ASK_CONFIRM` (ask the user; the
confirmation is bound to that exact call), `BLOCK`. When the server cannot be reached, every
check answers `BLOCK` (fail closed) unless you pass `fail_closed=False`.

See what it stops: `Parapet(url, on_alert=terminal_alert)` prints a framed warning for every
`BLOCK` and `SANITIZE` (or pass your own function: a log line, a notification, a dialog).
Check that a guard is running from any terminal:

```bash
python -m parapet status            # or --url http://host:8000, --watch
```

No dependencies; Python 3.9+. The guard server is a separate download.
