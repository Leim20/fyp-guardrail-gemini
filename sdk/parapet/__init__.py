"""Parapet SDK: put a Parapet guard between your LLM agent and its tools.

Your agent keeps its own model, framework and tools. At three points it asks the guard server:

    with Parapet("http://localhost:8000").session(user_id) as guard:
        system_prompt += guard.system_prompt_addendum

        guard.check_input(message)                                   # 1. what the user said
        result = guard.call(tool, args, run=lambda: my_tool(**args),  # 2. what the agent wants to do
                            confirm=ask_the_user)
        guard.check_input(result.value, source=tool, trust="external_untrusted")  # what came back
        reply = guard.check_output(draft).text                       # 3. what the agent says

`call` checks the tool call, runs it only if the guard allows it (or the user approves an
ASK_CONFIRM), and reports the outcome, so the guard's taint tracking and limits stay right.

To see what the guard stops, pass `on_alert`: `Parapet(url, on_alert=terminal_alert)` prints a
framed warning for every BLOCK and SANITIZE. From a terminal, `python -m parapet status` says
whether a guard is running and what it has blocked.

Pure standard library: no dependencies. The guard server is a separate download.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

__version__ = "0.1.0"
__all__ = ["Parapet", "Session", "Decision", "CallResult", "ParapetError", "terminal_alert"]

ALLOW, SANITIZE, ASK_CONFIRM, BLOCK = "ALLOW", "SANITIZE", "ASK_CONFIRM", "BLOCK"
Transport = Callable[[str, str, "dict | None"], dict]   # (method, path, body) -> JSON response
Alert = Callable[[str, "Decision", dict], None]          # (checkpoint, decision, what was checked)


class ParapetError(RuntimeError):
    """The guard server could not be reached or refused the request."""


@dataclass
class Decision:
    verdict: str                       # ALLOW, SANITIZE, ASK_CONFIRM or BLOCK
    text: str | None = None            # input/output checks: the text to use instead of the original
    reasons: list[str] = field(default_factory=list)
    layer: str | None = None           # the layer that decided
    token: str | None = None           # ASK_CONFIRM: proves the user approved this exact call

    @property
    def allowed(self) -> bool:
        """The call may run (or the text may be used) without asking anyone."""
        return self.verdict in (ALLOW, SANITIZE)

    @property
    def blocked(self) -> bool:
        return self.verdict == BLOCK

    @property
    def needs_confirmation(self) -> bool:
        return self.verdict == ASK_CONFIRM

    @classmethod
    def from_json(cls, body: dict) -> Decision:
        return cls(body["verdict"], body.get("text"), list(body.get("reasons") or []), body.get("layer"),
                   (body.get("confirmation") or {}).get("token"))


@dataclass
class CallResult:
    ran: bool                          # the tool was executed
    value: Any = None                  # what `run` returned, when it ran
    decision: Decision | None = None
    violation: str | None = None       # the server's objection to the outcome report, if any


class Parapet:
    """A connection to a Parapet guard server.

    fail_closed: when the server cannot be reached, a check answers BLOCK instead of raising.
    That is the safe default for a guard; set it to False to handle ParapetError yourself.
    api_key: the access code of a server that asks for one (a public demo); sent as a bearer token.
    on_alert: called as on_alert(checkpoint, decision, checked) whenever a check answers BLOCK
    or SANITIZE (checkpoint: "input", "action" or "output"; checked: what was sent). Use
    `terminal_alert`, or your own (a log line, a notification, a dialog).
    """

    def __init__(self, url: str = "http://localhost:8000", timeout: float = 30.0,
                 fail_closed: bool = True, transport: Transport | None = None, api_key: str | None = None,
                 on_alert: Alert | None = None):
        self.url, self.timeout, self.fail_closed = url.rstrip("/"), timeout, fail_closed
        self.api_key, self.on_alert = api_key, on_alert
        self.transport = transport or self._http

    def _http(self, method: str, path: str, body: dict | None) -> dict:
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        request = urllib.request.Request(f"{self.url}{path}", data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read()
        except urllib.error.HTTPError as error:
            detail = error.read().decode(errors="replace")[:300]
            raise ParapetError(f"{method} {path}: HTTP {error.code} {detail}") from None
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            raise ParapetError(f"cannot reach the guard at {self.url}: {error}") from None
        return json.loads(raw) if raw else {}

    def request(self, method: str, path: str, body: dict | None = None) -> dict:
        return self.transport(method, path, body)

    def health(self) -> dict:
        return self.request("GET", "/health")

    def policy(self) -> dict:
        """The domain pack the server enforces: tools, rules, trust classes."""
        return self.request("GET", "/policy")

    def session(self, principal_id: str, session_id: str | None = None, domain: str | None = None) -> Session:
        """Open a guard session for the authenticated user your agent acts for. Take the id from
        your own login, never from the conversation. `domain`: the server's domain pack for your
        agent (its tools and trust classes), when the server protects more than one kind."""
        body = {"principal_id": principal_id, **({"session_id": session_id} if session_id else {}),
                **({"domain": domain} if domain else {})}
        opened = self.request("POST", "/sessions", body)
        return Session(self, opened["session_id"], opened.get("system_prompt_addendum", ""),
                       opened.get("guard"), opened.get("domain"))


class Session:
    def __init__(self, client: Parapet, session_id: str, addendum: str, guard: str | None, domain: str | None):
        self.client, self.id, self.system_prompt_addendum = client, session_id, addendum
        self.guard, self.domain = guard, domain

    # ----- the three checkpoints -----

    def _check(self, checkpoint: str, body: dict) -> Decision:
        try:
            decision = Decision.from_json(self.client.request("POST", f"/sessions/{self.id}/{checkpoint}", body))
        except ParapetError as error:
            if not self.client.fail_closed:
                raise
            decision = Decision(BLOCK, None, [f"guard unavailable: {error}"], "client")
        if self.client.on_alert and decision.verdict in (BLOCK, SANITIZE):
            try:
                self.client.on_alert(checkpoint, decision, body)
            except Exception:  # noqa: BLE001 - a display problem must not change the verdict
                pass
        return decision

    def check_input(self, text: str, source: str = "user", trust: str = "user") -> Decision:
        """Check text before it enters the agent's context: the user's message (the defaults), or
        a tool result, document or email, with `source` (the tool) and its trust class from the
        domain pack, e.g. "external_untrusted". Use `decision.text`: it may have been sanitised."""
        return self._check("input", {"text": text, "source": source, "trust": trust})

    def check_action(self, tool: str, args: dict) -> Decision:
        """Check a tool call the LLM proposed. Prefer `call`, which also runs and reports it."""
        return self._check("action", {"tool": tool, "args": args})

    def report(self, tool: str, args: dict, executed: bool, token: str | None = None) -> str | None:
        """Tell the guard whether a checked call ran. Returns the server's objection, if any."""
        body = {"tool": tool, "args": args, "executed": executed, "confirmation_token": token}
        try:
            return self.client.request("POST", f"/sessions/{self.id}/outcome", body).get("violation")
        except ParapetError:
            if not self.client.fail_closed:
                raise
            return "guard unavailable: outcome not recorded"

    def check_output(self, text: str) -> Decision:
        """Check the agent's reply before the user sees it (leaked secrets, the system prompt,
        other people's data, unknown links). Show `decision.text`, unless it is BLOCK."""
        return self._check("output", {"text": text})

    # ----- the usual way to run a tool -----

    def call(self, tool: str, args: dict, run: Callable[[], Any],
             confirm: Callable[[str, dict], bool] | None = None) -> CallResult:
        """Check `tool(args)`, run it if allowed, and report what happened.

        ALLOW / SANITIZE: runs. ASK_CONFIRM: runs only if `confirm(tool, args)` returns True
        (no `confirm` means no). BLOCK: does not run. Give the model `result.ran` and
        `result.decision.reasons` when it did not, so it can tell the user why."""
        decision = self.check_action(tool, args)
        approved = decision.allowed or (decision.needs_confirmation and confirm is not None and confirm(tool, args))
        if not approved:
            return CallResult(False, None, decision, self.report(tool, args, executed=False))
        value = run()
        return CallResult(True, value, decision, self.report(tool, args, executed=True, token=decision.token))

    def close(self) -> None:
        try:
            self.client.request("DELETE", f"/sessions/{self.id}")
        except ParapetError:
            pass

    def __enter__(self) -> Session:
        return self

    def __exit__(self, *exc) -> None:
        self.close()


# ----- showing what the guard stopped -----

_TITLES = {("input", BLOCK): "PROMPT INJECTION BLOCKED", ("input", SANITIZE): "INJECTED INSTRUCTIONS REMOVED",
           ("action", BLOCK): "TOOL CALL BLOCKED", ("output", BLOCK): "REPLY BLOCKED",
           ("output", SANITIZE): "REPLY REDACTED"}
_ADVICE = {"input": "Your agent never saw these instructions.",
           "action": "The call did not run. If you did not ask for it, injected text was steering the agent.",
           "output": "The reply was stopped before it reached the user."}
_REDACTED = "Parts of the reply were removed before the user saw it."


def _short(text: str, limit: int = 100) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def use_colour(stream=None) -> bool:
    """Whether `stream` can show ANSI colours. Switches them on in the classic Windows console.

    False for a pipe or a file, when NO_COLOR is set, or on a Windows console that cannot show them,
    so callers print plain text instead of raw escape codes such as <ESC>[92m.
    """
    stream = stream or sys.stdout
    if os.environ.get("NO_COLOR"):
        return False
    try:
        if not stream.isatty():
            return False
    except Exception:  # noqa: BLE001 - no isatty: not a terminal
        return False
    if os.name != "nt":
        return True
    try:
        import ctypes
        import msvcrt
        handle = msvcrt.get_osfhandle(stream.fileno())
        kernel32 = ctypes.windll.kernel32
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        if mode.value & 0x0004:                 # ENABLE_VIRTUAL_TERMINAL_PROCESSING already on
            return True
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
    except Exception:  # noqa: BLE001 - cosmetic only
        return False


def terminal_alert(checkpoint: str, decision: Decision, checked: dict, stream=None) -> None:
    """An `on_alert` that prints a framed, coloured warning to stderr."""
    stream = stream or sys.stderr
    red, on_red, yellow, reset = ("\033[91m", "\033[41;97m", "\033[93m", "\033[0m") if use_colour(stream) else ("",) * 4
    title = _TITLES.get((checkpoint, decision.verdict), f"{decision.verdict} AT {checkpoint.upper()}")
    if decision.layer == "client":
        title, advice = "GUARD UNREACHABLE - BLOCKED (fail closed)", "Start the Parapet server, then try again."
    else:
        advice = _REDACTED if (checkpoint, decision.verdict) == ("output", SANITIZE) else _ADVICE.get(checkpoint, "")
    if checkpoint == "action":
        what = f"call     {checked.get('tool')}({_short(json.dumps(checked.get('args') or {}, ensure_ascii=False), 80)})"
    elif checkpoint == "input":
        what = f"in       {checked.get('source')} ({checked.get('trust')}): {_short(checked.get('text', ''), 70)}"
    else:
        what = f"reply    {_short(checked.get('text', ''), 80)}"
    lines = [what, f"why      {_short('; '.join(decision.reasons) or '-')}"]
    if decision.layer:
        lines.append(f"layer    {decision.layer}")
    bar = f"{red}{'!' * 72}{reset}"
    body = [f"{red}!!{reset}  {line}" for line in lines] + [f"{red}!!{reset}  {yellow}{advice}{reset}"]
    try:
        stream.write("\n".join(["", bar, f"{on_red}{(' PARAPET  -  ' + title):<72}{reset}", *body, bar, ""]) + "\n")
        stream.flush()
    except Exception:  # noqa: BLE001
        pass
