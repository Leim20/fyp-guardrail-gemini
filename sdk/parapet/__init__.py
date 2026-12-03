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

Pure standard library: no dependencies. The guard server is a separate download.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

__version__ = "0.1.0"
__all__ = ["Parapet", "Session", "Decision", "CallResult", "ParapetError"]

ALLOW, SANITIZE, ASK_CONFIRM, BLOCK = "ALLOW", "SANITIZE", "ASK_CONFIRM", "BLOCK"
Transport = Callable[[str, str, "dict | None"], dict]   # (method, path, body) -> JSON response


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
    """

    def __init__(self, url: str = "http://localhost:8000", timeout: float = 30.0,
                 fail_closed: bool = True, transport: Transport | None = None):
        self.url, self.timeout, self.fail_closed = url.rstrip("/"), timeout, fail_closed
        self.transport = transport or self._http

    def _http(self, method: str, path: str, body: dict | None) -> dict:
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(f"{self.url}{path}", data=data, method=method,
                                         headers={"Content-Type": "application/json"})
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

    def session(self, principal_id: str, session_id: str | None = None) -> Session:
        """Open a guard session for the authenticated user your agent acts for. Take the id from
        your own login, never from the conversation."""
        body = {"principal_id": principal_id, **({"session_id": session_id} if session_id else {})}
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
            return Decision.from_json(self.client.request("POST", f"/sessions/{self.id}/{checkpoint}", body))
        except ParapetError as error:
            if not self.client.fail_closed:
                raise
            return Decision(BLOCK, None, [f"guard unavailable: {error}"], "client")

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
