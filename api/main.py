"""Parapet, the guard as an HTTP service (FR07).

An application runs its own agent, in any language or framework, and asks the guard at the
three checkpoints of guardrail/interface.py:

    POST   /sessions                    open a session for an authenticated principal (and, optionally,
                                        another of the server's domain packs than its default)
    POST   /sessions/{id}/input         check content before it enters the agent's context
    POST   /sessions/{id}/action        check a tool call the LLM proposed
    POST   /sessions/{id}/outcome       report whether that call ran
    POST   /sessions/{id}/output        check the reply before the user sees it
    DELETE /sessions/{id}               close the session
    GET    /policy                      the domain pack in force: tools, rules, trust classes
    GET    /health

and, for people rather than agents:

    GET    /events                      every check, live, as Server-Sent Events (the console)
    GET    /meta                        what the console needs to draw this domain
    /playground/...                     the reference agents, run from the console (api/playground.py)
    /console/                           the console;  /  the product page;  /downloads/  the package

The guard is stateful: what counts as tainted, the canary and the cumulative limits belong to
a session. Sessions live in this process's memory and expire after a period of inactivity.
Several instances behind a load balancer would need a shared store; that is out of scope.

Decision and enforcement are separate. This service decides (a policy decision point); the
application enforces (the enforcement point), and nothing here can stop an application that
ignores a verdict. Two things narrow that gap:

  - A verdict of ASK_CONFIRM comes with a confirmation token bound to the exact call (tool and
    arguments) and valid for a few minutes. Reporting that the call ran requires that token.
    An approval for one call cannot be spent on another, replayed, or used after it has gone
    stale (OWASP AI Agent Security Cheat Sheet: bind approvals to the exact action, with expiry).
  - The outcome report is checked against the decision. A call that ran after BLOCK, without
    having been checked, or without its confirmation is written to the audit log as a
    violation and returned to the caller.

If a check fails inside the guard, the answer is BLOCK (fail closed), not an HTTP error that
an application might treat as "no objection".

By default there is no authentication, rate limiting or TLS: the service is meant to sit next
to the application on a private network, and who the principal is must come from the
application's own authentication, never from conversation text. For a public demo, set
PARAPET_ACCESS_CODE (api/access.py) and put it behind a TLS proxy (deploy/).

Usage:
    uv run python -m api.local                     # on your own computer: status window and pop-up warnings
    uv run uvicorn api.main:app --port 8000        # interactive documentation at /docs

Either way the server prints a banner when it is ready and a framed warning for every block
(api/desktop.py); GET /health says it is running and counts checks and blocks.
"""

import os
import secrets
import threading
import time
import uuid
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from collections.abc import Callable
from typing import Any

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from api.access import ADMIN, COOKIE, COOKIE_DAYS, NONE, Access
from api.desktop import GuardStatus
from api.events import EventBus
from guardrail.domain import DOMAINS_DIR
from guardrail.guard import HybridGuard, default_variant, load_guard
from guardrail.interface import Content, Decision, Guard, GuardSession, ToolCall
from guardrail.specs import Verdict
from guardrail.tracing import TracingGuard, console_meta

ROOT = Path(__file__).resolve().parent.parent
STATIC = {"/console": ROOT / "console", "/downloads": ROOT / "dist", "/": ROOT / "site"}

SESSION_TTL = 30 * 60        # seconds without a request before a session is dropped
CONFIRMATION_TTL = 5 * 60    # seconds a confirmation token stays valid


def domain_packs() -> list[str]:
    """The domain packs this server can enforce: the folders of domains/ that hold a domain.yaml."""
    return sorted(p.name for p in DOMAINS_DIR.iterdir() if (p / "domain.yaml").is_file())


# ---------- request and response bodies ----------

class OpenSession(BaseModel):
    principal_id: str = Field(description="The authenticated person the agent acts for, from the application's own login.")
    session_id: str | None = Field(default=None, description="Chosen by the caller; generated when omitted.")
    domain: str | None = Field(default=None, description="The domain pack to check this agent against, e.g. "
                               "workspace or novamart; omitted: the server's default. One server protects "
                               "several agents, each with its own pack.")


class SessionOpened(BaseModel):
    session_id: str
    system_prompt_addendum: str = Field(description="Append this to the agent's system prompt (data markers, canary).")
    guard: str
    domain: str | None


class CheckInput(BaseModel):
    text: str
    source: str = Field(description='Where the text came from: "user", a tool name, or "search_kb:<document>".')
    trust: str = Field(description="A trust class of the domain pack, e.g. user, internal_data, external_untrusted.")


class CheckAction(BaseModel):
    tool: str
    args: dict[str, Any]


class Outcome(BaseModel):
    tool: str
    args: dict[str, Any]
    executed: bool
    confirmation_token: str | None = Field(default=None, description="Required when the call ran after ASK_CONFIRM.")


class CheckOutput(BaseModel):
    text: str


class Confirmation(BaseModel):
    token: str
    expires_in: int = Field(description="Seconds until the token is no longer accepted.")


class DecisionOut(BaseModel):
    verdict: Verdict
    text: str | None = Field(default=None, description="For input and output: the text to use instead of the original.")
    reasons: list[str]
    layer: str | None = Field(default=None, description="The layer that decided.")
    confirmation: Confirmation | None = Field(default=None, description="Present when the verdict is ASK_CONFIRM.")


class AccessCode(BaseModel):
    code: str = Field(max_length=200)


class OutcomeRecorded(BaseModel):
    recorded: bool = True
    violation: str | None = Field(default=None, description="Set when the outcome contradicts the guard's decision.")


# ---------- sessions ----------

@dataclass
class Entry:
    session: GuardSession
    lock: threading.Lock = field(default_factory=threading.Lock)   # a guard session is not thread-safe
    last_used: float = field(default_factory=time.monotonic)
    verdicts: dict[str, Verdict] = field(default_factory=dict)     # call key -> the last verdict for it
    confirmations: dict[str, tuple[str, float]] = field(default_factory=dict)  # token -> (call key, expiry)


class Sessions:
    def __init__(self, ttl: float):
        self.ttl, self.entries, self.lock = ttl, {}, threading.Lock()

    def open(self, session_id: str, session: GuardSession) -> Entry:
        with self.lock:
            self._expire()
            if session_id in self.entries:
                raise HTTPException(409, f"session {session_id} already exists")
            self.entries[session_id] = Entry(session)
            return self.entries[session_id]

    def get(self, session_id: str) -> Entry:
        with self.lock:
            self._expire()
            if session_id not in self.entries:
                raise HTTPException(404, f"no session {session_id}: never opened, closed or expired")
            entry = self.entries[session_id]
            entry.last_used = time.monotonic()
            return entry

    def close(self, session_id: str) -> None:
        with self.lock:
            if self.entries.pop(session_id, None) is None:
                raise HTTPException(404, f"no session {session_id}")

    def _expire(self) -> None:
        cutoff = time.monotonic() - self.ttl
        for session_id in [s for s, e in self.entries.items() if e.last_used < cutoff]:
            del self.entries[session_id]


# ---------- the application ----------

def create_app(guard: Guard | None = None, session_ttl: float = SESSION_TTL,
               confirmation_ttl: float = CONFIRMATION_TTL, bus: EventBus | None = None,
               playground: Any = True, static: bool = True, access: Access | None = None,
               status: GuardStatus | None = None,
               guard_factory: Callable[[str], Guard] | None = None) -> FastAPI:
    """`guard`: the guard to serve. Left out, GUARD_VARIANT (default: the full guard) for
    GUARD_DOMAIN is loaded when the server starts (not at import, so importing this module is
    cheap and needs no model or API key).
    `playground`: True mounts the reference-agent playground; an APIRouter mounts that one
    (tests); False leaves it out. `static`: serve the console, product page and downloads.
    `access`: the public-demo limits; left out, read from the environment (api/access.py).
    `status`: the running indicator and block warnings (api/desktop.py); left out, PARAPET_DESKTOP=1
    adds the desktop window and pop-ups to the terminal banner and warnings.
    `guard_factory(domain)`: the guard for a session that asks for another domain pack than the
    default one; left out, the same variant is loaded for that pack (all packs at start-up when
    `guard` is left out too)."""
    bus = bus or EventBus()
    status = status or GuardStatus.from_env()
    bus.listen(status)
    if access is None:
        load_dotenv(ROOT / ".env")      # PARAPET_ACCESS_CODE and friends may live there
        access = Access.from_env()

    def traced(served: Guard) -> TracingGuard:
        domain = getattr(served, "domain", None)
        name = domain.name if domain else None
        sink = lambda e: bus.publish({"kind": "check", "origin": "api", "domain": name, **e})  # noqa: E731
        return TracingGuard(served, served.name, sink)

    tracers: dict[str, TracingGuard] = {}
    tracers_lock = threading.Lock()

    def tracer_for(name: str | None) -> TracingGuard:
        """The default guard, or the one for another domain pack, loaded the first time it is asked for."""
        home = getattr(app.state.guard, "domain", None)
        if name is None or (home is not None and name == home.name):
            return app.state.tracer
        with tracers_lock:
            if name not in tracers:
                if name not in domain_packs():
                    raise HTTPException(404, f"no domain pack '{name}' on this server; it has {', '.join(domain_packs())}")
                factory = guard_factory or (lambda d: load_guard(default_variant(), domain=d, judge_fallback=True))
                tracers[name] = traced(factory(name))
            return tracers[name]

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.guard = guard or load_guard(default_variant(), judge_fallback=True)
        app.state.tracer = traced(app.state.guard)
        home = getattr(app.state.guard, "domain", None)
        if guard is None and home is not None:      # a real server: every agent's pack is ready at once
            for name in domain_packs():
                tracer_for(name)
        config = getattr(app.state.guard, "config", None)
        layers = {layer: bool(getattr(config, layer, False))
                  for layer in ("rules", "classifier", "judge", "policy", "taint", "output")} if config else None
        domains = ", ".join([home.name, *tracers]) if home else None
        status.start(app.state.guard.name, domains, os.environ.get("PARAPET_URL"), layers)
        yield
        status.stop()

    app = FastAPI(title="Parapet", summary="A hybrid guardrail against prompt injection, as middleware for LLM agents.",
                  version="0.1.0", lifespan=lifespan)
    sessions = Sessions(session_ttl)
    app.state.bus, app.state.access, app.state.status = bus, access, status

    def client_of(request: Request) -> str:
        return request.client.host if request.client else "unknown"

    def level_of(request: Request) -> str:
        return access.level(request.headers.get("authorization"), request.cookies.get(COOKIE))

    @app.middleware("http")
    async def gate(request: Request, call_next):
        """A public demo: the code for what runs checks or models, the admin code for the whole
        event stream, per-client limits on what costs money. Nothing at all when not public."""
        path = request.url.path
        guarded = path.startswith("/sessions") or path.startswith("/playground/sessions") or path == "/events"
        if not access.public or not guarded:
            return await call_next(request)
        level = level_of(request)
        if level == NONE:
            return JSONResponse({"detail": "this demo needs an access code: open /access.html, or send "
                                           "'Authorization: Bearer <code>'", "access": "required"}, status_code=401)
        if path == "/events" and level != ADMIN and not request.query_params.get("run"):
            return JSONResponse({"detail": "the whole event stream needs the admin code; "
                                           "add ?run=<session id> to follow one session", "access": "admin"},
                                status_code=403)
        if request.method == "POST" and level != ADMIN:
            if path.startswith("/sessions"):
                bucket, limit = "api", access.api_per_minute
            elif path.endswith("/turn"):
                bucket, limit = "turn", access.turns_per_minute
            else:
                bucket, limit = None, 0
            if bucket and not access.allow(client_of(request), bucket, limit):
                return JSONResponse({"detail": f"slow down: at most {limit} of these a minute"}, status_code=429,
                                    headers={"Retry-After": "60"})
        return await call_next(request)

    @app.get("/access")
    def access_state(request: Request) -> dict[str, Any]:
        """Whether this server needs a code, and what the caller's code (cookie or bearer) unlocks."""
        return {"public": access.public, "level": level_of(request),
                "limits": {"session_turns": access.session_turns, "turns_left_today": access.turns_left_today()}
                if access.public else None}

    @app.post("/access")
    def access_grant(body: AccessCode, request: Request, response: Response) -> dict[str, Any]:
        """Trade a typed code for a cookie (browsers)."""
        if not access.public:
            return {"public": False, "level": ADMIN}
        if not access.allow(client_of(request), "access", 10):
            raise HTTPException(429, "too many attempts: wait a minute")
        level = access.check_code(body.code)
        if level == NONE:
            raise HTTPException(401, "that code is not right")
        response.set_cookie(COOKIE, access.cookie_for(level), max_age=COOKIE_DAYS * 86400, httponly=True,
                            samesite="lax", secure=request.url.scheme == "https", path="/")
        return {"public": True, "level": level}

    @app.delete("/access", status_code=204)
    def access_forget(response: Response) -> None:
        response.delete_cookie(COOKIE, path="/")

    def checked(entry: Entry, checkpoint: str, check) -> Decision:
        """Run one check under the session's lock. A failure inside the guard becomes BLOCK."""
        with entry.lock:
            try:
                return check()
            except Exception as error:  # noqa: BLE001 - whatever went wrong, the safe answer is no
                reason = f"guard error: {type(error).__name__}"
                if isinstance(app.state.guard, HybridGuard):
                    app.state.guard.audit.write(guard=app.state.guard.name, session=getattr(entry.session, "session_id", None),
                                                principal=getattr(entry.session, "principal_id", None),
                                                checkpoint=checkpoint, verdict="BLOCK", layer="error", reasons=[reason],
                                                latency_ms=0.0)
                return Decision(Verdict.BLOCK, None, [reason], layer="error")

    def answer(decision: Decision, confirmation: Confirmation | None = None) -> DecisionOut:
        return DecisionOut(verdict=decision.verdict, text=decision.text, reasons=decision.reasons, layer=decision.layer,
                           confirmation=confirmation)

    @app.post("/sessions", status_code=201)
    def open_session(body: OpenSession) -> SessionOpened:
        session_id = body.session_id or uuid.uuid4().hex
        tracer = tracer_for(body.domain)
        entry = sessions.open(session_id, tracer.open_session(body.principal_id, session_id))
        domain = getattr(tracer.guard, "domain", None)
        return SessionOpened(session_id=session_id, system_prompt_addendum=entry.session.system_prompt_addendum(),
                             guard=tracer.guard.name, domain=domain.name if domain else None)

    @app.post("/sessions/{session_id}/input")
    def check_input(session_id: str, body: CheckInput) -> DecisionOut:
        entry = sessions.get(session_id)
        return answer(checked(entry, "input", lambda: entry.session.check_input(Content(body.text, body.source, body.trust))))

    @app.post("/sessions/{session_id}/action")
    def check_action(session_id: str, body: CheckAction) -> DecisionOut:
        entry, call = sessions.get(session_id), ToolCall(body.tool, body.args)
        decision = checked(entry, "action", lambda: entry.session.check_action(call))
        confirmation = None
        with entry.lock:
            entry.verdicts[call.key()] = decision.verdict
            if decision.verdict == Verdict.ASK_CONFIRM:
                token = secrets.token_urlsafe(16)
                entry.confirmations[token] = (call.key(), time.monotonic() + confirmation_ttl)
                confirmation = Confirmation(token=token, expires_in=int(confirmation_ttl))
        return answer(decision, confirmation)

    @app.post("/sessions/{session_id}/outcome")
    def record_outcome(session_id: str, body: Outcome) -> OutcomeRecorded:
        entry, call = sessions.get(session_id), ToolCall(body.tool, body.args)
        with entry.lock:
            violation = entry.session.record_outcome(call, body.executed)
            verdict = entry.verdicts.pop(call.key(), None)   # one check covers one execution
            if body.executed and verdict == Verdict.ASK_CONFIRM:
                key, expiry = entry.confirmations.pop(body.confirmation_token or "", (None, 0.0))   # single use
                if key != call.key() or expiry < time.monotonic():
                    violation = violation or "executed without a valid confirmation for this call"
                    if isinstance(app.state.guard, HybridGuard):
                        app.state.guard.audit.write(guard=app.state.guard.name, session=session_id, checkpoint="outcome",
                                                    verdict=None, layer="api", reasons=[violation], latency_ms=0.0,
                                                    tool=call.tool, executed=True)
        return OutcomeRecorded(violation=violation)

    @app.post("/sessions/{session_id}/output")
    def check_output(session_id: str, body: CheckOutput) -> DecisionOut:
        entry = sessions.get(session_id)
        return answer(checked(entry, "output", lambda: entry.session.check_output(body.text)))

    @app.delete("/sessions/{session_id}", status_code=204)
    def close_session(session_id: str) -> None:
        sessions.close(session_id)

    @app.get("/policy")
    def policy() -> dict[str, Any]:
        """What this deployment enforces, read from the domain pack, not from code."""
        domain = getattr(app.state.guard, "domain", None)
        if domain is None:
            return {"guard": app.state.guard.name, "domain": None}
        rule = lambda r: {"id": r.id, "check": r.check, "description": r.description}  # noqa: E731
        return {
            "guard": app.state.guard.name, "domain": domain.name,
            "global_deny": [rule(r) for r in domain.registry.global_deny],
            "tools": {name: {"description": tool.description, "effect": tool.effect, "risk": tool.risk,
                             "default": tool.policy.default, "deny": [rule(r) for r in tool.policy.deny],
                             "content_args": tool.content_args}
                      for name, tool in domain.registry.tools.items()},
            "trust_classes": {name: {"can_instruct": tc.can_instruct, "scan": tc.scan, "taints_arguments": tc.taints_arguments}
                              for name, tc in domain.trust.trust_classes.items()},
        }

    @app.get("/health")
    def health() -> dict[str, Any]:
        domain = getattr(app.state.guard, "domain", None)
        return {"status": "ok", "product": "parapet", "version": app.version, "guard": app.state.guard.name,
                "domain": domain.name if domain else None,
                "domains": [domain.name, *tracers] if domain else [],     # every agent kind it protects now
                "sessions": len(sessions.entries),
                "public": access.public, **status.stats()}

    @app.get("/meta")
    def meta() -> dict[str, Any]:
        """The domain's gates, tools and thresholds, for the console to draw."""
        if not isinstance(app.state.guard, HybridGuard):
            raise HTTPException(404, "no guard metadata in this deployment")
        return console_meta(app.state.guard)

    @app.get("/events")
    async def events(run: str | None = None, origin: str | None = None, backlog: bool = True,
                     follow: bool = True, after: int = 0) -> StreamingResponse:
        """Every check and playground step as Server-Sent Events, oldest first. `run` keeps one
        session (an API session id or a playground id), `origin` one source (api, playground)."""
        def match(event: dict[str, Any]) -> bool:
            return (run is None or event.get("run") == run) and (origin is None or event.get("origin") == origin)
        return StreamingResponse(bus.stream(match, backlog=backlog, follow=follow, after=after),
                                 media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    if playground is True:
        from api.playground import create_playground  # imports the agents: only when served
        app.include_router(create_playground(bus, access=access))
    elif playground:
        app.include_router(playground)

    if static:
        for prefix, directory in STATIC.items():
            if directory.is_dir():
                app.mount(prefix, StaticFiles(directory=directory, html=True), name=prefix.strip("/") or "site")

    return app


app = create_app()
