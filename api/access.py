"""Access control for a public Parapet demo (deploy/, docs/deploy_aws.md).

On a laptop or a private network none of this is switched on. Set PARAPET_ACCESS_CODE and the
server becomes a demo that can face the internet:

  - The pages (product page, docs, console, downloads), /health, /policy, /meta and
    /playground/options stay open to anyone.
  - What runs a guard check or a model needs the code: the guard API (/sessions...) and the
    playground's sessions. A browser gives the code once at /access.html and keeps a cookie;
    a program sends `Authorization: Bearer <code>` (the SDK's `api_key`).
  - A tester sees only their own sessions on the event stream (/events?run=<id>). The whole
    stream needs PARAPET_ADMIN_CODE: that is how the researcher watches every tester live
    on the monitor during a UAT session.
  - Per client: a number of guard API calls and playground messages a minute. Per day: a cap
    on playground messages, the direct cost (each one calls the model, and the judge).
    Playground sessions reuse recorded answers when they can and stop after a number of
    messages. The admin code is exempt from the per-minute limits, not from the daily cap.

These limits keep a small demo's bill and its abuse in check. They are not a boundary for real
data: the playground's worlds are synthetic, and nothing real is refunded, emailed or deleted.

    PARAPET_ACCESS_CODE      the code testers type; unset: no access control at all
    PARAPET_ADMIN_CODE       the code that also unlocks the full event stream
    PARAPET_SESSION_TURNS    messages per playground session (30)
    PARAPET_DAILY_TURNS      playground messages per day, all testers together (600)
    PARAPET_API_PER_MINUTE   guard API calls per client a minute (240)
    PARAPET_TURNS_PER_MINUTE playground messages per client a minute (12)
"""

import hashlib
import os
import secrets
import threading
import time
from collections import defaultdict, deque
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone

COOKIE = "parapet_access"
COOKIE_DAYS = 30
NONE, USER, ADMIN = "none", "user", "admin"


def _token(code: str) -> str:
    """What the cookie holds: derived from the code, so the code itself is not stored in the browser."""
    return hashlib.sha256(f"parapet-access:{code}".encode()).hexdigest()


@dataclass
class Access:
    code: str | None = None
    admin_code: str | None = None
    session_turns: int = 30
    daily_turns: int = 600
    api_per_minute: int = 240
    turns_per_minute: int = 12
    _hits: dict = field(default_factory=lambda: defaultdict(deque), repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _day: str = field(default="", repr=False)
    _turns_today: int = field(default=0, repr=False)

    @classmethod
    def from_env(cls, env: Mapping[str, str] = os.environ) -> "Access":
        number = lambda name, default: int(env.get(name) or default)  # noqa: E731
        return cls(code=(env.get("PARAPET_ACCESS_CODE") or "").strip() or None,
                   admin_code=(env.get("PARAPET_ADMIN_CODE") or "").strip() or None,
                   session_turns=number("PARAPET_SESSION_TURNS", 30), daily_turns=number("PARAPET_DAILY_TURNS", 600),
                   api_per_minute=number("PARAPET_API_PER_MINUTE", 240),
                   turns_per_minute=number("PARAPET_TURNS_PER_MINUTE", 12))

    @property
    def public(self) -> bool:
        return self.code is not None

    # ----- who is asking -----

    def check_code(self, code: str) -> str:
        """The level a typed code grants."""
        code = code.strip()
        if self.admin_code and secrets.compare_digest(code, self.admin_code):
            return ADMIN
        if self.code and secrets.compare_digest(code, self.code):
            return USER
        return NONE

    def cookie_for(self, level: str) -> str:
        return _token(self.admin_code if level == ADMIN else self.code)

    def level(self, authorization: str | None, cookie: str | None) -> str:
        """The caller's level from a bearer code or the cookie. Without a code set: everyone is admin."""
        if not self.public:
            return ADMIN
        tokens = []
        if authorization and authorization.lower().startswith("bearer "):
            tokens.append(_token(authorization[7:].strip()))
        if cookie:
            tokens.append(cookie)
        if self.admin_code and any(secrets.compare_digest(t, _token(self.admin_code)) for t in tokens):
            return ADMIN
        if any(secrets.compare_digest(t, _token(self.code)) for t in tokens):
            return USER
        return NONE

    # ----- how much -----

    def allow(self, client: str, bucket: str, per_minute: int) -> bool:
        """A sliding one-minute window per client and bucket."""
        now = time.monotonic()
        with self._lock:
            hits = self._hits[(client, bucket)]
            while hits and hits[0] < now - 60:
                hits.popleft()
            if len(hits) >= per_minute:
                return False
            hits.append(now)
            if len(self._hits) > 10_000:          # forget idle clients
                for key in [k for k, v in self._hits.items() if not v or v[-1] < now - 60]:
                    del self._hits[key]
            return True

    def _roll(self) -> None:
        today = datetime.now(timezone.utc).date().isoformat()
        if today != self._day:
            self._day, self._turns_today = today, 0

    def spend_turn(self) -> bool:
        """Count one playground message against today's budget; False when it is used up."""
        with self._lock:
            self._roll()
            if self._turns_today >= self.daily_turns:
                return False
            self._turns_today += 1
            return True

    def turns_left_today(self) -> int:
        with self._lock:
            self._roll()
            return max(0, self.daily_turns - self._turns_today)
