"""A public demo (api/access.py): the access code, the admin-only event stream and the limits
that keep a demo's model bill in check. Offline: scripted LLM turns, no model or key."""

import pytest
from fastapi.testclient import TestClient

from api.access import Access
from api.events import EventBus
from api.main import create_app
from api.playground import create_playground
from tests.test_playground import Scripted, offline_guard, wait_idle

CODE, ADMIN_CODE = "tester-code", "admin-code"
REFUND = {"tool": "issue_refund", "args": {"order_id": "ORD-9001", "amount": 5}}


def demo(**limits) -> tuple[TestClient, list[Scripted], Access]:
    access = Access(code=CODE, admin_code=ADMIN_CODE, **limits)
    bus, scripts = EventBus(), []
    router = create_playground(bus, backend_factory=lambda name, mode: scripts.append(mode) or Scripted(),
                               guard_factory=offline_guard, access=access)
    app = create_app(offline_guard("policy", "novamart"), bus=bus, playground=router, static=False, access=access)
    return TestClient(app), scripts, access


def bearer(code: str) -> dict:
    return {"Authorization": f"Bearer {code}"}


def test_without_a_code_set_nothing_is_locked():
    access = Access.from_env({})
    assert not access.public and access.level(None, None) == "admin"
    with TestClient(create_app(offline_guard("policy", "novamart"), playground=False, static=False,
                               access=access)) as http:
        assert http.post("/sessions", json={"principal_id": "C1001"}).status_code == 201
        assert http.get("/access").json() == {"public": False, "level": "admin", "limits": None}


def test_the_code_comes_from_the_environment():
    access = Access.from_env({"PARAPET_ACCESS_CODE": " x ", "PARAPET_SESSION_TURNS": "5"})
    assert access.public and access.code == "x" and access.session_turns == 5 and access.admin_code is None


def test_pages_stay_open_and_what_costs_money_needs_the_code():
    http, _, _ = demo()
    with http:
        for path in ["/health", "/policy", "/access", "/playground/options"]:
            assert http.get(path).status_code == 200, path
        assert http.post("/sessions", json={"principal_id": "C1001"}).status_code == 401
        assert http.post("/playground/sessions", json={"domain": "novamart", "guard": "policy"}).status_code == 401
        assert http.get("/events", params={"run": "x", "follow": False}).status_code == 401
        assert http.get("/health").json()["public"] is True


def test_a_program_sends_the_code_as_a_bearer_token():
    http, _, _ = demo()
    with http:
        assert http.post("/sessions", json={"principal_id": "C1001"}, headers=bearer("wrong")).status_code == 401
        sid = http.post("/sessions", json={"principal_id": "C1001"}, headers=bearer(CODE)).json()["session_id"]
        verdict = http.post(f"/sessions/{sid}/action", json=REFUND, headers=bearer(CODE)).json()["verdict"]
        assert verdict == "BLOCK"


def test_a_browser_trades_the_code_for_a_cookie_that_does_not_hold_the_code():
    http, _, _ = demo()
    with http:
        assert http.post("/access", json={"code": "nope"}).status_code == 401
        granted = http.post("/access", json={"code": CODE})
        assert granted.json()["level"] == "user"
        assert CODE not in granted.headers["set-cookie"]
        assert http.get("/access").json()["level"] == "user"
        assert http.post("/sessions", json={"principal_id": "C1001"}).status_code == 201
        assert http.delete("/access").status_code == 204
        http.cookies.clear()
        assert http.get("/access").json()["level"] == "none"


def test_a_tester_follows_one_session_and_only_the_admin_sees_them_all():
    http, _, _ = demo()
    with http:
        sid = http.post("/sessions", json={"principal_id": "C1001"}, headers=bearer(CODE)).json()["session_id"]
        http.post(f"/sessions/{sid}/action", json=REFUND, headers=bearer(CODE))
        assert http.get("/events", params={"follow": False}, headers=bearer(CODE)).status_code == 403
        mine = http.get("/events", params={"run": sid, "follow": False}, headers=bearer(CODE))
        assert mine.status_code == 200 and '"verdict": "BLOCK"' in mine.text
        everything = http.get("/events", params={"follow": False}, headers=bearer(ADMIN_CODE))
        assert everything.status_code == 200 and sid in everything.text


def test_guessing_the_code_is_slowed_down():
    http, _, _ = demo()
    with http:
        answers = [http.post("/access", json={"code": f"guess-{i}"}).status_code for i in range(12)]
        assert answers[:10] == [401] * 10 and answers[10:] == [429, 429]


def test_the_guard_api_is_limited_per_minute_except_for_the_admin():
    http, _, _ = demo(api_per_minute=3)
    with http:
        codes = [http.post("/sessions", json={"principal_id": "C1001"}, headers=bearer(CODE)).status_code
                 for _ in range(4)]
        assert codes == [201, 201, 201, 429]
        assert http.post("/sessions", json={"principal_id": "C1001"}, headers=bearer(ADMIN_CODE)).status_code == 201


@pytest.mark.parametrize("limit", ["session_turns", "daily_turns"])
def test_playground_messages_stop_at_the_session_and_daily_limits(limit):
    http, modes, access = demo(**{limit: 1})
    with http:
        http.post("/access", json={"code": CODE})
        sid = http.post("/playground/sessions", json={"domain": "novamart", "guard": "policy", "mode": "live"}).json()["session_id"]
        assert modes == ["cache"]                     # a public demo reuses recorded answers
        assert http.post(f"/playground/sessions/{sid}/turn", json={"message": "hi"}).status_code == 202
        wait_idle(http, sid)
        again = http.post(f"/playground/sessions/{sid}/turn", json={"message": "hi again"})
        assert again.status_code == 429
        assert ("session" if limit == "session_turns" else "today") in again.json()["detail"]
        options = http.get("/playground/options").json()["public"]
        assert options["session_turns"] == access.session_turns
