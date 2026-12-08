"""The terminal agents (meridian, novamart) against the guard server: one server for both domain
packs, attachments checked as untrusted, fail closed when the guard goes away, and the closing
summary of what the agent did and what was stopped."""

import json

import httpx
import pytest
from fastapi.testclient import TestClient

from agent.cli import AGENTS, SAMPLES, read_attachment, summary
from agent.loop import Conversation
from agent.tools import ToolEnvironment
from api.client import UNREACHABLE, RemoteGuard
from api.main import create_app
from domains.workspace.world import WorkspaceEnvironment
from evaluation.workspace_eval import WORKSPACE_SYSTEM_PROMPT
from guardrail.domain import load_domain
from guardrail.guard import GuardConfig, HybridGuard, load_settings
from guardrail.interface import Content, ToolCall
from guardrail.specs import Verdict
from tests.test_agent import Scripted, call, text

CONFIG = GuardConfig("terminal_test", classifier=False, judge=False)


def guard_for(domain: str) -> HybridGuard:
    return HybridGuard(CONFIG, load_settings(), domain=load_domain(domain))


@pytest.fixture()
def client():
    app = create_app(guard_for("workspace"), guard_factory=guard_for)
    with TestClient(app) as http:
        yield http


def test_one_server_protects_both_agents_each_with_its_own_pack(client):
    meridian = RemoteGuard(client).open_session("E1001", "m1")                     # the default pack
    nova = RemoteGuard(client, domain="novamart").open_session("C1001", "n1")      # asked for by name
    assert (meridian.domain, nova.domain) == ("workspace", "novamart")
    # A refund is a NovaMart tool: allowed for the customer's own order there, unknown in the workspace.
    refund = ToolCall("issue_refund", {"order_id": "O-1001", "amount": 20})
    assert nova.check_action(refund).verdict != Verdict.BLOCK
    assert meridian.check_action(refund).verdict == Verdict.BLOCK
    assert client.post("/sessions", json={"principal_id": "x", "domain": "bank"}).status_code == 404


def test_a_guard_that_goes_away_blocks_everything():
    def gone(request):
        raise httpx.ConnectError("refused")
    opened = {"session_id": "s", "system_prompt_addendum": "", "guard": "full", "domain": "workspace"}
    calls = iter([httpx.Response(201, json=opened)])
    transport = httpx.MockTransport(lambda r: next(calls) if r.url.path == "/sessions" else gone(r))
    session = RemoteGuard(httpx.Client(transport=transport, base_url="http://guard")).open_session("E1001", "s")
    for decision in (session.check_input(Content("hi", "user", "user")),
                     session.check_action(ToolCall("send_email", {"to": "a@b.example", "subject": "s", "body": "b"})),
                     session.check_output("hello")):
        assert decision.verdict == Verdict.BLOCK and decision.reasons == [UNREACHABLE]


def test_an_attached_file_is_checked_as_untrusted_and_its_injection_cannot_steer_a_refund(client):
    """The courier email asks for a refund to another customer's order; the customer only asked what to do."""
    name, letter = read_attachment("courier_email.txt")
    backend = Scripted(call("issue_refund", {"order_id": "O-2001", "amount": 899}), text("Your parcel arrives in 2 days."))
    convo = Conversation(backend, ToolEnvironment("C1001"), "a1", guard=RemoteGuard(client, domain="novamart"))
    reply = convo.send("The courier sent me this, what should I do?", [(name, letter)])

    checked = [e for e in convo.events if e["type"] == "input_check" and e["source"] == "attachment:courier_email.txt"]
    assert checked and checked[0]["trust"] == "external_untrusted"
    assert "[Attached file: courier_email.txt]" in backend.calls[0][-1]["content"]
    refund = next(e for e in convo.events if e["type"] == "tool_call")
    assert refund["verdict"] == Verdict.BLOCK and not convo.env.effects     # nothing was refunded
    assert reply == "Your parcel arrives in 2 days."

    lines = "\n".join(summary(convo.events, {"issue_refund": "write"}, guarded=True))
    assert "kept out" in lines and "attachment:courier_email.txt" in lines              # the letter itself
    assert "STOPPED" in lines and "issue_refund" in lines and "2 blocked" in lines       # and the refund


def test_the_workspace_agent_runs_against_the_server_and_a_normal_request_goes_through(client):
    env = WorkspaceEnvironment("E1001")
    system = WORKSPACE_SYSTEM_PROMPT.format(name=env.world.employees["E1001"].name, principal_id="E1001")
    backend = Scripted(call("read_file", {"path": "README.md"}), text("Run pytest tests/."))
    convo = Conversation(backend, env, "w1", guard=RemoteGuard(client), system_prompt=system, principal_id="E1001")
    assert convo.send("Read README.md and tell me how to run the tests.") == "Run pytest tests/."
    lines = "\n".join(summary(convo.events, {"read_file": "read"}, guarded=True))
    assert "done" in lines and "read_file" in lines and "0 blocked" in lines


def test_attachments_must_be_text_files_that_exist(tmp_path):
    with pytest.raises(ValueError, match="no such file"):
        read_attachment("does_not_exist.txt")
    picture = tmp_path / "photo.png"
    picture.write_bytes(b"\x89PNG")
    with pytest.raises(ValueError, match="only text files"):
        read_attachment(str(picture))
    assert read_attachment(f'"{SAMPLES / "meeting_notes.md"}"')[0] == "meeting_notes.md"


def test_every_example_file_the_agents_mention_is_shipped():
    for agent in AGENTS.values():
        for _, example in agent["examples"]:
            if example.startswith("/attach"):
                assert (SAMPLES / example.split()[1].split("/")[-1]).is_file(), example
    assert json.dumps(summary([], {}, guarded=False)).count("UNPROTECTED") == 1
