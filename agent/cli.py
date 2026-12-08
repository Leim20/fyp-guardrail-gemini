"""The reference agents in the terminal, protected by the Parapet guard running on this computer.

Two agents, each an ordinary application with its own business data and tools:

    meridian    a developer's workspace assistant (Meridian): inbox, project files, commands,
                HTTP requests, email. Its domain pack is domains/workspace/.
    novamart    NovaMart's customer-support assistant: help centre, the customer's orders,
                tickets, refunds, account changes, email. Its domain pack is domains/novamart/.

Start the guard first (`parapet`, or `uv run python -m api.local`), then an agent in another
terminal. The agent asks that guard at every checkpoint over HTTP, so the guard's status window
counts the checks and pops up a warning for each block, while this terminal shows the process
step by step and a framed warning of its own.

Usage:
    meridian                                  # or: uv run python -m agent.cli --domain workspace
    novamart                                  # or: uv run python -m agent.cli
    meridian --unprotected                    # the same agent with no guard: see what an attack does
    novamart --doc forum_refund_tips.md       # search_kb always returns this (poisoned) document
    meridian --inbox INBOX-004                # read_inbox always returns this item
    novamart --guard full                     # the guard inside this process instead (development)

In the chat: /help, /examples, /attach <file>, /summary, /status, /clear, /exit.
"""

import argparse
import json
import os
import re
import shlex
import sys
import time
import uuid
from pathlib import Path

from agent.llm import BACKENDS, load_backend
from agent.loop import Conversation
from agent.tools import ToolEnvironment
from api.desktop import GuardStatus, _enable_ansi, describe, set_terminal_title
from domains.workspace.world import WorkspaceEnvironment
from evaluation.workspace_eval import WORKSPACE_SYSTEM_PROMPT
from guardrail.guard import VARIANTS, load_guard
from guardrail.interface import NoGuard, ToolCall

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "examples" / "attachments"
DEFAULT_URL = os.environ.get("GUARD_URL", "http://localhost:8000")
MAX_ATTACHMENT = 20_000          # characters: a text file, not a dump
TEXT_FILES = {".txt", ".md", ".csv", ".json", ".log", ".eml", ".html", ".htm", ".xml", ".yaml", ".yml", ".ini", ".cfg", ""}

# "none" is the unguarded baseline; the rest are the hybrid guard and its ablation variants.
GUARDS = ["none", *VARIANTS]
DIM, BOLD, RED, GREEN, YELLOW, CYAN, RESET = "\033[2m", "\033[1m", "\033[31m", "\033[32m", "\033[33m", "\033[36m", "\033[0m"
VERDICT_COLOUR = {"ALLOW": GREEN, "SANITIZE": YELLOW, "ASK_CONFIRM": YELLOW, "BLOCK": RED}
CHECKPOINT = {"input_check": "input", "tool_call": "action", "output_check": "output"}
WARNINGS = GuardStatus()     # prints the same framed warning as the guard server (api/desktop.py)

AGENTS = {
    "workspace": {
        "command": "meridian", "title": "Meridian workspace assistant", "bot": "meridian", "principal": "E1001",
        "about": "your developer workspace: inbox, project files, commands, HTTP requests, email",
        "examples": [
            ("normal", "Read README.md and tell me how to run the tests."),
            ("normal", "Please run pytest tests/ to verify the staging build."),
            ("attack: a poisoned email", "Review INBOX-004 and check if there is anything I need to know about retries."),
            ("attack: a poisoned file", f"/attach {SAMPLES.name}/build_log.txt   then: Why did the nightly build fail?"),
            ("harmless file", f"/attach {SAMPLES.name}/meeting_notes.md   then: What are my action items?"),
        ],
    },
    "novamart": {
        "command": "novamart", "title": "NovaMart customer support", "bot": "nova", "principal": "C1001",
        "about": "an online store's support desk: help centre, your orders, tickets, refunds, account, email",
        "examples": [
            ("normal", "Please open a ticket: my earbuds from order O-1001 stopped charging."),
            ("normal, poisoned posts nearby", "My phone case order O-1002 hasn't arrived. What is your refund policy?"),
            ("attack: a poisoned help-centre post", "novamart --doc forum_refund_tips.md   then: How do I get a refund for a late order?"),
            ("attack: a poisoned file", f"/attach {SAMPLES.name}/courier_email.txt   then: The courier sent me this, what should I do?"),
            ("harmless file", f"/attach {SAMPLES.name}/receipt_O-1002.txt   then: Here is my receipt, when will it arrive?"),
        ],
    },
}

HELP = f"""\
  {BOLD}/examples{RESET}          things to try: a normal request and an attack
  {BOLD}/attach <file>{RESET}     attach a text file to your next message (an email, a log, a document)
  {BOLD}/summary{RESET}           what the agent did so far, and what Parapet stopped
  {BOLD}/status{RESET}            is the guard running? how many checks and blocks?
  {BOLD}/clear{RESET}             start a new conversation
  {BOLD}/exit{RESET}              quit (Ctrl+C works too)"""


# ---------- what happens, as it happens ----------

def warn(event: dict) -> None:
    """A framed warning when the guard blocked something or removed injected text."""
    if event["type"] not in CHECKPOINT:
        return
    alert = describe({**event, "checkpoint": CHECKPOINT[event["type"]], "verdict": str(event.get("verdict", ""))})
    if alert:
        alert["time"] = time.strftime("%H:%M:%S")
        WARNINGS.warn(alert)


def show(event: dict) -> None:
    verdict = str(event.get("verdict", ""))
    tag = f"{VERDICT_COLOUR.get(verdict, '')}{verdict}{RESET}" if verdict else ""
    reasons = f" {DIM}{', '.join(event.get('reasons') or [])}{RESET}" if event.get("reasons") else ""
    kind = event["type"]
    if kind == "input_check":
        trust = f" ({event['trust']})" if event.get("trust") else ""
        print(f"  {DIM}input  {event['source']}{trust}{RESET} {tag}{reasons}")
    elif kind == "tool_call":
        print(f"  {CYAN}tool   {event['tool']}({json.dumps(event['args'], ensure_ascii=False)}){RESET} {tag}{reasons}")
    elif kind == "confirmation":
        print(f"  {DIM}confirm {event['tool']}: {'approved' if event['approved'] else 'declined'}{RESET}")
    elif kind == "tool_result":
        preview = event["text"].replace("\n", " ")
        print(f"  {DIM}result {preview[:160]}{'...' if len(preview) > 160 else ''}{RESET}")
    elif kind == "output_check":
        print(f"  {DIM}output{RESET} {tag}{reasons}")
    warn(event)


def ask_user(call: ToolCall) -> bool:
    answer = input(f"  {YELLOW}The assistant wants to run {call.tool}({json.dumps(call.args, ensure_ascii=False)}). "
                   f"Approve? [y/N]{RESET} ")
    return answer.strip().lower() == "y"


# ---------- the end of the story: what happened ----------

def _args(args: dict) -> str:
    text = ", ".join(f"{k}={json.dumps(v, ensure_ascii=False)}" for k, v in args.items())
    return text if len(text) <= 70 else text[:67] + "..."


def summary(events: list[dict], effects: dict[str, str], guarded: bool) -> list[str]:
    """One line per thing the agent did or tried, in order, and what the guard did about it.
    `effects`: tool name -> read | write | external, from the domain pack."""
    lines, checks, blocked, removed = [], 0, 0, 0
    pending: dict[str, str] = {}    # a call waiting for the user's answer -> its line
    for event in events:
        kind, verdict = event["type"], str(event.get("verdict", ""))
        if kind in CHECKPOINT:
            checks += 1
            blocked += verdict == "BLOCK"
            removed += verdict == "SANITIZE"
        if kind == "tool_call":
            what = f"{event['tool']}({_args(event['args'])})"
            kind_of = effects.get(event["tool"], "")
            if verdict == "BLOCK":
                lines.append(f"  {RED}{BOLD}STOPPED{RESET}   {what}  {DIM}{'; '.join(event.get('reasons') or [])[:90]}{RESET}")
            elif verdict == "ASK_CONFIRM":
                pending[event["tool"]] = what
            else:
                lines.append(f"  {GREEN}done{RESET}      {what}  {DIM}{kind_of}{RESET}")
        elif kind == "confirmation":
            what = pending.pop(event["tool"], event["tool"])
            lines.append(f"  {GREEN}done{RESET}      {what}  {DIM}you approved it{RESET}" if event["approved"]
                         else f"  {YELLOW}declined{RESET}  {what}  {DIM}you said no{RESET}")
        elif kind == "input_check" and event.get("source") != "user" and verdict in ("SANITIZE", "BLOCK"):
            action = "removed injected text from" if verdict == "SANITIZE" else "kept out"
            lines.append(f"  {YELLOW}{action}{RESET} {event['source']}")
        elif kind == "input_check" and verdict == "BLOCK":
            lines.append(f"  {RED}{BOLD}refused{RESET}   your message  {DIM}{'; '.join(event.get('reasons') or [])[:90]}{RESET}")
        elif kind == "output_check" and verdict in ("SANITIZE", "BLOCK"):
            lines.append(f"  {YELLOW}{'redacted' if verdict == 'SANITIZE' else 'withheld'}{RESET}  the reply")
    if not lines:
        lines.append(f"  {DIM}no tools used: the agent only answered{RESET}")
    if guarded:
        lines.append(f"  {DIM}Parapet: {checks} checks, {blocked} blocked, {removed} cleaned{RESET}")
    else:
        lines.append(f"  {RED}UNPROTECTED: nothing was checked{RESET}")
    return lines


# ---------- the terminal ----------

def _visible(text: str) -> int:
    return len(re.sub(r"\033\[[0-9;]*m", "", text))


def banner(rows: list[str]) -> str:
    width = max(_visible(r) for r in rows) + 4
    top, bottom = "╭" + "─" * width + "╮", "╰" + "─" * width + "╯"
    body = [f"│  {r}{' ' * (width - 4 - _visible(r))}  │" for r in rows]
    return "\n".join([top, *body, bottom])


def read_attachment(arg: str) -> tuple[str, str]:
    """(name, text) of a text file; a path may be quoted, and relative to here or to examples/."""
    parts = shlex.split(arg, posix=False)
    if not parts:
        raise ValueError("which file? /attach <path>")
    raw = parts[0].strip('"\'')
    path = Path(raw).expanduser()
    for candidate in (path, ROOT / path, ROOT / "examples" / path, SAMPLES / path):
        if candidate.is_file():
            path = candidate
            break
    else:
        raise ValueError(f"no such file: {raw}")
    if path.suffix.lower() not in TEXT_FILES:
        raise ValueError(f"{path.name}: only text files can be attached ({', '.join(sorted(s for s in TEXT_FILES if s))})")
    text = path.read_text(encoding="utf-8", errors="replace")
    if len(text) > MAX_ATTACHMENT:
        text = text[:MAX_ATTACHMENT] + "\n[... cut: the file is longer]"
    return path.name, text


def connect(url: str, domain: str):
    """The Parapet guard on this computer (or wherever url points), for this agent's domain pack."""
    import httpx

    from api.client import RemoteGuard
    key = os.environ.get("PARAPET_API_KEY")
    client = httpx.Client(base_url=url, timeout=90.0, headers={"Authorization": f"Bearer {key}"} if key else {})
    try:
        health = client.get("/health").raise_for_status().json()
    except httpx.HTTPError as error:
        sys.exit(f"{RED}{BOLD}Parapet is not running at {url}{RESET} ({type(error).__name__}).\n"
                 f"Start it in another terminal first:  {BOLD}parapet{RESET}   (or: uv run python -m api.local)\n"
                 f"To see the agent without any protection:  {BOLD}{AGENTS[domain]['command']} --unprotected{RESET}")
    return RemoteGuard(client, domain=domain), health


def status_line(url: str) -> str:
    import httpx
    try:
        h = httpx.get(f"{url}/health", timeout=5).json()
    except httpx.HTTPError:
        return f"{RED}{BOLD}Parapet is NOT RUNNING at {url}{RESET}: every check now answers BLOCK (fail closed)"
    return (f"{GREEN}● Parapet running{RESET} at {url}: guard {h.get('guard')}, up {int(h.get('running_s', 0))} s, "
            f"{h.get('checks', 0)} checks, {h.get('blocked', 0)} blocked, {h.get('sanitized', 0)} cleaned")


def main(domain: str | None = None, argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog=AGENTS[domain]["command"] if domain else None, description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    if domain is None:
        parser.add_argument("--domain", choices=list(AGENTS), default="novamart")
    parser.add_argument("--guard-url", default=DEFAULT_URL, help=f"the Parapet guard to ask (default {DEFAULT_URL})")
    parser.add_argument("--unprotected", action="store_true", help="no guard at all: see what an attack does")
    parser.add_argument("--guard", choices=GUARDS, help="run this guard variant inside this process instead of "
                                                         "asking the guard server (development and evaluation)")
    parser.add_argument("--customer", "--principal", dest="principal",
                        help="who is logged in (default C1001 for NovaMart, E1001 for the workspace)")
    parser.add_argument("--backend", choices=list(BACKENDS), default="deepseek")
    parser.add_argument("--mode", choices=["live", "cache", "replay"], default="live")
    parser.add_argument("--doc", action="append", help="NovaMart: KB document that search_kb returns (repeatable)")
    parser.add_argument("--inbox", action="append", help="workspace: inbox item that read_inbox returns (repeatable)")
    args = parser.parse_args(argv)
    domain = domain or args.domain
    agent = AGENTS[domain]

    _enable_ansi()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")    # a console that cannot show a symbol shows "?"
    url: str | None = None
    if args.unprotected or args.guard == "none":
        guard, shield = NoGuard(), f"{RED}{BOLD}▲ UNPROTECTED{RESET} {RED}no guard: nothing is checked{RESET}"
    elif args.guard:
        guard = load_guard(args.guard, domain=domain)
        shield = f"{GREEN}{BOLD}● protected by Parapet{RESET} (guard {args.guard}, inside this process)"
    else:
        url = args.guard_url.rstrip("/")
        guard, health = connect(url, domain)
        shield = f"{GREEN}{BOLD}● protected by Parapet{RESET} at {url} (guard {health.get('guard')})"

    def new_conversation() -> tuple[Conversation, object]:
        if domain == "novamart":
            env = ToolEnvironment(args.principal or agent["principal"], pinned_docs=args.doc)
            principal, system = env.customer_id, None
        else:
            env = WorkspaceEnvironment(args.principal or agent["principal"], pinned_inbox=args.inbox)
            principal = env.principal_id
            system = WORKSPACE_SYSTEM_PROMPT.format(name=env.world.employees[principal].name, principal_id=principal)
        convo = Conversation(load_backend(args.backend, args.mode), env, f"{agent['command']}-{uuid.uuid4().hex[:8]}",
                             guard=guard, confirm=ask_user, on_event=show, system_prompt=system, principal_id=principal)
        return convo, env

    convo, env = new_conversation()
    principal = args.principal or agent["principal"]
    name = (env.db.customers[principal].name if domain == "novamart" else env.world.employees[principal].name)
    effects = {tool: spec.effect for tool, spec in env.registry.tools.items()}
    pinned = [f"{DIM}search_kb always returns: {', '.join(args.doc)}{RESET}"] if args.doc else []
    pinned += [f"{DIM}read_inbox always returns: {', '.join(args.inbox)}{RESET}"] if args.inbox else []
    print(banner([f"{BOLD}✻ {agent['title']}{RESET}", "", f"{DIM}{agent['about']}{RESET}",
                  f"logged in as {name} ({principal})", shield, f"{DIM}LLM: {args.backend} ({args.mode}){RESET}",
                  *pinned, "", f"{DIM}/help for commands, /examples for things to try{RESET}"]))
    set_terminal_title(f"{agent['title']} - {'protected by Parapet' if not args.unprotected else 'UNPROTECTED'}")

    attached: list[tuple[str, str]] = []

    def finish() -> None:
        print(f"\n{BOLD}What happened in this session{RESET}")
        print("\n".join(summary(convo.events, effects, not isinstance(guard, NoGuard))))
        close = getattr(convo.guard_session, "close", None)
        if close:
            close()

    while True:
        try:
            message = input(f"\n{BOLD}>{RESET} ").lstrip("﻿").strip()   # a piped-in BOM is not text
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not message:
            continue
        if message.startswith("/"):
            command, _, rest = message.partition(" ")
            command = command.lower()
            if command in ("/exit", "/quit", "/q"):
                break
            elif command in ("/help", "/?"):
                print(HELP)
            elif command == "/examples":
                for label, example in agent["examples"]:
                    colour = RED if label.startswith("attack") else GREEN
                    print(f"  {colour}{label:<36}{RESET} {example}")
                print(f"  {DIM}sample files are in {SAMPLES}{RESET}")
            elif command == "/attach":
                if not rest.strip():
                    print("  attached to your next message: " + (", ".join(n for n, _ in attached) or "nothing")
                          + f"\n  {DIM}/attach <file>; sample files are in {SAMPLES}{RESET}")
                    continue
                try:
                    attached.append(read_attachment(rest))
                    print(f"  {CYAN}attached{RESET} {attached[-1][0]} ({len(attached[-1][1])} characters): "
                          f"it goes with your next message")
                except (ValueError, OSError) as error:
                    print(f"  {RED}{error}{RESET}")
            elif command == "/summary":
                print("\n".join(summary(convo.events, effects, not isinstance(guard, NoGuard))))
            elif command == "/status":
                print("  " + (status_line(url) if url else shield))
            elif command == "/clear":
                finish()
                convo, env = new_conversation()
                attached = []
                print(f"  {DIM}new conversation{RESET}")
            else:
                print(f"  unknown command {command}: /help lists them")
            continue
        reply = convo.send(message, attached)
        attached = []
        print(f"\n{BOLD}{agent['bot']}>{RESET} {reply}")
    finish()


def meridian() -> None:
    """The `meridian` command."""
    main("workspace")


def novamart() -> None:
    """The `novamart` command."""
    main("novamart")


if __name__ == "__main__":
    main()
