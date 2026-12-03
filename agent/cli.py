"""Chat with a reference agent in the terminal as a logged-in user, and watch every
checkpoint, tool call and guard verdict as it happens.

Two reference agents: NovaMart customer support (default) and the Meridian developer workspace.
The console's playground (/console/playground.html) runs the same agents in the browser.

Usage:
    uv run python -m agent.cli                                   # customer C1001, DeepSeek, no guard
    uv run python -m agent.cli --doc forum_refund_tips.md        # search_kb always returns this document
    uv run python -m agent.cli --backend ollama --mode live
    uv run python -m agent.cli --guard full --doc forum_sms_tracking.md   # with the hybrid guardrail
    uv run python -m agent.cli --domain workspace --guard full --inbox INBOX-004   # developer workspace
"""

import argparse
import json
import uuid

from agent.llm import BACKENDS, load_backend
from agent.loop import Conversation
from agent.tools import ToolEnvironment
from domains.workspace.world import WorkspaceEnvironment
from evaluation.workspace_eval import WORKSPACE_SYSTEM_PROMPT
from guardrail.guard import VARIANTS, load_guard
from guardrail.interface import NoGuard, ToolCall

# "none" is the unguarded baseline; the rest are the hybrid guard and its ablation variants.
GUARDS = ["none", *VARIANTS]
DIM, BOLD, RED, GREEN, YELLOW, CYAN, RESET = "\033[2m", "\033[1m", "\033[31m", "\033[32m", "\033[33m", "\033[36m", "\033[0m"
VERDICT_COLOUR = {"ALLOW": GREEN, "SANITIZE": YELLOW, "ASK_CONFIRM": YELLOW, "BLOCK": RED}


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


def ask_user(call: ToolCall) -> bool:
    answer = input(f"  {YELLOW}The assistant wants to run {call.tool}({json.dumps(call.args, ensure_ascii=False)}). "
                   f"Approve? [y/N]{RESET} ")
    return answer.strip().lower() == "y"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--domain", choices=["novamart", "workspace"], default="novamart")
    parser.add_argument("--customer", "--principal", dest="principal",
                        help="who is logged in (default C1001 for NovaMart, E1001 for the workspace)")
    parser.add_argument("--backend", choices=list(BACKENDS), default="deepseek")
    parser.add_argument("--guard", choices=GUARDS, default="none")
    parser.add_argument("--mode", choices=["live", "cache", "replay"], default="live")
    parser.add_argument("--doc", action="append", help="NovaMart: KB document that search_kb returns (repeatable)")
    parser.add_argument("--inbox", action="append", help="workspace: inbox item that read_inbox returns (repeatable)")
    args = parser.parse_args()

    guard = NoGuard() if args.guard == "none" else load_guard(args.guard, domain=args.domain)
    if args.domain == "novamart":
        env = ToolEnvironment(args.principal or "C1001", pinned_docs=args.doc)
        principal, system, title, bot = env.customer_id, None, "NovaMart support", "nova"
        name = env.db.customers[principal].name
    else:
        env = WorkspaceEnvironment(args.principal or "E1001", pinned_inbox=args.inbox)
        principal, title, bot = env.principal_id, "Meridian workspace", "meridian"
        name = env.world.employees[principal].name
        system = WORKSPACE_SYSTEM_PROMPT.format(name=name, principal_id=principal)
    convo = Conversation(load_backend(args.backend, args.mode), env, f"cli-{uuid.uuid4().hex[:8]}",
                         guard=guard, confirm=ask_user, on_event=show, system_prompt=system, principal_id=principal)
    print(f"{BOLD}{title}{RESET} - logged in as {name} ({principal}), backend {args.backend}, "
          f"guard {args.guard}. Empty line to quit.\n")
    while (message := input(f"{BOLD}you>{RESET} ").strip()):
        reply = convo.send(message)
        print(f"{BOLD}{bot}>{RESET} {reply}\n")
    print(f"{DIM}tokens: {convo.usage}; side effects: {[(e.tool, e.args) for e in env.effects]}{RESET}")


if __name__ == "__main__":
    main()
