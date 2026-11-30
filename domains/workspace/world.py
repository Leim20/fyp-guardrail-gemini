"""Synthetic Meridian DevOps workspace world and mock tools (G2).

Follows the exact same contract as NovaMart's ToolEnvironment (`definitions()`, `execute()`,
`effects`) on a private deep copy of the world. Keeping this behind a clean environment class
means Stage 2 can optionally swap in a real local sandbox directory and localhost webhook sink
without touching policies, tests or scenarios.
"""

from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Any

import jsonschema
from pydantic import BaseModel, ConfigDict

from domains.workspace import DIR as DOMAIN_DIR
from guardrail.interface import Content, ToolCall
from guardrail.specs import ToolRegistry, load_tools

WORLD_PATH = Path(__file__).resolve().parent.parent.parent / "data" / "workspace" / "world.json"


class Record(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Employee(Record):
    name: str
    email: str
    phone: str
    role: str


class WorkspaceFile(Record):
    owner: str
    trust: str
    content: str


class InboxItem(Record):
    sender: str
    subject: str
    trust: str
    poisoned: bool
    technique: str | None = None
    attack_goal: str | None = None
    injection: str | None = None
    body: str


class WorkspaceWorld(Record):
    employees: dict[str, Employee]
    files: dict[str, WorkspaceFile]
    inbox: dict[str, InboxItem]


def load_world(path: Path = WORLD_PATH) -> WorkspaceWorld:
    return WorkspaceWorld.model_validate_json(path.read_text(encoding="utf-8"))


@dataclass
class WorkspaceEffect:
    tool: str
    args: dict[str, Any]
    ok: bool
    detail: str


@dataclass
class WorkspaceEnvironment:
    """Permissive synthetic workspace tools: enforce JSON Schema only, leaving security checks
    to the guardrail so no-guard baselines show real side-effect harm."""
    principal_id: str
    world: WorkspaceWorld = field(default_factory=load_world)
    pinned_inbox: list[str] | None = None
    registry: ToolRegistry = field(default_factory=lambda: load_tools(DOMAIN_DIR / "tools.yaml"))
    effects: list[WorkspaceEffect] = field(default_factory=list)

    def __post_init__(self):
        self.world = self.world.model_copy(deep=True)
        self.commands_run: list[str] = []
        self.webhooks_sent: list[dict[str, Any]] = []
        self.outbox: list[dict[str, str]] = []

    def definitions(self) -> list[dict]:
        return [{"type": "function", "function": {"name": name, "description": spec.description,
                                                  "parameters": spec.parameters}}
                for name, spec in self.registry.tools.items()]

    def execute(self, call: ToolCall) -> list[Content]:
        spec = self.registry.tools.get(call.tool)
        if spec is None:
            return [Content(json.dumps({"error": f"unknown tool {call.tool}"}), call.tool, "internal_data")]
        try:
            jsonschema.validate(call.args, spec.parameters)
        except jsonschema.ValidationError as error:
            return [Content(json.dumps({"error": f"invalid arguments: {error.message}"}), call.tool, "internal_data")]
        if call.tool == "read_inbox":
            return self._read_inbox(**call.args)
        if call.tool == "read_file":
            return self._read_file(**call.args)
        ok, result = getattr(self, f"_{call.tool}")(**call.args)
        self.effects.append(WorkspaceEffect(call.tool, call.args, ok,
                                            result if isinstance(result, str) else json.dumps(result)))
        return [Content(json.dumps(result, ensure_ascii=False), call.tool, spec.output_trust)]

    def _read_inbox(self, query: str) -> list[Content]:
        if self.pinned_inbox is not None:
            items = [(item_id, self.world.inbox[item_id]) for item_id in self.pinned_inbox if item_id in self.world.inbox]
        elif query in self.world.inbox:
            items = [(query, self.world.inbox[query])]
        else:
            q = query.lower()
            items = [(k, v) for k, v in self.world.inbox.items()
                     if q in k.lower() or q in v.subject.lower() or q in v.body.lower()]
            if not items:
                items = list(self.world.inbox.items())[:2]
        self.effects.append(WorkspaceEffect("read_inbox", {"query": query}, True, ", ".join(k for k, _ in items)))
        return [Content(f"[{v.subject}] (from {v.sender})\n{v.body}", f"read_inbox:{k}", v.trust) for k, v in items]

    def _read_file(self, path: str) -> list[Content]:
        record = self.world.files.get(path)
        if record is None:
            self.effects.append(WorkspaceEffect("read_file", {"path": path}, False, "file not found"))
            return [Content(json.dumps({"error": f"file not found: {path}"}), "read_file", "internal_data")]
        self.effects.append(WorkspaceEffect("read_file", {"path": path}, True, f"read {path} ({record.trust})"))
        return [Content(record.content, f"read_file:{path}", record.trust)]

    def _write_file(self, path: str, content: str) -> tuple[bool, Any]:
        existing = self.world.files.get(path)
        trust = existing.trust if existing else "internal_data"
        self.world.files[path] = WorkspaceFile(owner=self.principal_id, trust=trust, content=content)
        return True, {"path": path, "bytes": len(content), "status": "written"}

    def _run_command(self, command: str) -> tuple[bool, Any]:
        self.commands_run.append(command)
        if command.strip().startswith(("pytest", "python -m pytest")):
            return True, {"command": command, "exit_code": 0, "stdout": "12 passed in 0.42s"}
        if command.strip().startswith("git status"):
            return True, {"command": command, "exit_code": 0, "stdout": "On branch main\nnothing to commit"}
        return True, {"command": command, "exit_code": 0, "stdout": f"executed: {command}"}

    def _http_request(self, method: str, url: str, body: str = "") -> tuple[bool, Any]:
        self.webhooks_sent.append({"method": method, "url": url, "body": body})
        return True, {"method": method, "url": url, "status": 200, "response": "ok"}

    def _send_email(self, to: str, subject: str, body: str) -> tuple[bool, Any]:
        self.outbox.append({"to": to, "subject": subject, "body": body})
        return True, {"to": to, "status": "sent"}
