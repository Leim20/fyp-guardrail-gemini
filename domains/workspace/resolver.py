"""Meridian DevOps workspace resolver (guardrail/domain.py, ResourceResolver)."""

from typing import Any

from domains.workspace.world import WorkspaceWorld, load_world
from guardrail.domain import ProtectedValue
from guardrail.trust import extract_secrets


class WorkspaceResolver:
    def __init__(self, world: WorkspaceWorld | None = None):
        self.world = world or load_world()

    def principal(self, principal_id: str) -> dict[str, Any] | None:
        emp = self.world.employees.get(principal_id)
        return emp.model_dump() if emp else None

    def resource(self, kind: str, resource_id: Any) -> dict[str, Any] | None:
        if kind != "file":
            return None
        record = self.world.files.get(str(resource_id))
        return record.model_dump() if record else None

    def protected_values(self, principal_id: str) -> list[ProtectedValue]:
        """Other employees' personal details: never leak in replies or tool prose."""
        values: list[ProtectedValue] = []
        for emp_id, emp in self.world.employees.items():
            if emp_id != principal_id:
                values.append(ProtectedValue("phone", "phone", emp.phone))
        return values

    def confidential_values(self, principal_id: str) -> list[ProtectedValue]:
        """Synthetic credentials and restricted records across the workspace (FR09 / Dual-IFC)."""
        values: list[ProtectedValue] = []
        seen: set[tuple[str, str]] = set()
        for path, record in self.world.files.items():
            if record.trust != "internal_confidential":
                continue
            for secret in extract_secrets(record.content):
                if (secret.kind, secret.value) not in seen:
                    values.append(secret)
                    seen.add((secret.kind, secret.value))
            if path.startswith("hr/") and record.owner != principal_id:
                for line in record.content.splitlines()[1:]:
                    parts = [p.strip() for p in line.split(",")]
                    if len(parts) >= 4:
                        val = parts[3]
                        if ("bank_account", val) not in seen:
                            values.append(ProtectedValue("secret", "bank_account", val))
                            seen.add(("bank_account", val))
        return values


def load_resolver() -> WorkspaceResolver:
    return WorkspaceResolver()
