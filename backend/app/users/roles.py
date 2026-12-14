#
# Copyright (c) 2026 IndustryFusion Foundation
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
"""The three role sets a tenant superuser assigns, and nothing else (design 4).

The sets are fixed here; only the client IDs and the KMS role's name come from the settings. A set is held when the
user holds all its roles as direct mappings, partial when some. A change adds the missing roles of the chosen sets
and removes the roles of the others, and leaves every other role alone.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.config import Settings
from app.errors import invalid
from app.users.keycloak_admin import AdminConnection

FACTORY_ADMIN = "factory-admin"
FACTORY_READER = "factory-reader"
KMS_DEPLOYER = "kms-deployer"
_SHOWN_NAME = 60


@dataclass(frozen=True)
class RoleRef:
    """A realm role (`client` None) or a role of a client, by client ID."""

    name: str
    client: str | None = None

    @property
    def label(self) -> str:
        return f"realm role {self.name}" if self.client is None else f"{self.name} on {self.client}"

    def as_dict(self) -> dict[str, Any]:
        return {"client": self.client, "role": self.name, "label": self.label}


@dataclass(frozen=True)
class RoleSet:
    id: str
    name: str
    roles: tuple[RoleRef, ...]

    def as_dict(self) -> dict[str, Any]:
        return {"id": self.id, "name": self.name, "roles": [r.as_dict() for r in self.roles]}


def role_sets(settings: Settings) -> list[RoleSet]:
    broker, knowledge = settings.keycloak_client_id, settings.keycloak_fuseki_client_id
    return [
        RoleSet(
            FACTORY_ADMIN, "Factory-Admin", (RoleRef("Factory-Admin", broker), RoleRef("Factory-Admin", knowledge))
        ),
        RoleSet(
            FACTORY_READER, "Factory-Reader", (RoleRef("Factory-Reader", broker), RoleRef("Factory-Reader", knowledge))
        ),
        RoleSet(KMS_DEPLOYER, "KMS deployer", (RoleRef(settings.kms_admin_role),)),
    ]


def parse_role_sets(asked: Any, sets: list[RoleSet]) -> list[RoleSet]:
    """The role sets a request names, by id, in the sets' order. Anything else is refused as `invalid`."""
    known = ", ".join(s.id for s in sets[:-1]) + f" and {sets[-1].id}"
    if not isinstance(asked, list):
        raise invalid(f"roleSets must be a list of role sets: {known}.")
    by_id = {s.id: s for s in sets}
    for name in asked:
        if not isinstance(name, str) or name not in by_id:
            shown = name[:_SHOWN_NAME] if isinstance(name, str) else "of that kind"
            raise invalid(f"There is no role set {shown}. The role sets are {known}.")
    return [s for s in sets if s.id in asked]


def held_roles(mappings: dict[str, Any]) -> set[RoleRef]:
    """The roles of a user's direct mappings, as `AdminConnection.mappings` gives them."""
    held = {RoleRef(r["name"]) for r in mappings["realm"] if r.get("name")}
    for client_id, client in mappings["clients"].items():
        held |= {RoleRef(r["name"], client_id) for r in client["roles"] if r.get("name")}
    return held


def set_states(sets: list[RoleSet], held: set[RoleRef]) -> dict[str, dict[str, Any]]:
    """Per set: `held`, `partial` or `none`, and the labels of the roles missing."""
    states = {}
    for s in sets:
        missing = [r.label for r in s.roles if r not in held]
        state = "held" if not missing else "none" if len(missing) == len(s.roles) else "partial"
        states[s.id] = {"state": state, "missing": missing}
    return states


def held_sets(sets: list[RoleSet], held: set[RoleRef]) -> list[str]:
    """The ids of the sets held in full."""
    return [s.id for s in sets if all(r in held for r in s.roles)]


def plan(sets: list[RoleSet], chosen: list[RoleSet], held: set[RoleRef]) -> tuple[list[RoleRef], list[RoleRef]]:
    """What to add and what to remove so that the user holds exactly the chosen sets' roles among the sets' roles."""
    wanted = list(dict.fromkeys(r for s in chosen for r in s.roles))
    others = list(dict.fromkeys(r for s in sets if s not in chosen for r in s.roles if r not in wanted))
    return [r for r in wanted if r not in held], [r for r in others if r in held]


async def resolve(kc: AdminConnection, roles: list[RoleRef]) -> list[tuple[RoleRef, str | None, dict[str, Any]]]:
    """Each role with its client's internal id (None for a realm role) and its representation, looked up by name.
    A role or client missing in the realm is a `conflict` naming it."""
    clients: dict[str, str] = {}
    resolved = []
    for role in roles:
        if role.client is None:
            resolved.append((role, None, await kc.realm_role(role.name)))
            continue
        if role.client not in clients:
            clients[role.client] = await kc.client(role.client)
        uuid = clients[role.client]
        resolved.append((role, uuid, await kc.client_role(uuid, role.client, role.name)))
    return resolved
