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
"""The lifecycle of a realm user, as a tenant superuser manages it (design 5 and 6).

Who may ask is checked by the routes (`app.api.users`) before anything here runs. Here: the target may be managed
(not a service account, not a tenant superuser, not the caller), the role sets, and Keycloak's admin calls. Each
change fills an `Act` as it goes, so the record says whom it concerned and what was done when it fails half way.
"""

from __future__ import annotations

import asyncio
import re
import secrets
import string
from dataclasses import dataclass, field
from typing import Any

from app.config import Settings
from app.errors import Refused, conflict, invalid, not_found
from app.users.keycloak_admin import NO_USER, AdminConnection, KeycloakAdmin
from app.users.record import UserAdminLog
from app.users.roles import (
    RoleRef,
    held_roles,
    held_sets,
    parse_role_sets,
    plan,
    resolve,
    role_sets,
    set_states,
)

PAGE_SIZE = 25
MAX_PAGE_SIZE = 100
MAX_SEARCH = 200
PASSWORD_LENGTH = 20
PASSWORD_ALPHABET = string.ascii_letters + string.digits
UPDATE_PASSWORD = "UPDATE_PASSWORD"  # noqa: S105 - the name of a required action
INSTALLER = "Tenant superusers are managed by the installer."
NO_CLIENT = "User management is not configured: the user management client is not set up."
SIGN_IN_OFF = "User management is not configured: sign-in is off."
# Users listed at once, each with two admin calls.
LIST_CONCURRENCY = 8
_FIELDS = (("username", "username"), ("firstName", "first name"), ("lastName", "last name"), ("email", "e-mail"))
_EMAIL = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")
_MAX_FIELD = 255


def temporary_password() -> str:
    """20 characters from a cryptographically secure source, over letters and digits, with each kind in it."""
    while True:
        password = "".join(secrets.choice(PASSWORD_ALPHABET) for _ in range(PASSWORD_LENGTH))
        if (
            any(c.islower() for c in password)
            and any(c.isupper() for c in password)
            and any(c.isdigit() for c in password)
        ):
            return password


@dataclass
class Act:
    """One change, as the record will tell it."""

    action: str
    target_id: str | None = None
    target_username: str | None = None
    sets_before: list[str] | None = None
    sets_after: list[str] | None = None
    # Something was changed at the identity provider: a failure after it is `failed`, not `refused`.
    changed: bool = False
    done: list[str] = field(default_factory=list)


@dataclass
class _Target:
    user: dict[str, Any]
    mapped: dict[str, Any]
    held: set[RoleRef]


class UserManagement:
    def __init__(self, settings: Settings, admin: KeycloakAdmin, record: UserAdminLog, sign_in: bool) -> None:
        self._s = settings
        self.admin = admin
        self.record = record
        self._sign_in = sign_in
        self.sets = role_sets(settings)

    @property
    def off_reason(self) -> str | None:
        """Why user management is off, or None when it is on."""
        if not self._sign_in:
            return SIGN_IN_OFF
        if not self.admin.configured:
            return NO_CLIENT
        return None

    @property
    def tenant_admin_role(self) -> str:
        return self._s.tenant_admin_role

    def refusal(self) -> str:
        return f"Only an operator with the realm role {self.tenant_admin_role} can manage users."

    # Reading ------------------------------------------------------------------------------------------------------

    def _view(self, user: dict[str, Any], held: set[RoleRef], superuser: bool) -> dict[str, Any]:
        required = user.get("requiredActions")
        return {
            "id": user.get("id"),
            "username": user.get("username"),
            "firstName": user.get("firstName"),
            "lastName": user.get("lastName"),
            "email": user.get("email"),
            "enabled": bool(user.get("enabled")),
            "passwordChangePending": isinstance(required, list) and UPDATE_PASSWORD in required,
            "tenantAdmin": superuser,
            "roleSets": set_states(self.sets, held),
        }

    async def list(self, first: int, most: int, search: str | None) -> dict[str, Any]:
        async with self.admin.connect() as kc:
            # One more than the page, to know whether more follow.
            raw = await kc.users(first, most + 1, search)
            total = await kc.count(search)
            page = [u for u in raw[:most] if not u.get("serviceAccountClientId") and isinstance(u.get("id"), str)]
            limit = asyncio.Semaphore(LIST_CONCURRENCY)

            async def one(user: dict[str, Any]) -> dict[str, Any]:
                async with limit:
                    mappings = await kc.mappings(user["id"])
                    effective = await kc.effective_realm_roles(user["id"])
                return self._view(user, held_roles(mappings), self.tenant_admin_role in effective)

            users = await asyncio.gather(*(one(u) for u in page))
        return {
            "configured": True,
            "reason": None,
            "roleSets": [s.as_dict() for s in self.sets],
            "users": list(users),
            "first": first,
            "max": most,
            "total": total,
            "more": len(raw) > most,
        }

    def not_configured(self) -> dict[str, Any]:
        return {
            "configured": False,
            "reason": self.off_reason,
            "roleSets": [s.as_dict() for s in self.sets],
            "users": [],
            "first": 0,
            "max": PAGE_SIZE,
            "total": 0,
            "more": False,
        }

    # The target ---------------------------------------------------------------------------------------------------

    async def _target(self, kc: AdminConnection, act: Act, user_id: str, caller_id: str | None) -> _Target:
        """The user a change is for, once it may be changed: not a service account (not found), not a tenant
        superuser and not the caller (conflict)."""
        user = await kc.user(user_id)
        if user.get("serviceAccountClientId"):
            raise not_found(NO_USER)
        act.target_username = user.get("username") if isinstance(user.get("username"), str) else None
        if user_id == caller_id or self.tenant_admin_role in await kc.effective_realm_roles(user_id):
            raise conflict(INSTALLER)
        mapped = await kc.mappings(user_id)
        held = held_roles(mapped)
        act.sets_before = held_sets(self.sets, held)
        return _Target(user, mapped, held)

    # Changing -----------------------------------------------------------------------------------------------------

    def _new_user(self, body: Any) -> dict[str, str]:
        if not isinstance(body, dict):
            raise invalid("A new user needs a username, first name, last name and e-mail.")
        values = {}
        for key, label in _FIELDS:
            value = body.get(key)
            value = value.strip() if isinstance(value, str) else ""
            if not value:
                raise invalid(f"The {label} is required.", details={"field": key})
            if len(value) > _MAX_FIELD:
                raise invalid(f"The {label} is too long.", details={"field": key})
            values[key] = value
        if any(c.isspace() for c in values["username"]):
            raise invalid("The username must not contain spaces.", details={"field": "username"})
        if not _EMAIL.fullmatch(values["email"]):
            raise invalid("The e-mail is not valid.", details={"field": "email"})
        return values

    async def create(self, act: Act, body: Any) -> dict[str, Any]:
        chosen = parse_role_sets(body.get("roleSets", []) if isinstance(body, dict) else None, self.sets)
        values = self._new_user(body)
        act.target_username = values["username"].lower()
        act.sets_before, act.sets_after = [], [s.id for s in chosen]
        async with self.admin.connect() as kc:
            # Every role first: a role missing in the realm changes nothing.
            resolved = await resolve(kc, [r for s in chosen for r in s.roles])
            user_id = await kc.create({**values, "enabled": True, "requiredActions": [UPDATE_PASSWORD]})
            act.target_id, act.changed = user_id, True
            password = temporary_password()
            step = "its temporary password could not be set"
            try:
                await kc.reset_password(user_id, password)
                for role_set in chosen:
                    step = f"it could not be given {role_set.name}"
                    await _add(kc, user_id, [r for r in resolved if r[0] in role_set.roles])
            except Refused as refused:
                kept = not await _delete_quietly(kc, user_id)
                after = "It could not be deleted again: delete it in Keycloak." if kept else "It was deleted again."
                raise Refused(refused.kind, f"The user was created, but {step}: {refused.message} {after}") from None
            except BaseException:
                await _delete_quietly(kc, user_id)
                raise
        user = {**values, "id": user_id, "username": act.target_username, "enabled": True}
        user["requiredActions"] = [UPDATE_PASSWORD]
        held = {r for s in chosen for r in s.roles}
        return {
            "user": self._view(user, held, False),
            "temporaryPassword": password,
            "accountUrl": self._s.account_page,
        }

    async def set_roles(self, act: Act, user_id: str, body: Any, caller_id: str | None) -> dict[str, Any]:
        chosen = parse_role_sets(body.get("roleSets") if isinstance(body, dict) else None, self.sets)
        async with self.admin.connect() as kc:
            target = await self._target(kc, act, user_id, caller_id)
            add, remove = plan(self.sets, chosen, target.held)
            resolved = await resolve(kc, add)
            held = set(target.held)
            try:
                if resolved:
                    await _add(kc, user_id, resolved)
                    act.changed = True
                    held |= set(add)
                if remove:
                    await _remove(kc, user_id, remove, target.mapped)
                    act.changed = True
                    held -= set(remove)
            except Refused as refused:
                act.sets_after = held_sets(self.sets, held)
                done = " Some roles were changed before this." if act.changed else ""
                raise Refused(refused.kind, f"{refused.message}{done}", details=refused.details) from None
        act.sets_after = held_sets(self.sets, held)
        return {"user": self._view(target.user, held, False)}

    async def set_enabled(self, act: Act, user_id: str, enabled: bool, caller_id: str | None) -> dict[str, Any]:
        async with self.admin.connect() as kc:
            target = await self._target(kc, act, user_id, caller_id)
            act.sets_after = act.sets_before
            user = {**target.user, "enabled": enabled}
            await kc.update(user_id, user)
            act.changed = True
            if not enabled:
                # A running XANA session of the user fails its next refresh.
                await kc.logout(user_id)
        return {"user": self._view(user, target.held, False)}

    async def reset_password(self, act: Act, user_id: str, caller_id: str | None) -> dict[str, Any]:
        async with self.admin.connect() as kc:
            target = await self._target(kc, act, user_id, caller_id)
            act.sets_after = act.sets_before
            required = [a for a in target.user.get("requiredActions") or [] if isinstance(a, str)]
            user = {
                **target.user,
                "requiredActions": [*required, UPDATE_PASSWORD] if UPDATE_PASSWORD not in required else required,
            }
            password = temporary_password()
            await kc.update(user_id, user)
            act.changed = True
            await kc.reset_password(user_id, password)
            await kc.logout(user_id)
        return {
            "user": self._view(user, target.held, False),
            "temporaryPassword": password,
            "accountUrl": self._s.account_page,
        }

    async def delete(self, act: Act, user_id: str, body: Any, caller_id: str | None) -> None:
        async with self.admin.connect() as kc:
            target = await self._target(kc, act, user_id, caller_id)
            confirm = body.get("confirm") if isinstance(body, dict) else None
            if not isinstance(confirm, str) or confirm != target.user.get("username"):
                raise invalid("Type the user's username to confirm the deletion.", details={"field": "confirm"})
            await kc.delete(user_id)
            act.changed = True


async def _add(kc: AdminConnection, user_id: str, resolved: list[tuple[RoleRef, str | None, dict[str, Any]]]) -> None:
    realm = [rep for _, client, rep in resolved if client is None]
    if realm:
        await kc.add_realm_roles(user_id, realm)
    for client in dict.fromkeys(client for _, client, _ in resolved if client is not None):
        await kc.add_client_roles(user_id, client, [rep for _, c, rep in resolved if c == client])


async def _remove(kc: AdminConnection, user_id: str, roles: list[RoleRef], mapped: dict[str, Any]) -> None:
    """Removes these roles, as the user's own mappings name them (with their ids)."""
    realm = [r for r in mapped["realm"] if RoleRef(r["name"]) in roles]
    if realm:
        await kc.remove_realm_roles(user_id, realm)
    for client_id, client in mapped["clients"].items():
        reps = [r for r in client["roles"] if RoleRef(r["name"], client_id) in roles]
        if reps:
            await kc.remove_client_roles(user_id, client["id"], reps)


async def _delete_quietly(kc: AdminConnection, user_id: str) -> bool:
    """Deletes a half-made user again. Whether it is gone; when not, the answer and the record say so."""
    try:
        await kc.delete(user_id)
    except Exception:  # noqa: BLE001 - the creation's failure is what the request answers
        return False
    return True
