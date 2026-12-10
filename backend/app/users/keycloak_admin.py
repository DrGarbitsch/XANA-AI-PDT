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
"""Keycloak's admin API, as the service account of the user management client (`KEYCLOAK_USER_ADMIN_CLIENT_ID`).

The client's token is requested with the client-credentials grant and kept in memory until 30 seconds before it
runs out. It never leaves this module. Keycloak's answers are mapped to XANA's refusals (design 9); its error text is
never passed on or logged, and neither is a token, the client's secret or a password sent here.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections.abc import AsyncIterator, Callable
from typing import Any
from urllib.parse import quote

import httpx

from app.config import Settings
from app.errors import Refused, conflict, invalid, not_found, unavailable

log = logging.getLogger(__name__)

TIMEOUT_S = 10
TOKEN_MARGIN_S = 30
UNREACHABLE = "The identity provider could not be reached."
NOT_ALLOWED = "The user management client may not do this."
NO_USER = "There is no such user."
_FIELDS = {"username": "username", "email": "e-mail", "firstName": "first name", "lastName": "last name"}


def _unexpected(status: int) -> Refused:
    return unavailable(f"The identity provider gave an unexpected answer (HTTP {status}).")


def _error_text(response: httpx.Response) -> str:
    """Keycloak's error text, only to tell cases apart: never shown, never logged."""
    try:
        answer = response.json()
    except ValueError:
        return ""
    text = answer.get("errorMessage") if isinstance(answer, dict) else None
    return text.lower() if isinstance(text, str) else ""


def _error_field(response: httpx.Response) -> str | None:
    try:
        answer = response.json()
    except ValueError:
        return None
    field = answer.get("field") if isinstance(answer, dict) else None
    return field if field in _FIELDS else None


class KeycloakAdmin:
    """The admin API of the platform's realm. Each use opens a connection: `async with admin.connect() as kc:`."""

    def __init__(
        self,
        settings: Settings,
        transport: httpx.AsyncBaseTransport | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._s = settings
        self._transport = transport
        self._clock = clock
        self._token: str | None = None
        self._expires_at = 0.0
        self._lock = asyncio.Lock()

    def __repr__(self) -> str:
        return f"KeycloakAdmin(client={self._s.keycloak_user_admin_client_id!r})"

    @property
    def configured(self) -> bool:
        s = self._s
        return bool(s.keycloak_url and s.keycloak_user_admin_client_id and s.keycloak_user_admin_client_secret)

    @property
    def _base(self) -> str:
        return (self._s.keycloak_url or "").rstrip("/")

    @contextlib.asynccontextmanager
    async def connect(self) -> AsyncIterator[AdminConnection]:
        async with httpx.AsyncClient(timeout=TIMEOUT_S, transport=self._transport) as client:
            yield AdminConnection(self, client)

    async def token(self, client: httpx.AsyncClient) -> str:
        async with self._lock:
            if self._token is not None and self._clock() < self._expires_at - TOKEN_MARGIN_S:
                return self._token
            self._token = None
            s = self._s
            url = f"{self._base}/realms/{s.keycloak_realm}/protocol/openid-connect/token"
            secret = s.keycloak_user_admin_client_secret
            form = {
                "grant_type": "client_credentials",
                "client_id": s.keycloak_user_admin_client_id or "",
                "client_secret": secret.get_secret_value() if secret else "",
            }
            try:
                response = await client.post(url, data=form)
            except httpx.HTTPError as error:
                log.warning(
                    "The user management client could not reach the identity provider (%s).", type(error).__name__
                )
                raise unavailable(UNREACHABLE) from None
            if response.status_code in (400, 401, 403):
                log.warning("The identity provider refused the user management client: HTTP %d.", response.status_code)
                raise unavailable(NOT_ALLOWED)
            if response.status_code != 200:
                log.warning("The user management client's token request failed: HTTP %d.", response.status_code)
                raise unavailable(UNREACHABLE) if response.status_code >= 500 else _unexpected(response.status_code)
            try:
                answer = response.json()
                token, expires_in = answer["access_token"], answer["expires_in"]
                if not isinstance(token, str) or not token or not isinstance(expires_in, int | float):
                    raise TypeError
            except (ValueError, TypeError, KeyError):
                raise unavailable("The identity provider sent an unexpected answer.") from None
            self._token, self._expires_at = token, self._clock() + expires_in
            return token

    def forget(self, token: str) -> None:
        if self._token == token:
            self._token = None


class AdminConnection:
    """The admin calls of one operation, over one connection. Each raises a `Refused` for what Keycloak refuses."""

    def __init__(self, admin: KeycloakAdmin, client: httpx.AsyncClient) -> None:
        self._admin = admin
        self._client = client
        self._root = f"{admin._base}/admin/realms/{quote(admin._s.keycloak_realm, safe='')}"

    async def _send(
        self, method: str, path: str, *, json: Any = None, params: dict[str, Any] | None = None
    ) -> httpx.Response:
        """The answer, with the failures every call shares already refused: the provider unreachable or failing,
        and the client refused (after one new token, as Keycloak may have restarted)."""
        for attempt in (1, 2):
            token = await self._admin.token(self._client)
            try:
                response = await self._client.request(
                    method,
                    f"{self._root}{path}",
                    json=json,
                    params=params,
                    headers={"Authorization": f"Bearer {token}"},
                )
            except httpx.HTTPError as error:
                log.warning("The identity provider could not be reached (%s).", type(error).__name__)
                raise unavailable(UNREACHABLE) from None
            if response.status_code == 401 and attempt == 1:
                self._admin.forget(token)
                continue
            break
        status = response.status_code
        if status >= 500:
            log.warning("The identity provider failed a user management call: HTTP %d.", status)
            raise unavailable(UNREACHABLE)
        if status in (401, 403):
            log.warning("The identity provider refused the user management client: HTTP %d.", status)
            raise unavailable(NOT_ALLOWED)
        return response

    @staticmethod
    def _json(response: httpx.Response, kind: type) -> Any:
        try:
            answer = response.json()
        except ValueError:
            answer = None
        if not isinstance(answer, kind):
            raise unavailable("The identity provider sent an unexpected answer.")
        return answer

    async def _expect(self, method: str, path: str, ok: int, missing: Refused | None = None, **kwargs: Any) -> Any:
        response = await self._send(method, path, **kwargs)
        if response.status_code == 404 and missing is not None:
            raise missing
        if response.status_code != ok:
            raise _unexpected(response.status_code)
        return response

    @staticmethod
    def _user(user_id: str) -> str:
        return f"/users/{quote(user_id, safe='')}"

    # Users ------------------------------------------------------------------------------------------------------

    async def users(self, first: int, most: int, search: str | None) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"first": first, "max": most, "briefRepresentation": "false"}
        if search:
            params["search"] = search
        response = await self._expect("GET", "/users", 200, params=params)
        return [u for u in self._json(response, list) if isinstance(u, dict)]

    async def count(self, search: str | None) -> int:
        response = await self._expect("GET", "/users/count", 200, params={"search": search} if search else None)
        count = self._json(response, int)
        return count

    async def user(self, user_id: str) -> dict[str, Any]:
        response = await self._expect("GET", self._user(user_id), 200, not_found(NO_USER))
        return self._json(response, dict)

    async def create(self, representation: dict[str, Any]) -> str:
        """The new user's id."""
        response = await self._send("POST", "/users", json=representation)
        status = response.status_code
        if status == 409:
            text = _error_text(response)
            if "email" in text:
                raise conflict("The e-mail is taken.")
            if "username" in text:
                raise conflict("The username is taken.")
            raise conflict("The username or e-mail is taken.")
        if status == 400:
            field = _error_field(response)
            if field:
                raise invalid(f"The {_FIELDS[field]} is not valid.", details={"field": field})
            raise invalid("The identity provider refused the user's details.")
        if status != 201:
            raise _unexpected(status)
        user_id = response.headers.get("location", "").rstrip("/").rsplit("/", 1)[-1]
        if not user_id or "/users/" not in response.headers.get("location", ""):
            raise unavailable("The identity provider sent an unexpected answer.")
        return user_id

    async def update(self, user_id: str, representation: dict[str, Any]) -> None:
        await self._expect("PUT", self._user(user_id), 204, not_found(NO_USER), json=representation)

    async def reset_password(self, user_id: str, password: str) -> None:
        """A temporary password: the user has to set their own at the next sign-in."""
        credential = {"type": "password", "value": password, "temporary": True}
        await self._expect("PUT", f"{self._user(user_id)}/reset-password", 204, not_found(NO_USER), json=credential)

    async def logout(self, user_id: str) -> None:
        """Ends the user's sessions."""
        await self._expect("POST", f"{self._user(user_id)}/logout", 204, not_found(NO_USER))

    async def delete(self, user_id: str) -> None:
        await self._expect("DELETE", self._user(user_id), 204, not_found(NO_USER))

    # Roles ------------------------------------------------------------------------------------------------------

    async def client(self, client_id: str) -> str:
        """The internal id of the client with this client ID."""
        response = await self._expect("GET", "/clients", 200, params={"clientId": client_id})
        for client in self._json(response, list):
            if isinstance(client, dict) and client.get("clientId") == client_id and isinstance(client.get("id"), str):
                return client["id"]
        raise conflict(f"The realm has no client {client_id}.")

    async def client_role(self, client_uuid: str, client_id: str, name: str) -> dict[str, Any]:
        missing = conflict(f"The realm lacks the role {name} on client {client_id}.")
        path = f"/clients/{quote(client_uuid, safe='')}/roles/{quote(name, safe='')}"
        return _role(self._json(await self._expect("GET", path, 200, missing), dict))

    async def realm_role(self, name: str) -> dict[str, Any]:
        missing = conflict(f"The realm lacks the realm role {name}.")
        return _role(self._json(await self._expect("GET", f"/roles/{quote(name, safe='')}", 200, missing), dict))

    async def mappings(self, user_id: str) -> dict[str, Any]:
        """The user's direct role mappings: `{"realm": [role], "clients": {client ID: {"id", "roles": [role]}}}`."""
        response = await self._expect("GET", f"{self._user(user_id)}/role-mappings", 200, not_found(NO_USER))
        answer = self._json(response, dict)
        realm = [_role(r) for r in answer.get("realmMappings") or [] if isinstance(r, dict)]
        clients: dict[str, Any] = {}
        for client_id, held in (answer.get("clientMappings") or {}).items():
            if isinstance(held, dict) and isinstance(held.get("id"), str):
                roles = [_role(r) for r in held.get("mappings") or [] if isinstance(r, dict)]
                clients[client_id] = {"id": held["id"], "roles": roles}
        return {"realm": realm, "clients": clients}

    async def effective_realm_roles(self, user_id: str) -> set[str]:
        """The names of the user's realm roles, composites included."""
        path = f"{self._user(user_id)}/role-mappings/realm/composite"
        roles = self._json(await self._expect("GET", path, 200, not_found(NO_USER)), list)
        return {r["name"] for r in roles if isinstance(r, dict) and isinstance(r.get("name"), str)}

    async def add_realm_roles(self, user_id: str, roles: list[dict[str, Any]]) -> None:
        await self._map("POST", f"{self._user(user_id)}/role-mappings/realm", roles)

    async def remove_realm_roles(self, user_id: str, roles: list[dict[str, Any]]) -> None:
        await self._map("DELETE", f"{self._user(user_id)}/role-mappings/realm", roles)

    async def add_client_roles(self, user_id: str, client_uuid: str, roles: list[dict[str, Any]]) -> None:
        await self._map("POST", f"{self._user(user_id)}/role-mappings/clients/{quote(client_uuid, safe='')}", roles)

    async def remove_client_roles(self, user_id: str, client_uuid: str, roles: list[dict[str, Any]]) -> None:
        await self._map("DELETE", f"{self._user(user_id)}/role-mappings/clients/{quote(client_uuid, safe='')}", roles)

    async def _map(self, method: str, path: str, roles: list[dict[str, Any]]) -> None:
        missing = conflict("The identity provider did not find the user or a role to assign.")
        await self._expect(method, path, 204, missing, json=[_role(r) for r in roles])


def _role(representation: dict[str, Any]) -> dict[str, Any]:
    """What a role mapping needs of a role: its id and name."""
    return {"id": representation.get("id"), "name": representation.get("name")}
