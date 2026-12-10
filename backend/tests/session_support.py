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
"""A fake identity provider with several operators, and helpers to sign them in through the API."""

from __future__ import annotations

import asyncio
import base64
import json
from typing import Any

import httpx

from app.auth import KeycloakSession
from tests.conftest import make_settings

URL = "http://keycloak.test/auth"
HEADER = {"X-XANA-Request": "1"}

ADMIN = {"resource_access": {"scorpio": {"roles": ["Factory-Admin"]}}, "realm_access": {"roles": ["kms-admin"]}}
READER = {"resource_access": {"scorpio": {"roles": ["Factory-Reader"]}}}
NOBODY: dict[str, Any] = {}


def jwt(**claims: Any) -> str:
    payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return f"header.{payload}.signature"


class Realm:
    """Operators by name, each with a password `<name>-pw` and their own claims. Tokens are numbered and say whose
    they are; a refresh token stands for its operator."""

    def __init__(self, expires_in: int = 300, **operators: dict[str, Any]) -> None:
        self.expires_in = expires_in
        self.operators = operators or {"alice": ADMIN, "bob": READER}
        self.calls: list[tuple[str, dict[str, str]]] = []
        self.issued = 0
        self.owners: dict[str, str] = {}
        self.failing: set[str] = set()  # operators whose refreshes fail
        self.down = False

    def __call__(self, request: httpx.Request) -> httpx.Response:
        form = dict(pair.split("=", 1) for pair in request.content.decode().split("&"))
        self.calls.append((request.url.path, form))
        if self.down:
            raise httpx.ConnectError("refused")
        if request.url.path.endswith("/logout"):
            return httpx.Response(204)
        if form["grant_type"] == "password":
            user = form["username"]
            if user not in self.operators or form["password"] != f"{user}-pw":
                return httpx.Response(401, json={"error": "invalid_grant"})
        else:
            user = self.owners.get(form.get("refresh_token", ""), "")
            if not user or user in self.failing:
                return httpx.Response(400, json={"error": "invalid_grant"})
        self.issued += 1
        refresh = f"refresh-{user}-{self.issued}"
        self.owners[refresh] = user
        claims = {"sub": f"id-{user}", "preferred_username": user, "n": self.issued, **self.operators[user]}
        return httpx.Response(
            200, json={"access_token": jwt(**claims), "refresh_token": refresh, "expires_in": self.expires_in}
        )

    def ended(self) -> list[str]:
        """The refresh tokens the provider was told to end, in order."""
        return [form["refresh_token"] for path, form in self.calls if path.endswith("/logout")]

    def refreshes(self, user: str | None = None) -> int:
        return sum(
            form.get("grant_type") == "refresh_token"
            and (user is None or self.owners.get(form["refresh_token"]) == user)
            for _, form in self.calls
        )


def store(realm: Realm, retry_s: float = 0.01, **settings: Any) -> KeycloakSession:
    configured = make_settings(keycloak_url=URL, keycloak_client_id="scorpio", **settings)
    return KeycloakSession(configured, transport=httpx.MockTransport(realm), retry_s=retry_s)


async def until(check: Any, within: float = 3) -> None:
    deadline = asyncio.get_running_loop().time() + within
    while not check():
        assert asyncio.get_running_loop().time() < deadline, "condition not reached"
        await asyncio.sleep(0.01)
