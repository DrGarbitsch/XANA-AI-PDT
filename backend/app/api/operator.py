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
"""The requesting operator: one dependency for every route under `/api` and both WebSockets.

`require_operator` resolves the session cookie to the operator's session, refuses a request without a valid one
with 401 when sign-in is on (clearing a cookie that names no valid session, and saying which limit ended it, if one
did), refuses a change without the UI's request header with 403, and makes the operator
the current one for the rest of the request, so that every call it makes to the platform carries their token.
A route that needs to know who asks declares `operator: Operator`: an `OperatorSession` (subject, username,
`realm_roles()`, `client_roles()`, `token()`), or None with sign-in off. See the backend README, "Sign-in".
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import Depends, WebSocketException
from starlette.requests import HTTPConnection, Request
from starlette.responses import Response

from app.auth import SESSION_COOKIE, KeycloakSession, OperatorSession, _current, limit_message, set_current_operator
from app.errors import Refused, forbidden, unauthorized

REQUEST_HEADER = "X-XANA-Request"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
NO_SESSION = "Sign in first: this needs a valid session."
NO_HEADER = f"A change needs the request header {REQUEST_HEADER}: 1, which the UI sends."
# Closing a WebSocket before it is accepted refuses its handshake; the code is for clients that see it.
NO_SESSION_CODE = 4401


def _sessions(connection: HTTPConnection) -> KeycloakSession | None:
    return getattr(connection.app.state, "session", None)


def sign_in_on(connection: HTTPConnection) -> bool:
    sessions = _sessions(connection)
    return bool(sessions is not None and getattr(sessions, "enabled", False))


def session_of(connection: HTTPConnection, active: bool = True) -> OperatorSession | None:
    """The valid session the request's cookie names, or None. Refuses nothing. `active`: the request counts as the
    operator's activity for the session's idle limit; only the status doesn't."""
    sessions = _sessions(connection)
    resolve = getattr(sessions, "resolve", None)
    return resolve(connection.cookies.get(SESSION_COOKIE), active=active) if resolve else None


def no_session(connection: HTTPConnection) -> Refused:
    """The refusal of a request without a valid session: why, when a limit ended the cookie's session, and an order
    to clear a cookie that names no valid session (see `app.api.errors`)."""
    cookie = connection.cookies.get(SESSION_COOKIE)
    sessions = _sessions(connection)
    ended = sessions.ended_by_limit(cookie) if cookie and hasattr(sessions, "ended_by_limit") else None
    if ended:
        refused = unauthorized(limit_message(ended["reason"], ended["after_s"]), details=ended)
    else:
        refused = unauthorized(NO_SESSION)
    refused.clear_session_cookie = bool(cookie)
    return refused


def check_request_header(connection: HTTPConnection) -> None:
    """A change, the sign-in included, needs the UI's header: a page of another origin can't send it without a CORS
    preflight, which the backend doesn't grant."""
    if connection.scope["type"] != "http" or not sign_in_on(connection):
        return
    if Request(connection.scope).method not in SAFE_METHODS and connection.headers.get(REQUEST_HEADER) != "1":
        raise forbidden(NO_HEADER)


async def require_operator(connection: HTTPConnection) -> OperatorSession | None:
    """The dependency of every route that needs a session."""
    if not sign_in_on(connection):
        set_current_operator(None)
        return None
    operator = session_of(connection)
    if operator is None:
        if connection.scope["type"] == "websocket":
            raise WebSocketException(NO_SESSION_CODE, NO_SESSION)
        raise no_session(connection)
    check_request_header(connection)
    set_current_operator(operator)
    return operator


Operator = Annotated[OperatorSession | None, Depends(require_operator)]


def https(connection: HTTPConnection) -> bool:
    """Whether the browser reached the UI over HTTPS: as the UI's proxy forwards the scheme, or directly."""
    forwarded = connection.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    return forwarded == "https" or connection.url.scheme == "https"


def set_session_cookie(response: Response, connection: HTTPConnection, session_id: str) -> None:
    response.set_cookie(
        SESSION_COOKIE, session_id, path="/", httponly=True, samesite="strict", secure=https(connection)
    )


def clear_session_cookie(response: Response, connection: HTTPConnection) -> None:
    response.delete_cookie(SESSION_COOKIE, path="/", httponly=True, samesite="strict", secure=https(connection))


class OperatorScope:
    """Every request starts with no operator, and leaves none behind: only `require_operator` sets one."""

    def __init__(self, app: Any) -> None:
        self._app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] not in ("http", "websocket"):
            await self._app(scope, receive, send)
            return
        token = _current.set(None)
        try:
            await self._app(scope, receive, send)
        finally:
            _current.reset(token)
