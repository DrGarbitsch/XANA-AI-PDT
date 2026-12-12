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
"""The operators' sessions with the identity provider.

One session per operator and browser, held in memory only, under a random identifier that only that browser holds,
in a cookie. Each session keeps its own tokens fresh. See `operator-sessions`' design for why, and what it means.

A request's operator is in a context variable, set for each request under `/api` (see `app.api.operator`). The
token callables handed to the platform's clients read it, so every call a request makes carries the token of the
operator who made it. Code outside a request (startup, the machine watch, live updates, triggered runs) has no
operator, and so no operator's token.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import contextvars
import json
import logging
import secrets
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Iterator
from dataclasses import dataclass
from typing import Any, NoReturn

import httpx

from app.config import Settings
from app.errors import conflict, unauthorized, unavailable

log = logging.getLogger(__name__)

REFRESH_MARGIN_S = 60
# Five tries, this far apart, last for most of the margin, so that a provider restart doesn't end a session.
REFRESH_RETRY_S = 12
PROVIDER_TIMEOUT_S = 10
MAX_REFRESH_FAILURES = 5
PROVIDER = "Keycloak"
# At most this many sessions at once; a sign-in beyond ends the one used least recently.
MAX_SESSIONS = 200
SESSION_COOKIE = "xana_session"
# 256 bits.
SESSION_ID_BYTES = 32
# Why a session ended by itself, as the next request with its cookie is told (details.reason), and the status.
SESSION_IDLE = "session_idle"
SESSION_EXPIRED = "session_expired"
# The background refresh wakes at least this long after it last looked; also for a limit already near.
MIN_WAKE_S = 1.0

SignInHook = Callable[[], Awaitable[None]]


# The roles that may read, and the one that may change, the factory's data: the context broker's check, which takes
# them on the platform's client or as realm roles. The broker knows no writer role.
READ_ROLES = ("Factory-Admin", "Factory-Reader")
WRITE_ROLE = "Factory-Admin"
# The role the context broker asks, besides Factory-Admin, to create, renew and delete a subscription. Factory-Reader
# may list subscriptions but not keep one.
SUBSCRIBE_ROLE = "Subscriber"


def subscription_roles(client_id: str) -> str:
    """What the service client needs for the subscriptions it keeps: to read and to subscribe, on the platform's
    client. On the platform, its client `xana` holds both."""
    return f"Factory-Reader and {SUBSCRIBE_ROLE}, or {WRITE_ROLE}, on client {client_id}"


@dataclass
class _Tokens:
    access: str
    refresh: str | None
    expires_at: float


def token_claims(token: str) -> dict[str, Any]:
    """The claims of a JWT, without verifying its signature: only for a token this backend received
    from the identity provider over its own connection, never one a caller sent. They are shown, and
    decide who may change the allowed contexts."""
    try:
        payload = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (IndexError, ValueError, binascii.Error):
        return {}
    return claims if isinstance(claims, dict) else {}


# What Keycloak says, with 400 invalid_grant, to the correct password of an account with a pending required action,
# such as the change of a temporary password; a wrong password gets 401 "Invalid user credentials" (design 10).
NOT_SET_UP = "Account is not fully set up"
NOT_SET_UP_MESSAGE = (
    "Your account is not fully set up: set your own password on the identity provider's account page first, "
    "then sign in here with it."
)
WRONG_CREDENTIALS = "The username or password is not correct."


def _refuse_sign_in(response: httpx.Response, account_page: str | None) -> NoReturn:
    """Tells wrong credentials from a provider refusing this client, which a new password can't fix, and from an
    account that must first set its own password. Only that last case, which Keycloak names only for the correct
    password, gets its own answer; any other, a disabled account included, is wrong credentials, so that the answer
    tells nobody without the password anything about the account."""
    try:
        answer = response.json()
        code, description = answer.get("error"), answer.get("error_description")
    except (ValueError, AttributeError):
        code = description = None
    if code == "invalid_grant" and response.status_code == 400 and description == NOT_SET_UP:
        raise unauthorized(
            NOT_SET_UP_MESSAGE, details={"reason": "password_change_pending", "account_url": account_page}
        )
    if code == "invalid_grant" or (code is None and response.status_code == 401):
        raise unauthorized(WRONG_CREDENTIALS)
    known = code if isinstance(code, str) and code.replace("_", "").isalpha() else f"HTTP {response.status_code}"
    raise unavailable(f"The identity provider refused the sign-in: {known}.")


def _duration(seconds: int) -> str:
    for unit, size in (("hour", 3600), ("minute", 60), ("second", 1)):
        if seconds % size == 0:
            count = seconds // size
            return f"{count} {unit}{'' if count == 1 else 's'}"
    return f"{seconds} seconds"  # pragma: no cover - every whole number is a whole number of seconds


def limit_message(reason: str, after_s: int) -> str:
    """What the operator reads when a limit has ended their session."""
    if reason == SESSION_IDLE:
        return f"Your session ended after {_duration(after_s)} without activity. Sign in again."
    return f"Your session ended {_duration(after_s)} after you signed in. Sign in again."


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def _roles(holder: Any) -> list[str]:
    roles = holder.get("roles") if isinstance(holder, dict) else None
    return [role for role in roles if isinstance(role, str)] if isinstance(roles, list) else []


# The requesting operator ----------------------------------------------------------------------------------------

_current: contextvars.ContextVar[OperatorSession | None] = contextvars.ContextVar("xana_operator", default=None)


def current_operator() -> OperatorSession | None:
    """The session of the operator whose request this is, or None: outside a request, or with sign-in off."""
    return _current.get()


def set_current_operator(operator: OperatorSession | None) -> None:
    """For the rest of this request. Only `app.api.operator` sets it this way."""
    _current.set(operator)


@contextlib.contextmanager
def acting_as(operator: OperatorSession | None) -> Iterator[None]:
    """Runs a block as `operator`: what it calls on the platform carries that operator's token while their session
    lasts, and none after it ends."""
    token = _current.set(operator)
    try:
        yield
    finally:
        _current.reset(token)


class OperatorSession:
    """One operator's session in one browser: their tokens, kept fresh until it ends.

    The identifier is only for the cookie. Neither it nor a token is in the session's text, so neither reaches a log
    line by accident.
    """

    def __init__(self, store: KeycloakSession, tokens: _Tokens) -> None:
        self.id = secrets.token_urlsafe(SESSION_ID_BYTES)
        self._store = store
        self._tokens: _Tokens | None = tokens
        self._task: asyncio.Task[None] | None = None
        self._changing = asyncio.Lock()  # refresh and ending, one at a time
        self._ended = asyncio.Event()
        # The limits on the session's life (design 8): sign-in, and the last request that counts as activity.
        self.signed_in_at = self.last_active = store.clock()
        self._learn(tokens)

    def __repr__(self) -> str:
        return f"OperatorSession(username={self.username!r})"

    __str__ = __repr__

    def _learn(self, tokens: _Tokens) -> None:
        claims = token_claims(tokens.access)
        self.subject = str(claims.get("sub") or "")
        self.username = str(claims.get("preferred_username") or "")

    @property
    def ended(self) -> bool:
        return self._ended.is_set()

    async def wait_ended(self) -> None:
        await self._ended.wait()

    def token(self) -> str | None:
        """The current access token, or None once the session has ended or the token has run out."""
        tokens = self._tokens
        if self.ended or tokens is None or tokens.expires_at <= self._store.clock():
            return None
        return tokens.access

    @property
    def valid(self) -> bool:
        return self.token() is not None

    def _deadlines(self) -> tuple[float, float]:
        """When the session reaches its idle limit, and its absolute one, on the store's clock."""
        return self.last_active + self._store.idle_s, self.signed_in_at + self._store.max_s

    def limit_reached(self) -> str | None:
        """Which limit the session is past, the one it reached first, or None."""
        idle_at, max_at = self._deadlines()
        now = self._store.clock()
        if now <= min(idle_at, max_at):
            return None
        return SESSION_EXPIRED if max_at <= idle_at else SESSION_IDLE

    def next_limit_at(self) -> float:
        return min(self._deadlines())

    def claims(self) -> dict[str, Any]:
        token = self.token()
        return token_claims(token) if token else {}

    def realm_roles(self) -> list[str]:
        return _roles(self.claims().get("realm_access"))

    def client_roles(self) -> list[str]:
        """The operator's roles on the platform's client."""
        access = self.claims().get("resource_access")
        return _roles(access.get(self._store.client_id) if isinstance(access, dict) else None)

    def data_roles(self) -> list[str]:
        """The operator's roles that the broker checks: on the platform's client and in the realm."""
        return [*self.client_roles(), *self.realm_roles()]

    def may_read_data(self) -> bool:
        return any(role in READ_ROLES for role in self.data_roles())

    def may_write_data(self) -> bool:
        return WRITE_ROLE in self.data_roles()

    def may_manage_users(self) -> bool:
        """Whether the operator is a tenant superuser: the realm role only, never a client role of that name. It
        gives no right on the factory's data."""
        return self._store.tenant_admin_role in self.realm_roles()

    def company_id(self) -> str | None:
        return _text(self.claims().get("ifric_company_id"))

    def data_rights(self) -> dict[str, Any] | None:
        if not self.valid:
            return None
        return {
            # Who it is, so that the health report never gives one operator another's access.
            "operator": self.subject or self.username,
            "read": self.may_read_data(),
            "write": self.may_write_data(),
            "read_role": self._store.read_role(),
            "write_role": self._store.write_role(),
        }

    def status(self) -> dict[str, Any]:
        tokens = self._tokens
        if not self.valid or tokens is None:
            return self._store.no_session()
        claims = self.claims()
        return {
            "valid": True,
            "user": {
                "username": str(claims.get("preferred_username", "")),
                "name": str(claims.get("name") or claims.get("preferred_username", "")),
                "email": str(claims.get("email", "")),
            },
            "factory_id": _text(claims.get("ifric_factory_id")) or self._store.factory_id,
            "company_id": self.company_id(),
            "token_expires_in_s": max(0, round(tokens.expires_at - self._store.clock())),
            # When the session ends without activity, and at the latest (design 8). The status is no activity.
            "session_idle_expires_in_s": max(0, round(self._deadlines()[0] - self._store.clock())),
            "session_expires_in_s": max(0, round(self._deadlines()[1] - self._store.clock())),
            # Whether the operator may read the factory's data: the broker refuses everyone else.
            "may_read_data": self.may_read_data(),
            "read_role": self._store.read_role(),
            "may_write_data": self.may_write_data(),
            "write_role": self._store.write_role(),
            # Whether the operator may manage the realm's users (tenant-user-management).
            "may_manage_users": self.may_manage_users(),
            "manage_users_role": self._store.manage_users_role(),
        }

    # Keeping it fresh ---------------------------------------------------------------------------

    def _start(self) -> None:
        # In a context of its own: the refresh belongs to no request.
        self._task = asyncio.create_task(self._keep_fresh(), name="operator session", context=contextvars.Context())

    async def _stop_refresh(self) -> None:
        task, self._task = self._task, None
        if task is not None and task is not asyncio.current_task():
            task.cancel()
            await asyncio.wait({task})

    async def _keep_fresh(self) -> None:
        """Refreshes the token before it runs out, while the session is within its limits. The refresh is no
        activity: once a limit is reached, the session ends here instead of being refreshed again."""
        failures = 0
        while (tokens := self._tokens) is not None and not self.ended:
            now = self._store.clock()
            due_in = tokens.expires_at - now - REFRESH_MARGIN_S
            refresh_in = self._store.retry_s if failures else max(MIN_WAKE_S, due_in)
            limit_in = max(MIN_WAKE_S, self.next_limit_at() - now)
            await asyncio.sleep(min(refresh_in, limit_in))
            if (reason := self.limit_reached()) is not None:
                log.info("A session ended: %s.", "idle for too long" if reason == SESSION_IDLE else "its longest")
                await self._store.expire(self, reason)
                return
            if limit_in < refresh_in:
                continue  # woke for a limit that activity has moved on; the refresh isn't due yet
            if await self._refresh():
                failures = 0
                continue
            failures += 1
            if failures >= MAX_REFRESH_FAILURES:
                log.warning("A session ended: %d token refreshes failed in a row.", failures)
                await self._store.end(self, at_provider=False)
                return

    async def _refresh(self) -> bool:
        async with self._changing:
            if self._tokens is None or self.ended:
                return True  # signed out in the meantime
            try:
                tokens = await self._store.refresh(self._tokens.refresh or "")
            except Exception as error:  # noqa: BLE001 - any failure counts towards ending the session
                log.warning("Token refresh failed: %s.", type(error).__name__)
                return False
            if self.ended:
                return True  # a limit ended it meanwhile
            if tokens is None:
                return False
            self._tokens = tokens
            self._learn(tokens)
            return True


class KeycloakSession:
    """The sessions of every signed-in operator, and the requesting operator's view of them.

    `token`, `status`, `client_roles`, `data_roles`, `may_write_data` and `data_rights` answer for the operator whose
    request is being handled, and as nobody signed in outside a request.
    """

    def __init__(
        self,
        settings: Settings,
        transport: httpx.AsyncBaseTransport | None = None,
        clock: Callable[[], float] = time.time,
        retry_s: float = REFRESH_RETRY_S,
    ) -> None:
        self._s = settings
        self._transport = transport
        self.clock = clock
        self.retry_s = retry_s
        # Least recently used first.
        self._sessions: OrderedDict[str, OperatorSession] = OrderedDict()
        self.on_sign_in: list[SignInHook] = []
        self.idle_s = settings.session_idle_timeout_s
        self.max_s = settings.session_max_lifespan_s
        # Which limit ended the latest sessions that ended by one, by identifier, so that the next request with that
        # cookie, or the status, can say why. As many as there can be sessions.
        self._ended_by_limit: OrderedDict[str, str] = OrderedDict()
        # The provider calls of sessions a request found past a limit, which end after the request.
        self._ending: set[asyncio.Task[None]] = set()

    @property
    def enabled(self) -> bool:
        return bool(self._s.keycloak_url)

    @property
    def client_id(self) -> str:
        return self._s.keycloak_client_id

    @property
    def factory_id(self) -> str | None:
        return self._s.factory_id

    def config(self) -> dict[str, Any]:
        return {"enabled": self.enabled, "provider": PROVIDER}

    def read_role(self) -> str:
        """The roles that may read the factory's data, as operators read them."""
        return f"{' or '.join(READ_ROLES)} on client {self.client_id}"

    def write_role(self) -> str:
        """The role that may change the factory's data, as operators read it."""
        return f"{WRITE_ROLE} on client {self.client_id}"

    @property
    def tenant_admin_role(self) -> str:
        return self._s.tenant_admin_role

    def manage_users_role(self) -> str:
        """The role that may manage users, as operators read it."""
        return f"realm role {self.tenant_admin_role}"

    def no_session(self, ended: dict[str, Any] | None = None) -> dict[str, Any]:
        """The status without a valid session; `ended` says which limit ended the session the cookie names, if one
        did (see `ended_by_limit`)."""
        return {
            "valid": False,
            "user": None,
            "factory_id": None,
            "company_id": None,
            "token_expires_in_s": None,
            "session_idle_expires_in_s": None,
            "session_expires_in_s": None,
            "ended": ended,
            "may_read_data": None,
            "read_role": self.read_role(),
            "may_write_data": None,
            "write_role": self.write_role(),
            "may_manage_users": False,
            "manage_users_role": self.manage_users_role(),
        }

    @property
    def count(self) -> int:
        """How many sessions there are. (Not `len`: a store without sessions is still a store.)"""
        return len(self._sessions)

    # The requesting operator ----------------------------------------------------------------------

    def token(self) -> str | None:
        """The requesting operator's access token, or None outside a request or once their session has ended."""
        operator = current_operator()
        return operator.token() if operator else None

    def status(self) -> dict[str, Any]:
        operator = current_operator()
        return operator.status() if operator else self.no_session()

    def client_roles(self) -> list[str]:
        operator = current_operator()
        return operator.client_roles() if operator else []

    def data_roles(self) -> list[str]:
        operator = current_operator()
        return operator.data_roles() if operator else []

    def may_write_data(self) -> bool:
        operator = current_operator()
        return operator.may_write_data() if operator else False

    def data_rights(self) -> dict[str, Any] | None:
        operator = current_operator()
        return operator.data_rights() if operator else None

    def company_id(self) -> str | None:
        """The requesting operator's company; else, as for the shared dataspace connection outside a request, that of
        the session used most recently that has one."""
        operator = current_operator()
        if operator is not None and (company := operator.company_id()):
            return company
        for session in reversed(self._sessions.values()):
            if company := session.company_id():
                return company
        return None

    # Sessions ---------------------------------------------------------------------------------------

    def resolve(self, session_id: str | None, active: bool = True) -> OperatorSession | None:
        """The valid session with this identifier, now the most recently used one; None for any other. A session
        past one of its limits ends here. `active`: the request counts as the operator's activity, which every
        request that needs a session does, and the status doesn't."""
        session = self._sessions.get(session_id) if session_id else None
        if session is None:
            return None
        if (reason := session.limit_reached()) is not None:
            self._expire_now(session, reason)
            return None
        if not session.valid:
            return None
        if active:
            session.last_active = self.clock()
        self._sessions.move_to_end(session.id)
        return session

    def ended_reason(self, session_id: str | None) -> str | None:
        """`session_idle` or `session_expired` when a limit ended the session with this identifier, else None."""
        return self._ended_by_limit.get(session_id) if session_id else None

    def ended_by_limit(self, session_id: str | None) -> dict[str, Any] | None:
        """Which limit ended the session with this identifier, and after how many seconds, or None."""
        reason = self.ended_reason(session_id)
        if reason is None:
            return None
        return {"reason": reason, "after_s": self.idle_s if reason == SESSION_IDLE else self.max_s}

    def _remember(self, session: OperatorSession, reason: str) -> None:
        self._ended_by_limit[session.id] = reason
        while len(self._ended_by_limit) > MAX_SESSIONS:
            self._ended_by_limit.popitem(last=False)

    def _expire_now(self, session: OperatorSession, reason: str) -> None:
        """Ends a session past a limit at once, as a request found it; the provider is told after the request."""
        self._remember(session, reason)
        if self._sessions.get(session.id) is session:
            del self._sessions[session.id]
        if session.ended:
            return
        tokens, session._tokens = session._tokens, None
        session._ended.set()
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return  # no event loop: its refresh task, if any, sees it has ended
        task = loop.create_task(self._after_end(session, tokens), context=contextvars.Context())
        self._ending.add(task)
        task.add_done_callback(self._ending.discard)

    async def _after_end(self, session: OperatorSession, tokens: _Tokens | None) -> None:
        await session._stop_refresh()
        await self._end_at_provider(tokens)

    async def expire(self, session: OperatorSession, reason: str) -> None:
        """Ends a session past a limit as a sign-out does, at the backend and at the provider."""
        self._remember(session, reason)
        await self.end(session)

    async def connect(self, username: str, password: str, replacing: str | None = None) -> OperatorSession:
        """Signs an operator in, as a new session. `replacing` is the session this browser held, which ends, at the
        backend and at the provider, once the new one is granted."""
        if not self.enabled:
            raise conflict("Sign-in is not enabled on this backend.")
        tokens = await self._sign_in(username, password)
        if replacing and (earlier := self._sessions.get(replacing)) is not None:
            await self.end(earlier)
        session = OperatorSession(self, tokens)
        self._sessions[session.id] = session
        session._start()
        while len(self._sessions) > MAX_SESSIONS:
            await self.end(next(iter(self._sessions.values())))
        with acting_as(session):
            await self._run_hooks()
        return session

    async def logout(self, session: OperatorSession) -> None:
        """Ends one operator's session, at the backend and at the provider. Other sessions go on."""
        await self.end(session)

    async def end(self, session: OperatorSession, at_provider: bool = True) -> None:
        if self._sessions.get(session.id) is session:
            del self._sessions[session.id]
        async with session._changing:
            if session.ended:
                return
            tokens, session._tokens = session._tokens, None
            session._ended.set()
        await session._stop_refresh()
        if at_provider:
            await self._end_at_provider(tokens)

    async def close(self) -> None:
        """At shutdown: every session ends here; the provider ends them by itself."""
        for session in list(self._sessions.values()):
            await self.end(session, at_provider=False)
        if self._ending:
            await asyncio.wait(set(self._ending))

    # The provider ---------------------------------------------------------------------------------------

    async def _sign_in(self, username: str, password: str) -> _Tokens:
        grant = {"grant_type": "password", "username": username, "password": password}
        try:
            response = await self._post("token", grant)
        except httpx.HTTPError:
            raise unavailable("The identity provider could not be reached.") from None
        if response.status_code in (400, 401):
            _refuse_sign_in(response, self._s.account_page)
        if response.status_code != 200:
            raise unavailable(f"The identity provider answered HTTP {response.status_code}.")
        try:
            return self._tokens_from(response)
        except ValueError:
            raise unavailable("The identity provider sent an unexpected answer.") from None

    async def refresh(self, refresh_token: str) -> _Tokens | None:
        """New tokens for a session, or None, after saying why without a value. Raises what the call raises."""
        response = await self._post("token", {"grant_type": "refresh_token", "refresh_token": refresh_token})
        if response.status_code != 200:
            log.warning("Token refresh failed: HTTP %d.", response.status_code)
            return None
        return self._tokens_from(response)

    async def _post(self, endpoint: str, form: dict[str, str]) -> httpx.Response:
        s = self._s
        url = f"{s.keycloak_url.rstrip('/')}/realms/{s.keycloak_realm}/protocol/openid-connect/{endpoint}"
        async with httpx.AsyncClient(timeout=PROVIDER_TIMEOUT_S, transport=self._transport) as client:
            return await client.post(url, data={"client_id": s.keycloak_client_id, **form})

    def _tokens_from(self, response: httpx.Response) -> _Tokens:
        """The tokens in a provider's answer. Anything unexpected raises a ValueError, naming no value."""
        answer = response.json()
        if not isinstance(answer, dict):
            raise ValueError("not an object")
        access, refresh, expires_in = answer.get("access_token"), answer.get("refresh_token"), answer.get("expires_in")
        if not access or not isinstance(access, str):
            raise ValueError("no access token")
        if refresh is not None and not isinstance(refresh, str):
            raise ValueError("unusable refresh token")
        if isinstance(expires_in, bool) or not isinstance(expires_in, int | float) or expires_in <= 0:
            raise ValueError("unusable expiry")
        return _Tokens(access, refresh, self.clock() + expires_in)

    async def _end_at_provider(self, tokens: _Tokens | None) -> None:
        """Tells the provider a session is over, if it can be told. The session has ended here either way."""
        if tokens is None or not tokens.refresh:
            return
        try:
            response = await self._post("logout", {"refresh_token": tokens.refresh})
            if response.status_code >= 400:
                log.warning("The identity provider refused to end a session: HTTP %d.", response.status_code)
        except httpx.HTTPError as error:
            log.warning("The identity provider was not told about the sign-out (%s).", type(error).__name__)

    async def _run_hooks(self) -> None:
        for hook in self.on_sign_in:
            try:
                await hook()
            except Exception:
                log.exception("A step after sign-in failed")
