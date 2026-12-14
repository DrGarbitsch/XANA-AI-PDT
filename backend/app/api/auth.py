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
"""Sign-in on the identity provider's page, one session per operator and browser. Responses never hold a token, other
than the ID token in the sign-out's end-session address, and only the session cookie holds the session's identifier.

`GET /login` sends the browser to the provider (authorization code flow with PKCE); `GET /callback` is where the
provider sends it back, and starts the session. Both are browser navigations and open, like the configuration and the
status; the sign-out needs a session, like every other route.
"""

import logging

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import JSONResponse, RedirectResponse

from app.api.errors import refused_response
from app.api.operator import (
    NO_SESSION,
    REQUEST_HEADER,
    check_request_header,
    clear_session_cookie,
    session_of,
    set_session_cookie,
    sign_in_on,
)
from app.auth import SESSION_COOKIE, SIGN_IN_COOKIE, SIGN_IN_TTL_S, SignInFailed, set_current_operator
from app.errors import conflict, unauthorized

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api/auth", tags=["auth"])
SIGN_IN_COOKIE_PATH = "/api/auth"


@router.get("/config")
async def config(request: Request) -> dict:
    return request.app.state.session.config()


@router.get("/status")
async def status(request: Request) -> dict:
    """The status of this browser's session; not valid without one, saying which limit ended it, if one did. Asking
    is no activity: the UI asks every minute, so an open tab would otherwise keep a session alive for ever."""
    operator = session_of(request, active=False)
    if operator is not None:
        return operator.status()
    sessions = request.app.state.session
    ended_by_limit = getattr(sessions, "ended_by_limit", None)
    return sessions.no_session(ended_by_limit(request.cookies.get(SESSION_COOKIE)) if ended_by_limit else None)


@router.get("/login")
async def login(request: Request, return_to: str | None = Query(None)) -> Response:
    """Sends the browser to the identity provider's sign-in page. The session this browser holds, whose Strict
    cookie comes with this navigation from XANA's own page but not with the return from the provider's site, ends
    once the new one is granted."""
    sessions = request.app.state.session
    if not sign_in_on(request):
        raise conflict("Sign-in is not enabled on this backend.")
    key, address = sessions.begin_sign_in(return_to, replacing=request.cookies.get(SESSION_COOKIE))
    response = RedirectResponse(address, status_code=302)
    response.set_cookie(
        SIGN_IN_COOKIE,
        key,
        max_age=SIGN_IN_TTL_S,
        path=SIGN_IN_COOKIE_PATH,
        httponly=True,
        # Lax: the browser sends it on the top-level return from the provider's site, which Strict would not.
        samesite="lax",
        secure=sessions.secure_sign_in_cookie,
    )
    response.headers["Cache-Control"] = "no-store"
    return response


@router.get("/callback")
async def callback(
    request: Request,
    code: str | None = Query(None),
    state: str | None = Query(None),
    error: str | None = Query(None),
) -> Response:
    """Where the identity provider sends the browser back: completes the sign-in this browser started, and sends it
    to the requested screen, or to the sign-in screen with the kind of failure. Never logs the code or a token."""
    sessions = request.app.state.session
    if not sign_in_on(request):
        raise conflict("Sign-in is not enabled on this backend.")
    try:
        operator, return_to = await sessions.complete_sign_in(request.cookies.get(SIGN_IN_COOKIE), state, code, error)
    except SignInFailed as failed:
        log.warning("A sign-in failed (%s): %s.", failed.kind, failed)
        response = RedirectResponse(f"/?signin_error={failed.kind}", status_code=302)
    else:
        response = RedirectResponse(return_to, status_code=302)
        set_session_cookie(response, request, operator.id)
    response.delete_cookie(
        SIGN_IN_COOKIE,
        path=SIGN_IN_COOKIE_PATH,
        httponly=True,
        samesite="lax",
        secure=sessions.secure_sign_in_cookie,
    )
    response.headers["Cache-Control"] = "no-store"
    return response


@router.post("/logout")
async def logout(request: Request) -> Response:
    """Ends this browser's session, at the backend and at the provider, and answers the provider's end-session
    address (`end_session_url`), where the browser goes so that the provider's own session ends there too. Other
    operators stay signed in. A cookie whose session has already ended is refused with 401, as for any request, and
    cleared."""
    sessions = request.app.state.session
    operator = session_of(request) if sign_in_on(request) else None
    if sign_in_on(request) and operator is None:
        refused = unauthorized(NO_SESSION)
        if request.headers.get(REQUEST_HEADER) != "1":
            raise refused  # nothing changes without the UI's header
        response = refused_response(refused)
        clear_session_cookie(response, request)
        return response
    check_request_header(request)
    set_current_operator(operator)
    end_session_url = None
    if operator is not None:
        end_session_url = sessions.end_session_url(operator)
        await sessions.logout(operator)
    response = JSONResponse({"end_session_url": end_session_url})
    response.headers["Cache-Control"] = "no-store"
    clear_session_cookie(response, request)
    return response
