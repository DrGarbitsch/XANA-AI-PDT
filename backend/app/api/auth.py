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
"""Sign-in through the identity provider, one session per operator and browser. Responses never hold a token, and
only the sign-in's cookie holds the session's identifier.

The configuration, the status and the sign-in are open; the sign-out needs a session, like every other route.
"""

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel
from starlette.requests import HTTPConnection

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
from app.auth import SESSION_COOKIE, set_current_operator
from app.errors import unauthorized

router = APIRouter(prefix="/api/auth", tags=["auth"])


class Credentials(BaseModel):
    username: str
    password: str


async def request_header(connection: HTTPConnection) -> None:
    check_request_header(connection)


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


@router.post("/connect", dependencies=[Depends(request_header)])
async def connect(body: Credentials, request: Request, response: Response) -> dict:
    """Signs in as a new session of this browser. A session the browser held ends."""
    sessions = request.app.state.session
    operator = await sessions.connect(body.username, body.password, replacing=request.cookies.get(SESSION_COOKIE))
    set_session_cookie(response, request, operator.id)
    return operator.status()


@router.post("/logout", status_code=204)
async def logout(request: Request) -> Response:
    """Ends this browser's session, at the backend and at the provider. Other operators stay signed in. A cookie
    whose session has already ended is refused with 401, as for any request, and cleared."""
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
    response = Response(status_code=204)
    if operator is not None:
        await sessions.logout(operator)
    clear_session_cookie(response, request)
    return response
