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

from app.api.operator import (
    Operator,
    check_request_header,
    clear_session_cookie,
    session_of,
    set_session_cookie,
)
from app.auth import SESSION_COOKIE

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
    """The status of this browser's session; not valid without one."""
    operator = session_of(request)
    return operator.status() if operator else request.app.state.session.no_session()


@router.post("/connect", dependencies=[Depends(request_header)])
async def connect(body: Credentials, request: Request, response: Response) -> dict:
    """Signs in as a new session of this browser. A session the browser held ends."""
    sessions = request.app.state.session
    operator = await sessions.connect(body.username, body.password, replacing=request.cookies.get(SESSION_COOKIE))
    set_session_cookie(response, request, operator.id)
    return operator.status()


@router.post("/logout", status_code=204)
async def logout(request: Request, operator: Operator) -> Response:
    """Ends this browser's session, at the backend and at the provider. Other operators stay signed in."""
    response = Response(status_code=204)
    if operator is not None:
        await request.app.state.session.logout(operator)
    clear_session_cookie(response, request)
    return response
