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
"""Sign-in on the identity provider's page: the authorization code flow with PKCE (operator-sessions, decision 9),
against a fake identity provider that checks the code, the client's secret and the PKCE verifier as Keycloak does."""

import base64
import hashlib
import logging

import httpx
import pytest
from fastapi.testclient import TestClient

from app.auth import MAX_PENDING_SIGN_INS, SIGN_IN_TTL_S, KeycloakSession, SignInFailed, pkce_challenge, safe_return_to
from app.main import create_app
from tests.conftest import OPERATOR_SECRET, make_settings
from tests.session_support import (
    HEADER,
    OPERATOR_CLIENT,
    URL,
    Realm,
    api_sign_in,
    make_code,
    query,
    sign_in,
    start_sign_in,
    store,
)

SESSION = "xana_session"
SIGN_IN = "xana_signin"


def make_app(realm=None, clock=None, **settings):
    values = {"keycloak_url": URL, "keycloak_client_id": "scorpio", "llm_provider": "scripted", **settings}
    configured = make_settings(**values)
    extra = {"clock": clock} if clock else {}
    sessions = KeycloakSession(configured, transport=httpx.MockTransport(realm or Realm()), **extra)
    return create_app(configured, session=sessions)


def set_cookies(answer, name):
    """The attributes of the Set-Cookie header for `name`, by lower-case name; the value under "value"."""
    for key, header in answer.headers.multi_items():
        if key == "set-cookie" and header.startswith(f"{name}="):
            name_value, *attributes = [part.strip() for part in header.split(";")]
            found = {a.split("=")[0].lower(): (a.split("=", 1)[1] if "=" in a else True) for a in attributes}
            return {"value": name_value.split("=", 1)[1], **found}
    return None


def return_with(client, given, **params):
    return client.get("/api/auth/callback", params=params, follow_redirects=False)


# The start ---------------------------------------------------------------------------------------------------------


def test_the_start_redirects_to_the_providers_page_with_pkce_state_and_nonce():
    with TestClient(make_app(keycloak_realm="iff")) as client:
        answer = client.get("/api/auth/login", follow_redirects=False)
    assert answer.status_code == 302
    address = answer.headers["location"]
    assert address.startswith(f"{URL}/realms/iff/protocol/openid-connect/auth?")
    given = query(address)
    assert given["response_type"] == "code"
    assert given["client_id"] == OPERATOR_CLIENT
    assert given["redirect_uri"] == "http://testserver/api/auth/callback"
    assert given["scope"] == "openid"  # no offline_access
    assert given["code_challenge_method"] == "S256"
    assert len(given["state"]) >= 32 and len(given["nonce"]) >= 32 and given["state"] != given["nonce"]
    assert len(given["code_challenge"]) == 43  # base64url of a SHA-256, without padding
    assert answer.headers["cache-control"] == "no-store"


def test_each_start_has_its_own_state_nonce_and_challenge():
    with TestClient(make_app()) as client:
        first, second = start_sign_in(client), start_sign_in(client)
    for key in ("state", "nonce", "code_challenge"):
        assert first[key] != second[key]


def test_the_challenge_is_the_s256_of_the_verifier_which_stays_in_the_backend():
    s = store(Realm())
    key, address = s.begin_sign_in()
    pending = s._pending[key]
    given = query(address)
    expected = base64.urlsafe_b64encode(hashlib.sha256(pending.verifier.encode()).digest()).decode().rstrip("=")
    assert given["code_challenge"] == expected == pkce_challenge(pending.verifier)
    assert 43 <= len(pending.verifier) <= 128
    assert pending.verifier not in address and key not in address


def test_the_sign_in_cookie_over_plain_http():
    with TestClient(make_app()) as client:
        answer = client.get("/api/auth/login", follow_redirects=False)
    cookie = set_cookies(answer, SIGN_IN)
    assert cookie["httponly"] is True and cookie["samesite"].lower() == "lax"
    assert cookie["path"] == "/api/auth" and cookie["max-age"] == str(SIGN_IN_TTL_S)
    assert "secure" not in cookie
    given = query(answer.headers["location"])
    assert cookie["value"] not in (given["state"], given["nonce"]) and len(cookie["value"]) >= 22


def test_the_sign_in_cookie_is_secure_when_xana_is_reached_over_https():
    with TestClient(make_app(public_url="https://xana.example.org"), base_url="https://xana.example.org") as client:
        answer = client.get("/api/auth/login", follow_redirects=False)
    assert set_cookies(answer, SIGN_IN)["secure"] is True
    assert query(answer.headers["location"])["redirect_uri"] == "https://xana.example.org/api/auth/callback"


def test_the_browser_goes_to_the_address_it_reaches_and_the_backend_to_its_own():
    realm = Realm()
    s = store(realm, keycloak_url="http://keycloak:8080", keycloak_public_url="http://localhost:8081/")
    key, address = s.begin_sign_in()
    assert address.startswith("http://localhost:8081/realms/iff/protocol/openid-connect/auth?")


async def test_the_exchange_goes_to_the_backends_address():
    realm = Realm()
    s = store(realm, keycloak_url="http://keycloak:8080", keycloak_public_url="http://localhost:8081")
    await sign_in(s, "alice")
    [(path, form)] = [c for c in realm.calls if c[1].get("grant_type") == "authorization_code"]
    assert path == "/realms/iff/protocol/openid-connect/token"
    assert form["client_secret"] == OPERATOR_SECRET and form["redirect_uri"] == "http://testserver/api/auth/callback"
    await s.close()


def test_the_start_with_sign_in_off_is_a_conflict():
    with TestClient(create_app(make_settings(llm_provider="scripted"))) as client:
        answer = client.get("/api/auth/login", follow_redirects=False)
    assert (answer.status_code, answer.json()["error"]["kind"]) == (409, "conflict")


async def test_at_most_1000_sign_ins_are_pending_the_oldest_is_dropped():
    s = store(Realm())
    oldest_key, oldest = s.begin_sign_in()
    for _ in range(MAX_PENDING_SIGN_INS):
        s.begin_sign_in()
    assert s.pending_sign_ins == MAX_PENDING_SIGN_INS
    given = query(oldest)
    with pytest.raises(SignInFailed) as refused:
        await s.complete_sign_in(
            oldest_key, given["state"], make_code("alice", given["nonce"], given["code_challenge"])
        )
    assert refused.value.kind == "state"
    assert (await sign_in(s, "alice")).valid
    await s.close()


# The return --------------------------------------------------------------------------------------------------------


def test_a_successful_return_starts_the_session_and_goes_to_the_requested_screen():
    realm = Realm()
    app = make_app(realm)
    with TestClient(app) as client:
        answer = api_sign_in(client, "alice", return_to="/explorer?type=Machine")
        assert (answer.status_code, answer.headers["location"]) == (302, "/explorer?type=Machine")
        session = set_cookies(answer, SESSION)
        assert session["samesite"].lower() == "strict" and session["httponly"] is True
        cleared = set_cookies(answer, SIGN_IN)
        assert cleared["value"] in ("", '""') and cleared["max-age"] == "0" and cleared["path"] == "/api/auth"
        status = client.get("/api/auth/status").json()
        assert status["valid"] is True and status["user"]["username"] == "alice"
    [(_, exchange)] = [c for c in realm.calls if c[1].get("grant_type") == "authorization_code"]
    assert (exchange["client_id"], exchange["client_secret"]) == (OPERATOR_CLIENT, OPERATOR_SECRET)
    assert exchange["code_verifier"] and exchange["redirect_uri"] == "http://testserver/api/auth/callback"


@pytest.mark.parametrize(
    "target", ["https://evil.example/", "//evil.example/", "/\\evil.example", "evil", "/%0d%0aSet-Cookie:x", ""]
)
def test_a_return_address_of_another_site_is_ignored(target):
    with TestClient(make_app()) as client:
        answer = api_sign_in(client, "alice", return_to=target)
    expected = "/%0d%0aSet-Cookie:x" if target == "/%0d%0aSet-Cookie:x" else "/"
    assert answer.headers["location"] == expected


@pytest.mark.parametrize(
    ("value", "kept"),
    [
        ("/", "/"),
        ("/users", "/users"),
        ("/explorer?type=Machine#a", "/explorer?type=Machine#a"),
        ("//evil.example", "/"),
        ("/\\evil.example", "/"),
        ("https://evil.example", "/"),
        ("javascript:alert(1)", "/"),
        ("/a\nb", "/"),
        ("/" + "a" * 2001, "/"),
        (None, "/"),
    ],
)
def test_safe_return_to(value, kept):
    assert safe_return_to(value) == kept


def test_a_different_state_is_refused_without_an_exchange():
    realm = Realm()
    with TestClient(make_app(realm)) as client:
        given = start_sign_in(client)
        code = make_code("alice", given["nonce"], given["code_challenge"])
        answer = return_with(client, given, code=code, state="another-state")
        assert answer.headers["location"] == "/?signin_error=state"
        assert SESSION not in client.cookies and client.get("/api/auth/status").json()["valid"] is False
    assert not [c for c in realm.calls if c[1].get("grant_type") == "authorization_code"]


def test_a_return_without_the_sign_in_cookie_is_refused():
    realm = Realm()
    with TestClient(make_app(realm)) as client:
        given = start_sign_in(client)
        client.cookies.clear()  # another browser, or a link someone was sent
        code = make_code("alice", given["nonce"], given["code_challenge"])
        answer = return_with(client, given, code=code, state=given["state"])
    assert answer.headers["location"] == "/?signin_error=state"
    assert realm.calls == []


def test_a_return_after_ten_minutes_is_refused():
    now = [1000.0]
    realm = Realm()
    with TestClient(make_app(realm, clock=lambda: now[0])) as client:
        given = start_sign_in(client)
        now[0] += SIGN_IN_TTL_S + 1
        code = make_code("alice", given["nonce"], given["code_challenge"])
        answer = return_with(client, given, code=code, state=given["state"])
    assert answer.headers["location"] == "/?signin_error=state"
    assert realm.calls == []


def test_a_return_is_used_once():
    realm = Realm()
    app = make_app(realm)
    with TestClient(app) as client:
        given = start_sign_in(client)
        cookie = client.cookies[SIGN_IN]
        code = make_code("alice", given["nonce"], given["code_challenge"])
        first = return_with(client, given, code=code, state=given["state"])
        assert first.headers["location"] == "/"
        client.cookies.set(SIGN_IN, cookie, path="/api/auth")
        again = return_with(client, given, code=code, state=given["state"])
        assert again.headers["location"] == "/?signin_error=state"
        assert app.state.session.count == 1


def test_a_failed_return_uses_up_the_sign_in_too():
    with TestClient(make_app()) as client:
        given = start_sign_in(client)
        cookie = client.cookies[SIGN_IN]
        code = make_code("alice", given["nonce"], given["code_challenge"])
        assert return_with(client, given, code=code, state="wrong").headers["location"] == "/?signin_error=state"
        client.cookies.set(SIGN_IN, cookie, path="/api/auth")
        assert return_with(client, given, code=code, state=given["state"]).headers["location"] == "/?signin_error=state"


@pytest.mark.parametrize(
    "claims",
    [
        {"nonce": "another-nonce"},
        {"nonce": None},
        {"iss": "https://other.example/realms/iff"},
        {"aud": "another-client"},
        {"aud": ["another-client", OPERATOR_CLIENT], "azp": "another-client"},
        {"exp": 1},
    ],
)
def test_an_id_token_that_does_not_match_is_refused(claims):
    realm = Realm()
    realm.id_token_claims = claims
    app = make_app(realm)
    with TestClient(app) as client:
        answer = api_sign_in(client, "alice")
        assert answer.headers["location"] == "/?signin_error=failed"
        assert client.get("/api/auth/status").json()["valid"] is False
        assert app.state.session.count == 0


def test_several_audiences_with_the_operator_client_as_azp_are_accepted():
    realm = Realm()
    realm.id_token_claims = {"aud": [OPERATOR_CLIENT, "mqtt-broker"], "azp": OPERATOR_CLIENT}
    with TestClient(make_app(realm)) as client:
        assert api_sign_in(client, "alice").headers["location"] == "/"


async def test_the_issuer_may_be_the_address_browsers_reach():
    realm = Realm()
    realm.id_token_claims = {"iss": "http://localhost:8081/realms/iff"}
    s = store(realm, keycloak_url="http://keycloak:8080", keycloak_public_url="http://localhost:8081")
    assert (await sign_in(s, "alice")).valid
    await s.close()


async def test_no_id_token_is_refused():
    def without_id_token(request):
        answer = Realm()(request)
        body = answer.json()
        body.pop("id_token", None)
        return httpx.Response(answer.status_code, json=body)

    s = store(without_id_token)
    with pytest.raises(SignInFailed) as refused:
        await sign_in(s, "alice")
    assert refused.value.kind == "failed"


def test_access_denied_is_shown_without_the_providers_description(caplog):
    realm = Realm()
    with caplog.at_level(logging.DEBUG), TestClient(make_app(realm)) as client:
        given = start_sign_in(client)
        description = "<script>alert('the user said no')</script>"
        answer = return_with(client, given, error="access_denied", error_description=description, state=given["state"])
    assert answer.headers["location"] == "/?signin_error=denied"
    assert "alert" not in answer.text and "alert" not in answer.headers["location"]
    backend = [r.getMessage() for r in caplog.records if "http://testserver" not in r.getMessage()]
    assert not any("alert" in line for line in backend)
    assert realm.calls == []


@pytest.mark.parametrize(
    ("error", "kind"),
    [("temporarily_unavailable", "unavailable"), ("login_required", "failed"), ("server_error<b>", "failed")],
)
def test_other_errors_of_the_provider(error, kind):
    with TestClient(make_app()) as client:
        given = start_sign_in(client)
        answer = return_with(client, given, error=error, state=given["state"])
    assert answer.headers["location"] == f"/?signin_error={kind}"


def test_a_refused_exchange_fails():
    with TestClient(make_app()) as client:
        given = start_sign_in(client)
        code = make_code("alice", given["nonce"], "not-the-challenge")  # a verifier that doesn't fit
        answer = return_with(client, given, code=code, state=given["state"])
    assert answer.headers["location"] == "/?signin_error=failed"


def test_a_wrong_client_secret_fails():
    with TestClient(make_app(keycloak_operator_client_secret="wrong-secret")) as client:
        assert api_sign_in(client, "alice").headers["location"] == "/?signin_error=failed"


def test_the_provider_down_at_the_exchange_is_unavailable():
    realm = Realm()
    with TestClient(make_app(realm)) as client:
        given = start_sign_in(client)
        realm.down = True
        code = make_code("alice", given["nonce"], given["code_challenge"])
        answer = return_with(client, given, code=code, state=given["state"])
    assert answer.headers["location"] == "/?signin_error=unavailable"


def test_a_return_without_a_code_fails():
    with TestClient(make_app()) as client:
        given = start_sign_in(client)
        assert return_with(client, given, state=given["state"]).headers["location"] == "/?signin_error=failed"


def test_the_earlier_session_of_the_browser_ends_once_the_new_one_is_granted():
    realm = Realm()
    app = make_app(realm)
    with TestClient(app) as client:
        first = api_sign_in(client, "alice").cookies[SESSION]
        # The start carries the Strict cookie (a navigation from XANA's page); the return from the provider doesn't.
        given = start_sign_in(client)
        client.cookies.delete(SESSION)
        code = make_code("bob", given["nonce"], given["code_challenge"])
        answer = return_with(client, given, code=code, state=given["state"])
        assert answer.headers["location"] == "/"
        assert app.state.session.resolve(first) is None
        assert app.state.session.resolve(answer.cookies[SESSION]).username == "bob"
    assert realm.ended() == ["refresh-alice-1"]


def test_a_failed_return_keeps_the_earlier_session():
    realm = Realm()
    app = make_app(realm)
    with TestClient(app) as client:
        first = api_sign_in(client, "alice").cookies[SESSION]
        given = start_sign_in(client)
        answer = return_with(client, given, error="access_denied", state=given["state"])
        assert answer.headers["location"] == "/?signin_error=denied"
        assert app.state.session.resolve(first) is not None
    assert realm.ended() == []


def test_the_return_with_sign_in_off_is_a_conflict():
    with TestClient(create_app(make_settings(llm_provider="scripted"))) as client:
        answer = client.get("/api/auth/callback", params={"code": "c", "state": "s"}, follow_redirects=False)
    assert answer.status_code == 409


# Sign-out ----------------------------------------------------------------------------------------------------------


def test_the_sign_out_answers_the_providers_end_session_address():
    realm = Realm()
    app = make_app(realm, keycloak_url="http://keycloak:8080", keycloak_public_url="http://localhost:8081")
    with TestClient(app) as client:
        cookie = api_sign_in(client, "alice").cookies[SESSION]
        id_token = app.state.session.resolve(cookie)._tokens.id_token
        answer = client.post("/api/auth/logout", headers=HEADER)
    assert answer.status_code == 200 and answer.headers["cache-control"] == "no-store"
    address = answer.json()["end_session_url"]
    assert address.startswith("http://localhost:8081/realms/iff/protocol/openid-connect/logout?")
    assert query(address) == {
        "id_token_hint": id_token,
        "post_logout_redirect_uri": "http://testserver/",
        "client_id": OPERATOR_CLIENT,
    }
    # The backend also ended the session at the provider, with the operator client.
    [(path, form)] = [c for c in realm.calls if c[0].endswith("/logout")]
    assert (form["client_id"], form["client_secret"]) == (OPERATOR_CLIENT, OPERATOR_SECRET)


async def test_a_refresh_keeps_the_latest_id_token_for_the_sign_out():
    realm = Realm(expires_in=61)
    s = store(realm)
    alice = await sign_in(s, "alice")
    first = alice._tokens.id_token
    assert await alice._refresh()
    assert alice._tokens.id_token != first
    assert query(s.end_session_url(alice))["id_token_hint"] == alice._tokens.id_token
    await s.close()


async def test_a_refresh_without_an_id_token_keeps_the_one_it_had():
    realm = Realm(expires_in=61)
    s = store(realm)
    alice = await sign_in(s, "alice")
    first = alice._tokens.id_token

    def without_id_token(request):
        answer = realm(request)
        body = answer.json()
        body.pop("id_token", None)
        return httpx.Response(200, json=body)

    s._transport = httpx.MockTransport(without_id_token)
    assert await alice._refresh()
    assert alice._tokens.id_token == first
    await s.close()


async def test_refreshes_use_the_operator_client():
    realm = Realm(expires_in=61)
    s = store(realm)
    alice = await sign_in(s, "alice")
    assert await alice._refresh()
    [(_, form)] = [c for c in realm.calls if c[1].get("grant_type") == "refresh_token"]
    assert (form["client_id"], form["client_secret"]) == (OPERATOR_CLIENT, OPERATOR_SECRET)
    await s.close()


# The development realm ---------------------------------------------------------------------------------------------


def test_the_development_realm_has_the_operator_client():
    import json
    from pathlib import Path

    from tests.keycloak_flow import OPERATOR_CLIENT as LOCAL

    realm = json.loads((Path(__file__).parents[1] / "keycloak" / "realm-iff.json").read_text())
    [client] = [c for c in realm["clients"] if c["clientId"] == "xana-operator"]
    assert client["publicClient"] is False and client["secret"] == LOCAL["keycloak_operator_client_secret"]
    assert client["standardFlowEnabled"] is True
    assert client["directAccessGrantsEnabled"] is False and client["implicitFlowEnabled"] is False
    assert client["attributes"]["pkce.code.challenge.method"] == "S256"
    assert "offline_access" not in client["defaultClientScopes"] + client["optionalClientScopes"]
    assert {
        "http://localhost:5173/api/auth/callback",
        "http://127.0.0.1:5175/api/auth/callback",
        "http://localhost:8000/api/auth/callback",
    } <= set(client["redirectUris"])
    assert set(client["attributes"]["post.logout.redirect.uris"].split("##")) >= {
        "http://localhost:5173/",
        "http://127.0.0.1:5175/",
    }
    scorpio = next(c for c in realm["clients"] if c["clientId"] == "scorpio")
    assert {m["name"] for m in client["protocolMappers"]} == {m["name"] for m in scorpio["protocolMappers"]}
