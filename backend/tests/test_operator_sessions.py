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
"""One session per operator: the store of sessions, each with its own tokens and refresh."""

import asyncio
import logging

import pytest

from app.auth import MAX_SESSIONS, acting_as, current_operator, token_claims
from app.errors import Refused
from tests.session_support import Realm, store, until


async def test_two_operators_are_signed_in_at_once():
    realm = Realm()
    s = store(realm)
    alice = await s.connect("alice", "alice-pw")
    bob = await s.connect("bob", "bob-pw")
    assert alice.id != bob.id
    assert s.resolve(alice.id) is alice and s.resolve(bob.id) is bob
    assert (alice.username, bob.username) == ("alice", "bob")
    assert (alice.subject, bob.subject) == ("id-alice", "id-bob")
    assert token_claims(alice.token())["preferred_username"] == "alice"
    assert token_claims(bob.token())["preferred_username"] == "bob"
    assert alice.status()["user"]["username"] == "alice" and bob.status()["user"]["username"] == "bob"
    assert realm.ended() == []
    await s.close()


async def test_the_id_is_random_and_long_enough():
    s = store(Realm())
    ids = {(await s.connect("alice", "alice-pw")).id for _ in range(5)}
    assert len(ids) == 5
    # 256 bits as URL-safe base64: 43 characters.
    assert all(len(i) >= 43 for i in ids)
    await s.close()


async def test_the_session_proxies_answer_for_the_current_operator():
    s = store(Realm())
    alice = await s.connect("alice", "alice-pw")
    bob = await s.connect("bob", "bob-pw")
    assert current_operator() is None
    assert s.token() is None and s.status()["valid"] is False and s.data_rights() is None
    with acting_as(alice):
        assert current_operator() is alice
        assert s.token() == alice.token()
        assert (s.may_write_data(), s.client_roles()) == (True, ["Factory-Admin"])
        assert s.status()["user"]["username"] == "alice"
    with acting_as(bob):
        assert s.token() == bob.token()
        assert (s.may_write_data(), s.client_roles()) == (False, ["Factory-Reader"])
        assert s.data_rights()["operator"] == "id-bob"
    assert current_operator() is None
    await s.close()


async def test_each_session_is_refreshed_on_its_own():
    realm = Realm(expires_in=61)  # refreshed about a second after it is issued
    s = store(realm)
    alice = await s.connect("alice", "alice-pw")
    bob = await s.connect("bob", "bob-pw")
    first_alice, first_bob = alice.token(), bob.token()
    await until(lambda: alice.token() != first_alice and bob.token() != first_bob)
    assert token_claims(alice.token())["preferred_username"] == "alice"
    assert token_claims(bob.token())["preferred_username"] == "bob"
    assert realm.refreshes("alice") >= 1 and realm.refreshes("bob") >= 1
    await s.close()


async def test_five_failed_refreshes_end_only_that_session(caplog):
    realm = Realm(expires_in=61)
    s = store(realm)
    alice = await s.connect("alice", "alice-pw")
    bob = await s.connect("bob", "bob-pw")
    realm.failing.add("bob")
    with caplog.at_level(logging.WARNING):
        await until(lambda: bob.token() is None, within=5)
    assert realm.refreshes("bob") == 5
    assert s.resolve(bob.id) is None
    assert bob.ended
    assert s.resolve(alice.id) is alice and alice.token() is not None
    assert "session ended" in caplog.text
    await s.close()


async def test_the_201st_sign_in_ends_the_least_recently_used_session():
    realm = Realm()
    s = store(realm)
    sessions = [await s.connect("alice", "alice-pw") for _ in range(MAX_SESSIONS)]
    assert s.count == MAX_SESSIONS
    # The first one is used again, so the second is now the least recently used.
    assert s.resolve(sessions[0].id) is sessions[0]
    newest = await s.connect("bob", "bob-pw")
    assert s.count == MAX_SESSIONS
    assert s.resolve(sessions[1].id) is None and sessions[1].ended
    assert s.resolve(sessions[0].id) is sessions[0]
    assert s.resolve(newest.id) is newest
    # Ended at the provider too.
    assert realm.ended() == [f"refresh-alice-{2}"]
    await s.close()


async def test_signing_in_again_in_one_browser_ends_the_earlier_session():
    realm = Realm()
    s = store(realm)
    first = await s.connect("alice", "alice-pw")
    other = await s.connect("alice", "alice-pw")  # alice in another browser
    again = await s.connect("bob", "bob-pw", replacing=first.id)
    assert s.resolve(first.id) is None and first.token() is None
    assert s.resolve(again.id) is again and again.username == "bob"
    assert s.resolve(other.id) is other
    assert realm.ended() == ["refresh-alice-1"]
    await s.close()


async def test_a_failed_sign_in_in_the_same_browser_keeps_the_earlier_session():
    realm = Realm()
    s = store(realm)
    first = await s.connect("alice", "alice-pw")
    with pytest.raises(Refused) as refused:
        await s.connect("alice", "wrong", replacing=first.id)
    assert refused.value.http_status == 401
    assert s.resolve(first.id) is first
    assert realm.ended() == []
    await s.close()


async def test_replacing_an_unknown_session_is_a_plain_sign_in():
    s = store(Realm())
    signed_in = await s.connect("alice", "alice-pw", replacing="no-such-session")
    assert s.resolve(signed_in.id) is signed_in
    await s.close()


async def test_sign_out_ends_one_session_at_the_backend_and_the_provider():
    realm = Realm()
    s = store(realm)
    alice = await s.connect("alice", "alice-pw")
    bob = await s.connect("bob", "bob-pw")
    bobs_token = bob.token()
    await s.logout(alice)
    assert s.resolve(alice.id) is None and alice.token() is None and alice.ended
    assert realm.ended() == ["refresh-alice-1"]
    assert s.resolve(bob.id) is bob and bob.token() == bobs_token
    await s.logout(alice)  # twice is harmless
    assert realm.ended() == ["refresh-alice-1"]
    await s.close()


async def test_sign_out_ends_the_session_when_the_provider_is_down():
    realm = Realm()
    s = store(realm)
    alice = await s.connect("alice", "alice-pw")
    realm.down = True
    await s.logout(alice)
    assert s.resolve(alice.id) is None
    await s.close()


async def test_an_ended_session_is_signalled():
    s = store(Realm())
    alice = await s.connect("alice", "alice-pw")
    waiting = asyncio.create_task(alice.wait_ended())
    await asyncio.sleep(0.01)
    assert not waiting.done()
    await s.logout(alice)
    await asyncio.wait_for(waiting, 1)
    await s.close()


async def test_close_ends_every_refresh_loop():
    s = store(Realm())
    before = set(asyncio.all_tasks())
    for name in ("alice", "bob"):
        await s.connect(name, f"{name}-pw")
    loops = [t for t in asyncio.all_tasks() - before if t.get_coro().__qualname__.endswith("_keep_fresh")]
    assert len(loops) == 2
    await s.close()
    assert all(t.done() for t in loops)
    assert s.count == 0


async def test_a_session_shows_no_id_or_token_in_its_text():
    s = store(Realm())
    alice = await s.connect("alice", "alice-pw")
    shown = f"{alice!r} {alice!s}"
    assert alice.id not in shown and alice.token() not in shown
    await s.close()


async def test_sign_in_hooks_run_as_the_new_operator():
    s = store(Realm())
    seen = []

    async def hook():
        seen.append(s.status()["user"]["username"])

    s.on_sign_in.append(hook)
    await s.connect("bob", "bob-pw")
    assert seen == ["bob"]
    assert current_operator() is None
    await s.close()


async def test_the_company_is_the_current_operators_or_else_the_latest_used_sessions():
    """The dataspace connection is shared: its client is a company of a signed-in operator."""
    realm = Realm(alice={"ifric_company_id": "urn:company:a"}, bob={}, carol={"ifric_company_id": "urn:company:c"})
    s = store(realm)
    assert s.company_id() is None
    alice = await s.connect("alice", "alice-pw")
    bob = await s.connect("bob", "bob-pw")
    with acting_as(bob):
        assert s.company_id() == "urn:company:a"
    assert s.company_id() == "urn:company:a"  # outside a request
    carol = await s.connect("carol", "carol-pw")
    with acting_as(alice):
        assert s.company_id() == "urn:company:a"
    assert s.company_id() == "urn:company:c"
    await s.logout(carol)
    await s.logout(alice)
    assert s.company_id() is None
    await s.close()
