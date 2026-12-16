import typing as t

import pytest

from .conftest import item_payload, unpack


@pytest.fixture(autouse=True)
def require_redis():
    from etebase_server.fastapi.redis import redisw

    if not redisw.is_active:
        pytest.skip("Set ETEBASE_TEST_REDIS_URI to run the websocket tests")


def test_ticket_is_single_use(api, client, alice, collection):
    col_uid = collection["item"]["uid"]
    resp = api.as_user(alice).post(f"/collection/{col_uid}/item/subscription-ticket/")
    assert resp.status_code == 200, resp.data
    ticket = resp.data["ticket"]

    with client.websocket_connect(f"/api/v1/ws/{ticket}/"):
        pass

    from starlette.websockets import WebSocketDisconnect

    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect(f"/api/v1/ws/{ticket}/") as ws:
            ws.receive_bytes()


def test_receives_updates(api, client, alice, collection):
    col_uid = collection["item"]["uid"]
    user_api = api.as_user(alice)
    existing = item_payload()
    user_api.post(f"/collection/{col_uid}/item/transaction/", {"items": [existing]})

    ticket = user_api.post(f"/collection/{col_uid}/item/subscription-ticket/").data["ticket"]
    with client.websocket_connect(f"/api/v1/ws/{ticket}/") as ws:
        # First the items we missed.
        catch_up = unpack(ws.receive_bytes())
        assert {x["uid"] for x in catch_up["data"]} == {col_uid, existing["uid"]}

        # Then live updates.
        new = item_payload()
        resp = user_api.post(f"/collection/{col_uid}/item/transaction/", {"items": [new]})
        assert resp.status_code == 200, resp.data
        update = unpack(ws.receive_bytes())
        assert [x["uid"] for x in update["data"]] == [new["uid"]]


def subscribe(user_api, col_uid):
    resp = user_api.post(f"/collection/{col_uid}/item/subscription-ticket/")
    assert resp.status_code == 200, resp.data
    return resp.data["ticket"]


def deactivate(account):
    from etebase_server.myauth.models import get_typed_user_model

    get_typed_user_model().objects.filter(username=account.username).update(is_active=False)


def remove_member(api, owner, member, col_uid):
    resp = api.as_user(owner).delete(f"/collection/{col_uid}/member/{member.username}/")
    assert resp.status_code == 204, resp.data


def test_member_receives_updates(api, client, alice, bob, collection):
    from .test_invitation import share_collection

    col_uid = collection["item"]["uid"]
    share_collection(api, alice, bob, col_uid)
    with client.websocket_connect(f"/api/v1/ws/{subscribe(api.as_user(bob), col_uid)}/") as ws:
        ws.receive_bytes()  # Catch-up
        new = item_payload()
        assert api.as_user(alice).post(f"/collection/{col_uid}/item/transaction/", {"items": [new]}).status_code == 200
        assert [x["uid"] for x in unpack(ws.receive_bytes())["data"]] == [new["uid"]]


@pytest.mark.parametrize("revoke", ["removed", "deactivated"])
def test_member_who_loses_access_receives_no_more_updates(api, client, alice, bob, collection, revoke):
    from starlette.websockets import WebSocketDisconnect

    from .test_invitation import share_collection

    col_uid = collection["item"]["uid"]
    share_collection(api, alice, bob, col_uid)
    with client.websocket_connect(f"/api/v1/ws/{subscribe(api.as_user(bob), col_uid)}/") as ws:
        ws.receive_bytes()  # Catch-up
        if revoke == "removed":
            remove_member(api, alice, bob, col_uid)
        else:
            deactivate(bob)
        resp = api.as_user(alice).post(f"/collection/{col_uid}/item/transaction/", {"items": [item_payload()]})
        assert resp.status_code == 200, resp.data
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_bytes()
        assert exc.value.code == 1008


def test_user_deactivated_after_getting_a_ticket_cannot_subscribe(api, client, alice, collection):
    from starlette.websockets import WebSocketDisconnect

    ticket = subscribe(api.as_user(alice), collection["item"]["uid"])
    deactivate(alice)
    with pytest.raises(WebSocketDisconnect) as exc:
        with client.websocket_connect(f"/api/v1/ws/{ticket}/") as ws:
            ws.receive_bytes()
    assert exc.value.code == 1008


def test_ticket_expires_after_validity_seconds(api, alice, collection):
    import redis

    from etebase_server.fastapi.redis import redisw
    from etebase_server.fastapi.routers.websocket import TICKET_VALIDITY_SECONDS

    ticket = subscribe(api.as_user(alice), collection["item"]["uid"])
    # redis-py takes `ex` in seconds
    assert 0 < redis.Redis.from_url(t.cast(str, redisw.redis_uri)).ttl(ticket) <= TICKET_VALIDITY_SECONDS


def channel_subscribers(col_uid) -> int:
    import time

    import redis

    from etebase_server.fastapi.redis import redisw

    r = redis.Redis.from_url(t.cast(str, redisw.redis_uri))
    # The server releases the connection asynchronously after the session ends.
    for _ in range(50):
        count = dict(r.pubsub_numsub(f"col.{col_uid}"))[f"col.{col_uid}".encode()]
        if count == 0:
            break
        time.sleep(0.05)
    return count


@pytest.mark.parametrize("refused", [False, True], ids=["closed", "refused"])
def test_session_releases_its_subscription(api, client, alice, collection, refused):
    from starlette.websockets import WebSocketDisconnect

    col_uid = collection["item"]["uid"]
    ticket = subscribe(api.as_user(alice), col_uid)
    if refused:
        deactivate(alice)
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect(f"/api/v1/ws/{ticket}/") as ws:
                ws.receive_bytes()
    else:
        with client.websocket_connect(f"/api/v1/ws/{ticket}/") as ws:
            ws.receive_bytes()  # Catch-up
    assert channel_subscribers(col_uid) == 0


def test_catch_up_sends_every_item_once(api, client, alice, collection):
    col_uid = collection["item"]["uid"]
    user_api = api.as_user(alice)
    items = [item_payload() for _ in range(60)]
    resp = user_api.post(f"/collection/{col_uid}/item/transaction/", {"items": items})
    assert resp.status_code == 200, resp.data

    with client.websocket_connect(f"/api/v1/ws/{subscribe(user_api, col_uid)}/") as ws:
        pages = [unpack(ws.receive_bytes()) for _ in range(2)]

    # Pages of 50, and the catch-up includes the collection's own item.
    assert [(len(page["data"]), page["done"]) for page in pages] == [(50, False), (11, True)]
    uids = [x["uid"] for page in pages for x in page["data"]]
    assert sorted(uids) == sorted([col_uid, *(item["uid"] for item in items)])
