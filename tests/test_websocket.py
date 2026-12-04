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
