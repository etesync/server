"""The msgpack request/response handling in etebase_server/fastapi/msgpack.py."""

from .conftest import collection_payload, pack, uid, unpack


def test_msgpack_body_is_decoded(api, alice):
    # Every API test sends msgpack bodies; this one checks a nested structure round-trips.
    payload = collection_payload()
    assert api.as_user(alice).post("/collection/", payload).status_code == 201
    resp = api.as_user(alice).get(f"/collection/{payload['item']['uid']}/")
    assert resp.headers["content-type"] == "application/msgpack"
    assert resp.data["item"]["content"]["meta"] == payload["item"]["content"]["meta"]


def test_plain_return_value_is_rendered_as_msgpack(client):
    """Endpoints that return a plain value (not a MsgpackResponse) render it according to Accept."""
    resp = client.get("/api/v1/authentication/is_etebase/", headers={"Accept": "application/msgpack"})
    assert resp.status_code == 200
    assert resp.headers["content-type"] == "application/msgpack"
    assert resp.content == b""


def test_plain_return_value_is_rendered_as_json_without_msgpack_accept(client):
    resp = client.get("/api/v1/authentication/is_etebase/", headers={"Accept": "application/json"})
    assert resp.status_code == 200
    assert resp.headers["content-type"] == "application/json"
    assert resp.json() is None


def test_chunk_upload_with_msgpack_content_type(api, alice, collection):
    """Clients send every request (including raw chunk uploads) as application/msgpack; the chunk must be stored raw."""
    col_uid = collection["item"]["uid"]
    item_uid, chunk_uid = uid(), uid()
    chunk = b"\x92\x01\x02 not really msgpack \xc1"  # \xc1 is never valid msgpack
    resp = api.client.put(
        f"/api/v1/collection/{col_uid}/item/{item_uid}/chunk/{chunk_uid}/",
        content=chunk,
        headers={
            "Authorization": f"Token {alice.token}",
            "Content-Type": "application/msgpack",
            "Accept": "application/msgpack",
        },
    )
    assert resp.status_code == 201, unpack(resp.content) if resp.content else None

    resp = api.client.get(
        f"/api/v1/collection/{col_uid}/item/{item_uid}/chunk/{chunk_uid}/download/",
        headers={"Authorization": f"Token {alice.token}"},
    )
    assert resp.content == chunk


def test_invalid_msgpack_body(api, alice):
    resp = api.client.post(
        "/api/v1/collection/",
        content=b"\xc1",
        headers={"Authorization": f"Token {alice.token}", "Content-Type": "application/msgpack"},
    )
    # FastAPI's generic "error parsing the body" (as JSON, like FastAPI's own errors before routing).
    assert resp.status_code == 400


def test_route_prefix_path_params():
    """Path parameters from a router's prefix must work with MsgpackRoute, as with FastAPI's own routes.

    The previous implementation rebuilt FastAPI's handler from internals and silently lost the prefix, so
    `collection_uid` on the item/member routes became a (missing) query parameter after a FastAPI upgrade.
    """
    from fastapi import APIRouter, FastAPI
    from fastapi.testclient import TestClient

    from etebase_server.fastapi.msgpack import MsgpackRoute

    router = APIRouter(route_class=MsgpackRoute)

    @router.post("/item/")
    def item(parent_uid: str, data: dict):
        # Plain return values go through FastAPI's JSON encoder first, which can't carry bytes (endpoints that
        # return binary data return a MsgpackResponse themselves).
        return {"parent_uid": parent_uid, "data": data["x"].hex()}

    app = FastAPI()
    app.include_router(router, prefix="/parent/{parent_uid}")
    client = TestClient(app)

    resp = client.post(
        "/parent/abc/item/",
        content=pack({"x": b"\x00\xff"}),
        headers={"Content-Type": "application/msgpack", "Accept": "application/msgpack"},
    )
    assert resp.status_code == 200, resp.content
    assert resp.headers["content-type"] == "application/msgpack"
    assert unpack(resp.content) == {"parent_uid": "abc", "data": "00ff"}
