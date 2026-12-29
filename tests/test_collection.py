import secrets

from .conftest import collection_payload, item_payload, uid, unpack
from .test_invitation import share_collection


def test_create_and_get(api, alice, collection):
    user_api = api.as_user(alice)
    col_uid = collection["item"]["uid"]

    resp = user_api.get(f"/collection/{col_uid}/")
    assert resp.status_code == 200, resp.data
    assert resp.data["collectionKey"] == collection["collectionKey"]
    assert resp.data["collectionType"] == collection["collectionType"]
    assert resp.data["accessLevel"] == 1  # admin
    assert resp.data["item"]["uid"] == col_uid
    assert resp.data["item"]["content"]["meta"] == b"meta"
    assert resp.data["stoken"]


def test_create_duplicate(api, alice, collection):
    payload = collection_payload()
    payload["item"]["uid"] = collection["item"]["uid"]
    resp = api.as_user(alice).post("/collection/", payload)
    assert resp.status_code == 409
    assert resp.data["code"] == "unique_uid"


def test_create_duplicate_other_user_replaying_payload(api, bob, collection):
    resp = api.as_user(bob).post("/collection/", collection)
    assert resp.status_code == 409
    assert resp.data["code"] == "unique_uid"


def test_create_replay_is_idempotent(api, alice, collection):
    user_api = api.as_user(alice)
    resp = user_api.post("/collection/", collection)
    assert resp.status_code == 201, resp.data

    resp = user_api.get("/collection/")
    assert [c["item"]["uid"] for c in resp.data["data"]] == [collection["item"]["uid"]]
    resp = user_api.get(f"/collection/{collection['item']['uid']}/")
    assert resp.data["item"]["content"]["uid"] == collection["item"]["content"]["uid"]


def test_create_replay_after_change_conflicts(api, alice, collection):
    user_api = api.as_user(alice)
    col_uid = collection["item"]["uid"]
    item = item_payload(col_uid, etag=collection["item"]["content"]["uid"], meta=b"changed")
    resp = user_api.post(f"/collection/{col_uid}/item/batch/", {"items": [item], "deps": None})
    assert resp.status_code == 200, resp.data

    resp = user_api.post("/collection/", collection)
    assert resp.status_code == 409
    assert resp.data["code"] == "unique_uid"


def test_create_race_insert_conflict(api, alice, collection, monkeypatch):
    """The insert itself fails when a concurrent create passed the uniqueness check first."""
    from etebase_server.django import models

    monkeypatch.setattr(models.Collection, "validate_unique", lambda self, *args, **kwargs: None)
    user_api = api.as_user(alice)

    resp = user_api.post("/collection/", collection)
    assert resp.status_code == 201, resp.data

    payload = collection_payload()
    payload["item"]["uid"] = collection["item"]["uid"]
    resp = user_api.post("/collection/", payload)
    assert resp.status_code == 409
    assert resp.data["code"] == "unique_uid"


def test_create_with_etag_rejected(api, alice):
    payload = collection_payload()
    payload["item"]["etag"] = uid()
    resp = api.as_user(alice).post("/collection/", payload)
    assert resp.status_code == 400
    assert resp.data["code"] == "bad_etag"


def test_get_other_users_collection(api, bob, collection):
    resp = api.as_user(bob).get(f"/collection/{collection['item']['uid']}/")
    assert resp.status_code == 404
    assert resp.data["code"] == "does_not_exist"


def test_list_and_stoken(api, alice, collection):
    user_api = api.as_user(alice)
    resp = user_api.get("/collection/")
    assert resp.status_code == 200
    assert [x["item"]["uid"] for x in resp.data["data"]] == [collection["item"]["uid"]]
    assert resp.data["done"] is True
    stoken = resp.data["stoken"]

    resp = user_api.get("/collection/", params={"stoken": stoken})
    assert resp.data["data"] == []

    second = collection_payload()
    user_api.post("/collection/", second)
    resp = user_api.get("/collection/", params={"stoken": stoken})
    assert [x["item"]["uid"] for x in resp.data["data"]] == [second["item"]["uid"]]


def test_list_limit(api, alice):
    user_api = api.as_user(alice)
    for _ in range(3):
        user_api.post("/collection/", collection_payload())

    resp = user_api.get("/collection/", params={"limit": 2})
    assert len(resp.data["data"]) == 2
    assert resp.data["done"] is False

    resp = user_api.get("/collection/", params={"limit": 2, "stoken": resp.data["stoken"]})
    assert len(resp.data["data"]) == 1
    assert resp.data["done"] is True


def test_list_bad_stoken(api, alice):
    resp = api.as_user(alice).get("/collection/", params={"stoken": "nope"})
    assert resp.status_code == 400
    assert resp.data["code"] == "bad_stoken"


def test_list_multi(api, alice):
    user_api = api.as_user(alice)
    calendar = collection_payload(b"calendar-" + uid().encode())
    contacts = collection_payload(b"contacts-" + uid().encode())
    user_api.post("/collection/", calendar)
    user_api.post("/collection/", contacts)

    resp = user_api.post("/collection/list_multi/", {"collectionTypes": [contacts["collectionType"]]})
    assert resp.status_code == 200, resp.data
    assert [x["item"]["uid"] for x in resp.data["data"]] == [contacts["item"]["uid"]]


def test_list_multi_uses_the_type_of_own_membership(api, alice, bob, collection):
    from etebase_server.django import models
    from etebase_server.myauth.models import get_typed_user_model

    def list_multi(account, collection_type):
        resp = api.as_user(account).post("/collection/list_multi/", {"collectionTypes": [collection_type]})
        assert resp.status_code == 200, resp.data
        return [x["item"]["uid"] for x in resp.data["data"]]

    col_uid = collection["item"]["uid"]
    share_collection(api, alice, bob, col_uid)
    alice_type = collection["collectionType"]
    bob_type = bytes(models.CollectionMember.objects.get(user__username="bob").collectionType.uid)
    assert list_multi(alice, alice_type) == [col_uid]
    assert list_multi(bob, bob_type) == [col_uid]
    assert list_multi(alice, bob_type) == []

    # The memberships of deleted users are kept, without a type. They must not make the collection match every type.
    get_typed_user_model().objects.get(username="bob").delete()
    assert list_multi(alice, alice_type) == [col_uid]
    assert list_multi(alice, secrets.token_bytes(32)) == []


def test_prefetch_medium_omits_chunk_content(api, alice):
    user_api = api.as_user(alice)
    payload = collection_payload()
    chunk_uid = uid()
    payload["item"]["content"]["chunks"] = [[chunk_uid, b"chunk data"]]
    user_api.post("/collection/", payload)

    col_uid = payload["item"]["uid"]
    resp = user_api.get(f"/collection/{col_uid}/")
    assert resp.data["item"]["content"]["chunks"] == [[chunk_uid, b"chunk data"]]
    resp = user_api.get(f"/collection/{col_uid}/", params={"prefetch": "medium"})
    assert resp.data["item"]["content"]["chunks"] == [[chunk_uid, None]]

    resp = user_api.get(f"/collection/{col_uid}/", params={"prefetch": "bad"})
    assert resp.status_code == 422


def test_missing_body_field_is_422_msgpack(api, alice):
    payload = collection_payload()
    del payload["collectionKey"]
    resp = api.as_user(alice).post("/collection/", payload)
    assert resp.status_code == 422
    assert resp.headers["content-type"] == "application/msgpack"
    assert resp.data["detail"][0]["loc"][-1] == "collectionKey"


def test_removed_memberships(api, alice, bob, collection):
    from .test_invitation import share_collection

    col_uid = collection["item"]["uid"]
    share_collection(api, alice, bob, col_uid)
    bob_api = api.as_user(bob)
    stoken = bob_api.get("/collection/").data["stoken"]

    assert api.as_user(alice).delete(f"/collection/{col_uid}/member/bob/").status_code == 204
    resp = bob_api.get("/collection/", params={"stoken": stoken})
    assert resp.data["removedMemberships"] == [{"uid": col_uid}]


def test_non_msgpack_accept(client, alice, collection):
    """Requests that don't ask for msgpack still work (responses are always msgpack)."""
    resp = client.get(
        f"/api/v1/collection/{collection['item']['uid']}/member/", headers={"Authorization": f"Token {alice.token}"}
    )
    assert resp.status_code == 200
    assert unpack(resp.content)["data"] == [{"username": "alice", "accessLevel": 1}]


def test_openapi_schema(client):
    resp = client.get("/openapi.json")
    assert resp.status_code == 200
    paths = resp.json()["paths"]
    params = {
        p["name"]: p["in"] for p in paths["/api/v1/collection/{collection_uid}/item/transaction/"]["post"]["parameters"]
    }
    assert params["collection_uid"] == "path"
    assert params["stoken"] == "query"


def test_random_bytes_are_preserved(api, alice):
    payload = collection_payload()
    payload["collectionKey"] = secrets.token_bytes(64)
    payload["item"] = item_payload(meta=secrets.token_bytes(100))
    user_api = api.as_user(alice)
    assert user_api.post("/collection/", payload).status_code == 201
    resp = user_api.get(f"/collection/{payload['item']['uid']}/")
    assert resp.data["collectionKey"] == payload["collectionKey"]
    assert resp.data["item"]["content"]["meta"] == payload["item"]["content"]["meta"]
