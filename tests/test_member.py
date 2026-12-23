import pytest

from .conftest import collection_payload, item_payload
from .test_invitation import share_collection


@pytest.fixture
def col_uid(collection):
    return collection["item"]["uid"]


def members(api, account, col_uid):
    resp = api.as_user(account).get(f"/collection/{col_uid}/member/")
    assert resp.status_code == 200, resp.data
    return {x["username"]: x["accessLevel"] for x in resp.data["data"]}


def test_list(api, alice, bob, col_uid):
    assert members(api, alice, col_uid) == {"alice": 1}
    share_collection(api, alice, bob, col_uid)
    assert members(api, alice, col_uid) == {"alice": 1, "bob": 2}


def test_list_requires_admin(api, alice, bob, col_uid):
    share_collection(api, alice, bob, col_uid)
    resp = api.as_user(bob).get(f"/collection/{col_uid}/member/")
    assert resp.status_code == 403
    assert resp.data["code"] == "admin_access_required"


def test_patch_access_level(api, alice, bob, col_uid):
    share_collection(api, alice, bob, col_uid)
    resp = api.as_user(alice).patch(f"/collection/{col_uid}/member/bob/", {"accessLevel": 0})
    assert resp.status_code == 204, resp.data
    assert members(api, alice, col_uid)["bob"] == 0

    # A read-only member can't write.
    resp = api.as_user(bob).post(f"/collection/{col_uid}/item/transaction/", {"items": [item_payload()]})
    assert resp.status_code == 403
    assert resp.data["code"] == "no_write_access"


def test_remove_member(api, alice, bob, col_uid):
    share_collection(api, alice, bob, col_uid)
    assert api.as_user(alice).delete(f"/collection/{col_uid}/member/bob/").status_code == 204
    assert members(api, alice, col_uid) == {"alice": 1}
    assert api.as_user(bob).get(f"/collection/{col_uid}/").status_code == 404


def test_leave(api, alice, bob, col_uid):
    share_collection(api, alice, bob, col_uid)
    assert api.as_user(bob).post(f"/collection/{col_uid}/member/leave/").status_code == 204
    assert members(api, alice, col_uid) == {"alice": 1}


def test_member_can_write(api, alice, bob, col_uid):
    share_collection(api, alice, bob, col_uid)
    item = item_payload()
    resp = api.as_user(bob).post(f"/collection/{col_uid}/item/transaction/", {"items": [item]})
    assert resp.status_code == 200, resp.data
    resp = api.as_user(alice).get(f"/collection/{col_uid}/item/{item['uid']}/")
    assert resp.status_code == 200


@pytest.mark.parametrize("removal", ["delete", "leave"])
def test_removing_member_advances_stoken(api, alice, bob, col_uid, removal):
    share_collection(api, alice, bob, col_uid)
    # Bob's membership is the newest change, so it holds the collection's stoken.
    stoken = api.as_user(alice).get(f"/collection/{col_uid}/").data["stoken"]

    if removal == "delete":
        assert api.as_user(alice).delete(f"/collection/{col_uid}/member/bob/").status_code == 204
    else:
        assert api.as_user(bob).post(f"/collection/{col_uid}/member/leave/").status_code == 204

    # The removal is a change: syncing from the old stoken must return the collection with a newer stoken.
    # It used to rewind to an older one instead, so the client never saw a change and kept the old stoken,
    # which the server then rejected as stale on every write.
    resp = api.as_user(alice).get("/collection/", params={"stoken": stoken})
    assert resp.status_code == 200, resp.data
    assert [x["item"]["uid"] for x in resp.data["data"]] == [col_uid]
    new_stoken = resp.data["data"][0]["stoken"]
    assert new_stoken != stoken

    resp = api.as_user(alice).post(
        f"/collection/{col_uid}/item/transaction/", {"items": [item_payload()]}, params={"stoken": new_stoken}
    )
    assert resp.status_code == 200, resp.data


@pytest.mark.parametrize("already_removed", [False, True])
def test_deleting_member_user_keeps_stoken(api, alice, bob, col_uid, already_removed):
    from etebase_server.myauth.models import get_typed_user_model

    share_collection(api, alice, bob, col_uid)
    if already_removed:
        assert api.as_user(bob).post(f"/collection/{col_uid}/member/leave/").status_code == 204
    # Bob also owns a collection, which goes with him.
    assert api.as_user(bob).post("/collection/", collection_payload()).status_code == 201
    # Bob's membership (or its removal) is the newest change, so it holds the collection's stoken.
    stoken = api.as_user(alice).get(f"/collection/{col_uid}/").data["stoken"]

    get_typed_user_model().objects.get(username="bob").delete()

    # His membership rows stay as anchors, so alice's stoken is still current: nothing to sync, and writes with it work.
    resp = api.as_user(alice).get("/collection/", params={"stoken": stoken})
    assert resp.status_code == 200, resp.data
    assert resp.data["data"] == []
    assert members(api, alice, col_uid) == {"alice": 1}

    resp = api.as_user(alice).post(
        f"/collection/{col_uid}/item/transaction/", {"items": [item_payload()]}, params={"stoken": stoken}
    )
    assert resp.status_code == 200, resp.data
