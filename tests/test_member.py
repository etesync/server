import pytest

from .conftest import item_payload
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
