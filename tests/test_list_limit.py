"""The `limit` query parameter of the list endpoints."""

import pytest

from etebase_server.fastapi import utils

from .conftest import item_payload

# Every endpoint that takes `limit`. `{col}` is the uid of a collection, which is also the uid of its own item.
LIST_ENDPOINTS = {
    "collections": ("get", "/collection/", None),
    "list_multi": ("post", "/collection/list_multi/", {"collectionTypes": []}),
    "items": ("get", "/collection/{col}/item/", None),
    "revisions": ("get", "/collection/{col}/item/{col}/revision/", None),
    "members": ("get", "/collection/{col}/member/", None),
    "incoming invitations": ("get", "/invitation/incoming/", None),
    "outgoing invitations": ("get", "/invitation/outgoing/", None),
}


def list_page(user_api, endpoint, col_uid, **params):
    method, path, body = LIST_ENDPOINTS[endpoint]
    path = path.format(col=col_uid)
    if method == "post":
        return user_api.post(path, body, params=params)
    return user_api.get(path, params=params)


def test_every_limit_is_validated(app):
    """Catches a list endpoint that declares `limit` as a plain int, or that is missing from LIST_ENDPOINTS."""
    limits = {
        f"{method.upper()} {path}": param["schema"]
        for path, operations in app.openapi()["paths"].items()
        for method, operation in operations.items()
        for param in operation.get("parameters", [])
        if param["name"] == "limit"
    }
    assert len(limits) == len(LIST_ENDPOINTS), limits
    assert {path: schema.get("minimum") for path, schema in limits.items()} == dict.fromkeys(limits, 1)


@pytest.mark.parametrize("limit", [0, -1, -2])
@pytest.mark.parametrize("endpoint", LIST_ENDPOINTS)
def test_limit_below_one_is_rejected(api, alice, collection, endpoint, limit):
    resp = list_page(api.as_user(alice), endpoint, collection["item"]["uid"], limit=limit)
    assert resp.status_code == 422


@pytest.mark.parametrize("endpoint", LIST_ENDPOINTS)
def test_limit_of_one_is_accepted(api, alice, collection, endpoint):
    resp = list_page(api.as_user(alice), endpoint, collection["item"]["uid"], limit=1)
    assert resp.status_code == 200, resp.data
    assert len(resp.data["data"]) <= 1


def test_larger_limit_is_served_in_pages_of_max_limit(api, alice, collection, monkeypatch):
    monkeypatch.setattr(utils, "MAX_LIMIT", 2)
    col_uid = collection["item"]["uid"]
    user_api = api.as_user(alice)
    items = [item_payload() for _ in range(3)]
    resp = user_api.post(f"/collection/{col_uid}/item/transaction/", {"items": items})
    assert resp.status_code == 200, resp.data

    pages = []
    params = {"limit": 1000}
    for _ in items:
        resp = user_api.get(f"/collection/{col_uid}/item/", params=params)
        assert resp.status_code == 200, resp.data
        pages.append(([x["uid"] for x in resp.data["data"]], resp.data["done"]))
        if resp.data["done"]:
            break
        params["stoken"] = resp.data["stoken"]

    assert [(len(uids), done) for uids, done in pages] == [(2, False), (1, True)]
    assert sorted(uid for uids, _ in pages for uid in uids) == sorted(item["uid"] for item in items)
