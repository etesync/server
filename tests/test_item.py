import pytest

from .conftest import collection_payload, item_payload, uid


@pytest.fixture
def col_uid(collection):
    return collection["item"]["uid"]


@pytest.fixture
def items_api(api, alice):
    return api.as_user(alice)


def batch(user_api, col_uid, items, *, transaction=True, deps=None, stoken=None):
    path = f"/collection/{col_uid}/item/{'transaction' if transaction else 'batch'}/"
    params = {"stoken": stoken} if stoken else None
    return user_api.post(path, {"items": items, "deps": deps}, params=params)


def test_create_get_list(items_api, col_uid):
    item = item_payload()
    resp = batch(items_api, col_uid, [item])
    assert resp.status_code == 200, resp.data

    resp = items_api.get(f"/collection/{col_uid}/item/{item['uid']}/")
    assert resp.status_code == 200, resp.data
    assert resp.data["uid"] == item["uid"]
    assert resp.data["content"]["uid"] == item["content"]["uid"]

    resp = items_api.get(f"/collection/{col_uid}/item/")
    assert [x["uid"] for x in resp.data["data"]] == [item["uid"]]
    assert resp.data["done"] is True


def test_list_with_collection(items_api, col_uid):
    resp = items_api.get(f"/collection/{col_uid}/item/", params={"withCollection": "true"})
    assert [x["uid"] for x in resp.data["data"]] == [col_uid]


def test_update_with_etag(items_api, col_uid):
    item = item_payload()
    batch(items_api, col_uid, [item])

    update = item_payload(item["uid"], etag=item["content"]["uid"], meta=b"updated")
    resp = batch(items_api, col_uid, [update])
    assert resp.status_code == 200, resp.data

    resp = items_api.get(f"/collection/{col_uid}/item/{item['uid']}/")
    assert resp.data["content"]["meta"] == b"updated"


def test_transaction_wrong_etag(items_api, col_uid):
    item = item_payload()
    batch(items_api, col_uid, [item])

    update = item_payload(item["uid"], etag=uid())
    resp = batch(items_api, col_uid, [update])
    assert resp.status_code == 409
    assert resp.data["code"] == "item_failed"
    assert resp.data["errors"][0]["code"] == "wrong_etag"


def test_batch_ignores_etag(items_api, col_uid):
    item = item_payload()
    batch(items_api, col_uid, [item])

    update = item_payload(item["uid"], etag=uid(), meta=b"forced")
    resp = batch(items_api, col_uid, [update], transaction=False)
    assert resp.status_code == 200, resp.data
    assert items_api.get(f"/collection/{col_uid}/item/{item['uid']}/").data["content"]["meta"] == b"forced"


def test_deps(items_api, col_uid):
    dep = item_payload()
    batch(items_api, col_uid, [dep])

    resp = batch(items_api, col_uid, [item_payload()], deps=[{"uid": dep["uid"], "etag": uid()}])
    assert resp.status_code == 409
    assert resp.data["code"] == "dep_failed"

    resp = batch(items_api, col_uid, [item_payload()], deps=[{"uid": dep["uid"], "etag": dep["content"]["uid"]}])
    assert resp.status_code == 200, resp.data


def test_stale_stoken(items_api, col_uid):
    stoken = items_api.get(f"/collection/{col_uid}/").data["stoken"]
    batch(items_api, col_uid, [item_payload()], stoken=stoken)
    resp = batch(items_api, col_uid, [item_payload()], stoken=stoken)
    assert resp.status_code == 409
    assert resp.data["code"] == "stale_stoken"


def test_list_stoken(items_api, col_uid):
    batch(items_api, col_uid, [item_payload()])
    stoken = items_api.get(f"/collection/{col_uid}/item/").data["stoken"]

    new = item_payload()
    batch(items_api, col_uid, [new])
    resp = items_api.get(f"/collection/{col_uid}/item/", params={"stoken": stoken})
    assert [x["uid"] for x in resp.data["data"]] == [new["uid"]]


def test_revisions(items_api, col_uid):
    item = item_payload()
    batch(items_api, col_uid, [item])
    etag = item["content"]["uid"]
    revisions = [etag]
    for _ in range(2):
        update = item_payload(item["uid"], etag=etag)
        batch(items_api, col_uid, [update])
        etag = update["content"]["uid"]
        revisions.append(etag)

    resp = items_api.get(f"/collection/{col_uid}/item/{item['uid']}/revision/", params={"limit": 2})
    assert resp.status_code == 200, resp.data
    assert [x["uid"] for x in resp.data["data"]] == revisions[:0:-1]
    assert resp.data["done"] is False

    resp = items_api.get(
        f"/collection/{col_uid}/item/{item['uid']}/revision/", params={"iterator": resp.data["iterator"]}
    )
    assert [x["uid"] for x in resp.data["data"]] == revisions[:1]
    assert resp.data["done"] is True


def test_fetch_updates(items_api, col_uid):
    unchanged, changed = item_payload(), item_payload()
    batch(items_api, col_uid, [unchanged, changed])
    old_etag = changed["content"]["uid"]
    batch(items_api, col_uid, [item_payload(changed["uid"], etag=old_etag)])

    resp = items_api.post(
        f"/collection/{col_uid}/item/fetch_updates/",
        [{"uid": unchanged["uid"], "etag": unchanged["content"]["uid"]}, {"uid": changed["uid"], "etag": old_etag}],
    )
    assert resp.status_code == 200, resp.data
    assert [x["uid"] for x in resp.data["data"]] == [changed["uid"]]
    assert resp.data["done"] is True


def test_chunks(items_api, col_uid):
    item_uid, chunk_uid = uid(), uid()
    chunk_path = f"/collection/{col_uid}/item/{item_uid}/chunk/{chunk_uid}/"
    resp = items_api.put(chunk_path, raw=b"\x00chunk\xff" * 100)
    assert resp.status_code == 201, resp.data

    resp = items_api.put(chunk_path, raw=b"again")
    assert resp.status_code == 409
    assert resp.data["code"] == "chunk_exists"

    # The chunk was uploaded already, so the item can reference it without content.
    item = item_payload(item_uid, chunks=[[chunk_uid, None]])
    assert batch(items_api, col_uid, [item]).status_code == 200

    resp = items_api.client.get(f"/api/v1{chunk_path}download/", headers={"Authorization": f"Token {items_api.token}"})
    assert resp.status_code == 200
    assert resp.content == b"\x00chunk\xff" * 100

    resp = items_api.get(f"/collection/{col_uid}/item/{item_uid}/")
    assert resp.data["content"]["chunks"] == [[chunk_uid, b"\x00chunk\xff" * 100]]


def test_chunk_without_content(items_api, col_uid):
    item = item_payload(chunks=[[uid(), None]])
    resp = batch(items_api, col_uid, [item])
    assert resp.status_code == 409
    assert resp.data["code"] == "item_failed"
    assert resp.data["errors"] == [
        {"code": "chunk_no_content", "detail": "Tried to create a new chunk without content", "field": item["uid"]}
    ]


def test_create_collection_with_chunk_without_content(api, alice):
    payload = collection_payload()
    payload["item"]["content"]["chunks"] = [[uid(), None]]
    resp = api.as_user(alice).post("/collection/", payload)
    assert resp.status_code == 400
    assert resp.data["code"] == "chunk_no_content"


def test_subscription_ticket_requires_redis(items_api, col_uid, settings):
    from etebase_server.fastapi.redis import redisw

    if redisw.is_active:
        pytest.skip("Redis is configured")
    resp = items_api.post(f"/collection/{col_uid}/item/subscription-ticket/")
    assert resp.status_code == 501
    assert resp.data["code"] == "not_implemented"


def test_dep_on_never_saved_item_without_etag(items_api, col_uid):
    # Clients omit the etag of a dep they have never seen saved. If it has been saved since, that's a conflict.
    dep = item_payload()
    batch(items_api, col_uid, [dep])

    resp = batch(items_api, col_uid, [item_payload()], deps=[{"uid": dep["uid"]}])
    assert resp.status_code == 409, resp.data
    assert resp.data["code"] == "dep_failed"
    assert resp.data["errors"][0]["code"] == "wrong_etag"
    assert resp.data["errors"][0]["field"] == dep["uid"]


def test_dep_on_nonexistent_item(items_api, col_uid):
    missing = uid()

    # No etag (or a null one) on a missing item is what the client expects: it passes.
    for dep in [{"uid": missing}, {"uid": missing, "etag": None}]:
        resp = batch(items_api, col_uid, [item_payload()], deps=[dep])
        assert resp.status_code == 200, resp.data

    resp = batch(items_api, col_uid, [item_payload()], deps=[{"uid": missing, "etag": uid()}])
    assert resp.status_code == 409, resp.data
    assert resp.data["code"] == "dep_failed"
    assert resp.data["errors"][0]["code"] == "wrong_etag"
    assert resp.data["errors"][0]["field"] == missing


def test_dep_with_correct_etag(items_api, col_uid):
    dep = item_payload()
    batch(items_api, col_uid, [dep])

    item = item_payload()
    resp = batch(items_api, col_uid, [item], deps=[{"uid": dep["uid"], "etag": dep["content"]["uid"]}])
    assert resp.status_code == 200, resp.data
    assert items_api.get(f"/collection/{col_uid}/item/{item['uid']}/").status_code == 200


def test_dep_is_scoped_to_collection(api, alice, bob, items_api, col_uid):
    # An item with the same uid in another user's collection is not visible as a dep (nor does it clash).
    bob_api = api.as_user(bob)
    bob_col = collection_payload()
    assert bob_api.post("/collection/", bob_col).status_code == 201
    bob_item = item_payload()
    assert batch(bob_api, bob_col["item"]["uid"], [bob_item]).status_code == 200

    resp = batch(
        items_api, col_uid, [item_payload()], deps=[{"uid": bob_item["uid"], "etag": bob_item["content"]["uid"]}]
    )
    assert resp.status_code == 409, resp.data
    assert resp.data["code"] == "dep_failed"

    resp = batch(items_api, col_uid, [item_payload()], deps=[{"uid": bob_item["uid"]}])
    assert resp.status_code == 200, resp.data

    # Same uid in both collections: the lookup must not hit MultipleObjectsReturned.
    mine = item_payload(bob_item["uid"])
    assert batch(items_api, col_uid, [mine]).status_code == 200
    resp = batch(items_api, col_uid, [item_payload()], deps=[{"uid": mine["uid"], "etag": mine["content"]["uid"]}])
    assert resp.status_code == 200, resp.data


@pytest.fixture
def chunk_uid_of_alice(api, alice):
    """The uid of a chunk in one of alice's collections, which bob cannot access."""
    chunk_uid = uid()
    payload = collection_payload()
    payload["item"]["content"]["chunks"] = [[chunk_uid, b"ciphertext of alice"]]
    assert api.as_user(alice).post("/collection/", payload).status_code == 201
    return chunk_uid


def test_reference_to_chunk_of_other_collection_needs_content(api, bob, chunk_uid_of_alice):
    from etebase_server.django import models

    bob_api = api.as_user(bob)
    payload = collection_payload()
    payload["item"]["content"]["chunks"] = [[chunk_uid_of_alice, None]]
    resp = bob_api.post("/collection/", payload)
    assert resp.status_code == 400
    assert resp.data["code"] == "chunk_no_content"
    assert not models.RevisionChunkRelation.objects.filter(
        chunk__uid=chunk_uid_of_alice, revision__item__collection__owner__username=bob.username
    ).exists()
    assert b"ciphertext of alice" not in bob_api.get("/collection/").content


def test_chunk_with_uid_of_other_collection_is_stored_in_own_collection(api, bob, chunk_uid_of_alice):
    from etebase_server.django import models

    bob_api = api.as_user(bob)
    payload = collection_payload()
    assert bob_api.post("/collection/", payload).status_code == 201
    col_uid = payload["item"]["uid"]
    item = item_payload(chunks=[[chunk_uid_of_alice, b"ciphertext of bob"]])
    assert batch(bob_api, col_uid, [item]).status_code == 200

    assert models.CollectionItemChunk.objects.filter(uid=chunk_uid_of_alice).count() == 2
    resp = bob_api.get(f"/collection/{col_uid}/item/{item['uid']}/")
    assert resp.data["content"]["chunks"] == [[chunk_uid_of_alice, b"ciphertext of bob"]]


def test_get_missing_item(items_api, col_uid):
    resp = items_api.get(f"/collection/{col_uid}/item/{uid()}/")
    assert resp.status_code == 404
    assert resp.data["code"] == "does_not_exist"
