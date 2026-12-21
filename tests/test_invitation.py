import secrets

import pytest

from .conftest import uid


def invitation_payload(collection_uid, username, access_level=2):
    return {
        "uid": uid(),
        "version": 1,
        "accessLevel": access_level,
        "username": username,
        "collection": collection_uid,
        "signedEncryptionKey": secrets.token_bytes(64),
    }


def share_collection(api, owner, invitee, collection_uid, access_level=2):
    """Invite `invitee` to the collection and accept; returns the invitation payload."""
    invitation = invitation_payload(collection_uid, invitee.username, access_level)
    resp = api.as_user(owner).post("/invitation/outgoing/", invitation)
    assert resp.status_code == 201, resp.data
    resp = api.as_user(invitee).post(
        f"/invitation/incoming/{invitation['uid']}/accept/",
        {"collectionType": secrets.token_bytes(32), "encryptionKey": secrets.token_bytes(32)},
    )
    assert resp.status_code == 201, resp.data
    return invitation


@pytest.fixture
def col_uid(collection):
    return collection["item"]["uid"]


def test_fetch_user_profile(api, alice, bob):
    resp = api.as_user(alice).get("/invitation/outgoing/fetch_user_profile/", params={"username": "bob"})
    assert resp.status_code == 200, resp.data
    assert resp.data == {"pubkey": bytes(bob.identity_key.public_key)}

    resp = api.as_user(alice).get("/invitation/outgoing/fetch_user_profile/", params={"username": "nobody"})
    assert resp.status_code == 404


def test_invite_list_and_accept(api, alice, bob, col_uid):
    invitation = invitation_payload(col_uid, "bob")
    assert api.as_user(alice).post("/invitation/outgoing/", invitation).status_code == 201

    resp = api.as_user(alice).get("/invitation/outgoing/")
    assert [x["uid"] for x in resp.data["data"]] == [invitation["uid"]]

    bob_api = api.as_user(bob)
    resp = bob_api.get("/invitation/incoming/")
    assert resp.status_code == 200
    [incoming] = resp.data["data"]
    assert incoming["fromUsername"] == "alice"
    assert incoming["fromPubkey"] == bytes(alice.identity_key.public_key)
    assert incoming["signedEncryptionKey"] == invitation["signedEncryptionKey"]

    resp = bob_api.get(f"/invitation/incoming/{invitation['uid']}/")
    assert resp.data["collection"] == col_uid

    resp = bob_api.post(
        f"/invitation/incoming/{invitation['uid']}/accept/",
        {"collectionType": secrets.token_bytes(32), "encryptionKey": b"key"},
    )
    assert resp.status_code == 201, resp.data
    assert bob_api.get("/invitation/incoming/").data["data"] == []
    resp = bob_api.get(f"/collection/{col_uid}/")
    assert resp.status_code == 200
    assert resp.data["accessLevel"] == 2
    assert resp.data["collectionKey"] == b"key"


def test_reject_invitation(api, alice, bob, col_uid):
    invitation = invitation_payload(col_uid, "bob")
    api.as_user(alice).post("/invitation/outgoing/", invitation)
    assert api.as_user(bob).delete(f"/invitation/incoming/{invitation['uid']}/").status_code == 204
    assert api.as_user(alice).get("/invitation/outgoing/").data["data"] == []


def test_cancel_invitation(api, alice, bob, col_uid):
    invitation = invitation_payload(col_uid, "bob")
    api.as_user(alice).post("/invitation/outgoing/", invitation)
    assert api.as_user(alice).delete(f"/invitation/outgoing/{invitation['uid']}/").status_code == 204
    assert api.as_user(bob).get("/invitation/incoming/").data["data"] == []


def test_duplicate_invitation(api, alice, bob, col_uid):
    invitation = invitation_payload(col_uid, "bob")
    api.as_user(alice).post("/invitation/outgoing/", invitation)
    resp = api.as_user(alice).post("/invitation/outgoing/", invitation)
    assert resp.status_code == 400
    assert resp.data["code"] == "invitation_exists"


def test_self_invite(api, alice, col_uid):
    resp = api.as_user(alice).post("/invitation/outgoing/", invitation_payload(col_uid, "alice"))
    assert resp.status_code == 400
    assert resp.data["code"] == "no_self_invite"


def test_non_admin_cannot_invite(api, alice, bob, col_uid):
    carol = api.signup("carol")
    share_collection(api, alice, bob, col_uid)
    resp = api.as_user(bob).post("/invitation/outgoing/", invitation_payload(col_uid, carol.username))
    assert resp.status_code == 403
    assert resp.data["code"] == "admin_access_required"


def test_invitation_list_pagination(api, alice, col_uid):
    for i in range(3):
        api.signup(f"user{i}")
        api.as_user(alice).post("/invitation/outgoing/", invitation_payload(col_uid, f"user{i}"))
    resp = api.as_user(alice).get("/invitation/outgoing/", params={"limit": 2})
    assert len(resp.data["data"]) == 2
    assert resp.data["done"] is False
    resp = api.as_user(alice).get("/invitation/outgoing/", params={"iterator": resp.data["iterator"]})
    assert len(resp.data["data"]) == 1
    assert resp.data["done"] is True


def test_accept_with_collection_type_of_other_user(api, alice, bob, collection, col_uid):
    invitation = invitation_payload(col_uid, "bob")
    api.as_user(alice).post("/invitation/outgoing/", invitation)
    resp = api.as_user(bob).post(
        f"/invitation/incoming/{invitation['uid']}/accept/",
        # Collection type uids are unique across users; this one is alice's.
        {"collectionType": collection["collectionType"], "encryptionKey": b"key"},
    )
    assert resp.status_code == 400
    assert resp.data["code"] == "bad_collection_type"


def test_accept_when_already_member(api, alice, bob, col_uid):
    share_collection(api, alice, bob, col_uid)
    invitation = invitation_payload(col_uid, "bob")
    assert api.as_user(alice).post("/invitation/outgoing/", invitation).status_code == 201
    resp = api.as_user(bob).post(
        f"/invitation/incoming/{invitation['uid']}/accept/",
        {"collectionType": secrets.token_bytes(32), "encryptionKey": b"key"},
    )
    assert resp.status_code == 409
    assert resp.data["code"] == "member_exists"


def demote(account):
    from etebase_server.django import models

    models.CollectionMember.objects.filter(user__username=account.username).update(
        accessLevel=models.AccessLevels.READ_ONLY
    )


def deactivate(account):
    from etebase_server.myauth.models import get_typed_user_model

    get_typed_user_model().objects.filter(username=account.username).update(is_active=False)


@pytest.mark.parametrize("revoke_sender", [demote, deactivate], ids=["demoted", "deactivated"])
def test_invitation_from_sender_who_is_no_longer_an_active_admin_is_void(api, alice, bob, col_uid, revoke_sender):
    invitation = invitation_payload(col_uid, "bob", access_level=1)  # Admin
    assert api.as_user(alice).post("/invitation/outgoing/", invitation).status_code == 201
    revoke_sender(alice)

    bob_api = api.as_user(bob)
    accept_data = {"collectionType": secrets.token_bytes(32), "encryptionKey": b"key"}
    resp = bob_api.post(f"/invitation/incoming/{invitation['uid']}/accept/", accept_data)
    assert resp.status_code == 404
    # Indistinguishable from an invitation that doesn't exist.
    assert resp.data == bob_api.post(f"/invitation/incoming/{uid()}/accept/", accept_data).data
    assert bob_api.get(f"/invitation/incoming/{invitation['uid']}/").status_code == 404
    assert bob_api.delete(f"/invitation/incoming/{invitation['uid']}/").status_code == 404
    assert bob_api.get("/invitation/incoming/").data["data"] == []
    assert bob_api.get(f"/collection/{col_uid}/").status_code == 404


def test_invite_to_collection_of_other_user_looks_like_missing_collection(api, alice, bob, col_uid):
    bob_api = api.as_user(bob)
    foreign = bob_api.post("/invitation/outgoing/", invitation_payload(col_uid, "alice"))
    missing = bob_api.post("/invitation/outgoing/", invitation_payload(uid(), "alice"))
    assert foreign.status_code == 404
    assert foreign.data == missing.data


def test_lookups_by_shared_email_look_like_unknown_email(api, alice, bob, col_uid):
    from etebase_server.myauth.models import get_typed_user_model

    get_typed_user_model().objects.filter(username__in=["alice", "bob"]).update(email="shared@example.com")
    alice_api = api.as_user(alice)
    for email in ["shared@example.com", "nobody@example.com"]:
        resp = alice_api.get("/invitation/outgoing/fetch_user_profile/", params={"username": email})
        assert resp.status_code == 404, email
        resp = alice_api.post("/invitation/outgoing/", invitation_payload(col_uid, email))
        assert resp.status_code == 404, email
