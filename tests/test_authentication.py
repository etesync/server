import pytest

from .conftest import pack, signup_payload, unpack


def test_is_etebase(api):
    resp = api.get("/authentication/is_etebase/")
    assert resp.status_code == 200


def test_signup_returns_token_and_user(api, alice):
    resp = api.as_user(alice).get("/collection/")
    assert resp.status_code == 200
    assert resp.data["data"] == []


def test_signup_existing_user_conflicts(api, alice):
    resp = api.post("/authentication/signup/", signup_payload(alice), token=None)
    assert resp.status_code == 409
    assert resp.data["code"] == "user_exists"


def test_signup_blocked_by_default(api, settings, alice):
    from etebase_server.django import app_settings

    settings.ETEBASE_CREATE_USER_FUNC = "etebase_server.django.utils.create_user_blocked"
    app_settings.__dict__.pop("CREATE_USER_FUNC", None)
    try:
        payload = signup_payload(alice)
        payload["user"] = {"username": "carol", "email": "carol@example.com"}
        resp = api.post("/authentication/signup/", payload, token=None)
        assert resp.status_code == 400
        assert resp.data["code"] == "generic"
    finally:
        app_settings.__dict__.pop("CREATE_USER_FUNC", None)


def test_login(api, alice):
    challenge = api.post("/authentication/login_challenge/", {"username": "alice"}, token=None)
    assert challenge.status_code == 200
    assert challenge.data["salt"] == alice.salt
    assert challenge.data["version"] == 1

    resp = api.login(alice)
    assert resp.status_code == 200, resp.data
    assert resp.data["user"]["username"] == "alice"
    assert resp.data["user"]["email"] == alice.email
    assert resp.data["user"]["pubkey"] == bytes(alice.identity_key.public_key)
    assert resp.data["user"]["encryptedContent"] == alice.encrypted_content

    token = resp.data["token"]
    assert token != alice.token
    assert api.get("/collection/", token=token).status_code == 200


def test_login_by_email(api, alice):
    resp = api.post("/authentication/login_challenge/", {"username": alice.email.upper()}, token=None)
    assert resp.status_code == 200
    assert resp.data["salt"] == alice.salt


def test_login_unknown_user(api):
    resp = api.post("/authentication/login_challenge/", {"username": "nobody"}, token=None)
    assert resp.status_code == 401
    assert resp.data["code"] == "user_not_found"


def test_login_bad_signature(api, alice, bob):
    data = api.login_response(alice)
    data["signature"] = bob.login_key.sign(data["response"]).signature
    resp = api.post("/authentication/login/", data, token=None)
    assert resp.status_code == 401
    assert resp.data["code"] == "login_bad_signature"


def test_login_wrong_action(api, alice):
    resp = api.post("/authentication/login/", api.login_response(alice, action="changePassword"), token=None)
    assert resp.status_code == 400
    assert resp.data["code"] == "wrong_action"


def test_login_wrong_host(api, alice):
    resp = api.post("/authentication/login/", api.login_response(alice, host="evil.example.com"), token=None)
    assert resp.status_code == 400
    assert resp.data["code"] == "wrong_host"


def test_login_with_other_users_challenge(api, alice, bob):
    data = api.login_response(alice)
    response = unpack(data["response"])
    response["username"] = "bob"
    raw = pack(response)
    resp = api.post("/authentication/login/", {"response": raw, "signature": bob.login_key.sign(raw).signature})
    assert resp.status_code == 400
    assert resp.data["code"] == "invalid_challenge"


def test_logout(api, alice):
    user_api = api.as_user(alice)
    assert user_api.post("/authentication/logout/").status_code == 204
    resp = user_api.get("/collection/")
    assert resp.status_code == 401
    assert resp.data["code"] == "authentication_failed"


def test_bad_token(api):
    resp = api.get("/collection/", token="nope")
    assert resp.status_code == 401
    assert resp.data["code"] == "authentication_failed"


@pytest.mark.parametrize(
    "header", ["Token", "Token ", "Token with spaces"], ids=["no-credentials", "empty", "extra-parts"]
)
def test_malformed_authorization_header(api, header):
    resp = api.client.get("/api/v1/collection/", headers={"Authorization": header, "Accept": "application/msgpack"})
    assert resp.status_code == 401
    assert unpack(resp.content)["code"] == "authentication_failed"


def test_missing_token(api):
    resp = api.get("/collection/", token=None)
    # This was 403 before FastAPI 0.12x (APIKeyHeader changed to 401).
    assert resp.status_code == 401


def test_change_password(api, alice):
    import nacl.signing

    new_key = nacl.signing.SigningKey.generate()
    data = api.login_response(
        alice,
        action="changePassword",
        extra={"loginPubkey": bytes(new_key.verify_key), "encryptedContent": b"new content"},
    )
    resp = api.as_user(alice).post("/authentication/change_password/", data)
    assert resp.status_code == 204, resp.data

    # The old key no longer works; the new one does.
    assert api.login(alice).status_code == 401
    alice.login_key = new_key
    resp = api.login(alice)
    assert resp.status_code == 200
    assert resp.data["user"]["encryptedContent"] == b"new content"


def test_change_password_ends_other_sessions(api, alice, bob):
    import nacl.signing

    other_device = api.login(alice).data["token"]
    data = api.login_response(
        alice,
        action="changePassword",
        extra={"loginPubkey": bytes(nacl.signing.SigningKey.generate().verify_key), "encryptedContent": b"new"},
    )
    assert api.as_user(alice).post("/authentication/change_password/", data).status_code == 204

    # The session that changed the password keeps working, the others of the same user end.
    assert api.get("/collection/", token=alice.token).status_code == 200
    assert api.get("/collection/", token=other_device).status_code == 401
    assert api.get("/collection/", token=bob.token).status_code == 200


def test_rejected_password_change_keeps_sessions(api, alice, bob):
    import nacl.signing

    other_device = api.login(alice).data["token"]
    data = api.login_response(
        alice, action="changePassword", extra={"loginPubkey": b"k" * 32, "encryptedContent": b"x"}
    )
    data["signature"] = nacl.signing.SigningKey.generate().sign(data["response"]).signature
    resp = api.as_user(alice).post("/authentication/change_password/", data)
    assert resp.status_code == 401
    assert resp.data["code"] == "login_bad_signature"
    assert api.get("/collection/", token=other_device).status_code == 200
    assert api.login(alice).status_code == 200


def test_dashboard_url_not_supported(api, alice):
    resp = api.as_user(alice).post("/authentication/dashboard_url/")
    assert resp.status_code == 400
    assert resp.data["code"] == "not_supported"


@pytest.fixture
def shared_email(alice, bob):
    """An email used by both alice and bob, which identifies neither of them."""
    from etebase_server.myauth.models import get_typed_user_model

    get_typed_user_model().objects.filter(username__in=["alice", "bob"]).update(email="shared@example.com")
    return "shared@example.com"


def test_login_challenge_with_shared_email(api, shared_email):
    resp = api.post("/authentication/login_challenge/", {"username": shared_email}, token=None)
    assert resp.status_code == 401
    assert (
        resp.data == api.post("/authentication/login_challenge/", {"username": "nobody@example.com"}, token=None).data
    )
