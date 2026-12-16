import secrets
import typing as t
from dataclasses import dataclass, field

import msgpack
import nacl.public
import nacl.signing
import pytest

API = "/api/v1"
MSGPACK = "application/msgpack"


def uid() -> str:
    """A random uid in the format clients use."""
    return secrets.token_urlsafe(24)


def pack(data) -> bytes:
    return msgpack.packb(data, use_bin_type=True)


def unpack(data: bytes):
    return msgpack.unpackb(data, raw=False)


@dataclass
class Response:
    status_code: int
    content: bytes
    headers: t.Mapping[str, str]

    @property
    def data(self):
        return unpack(self.content) if self.content else None


@dataclass
class Account:
    username: str
    email: str
    login_key: nacl.signing.SigningKey
    identity_key: nacl.public.PrivateKey
    salt: bytes
    token: t.Optional[str] = None
    encrypted_content: bytes = field(default_factory=lambda: secrets.token_bytes(40))


class Api:
    """A minimal msgpack client for the Etebase API, talking to the app through a TestClient."""

    def __init__(self, client, token: t.Optional[str] = None):
        self.client = client
        self.token = token

    def as_user(self, account: Account) -> "Api":
        return Api(self.client, account.token)

    def request(self, method: str, path: str, data=None, *, raw: t.Optional[bytes] = None, params=None, token=...):
        headers = {"Accept": MSGPACK}
        token = self.token if token is ... else token
        if token is not None:
            headers["Authorization"] = f"Token {token}"
        content = None
        if raw is not None:
            content = raw
            headers["Content-Type"] = "application/octet-stream"
        elif data is not None:
            content = pack(data)
            headers["Content-Type"] = MSGPACK
        resp = self.client.request(method, API + path, content=content, headers=headers, params=params)
        return Response(resp.status_code, resp.content, resp.headers)

    def get(self, path, **kwargs):
        return self.request("GET", path, **kwargs)

    def post(self, path, data=None, **kwargs):
        return self.request("POST", path, data, **kwargs)

    def put(self, path, data=None, **kwargs):
        return self.request("PUT", path, data, **kwargs)

    def patch(self, path, data=None, **kwargs):
        return self.request("PATCH", path, data, **kwargs)

    def delete(self, path, **kwargs):
        return self.request("DELETE", path, **kwargs)

    # Flows

    def signup(self, username: t.Optional[str] = None, email: t.Optional[str] = None) -> Account:
        username = username or f"user_{secrets.token_hex(4)}"
        account = Account(
            username=username,
            email=email or f"{username}@example.com",
            login_key=nacl.signing.SigningKey.generate(),
            identity_key=nacl.public.PrivateKey.generate(),
            salt=secrets.token_bytes(16),
        )
        resp = self.post("/authentication/signup/", signup_payload(account))
        # Declared as 201, but the endpoint returns its own response, so it's 200 (clients accept both).
        assert resp.status_code == 200, resp.data
        account.token = resp.data["token"]
        return account

    def login_response(self, account: Account, action: str = "login", host: str = "testserver", extra=None):
        resp = self.post("/authentication/login_challenge/", {"username": account.username}, token=None)
        assert resp.status_code == 200, resp.data
        response = {"username": account.username, "challenge": resp.data["challenge"], "host": host, "action": action}
        response.update(extra or {})
        response_raw = pack(response)
        return {"response": response_raw, "signature": account.login_key.sign(response_raw).signature}

    def login(self, account: Account) -> Response:
        return self.post("/authentication/login/", self.login_response(account), token=None)


def signup_payload(account: Account) -> dict:
    return {
        "user": {"username": account.username, "email": account.email},
        "salt": account.salt,
        "loginPubkey": bytes(account.login_key.verify_key),
        "pubkey": bytes(account.identity_key.public_key),
        "encryptedContent": account.encrypted_content,
    }


def item_payload(item_uid=None, *, etag=None, chunks=None, meta=b"meta", deleted=False):
    return {
        "uid": item_uid or uid(),
        "version": 1,
        "encryptionKey": None,
        "etag": etag,
        "content": {"uid": uid(), "meta": meta, "deleted": deleted, "chunks": chunks or []},
    }


def collection_payload(collection_type=None):
    return {
        # Collection types are globally unique (clients send per-user encrypted values).
        "collectionType": collection_type or secrets.token_bytes(32),
        "collectionKey": secrets.token_bytes(32),
        "item": item_payload(),
    }


@pytest.fixture(scope="session")
def app():
    from etebase_server.fastapi.main import create_application

    return create_application()


@pytest.fixture
def client(app, transactional_db):
    from fastapi.testclient import TestClient

    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def api(client) -> Api:
    return Api(client)


@pytest.fixture
def alice(api) -> Account:
    return api.signup("alice")


@pytest.fixture
def bob(api) -> Account:
    return api.signup("bob")


@pytest.fixture
def collection(api, alice):
    """A collection owned by alice; returns the payload it was created with."""
    payload = collection_payload()
    resp = api.as_user(alice).post("/collection/", payload)
    assert resp.status_code == 201, resp.data
    return payload
