import importlib
import sys
import types
import typing as t

import pytest

from .conftest import Account, signup_payload

FILTER = "(&(objectClass=person)(uid=%s))"


def escape_filter_chars(value: str) -> str:
    """RFC 4515 escaping, like python-ldap's function of the same name."""
    return "".join(f"\\{ord(c):02x}" if c in "\\*()\x00" else c for c in value)


class FakeConnection:
    """Records the filters it's queried with; finds an entry only for the usernames it was given."""

    def __init__(self, usernames):
        self.known_filters = [FILTER.replace("%s", username) for username in usernames]
        self.filters = []

    def simple_bind_s(self, who, cred):
        pass

    def search_s(self, base, scope, filterstr):
        self.filters.append(filterstr)
        return [("uid=found", {})] if filterstr in self.known_filters else []


@pytest.fixture
def directory(monkeypatch, settings):
    """Signup restricted to the users of a fake LDAP directory (python-ldap is an optional dependency)."""
    connection = FakeConnection(["carol", "dan.o-neil+x@example.com"])

    fake_ldap: t.Any = types.ModuleType("ldap")
    fake_ldap.SCOPE_SUBTREE = 2
    fake_ldap.LDAPError = type("LDAPError", (Exception,), {})
    fake_ldap.NO_RESULTS_RETURNED = type("NO_RESULTS_RETURNED", (fake_ldap.LDAPError,), {})
    fake_ldap.initialize = lambda server: connection
    fake_filter: t.Any = types.ModuleType("ldap.filter")
    fake_filter.escape_filter_chars = escape_filter_chars
    fake_ldap.filter = fake_filter
    monkeypatch.setitem(sys.modules, "ldap", fake_ldap)
    monkeypatch.setitem(sys.modules, "ldap.filter", fake_filter)
    monkeypatch.delitem(sys.modules, "etebase_server.myauth.ldap", raising=False)

    settings.LDAP_FILTER = FILTER
    settings.LDAP_CACHE_TTL = "1"

    from etebase_server.django import app_settings

    # Not "from etebase_server.myauth import ldap": the package would return the module of the previous test.
    etebase_ldap = importlib.import_module("etebase_server.myauth.ldap")

    monkeypatch.setitem(app_settings.__dict__, "CREATE_USER_FUNC", etebase_ldap.create_user)
    yield connection
    sys.modules.pop("etebase_server.myauth.ldap", None)


def signup(api, username):
    import nacl.public
    import nacl.signing

    account = Account(
        username=username,
        email="someone@example.com",
        login_key=nacl.signing.SigningKey.generate(),
        identity_key=nacl.public.PrivateKey.generate(),
        salt=b"0" * 16,
    )
    return api.post("/authentication/signup/", signup_payload(account))


@pytest.mark.parametrize("username", ["carol", "dan.o-neil+x@example.com"])
def test_signup_of_directory_user(api, directory, username):
    resp = signup(api, username)
    assert resp.status_code == 200, resp.data
    assert directory.filters == [FILTER.replace("%s", username)]


def test_signup_of_unknown_user(api, directory):
    resp = signup(api, "mallory")
    assert resp.status_code == 400
    assert resp.data["detail"] == "User not in the LDAP directory."


@pytest.mark.parametrize(
    "username, escaped",
    [
        ("car*", r"car\2a"),
        ("carol)(cn=x", r"carol\29\28cn=x"),
        ("car\\6fl", r"car\5c6fl"),
        ("carol\x00", r"carol\00"),
    ],
)
def test_username_is_escaped_in_the_filter(api, directory, username, escaped):
    resp = signup(api, username)
    assert directory.filters == [FILTER.replace("%s", escaped)]
    assert resp.status_code == 400
    assert resp.data["detail"] == "User not in the LDAP directory."
