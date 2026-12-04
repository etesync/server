import os
import tempfile

from etebase_server.settings import *  # noqa: F403

_tmp = tempfile.mkdtemp(prefix="etebase-tests-")

SECRET_KEY = "etebase-tests-not-secret"
# Run with DEBUG off so the login host check is exercised as in production.
DEBUG = False
ALLOWED_HOSTS = ["testserver"]

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": os.path.join(_tmp, "db.sqlite3"),
        # A file (not in-memory) test database, so the threads FastAPI runs sync endpoints in share the data.
        "TEST": {"NAME": os.path.join(_tmp, "test-db.sqlite3")},
    }
}

STATIC_ROOT = os.path.join(_tmp, "static")
MEDIA_ROOT = os.path.join(_tmp, "media")
SENDFILE_ROOT = MEDIA_ROOT
os.makedirs(STATIC_ROOT, exist_ok=True)
os.makedirs(MEDIA_ROOT, exist_ok=True)

# Signup is blocked by default; the tests need it.
ETEBASE_CREATE_USER_FUNC = None

# The websocket tests run only when a Redis server is given.
ETEBASE_REDIS_URI = os.environ.get("ETEBASE_TEST_REDIS_URI")
