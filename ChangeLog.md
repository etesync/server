# Changelog

## Version 0.15.1
- Fix item dependencies (`deps` in item batch/transaction requests):
  - A dependency without an etag (an item the client has never seen saved) now gets a regular 409 conflict if the item exists, instead of a 422 that clients couldn't parse.
  - A dependency on an item that doesn't exist no longer causes a server error (500).
  - Dependencies are now checked only against items in the collection being written to. Previously they were matched by uid across all collections, so a dependency could match an item in another user's collection.

## Version 0.15.0
- Upgrade Django to 5.2 LTS (4.2 is out of security support). No database migrations: existing databases work as is.
- Upgrade FastAPI to 0.165 and Starlette to 1.10, and update all other dependencies, fixing known vulnerabilities in msgpack, pynacl, anyio and python-dotenv.
- Fix several server errors (500s) on invalid requests: logging in with another user's challenge, accepting an invitation with another user's collection type or when already a member, a batch with a new chunk that has no content, and a missing Host header on login.
- Fix redis integration.
- Allow running on non-standard ports (CSRF trusted origins).
- Fix a server error when passing null collection types.
- Move packaging to `pyproject.toml` and uv; `setup.py` and `requirements*.txt` are removed.
- Add an end-to-end API test suite and CI.

### Upgrade notes
- Requires Python 3.11+, and PostgreSQL 14+ / MySQL 8.0.11+ / MariaDB 10.5+ / SQLite 3.31+.
- Install and update with uv: `uv sync --no-dev`, then `uv run ./manage.py migrate` (see README).
- Requests without an Authorization header now get 401 instead of 403.

## Version 0.14.2
- Fix issue with some requests failing in some scenarios with the JS client.
  - The JS client was omitting optional fields which were accidentally made to be required. It happened because pydantic v2 changed the behavior in a few ways (for the better fwiw) and we missed a few places when upgrading.

## Version 0.14.1
- Fix issue with serializing non utf8 422 errors
- Appease django warnings about default auto field

## Version 0.14.0
- Upgrade to latest FastAPI and Pydantic for compatibility with Python 3.12

## Version 0.13.1
- Fix requirements definition for django.

## Version 0.13.0
- Update Django dependency to 4 (LTS)

## Version 0.12.0
- Optimize some database queries fixing performance degradation with large installations.
- Ensure environment variables always override config

## Version 0.11.0
- Update deps for Python 3.11

## Version 0.10.0
- Replace the deprecated aioredis with redis-py
- Optimize how we fetch the current (latest) revision of items

## Version 0.9.1
- Update pinned Django version (only matters if using `requirements.txt`).

## Version 0.9.0
- Add LDAP support for checking the validity of a username
- Allow specifying engine-specific database options
- Fix crash on shutdown when redis isn't used
- Reorganize the code to be a valid Python package

## Version 0.8.3
- Fix compatibility with latest fastapi

## Version 0.8.2
- Update dependencies again

## Version 0.8.1
* Fix Error `404 Not Found` for Static Files
* Fix Django 3.2 warnings
* Update dependencies while (keep Django 3.2 LTS)

## Version 0.8.0
* Update django dep.
* Fix issue with comparing ports in hostname verification with self-hosted servers.
* Fix sendfile settings to be more correct.
* Improve easy config (make it clear media_root needs to be set)
* Handle stoken being the empty string
* Fix mysql/mariadb support
* Switch to FastAPI for the server component

## Version 0.7.0
* Chunks: improve the chunk download endpoint to use sendfile extensions
* Chunks: support not passing chunk content if exists
* Chunks: fix chunk uploading media type to accept everything
* Gracefull handle uploading the same revision
* Pass generic context to callbacks instead of the whole view
* Fix handling of some validation errors

## Version 0.6.1
* Collection: save the UID on the model to use the db for enforcing uniqueness

## Version 0.6.0
* Fix stoken calculation performance - was VERY slow in some rare cases
* Fix issues with host verification failing with a custom port - part 2

## Version 0.5.3
* Add missing migration

## Version 0.5.2
* Fix issues with host verification failing with a custom port
* Add env variable to change configuration file path.
* Change user creation to not ask for a password (and clarify the readme).

## Version 0.5.1
* Enforce collections to always have a collection type set
* Collection saving: add another verification for collection UID uniqueness.

## Version 0.5.0
* First Etebase-server release (was EteSync-server before)
