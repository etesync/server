# Changelog

## Version 0.15.5
- Security (low): when using the optional LDAP add-on, the username was not escaped before being passed to the LDAP filter which could lead to probing the directory for usernames and other attributes. No account can be created this way, no access to any encrypted data. Contributed by Daniel Marinho.
- Better handle concurrent collection creation: used to return 500 errors, but are now idempotent if possible, and 409 if a conflict.

## Version 0.15.4
- Fix clients getting stuck with "stale stoken" errors after a member was removed from a collection, or left it. When that membership was the collection's latest change, the collection's sync token went back to an older one: clients holding the newer token saw no changes when syncing, and every write sent with that token was rejected. Removing a member now advances the token, like adding one does.
- Fix deleting users. Deleting a user who was a member of any collection, including their own, failed with an error. Their memberships are now kept, without the user, so that deleting them can't move collection sync tokens back either. The deleted user no longer appears in member lists.

### Upgrade notes
- Includes a database migration (`0038_keep_memberships_of_deleted_users`): run `migrate` when upgrading.

## Version 0.15.3
- Fix websocket sessions getting stuck when the client has more than 50 changed items to catch up on. Previously the server sent the first 50 items again and again until the client disconnected, and never got to sending live updates. Contributed by PrivateBasicsApp.

## Version 0.15.2
Security and operational fixes, contributed by PrivateBasicsApp.

- Security:
  - Chunks referenced by an item revision are now looked up only in the item's collection. Previously a revision could reference a chunk of another user's collection by its uid (the content stays end-to-end encrypted).
  - Websocket updates are now sent only to active members of the collection. Previously a member removed from the collection, or a deactivated user, kept receiving new items for as long as the session stayed open.
  - Websocket tickets now expire after 60 seconds. Previously they were kept for about 2 h 47 min (the expiry was in milliseconds instead of seconds).
  - An invitation can now be accepted only while its sender is still an active admin of the collection.
  - Changing the password now logs out all other sessions of the user; the session that changed it stays logged in.
  - Creating an invitation for a collection the user isn't a member of now returns 404, so it no longer reveals whether the collection exists.
- Fixes:
  - Websocket sessions now release their Redis connection when they end.
  - Server errors (500s) are fixed for: an Authorization header without credentials (now 401), getting an item that doesn't exist (now 404), and looking up a user by an email that several users share (now treated as an unknown user).

### Upgrade notes
- Changing the password logs out the user's other devices.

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
