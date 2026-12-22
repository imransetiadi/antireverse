# Ticket 28h: the API on PostgreSQL as an ordinary user

**Status:** built 2026-12-22. D-276, D-277. Found by the catch-up review (MEMORY.md §12, 2026-12-22) and reproduced on PostgreSQL 16.

Managed PostgreSQL gives a user that is neither a superuser nor BYPASSRLS. With such a user, before this slice:

- one that may create roles: the migrations passed, then every request failed (`permission denied to set role "ar_app"`), because PostgreSQL 16 no longer lets the creator of a role take it on by default;
- with that granted by hand: a tenant's requests worked, and all work of the owner silently saw no row, so every admin key answered 401: 43 tables forced row-level security on their own owner;
- one that may not create roles: refused (`permission denied to create role`) even where an administrator had made `ar_app` first, as OPERATION.md told them to.

What holds now:

1. A database user that owns the database and is allowed `ar_app` runs the whole product. A user with CREATEROLE needs nothing done by hand on a server that does not hold `ar_app` yet; where it does, an administrator grants it (`GRANT ar_app TO …`).
2. Requests are bound as before: `ar_app` keeps every policy, owns no table and cannot bypass them. The API checks that at every start on a server, against the owner of every table.
3. A setup that cannot work is refused at the start, with the statement an administrator runs; also when only some tables belong to somebody else, as after a start with a superuser's URL (the superuser itself is let in: D-277). The restore command refuses in the same words.
4. Backup and restore work for ordinary users, also from one user name to another.
5. CI runs the API's tests on the server with databases owned by an ordinary user.

Not here: a backup of a version before 0061 restored by an ordinary user (some of those migrations change rows while the tables still force their policies on the owner). The server backend first shipped with 0061, so no such backup should exist; if one does, restore and start it once as a superuser, then hand the tables over.
