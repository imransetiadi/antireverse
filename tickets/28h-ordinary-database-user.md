# Ticket 28h: the API on PostgreSQL as an ordinary user

**Status:** built 2026-12-22. D-276. Found by the catch-up review (MEMORY.md §12, 2026-12-22) and reproduced on PostgreSQL 16.

Managed PostgreSQL gives a user that is neither a superuser nor BYPASSRLS. With such a user, before this slice:

- one that may create roles: the migrations passed, then every request failed (`permission denied to set role "ar_app"`), because PostgreSQL 16 no longer lets the creator of a role take it on by default;
- with that granted by hand: a tenant's requests worked, and all work of the owner silently saw no row, so every admin key answered 401: 43 tables forced row-level security on their own owner;
- one that may not create roles: refused (`permission denied to create role`) even where an administrator had made `ar_app` first, as OPERATION.md told them to.

What holds now:

1. A database user that owns the database and is allowed `ar_app` runs the whole product. A user with CREATEROLE needs nothing done by hand.
2. Requests are bound as before: `ar_app` keeps every policy, owns no table and cannot bypass them. The API checks that at every start on a server.
3. A setup that cannot work is refused at the start, with the statement an administrator runs.
4. Backup and restore work for ordinary users, also from one user name to another.
5. CI runs the API's tests on the server with databases owned by an ordinary user.
