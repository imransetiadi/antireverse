import { createHash } from "node:crypto";
import { newId } from "@antireverse/protocol/server";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { type Db, openDb, type Queryable } from "../src/db/db.ts";

// Slice 24a, step A: the identity tables of migration 0050. `users`, `email_codes` and `sessions` are not tenant
// tables and the request role has no grant on them: it reaches them through one narrow definer function per question.
// `memberships` is a tenant table under row-level security like every other.

vi.setConfig({ testTimeout: 30_000, hookTimeout: 30_000 });

const hex = (value: string): string => createHash("sha256").update(value).digest("hex");
const T0 = new Date("2026-12-10T08:00:00.000Z");
const at = (seconds: number): Date => new Date(T0.getTime() + seconds * 1_000);

type Issue = "issued" | "address-limit" | "address-daily-limit" | "client-limit" | "daily-limit";

/** The caps of one issue: the service's day, the address's day, the client network's day (migration 0051). */
interface Caps {
  perDay?: number;
  perAddressPerDay?: number;
  perClientPerDay?: number;
  client?: string;
}

function issue(q: Queryable, email: string, code: string, now: Date, caps: Caps = {}): Promise<Issue> {
  return q
    .query<{ result: Issue }>("SELECT auth_code_issue($1, $2, $3, 600, 5, $4, $5, $6, $7) AS result", [
      email,
      hex(`${email}/${code}`),
      now,
      caps.perDay ?? 1_000,
      caps.client ?? "203.0.113.0/24",
      caps.perAddressPerDay ?? 1_000,
      caps.perClientPerDay ?? 1_000,
    ])
    .then(({ rows }) => rows[0]?.result as Issue);
}

async function consume(
  q: Queryable,
  email: string,
  code: string,
  now: Date,
): Promise<{ user_id: string; email: string; created: boolean } | undefined> {
  const { rows } = await q.query<{ user_id: string; email: string; created: boolean }>(
    "SELECT * FROM auth_code_consume($1, $2, $3, 5, $4)",
    [email, hex(`${email}/${code}`), now, newId("usr")],
  );
  return rows[0];
}

describe("identity tables (migration 0050)", () => {
  let db: Db;
  let orgA: string;
  let orgB: string;

  beforeAll(async () => {
    db = await openDb();
    orgA = newId("org");
    orgB = newId("org");
    for (const [id, name] of [
      [orgA, "Organization A"],
      [orgB, "Organization B"],
    ] as const) {
      await db.tx({ organizationId: id }, (q) =>
        q.query("INSERT INTO organizations (id, name) VALUES ($1, $2)", [id, name]),
      );
    }
  });

  afterAll(async () => {
    await db.close();
  });

  it("gives the request role no direct access to users, codes or sessions", async () => {
    const { rows } = await db.tx("none", (q) =>
      q.query<{ t: string; p: string; has: boolean }>(
        `SELECT t, p, has_table_privilege('ar_app', t, p) AS has
         FROM unnest(ARRAY['users', 'email_codes', 'sessions']) AS t,
              unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE']) AS p`,
      ),
    );
    expect(rows.filter((row) => row.has)).toEqual([]);
    await expect(db.tx("none", (q) => q.query("SELECT * FROM users"))).rejects.toThrow(/permission denied/);
    await expect(db.tx("none", (q) => q.query("SELECT * FROM sessions"))).rejects.toThrow(/permission denied/);
    await expect(db.tx("none", (q) => q.query("SELECT * FROM email_codes"))).rejects.toThrow(/permission denied/);
  });

  describe("one-time codes", () => {
    it("issues a code, and a new one replaces the one before", async () => {
      const email = "first@example.com";
      await db.tx("none", async (q) => {
        expect(await issue(q, email, "111111", at(0))).toBe("issued");
        expect(await issue(q, email, "222222", at(1))).toBe("issued");
        // The first code is spent by the second.
        expect(await consume(q, email, "111111", at(2))).toBeUndefined();
      });
      const user = await db.tx("none", (q) => consume(q, email, "222222", at(3)));
      expect(user).toMatchObject({ email, created: true });
      expect(user?.user_id).toMatch(/^usr_[0-9a-f]{24}$/);
    });

    it("refuses the sixth code to one address in an hour, and issues again after the hour", async () => {
      const email = "busy@example.com";
      await db.tx("none", async (q) => {
        for (let i = 0; i < 5; i++) expect(await issue(q, email, `00000${i}`, at(i))).toBe("issued");
        expect(await issue(q, email, "000005", at(60))).toBe("address-limit");
        // Another address is not limited by this one.
        expect(await issue(q, "calm@example.com", "000006", at(61))).toBe("issued");
        expect(await issue(q, email, "000007", at(3_601))).toBe("issued");
      });
    });

    it("refuses codes past the daily cap across every address", async () => {
      // A fresh database: the cap counts every code of the last day.
      const fresh = await openDb();
      try {
        await fresh.tx("none", async (q) => {
          expect(await issue(q, "a@example.com", "000001", at(0), { perDay: 2 })).toBe("issued");
          expect(await issue(q, "b@example.com", "000002", at(1), { perDay: 2, client: "198.51.100.0/24" })).toBe(
            "issued",
          );
          expect(await issue(q, "c@example.com", "000003", at(2), { perDay: 2 })).toBe("daily-limit");
          expect(await issue(q, "c@example.com", "000004", at(86_401), { perDay: 2 })).toBe("issued");
        });
      } finally {
        await fresh.close();
      }
    });

    it("refuses an address past its daily cap, though its hourly cap has room again", async () => {
      const email = "daily@example.com";
      const caps = { perAddressPerDay: 3 };
      await db.tx("none", async (q) => {
        // One code an hour: the hourly cap never refuses, the daily one does after three.
        for (let i = 0; i < 3; i++) expect(await issue(q, email, `30000${i}`, at(i * 3_600), caps)).toBe("issued");
        expect(await issue(q, email, "300003", at(3 * 3_600), caps)).toBe("address-daily-limit");
        // Another address is not limited by this one's day.
        expect(await issue(q, "other-daily@example.com", "300004", at(3 * 3_600 + 1), caps)).toBe("issued");
        // A rolling day: a day after the first code, one more is issued.
        expect(await issue(q, email, "300005", at(86_401), caps)).toBe("issued");
      });
    });

    it("names the address's daily cap when both of its caps are full, so the wait it gives is the longer one", async () => {
      const email = "both-full@example.com";
      const caps = { perAddressPerDay: 10 };
      await db.tx("none", async (q) => {
        // Five codes, an hour later five more: the day is full, and so is the last hour.
        for (let i = 0; i < 5; i++) expect(await issue(q, email, `31000${i}`, at(i), caps)).toBe("issued");
        for (let i = 0; i < 5; i++) expect(await issue(q, email, `31100${i}`, at(3_600 + i), caps)).toBe("issued");
        expect(await issue(q, email, "312000", at(3_610), caps)).toBe("address-daily-limit");
      });
    });

    it("refuses a client network past its daily cap across addresses, and no other network", async () => {
      const fresh = await openDb();
      try {
        await fresh.tx("none", async (q) => {
          const caps = { perClientPerDay: 2, client: "192.0.2.0/24" };
          expect(await issue(q, "n1@example.com", "400001", at(0), caps)).toBe("issued");
          expect(await issue(q, "n2@example.com", "400002", at(1), caps)).toBe("issued");
          expect(await issue(q, "n3@example.com", "400003", at(2), caps)).toBe("client-limit");
          // The same address from another network is issued: the cap is the network's, not the address's.
          expect(await issue(q, "n3@example.com", "400004", at(3), { ...caps, client: "2001:db8:1::/48" })).toBe(
            "issued",
          );
          expect(await issue(q, "n4@example.com", "400005", at(86_401), caps)).toBe("issued");
        });
      } finally {
        await fresh.close();
      }
    });

    it("refuses a client network without counting the codes it was refused", async () => {
      const fresh = await openDb();
      try {
        await fresh.tx("none", async (q) => {
          const caps = { perClientPerDay: 2, client: "192.0.2.0/24" };
          expect(await issue(q, "r1@example.com", "500001", at(0), caps)).toBe("issued");
          expect(await issue(q, "r2@example.com", "500002", at(10), caps)).toBe("issued");
          for (let i = 0; i < 3; i++) {
            expect(await issue(q, `r${i + 3}@example.com`, `50001${i}`, at(20 + i), caps)).toBe("client-limit");
          }
          // A day after the first code only the second counts: the three refused ones were never recorded.
          expect(await issue(q, "r6@example.com", "500020", at(86_401), caps)).toBe("issued");
        });
      } finally {
        await fresh.close();
      }
    });

    it("spends a code after five wrong guesses, and the right code then fails too", async () => {
      const email = "guess@example.com";
      await db.tx("none", (q) => issue(q, email, "424242", at(0)));
      for (let i = 0; i < 5; i++) {
        // Each wrong guess commits its count, though nothing is returned.
        expect(await db.tx("none", (q) => consume(q, email, `10000${i}`, at(10 + i)))).toBeUndefined();
      }
      expect(await db.tx("none", (q) => consume(q, email, "424242", at(20)))).toBeUndefined();
    });

    it("accepts the right code after four wrong guesses, once", async () => {
      const email = "fourth@example.com";
      await db.tx("none", (q) => issue(q, email, "525252", at(0)));
      for (let i = 0; i < 4; i++) {
        expect(await db.tx("none", (q) => consume(q, email, `20000${i}`, at(10 + i)))).toBeUndefined();
      }
      expect(await db.tx("none", (q) => consume(q, email, "525252", at(20)))).toMatchObject({ email });
      expect(await db.tx("none", (q) => consume(q, email, "525252", at(21)))).toBeUndefined();
    });

    it("refuses a code after ten minutes", async () => {
      const email = "late@example.com";
      await db.tx("none", (q) => issue(q, email, "626262", at(0)));
      expect(await db.tx("none", (q) => consume(q, email, "626262", at(600)))).toBeUndefined();
    });

    it("signs in an existing user without making another", async () => {
      const email = "again@example.com";
      await db.tx("none", (q) => issue(q, email, "727272", at(0)));
      const first = await db.tx("none", (q) => consume(q, email, "727272", at(1)));
      await db.tx("none", (q) => issue(q, email, "737373", at(2)));
      const second = await db.tx("none", (q) => consume(q, email, "737373", at(3)));
      expect(second).toEqual({ user_id: first?.user_id, email, created: false });
    });

    it("refuses a code for another address", async () => {
      await db.tx("none", (q) => issue(q, "owner@example.com", "828282", at(0)));
      // The hash binds the address: the same digits sent for another address match nothing.
      expect(await db.tx("none", (q) => consume(q, "other@example.com", "828282", at(1)))).toBeUndefined();
    });
  });

  describe("sessions", () => {
    let userId: string;

    beforeAll(async () => {
      await db.tx("none", (q) => issue(q, "session@example.com", "313131", at(0)));
      userId = (await db.tx("none", (q) => consume(q, "session@example.com", "313131", at(1))))?.user_id ?? "";
    });

    const create = (token: string, now: Date) =>
      db.tx("none", (q) =>
        q
          .query<{ expires_at: Date }>("SELECT auth_session_create($1, $2, $3, $4, 604800) AS expires_at", [
            newId("ses"),
            userId,
            hex(token),
            now,
          ])
          .then(({ rows }) => rows[0]?.expires_at),
      );
    const lookUp = (token: string, now: Date, touch = true) =>
      db.tx("none", (q) =>
        q
          .query<{ session_id: string; user_id: string; email: string }>(
            "SELECT * FROM auth_session_lookup($1, $2, 43200, $3)",
            [hex(token), now, touch],
          )
          .then(({ rows }) => rows[0]),
      );

    it("creates a session that ends seven days later and finds it by its token's hash", async () => {
      expect(await create("token-1", at(0))).toEqual(at(7 * 86_400));
      expect(await lookUp("token-1", at(10))).toMatchObject({ user_id: userId, email: "session@example.com" });
      expect(await lookUp("token-unknown", at(10))).toBeUndefined();
    });

    it("ends a session unused for twelve hours, and keeps one in use", async () => {
      await create("token-idle", at(0));
      expect(await lookUp("token-idle", at(12 * 3_600))).toBeUndefined();
      await create("token-busy", at(0));
      for (let hour = 11; hour < 11 * 14; hour += 11) {
        expect(await lookUp("token-busy", at(hour * 3_600)), `hour ${hour}`).toBeDefined();
      }
    });

    it("finds a session without counting it as use when asked not to touch it", async () => {
      await create("token-watch", at(0));
      expect(await lookUp("token-watch", at(11 * 3_600), false)).toBeDefined();
      expect(await lookUp("token-watch", at(12 * 3_600), false)).toBeUndefined();
    });

    it("ends every session seven days after it began, in use or not", async () => {
      await create("token-week", at(0));
      for (let hour = 10; hour < 7 * 24; hour += 10) await lookUp("token-week", at(hour * 3_600));
      expect(await lookUp("token-week", at(7 * 86_400))).toBeUndefined();
    });

    it("revokes a session once", async () => {
      await create("token-out", at(0));
      const revoke = () =>
        db.tx("none", (q) =>
          q
            .query<{ revoked: boolean }>("SELECT auth_session_revoke($1, $2) AS revoked", [hex("token-out"), at(5)])
            .then(({ rows }) => rows[0]?.revoked),
        );
      expect(await revoke()).toBe(true);
      expect(await lookUp("token-out", at(6))).toBeUndefined();
      expect(await revoke()).toBe(false);
    });
  });

  describe("memberships", () => {
    let userId: string;

    beforeAll(async () => {
      await db.tx("none", (q) => issue(q, "member@example.com", "414141", at(0)));
      userId = (await db.tx("none", (q) => consume(q, "member@example.com", "414141", at(1))))?.user_id ?? "";
      await db.tx({ organizationId: orgA }, (q) =>
        q.query("INSERT INTO memberships (organization_id, user_id, role, created_at) VALUES ($1, $2, 'owner', $3)", [
          orgA,
          userId,
          at(2),
        ]),
      );
    });

    it("are seen by their own Organization only", async () => {
      const seen = (scope: Parameters<Db["tx"]>[0]) =>
        db.tx(scope, (q) => q.query("SELECT user_id FROM memberships").then(({ rows }) => rows.length));
      expect(await seen({ organizationId: orgA })).toBe(1);
      expect(await seen({ organizationId: orgB })).toBe(0);
      expect(await seen("none")).toBe(0);
      await expect(
        db.tx({ organizationId: orgB }, (q) =>
          q.query("INSERT INTO memberships (organization_id, user_id, role, created_at) VALUES ($1, $2, 'owner', $3)", [
            orgA,
            userId,
            at(3),
          ]),
        ),
      ).rejects.toThrow(/row-level security/);
    });

    it("refuses a role that does not exist yet", async () => {
      await expect(
        db.tx({ organizationId: orgB }, (q) =>
          q.query("INSERT INTO memberships (organization_id, user_id, role, created_at) VALUES ($1, $2, 'admin', $3)", [
            orgB,
            userId,
            at(3),
          ]),
        ),
      ).rejects.toThrow(/check constraint/);
    });

    it("lists a user's Organizations across tenants, through the definer function only", async () => {
      const { rows } = await db.tx("none", (q) =>
        q.query<{ organization_id: string; name: string; role: string }>(
          "SELECT organization_id, name, role FROM auth_user_memberships($1)",
          [userId],
        ),
      );
      expect(rows).toEqual([{ organization_id: orgA, name: "Organization A", role: "owner" }]);
      const { rows: user } = await db.tx("none", (q) =>
        q.query<{ id: string; email: string }>("SELECT id, email FROM auth_user($1)", [userId]),
      );
      expect(user).toEqual([{ id: userId, email: "member@example.com" }]);
    });

    it("lists an Organization's members with their addresses, to that Organization only", async () => {
      const members = (scope: Parameters<Db["tx"]>[0]) =>
        db.tx(scope, (q) =>
          q
            .query<{ user_id: string; email: string; role: string }>(
              "SELECT user_id, email, role FROM auth_organization_members()",
            )
            .then(({ rows }) => rows),
        );
      expect(await members({ organizationId: orgA })).toEqual([
        { user_id: userId, email: "member@example.com", role: "owner" },
      ]);
      expect(await members({ organizationId: orgB })).toEqual([]);
      expect(await members("none")).toEqual([]);
    });

    it("lets a member, and no other user, request the Organization's deletion", async () => {
      const request = (organizationId: string, requestedBy: string) =>
        db.tx({ organizationId }, (q) =>
          q.query("SELECT id FROM organization_deletion_request($1, $2, 'test', $3, $4)", [
            newId("del"),
            requestedBy,
            at(10),
            at(10 + 30 * 86_400),
          ]),
        );
      // A member of A only: B's deletion is not theirs to request.
      await expect(request(orgB, userId)).rejects.toThrow(/not an admin key or a member/);
      const { rows } = await request(orgA, userId);
      expect(rows).toHaveLength(1);
      await db.tx({ organizationId: orgA }, (q) => q.query("SELECT organization_deletion_cancel($1)", [at(11)]));
    });
  });

  describe("actors", () => {
    it("lets an audit entry, a containment and a safe mode name a user", async () => {
      const { rows } = await db.tx("none", (q) =>
        q.query<{ name: string; def: string }>(
          `SELECT conrelid::regclass::text || '.' || conname AS name, pg_get_constraintdef(oid) AS def
           FROM pg_constraint
           WHERE contype = 'c' AND (strpos(pg_get_constraintdef(oid), '^key_') > 0
             OR strpos(pg_get_constraintdef(oid), '^(key|') > 0)
             AND conrelid::regclass::text IN ('audit_entries', 'containments', 'allowlist_entries', 'patch_modes',
               'rules_of_engagement', 'campaigns', 'safe_modes', 'guard_switches', 'organization_deletions')`,
        ),
      );
      // Every actor column that took a key id takes a user id too.
      for (const row of rows) expect(row.def, row.name).toMatch(/usr\)?_/);
      expect(rows.length).toBeGreaterThanOrEqual(10);
    });
  });
});
