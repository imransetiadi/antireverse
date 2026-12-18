import { createHash } from "node:crypto";
import { newId } from "@antireverse/protocol/server";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { type Db, openDb, type Queryable } from "../src/db/db.ts";

// Slice 24b, step B: the passkey, challenge and step-up tables of migration 0054. Like the other identity tables the
// request role has no grant on them; each question has one definer function, bound to the user it is asked for.

vi.setConfig({ testTimeout: 30_000, hookTimeout: 30_000 });

const hex = (value: string): string => createHash("sha256").update(value).digest("hex");
const T0 = new Date("2026-12-18T08:00:00.000Z");
const at = (seconds: number): Date => new Date(T0.getTime() + seconds * 1_000);

describe("passkeys (migration 0054)", () => {
  let db: Db;

  async function makeUser(email: string): Promise<string> {
    const code = "123456";
    return db.tx("none", async (q: Queryable) => {
      await q.query("SELECT auth_code_issue($1, $2, $3, 600, 5, 1000, '203.0.113.0/24', 1000, 1000)", [
        email,
        hex(`${email}/${code}`),
        T0,
      ]);
      const { rows } = await q.query<{ user_id: string }>("SELECT * FROM auth_code_consume($1, $2, $3, 5, $4)", [
        email,
        hex(`${email}/${code}`),
        T0,
        newId("usr"),
      ]);
      return (rows[0] as { user_id: string }).user_id;
    });
  }

  const add = (q: Queryable, userId: string, credential: string, name = "Laptop", max = 10, now = T0) =>
    q
      .query<{ outcome: string }>("SELECT auth_passkey_add($1, $2, $3, $4, $5, $6, $7, $8) AS outcome", [
        newId("pk"),
        userId,
        credential,
        "spki-key",
        0,
        name,
        now,
        max,
      ])
      .then(({ rows }) => rows[0]?.outcome);

  beforeAll(async () => {
    db = await openDb();
  });
  afterAll(async () => {
    await db.close();
  });

  it("gives the request role no direct access to the new tables", async () => {
    const { rows } = await db.tx("none", (q) =>
      q.query<{ has: boolean }>(
        `SELECT has_table_privilege('ar_app', t, p) AS has
         FROM unnest(ARRAY['passkeys', 'webauthn_challenges']) AS t,
              unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE']) AS p`,
      ),
    );
    expect(rows.filter((row) => row.has)).toEqual([]);
  });

  it("adds, lists and removes a user's own passkeys, refusing a duplicate and a limit", async () => {
    const user = await makeUser("pk-a@example.com");
    const other = await makeUser("pk-b@example.com");
    await db.tx("none", async (q) => {
      expect(await add(q, user, "cred-1")).toBe("added");
      expect(await add(q, user, "cred-1")).toBe("duplicate");
      expect(await add(q, other, "cred-1")).toBe("duplicate");
      expect(await add(q, user, "cred-2", "Phone", 2)).toBe("added");
      expect(await add(q, user, "cred-3", "Key", 2)).toBe("limit");
      const { rows } = await q.query<{ id: string; name: string }>("SELECT * FROM auth_passkey_list($1)", [user]);
      expect(rows.map((row) => row.name).sort()).toEqual(["Laptop", "Phone"]);
      expect((await q.query("SELECT * FROM auth_passkey_list($1)", [other])).rows).toEqual([]);
      const id = rows[0]?.id;
      // Another user cannot remove it; the owner can, once.
      expect((await q.query<{ r: boolean }>("SELECT auth_passkey_remove($1, $2) AS r", [other, id])).rows[0]?.r).toBe(
        false,
      );
      expect((await q.query<{ r: boolean }>("SELECT auth_passkey_remove($1, $2) AS r", [user, id])).rows[0]?.r).toBe(
        true,
      );
      expect((await q.query<{ r: boolean }>("SELECT auth_passkey_remove($1, $2) AS r", [user, id])).rows[0]?.r).toBe(
        false,
      );
    });
  });

  it("finds a credential only for its own user, and advances its counter once", async () => {
    const user = await makeUser("pk-c@example.com");
    const other = await makeUser("pk-d@example.com");
    await db.tx("none", async (q) => {
      await add(q, user, "cred-find");
      const found = (
        await q.query<{ id: string; public_key: string; sign_count: string }>(
          "SELECT * FROM auth_passkey_find($1, $2)",
          [user, "cred-find"],
        )
      ).rows[0];
      expect(found).toMatchObject({ public_key: "spki-key" });
      expect((await q.query("SELECT * FROM auth_passkey_find($1, $2)", [other, "cred-find"])).rows).toEqual([]);
      const use = async (old: number, next: number) =>
        (
          await q.query<{ r: boolean }>("SELECT auth_passkey_use($1, $2, $3, $4, $5) AS r", [
            user,
            found?.id,
            old,
            next,
            at(5),
          ])
        ).rows[0]?.r;
      expect(await use(0, 4)).toBe(true);
      // A replay of the same counter reads the old value: refused.
      expect(await use(0, 4)).toBe(false);
      expect(await use(4, 9)).toBe(true);
    });
  });

  it("keeps one challenge per user and purpose, good for its time, spent once", async () => {
    const user = await makeUser("pk-e@example.com");
    await db.tx("none", async (q) => {
      const issue = (challenge: string, now: Date) =>
        q.query("SELECT auth_challenge_issue($1, 'register', $2, $3, 300)", [user, challenge, now]);
      const consume = async (challenge: string, now: Date) =>
        (
          await q.query<{ r: boolean }>("SELECT auth_challenge_consume($1, 'register', $2, $3) AS r", [
            user,
            challenge,
            now,
          ])
        ).rows[0]?.r;
      await issue("one", at(0));
      await issue("two", at(1));
      expect(await consume("one", at(2))).toBe(false);
      expect(await consume("two", at(2))).toBe(true);
      expect(await consume("two", at(3))).toBe(false);
      await issue("three", at(10));
      expect(await consume("three", at(10 + 301))).toBe(false);
    });
  });

  it("marks a session stepped up for a window, and not after it ends", async () => {
    const user = await makeUser("pk-f@example.com");
    const sessionId = newId("ses");
    await db.tx("none", async (q) => {
      await q.query("SELECT auth_session_create($1, $2, $3, $4, 604800)", [sessionId, user, hex("token"), T0]);
      const stepped = async (now: Date) =>
        (await q.query<{ r: boolean }>("SELECT auth_session_stepped_up($1, $2, 600) AS r", [sessionId, now])).rows[0]
          ?.r;
      expect(await stepped(at(1))).toBe(false);
      await q.query("SELECT auth_session_step_up($1, $2)", [sessionId, at(10)]);
      expect(await stepped(at(20))).toBe(true);
      expect(await stepped(at(10 + 601))).toBe(false);
      await q.query("SELECT auth_session_revoke($1, $2)", [hex("token"), at(30)]);
      expect(await stepped(at(31))).toBe(false);
    });
  });
});
