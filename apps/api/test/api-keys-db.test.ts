import { newId } from "@antireverse/protocol/server";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { type Db, openDb } from "../src/db/db.ts";

// Slice 24c2, step A: migration 0053. Admin keys gain a name, an expiry and who made and revoked them; the lookup
// that authenticates a key refuses an expired key as it refuses a revoked one, by the time it is given.

vi.setConfig({ testTimeout: 30_000, hookTimeout: 30_000 });

const T0 = new Date("2026-12-18T08:00:00.000Z");
const at = (seconds: number): Date => new Date(T0.getTime() + seconds * 1_000);
const hash = (n: number): string => n.toString(16).padStart(64, "0");

describe("API keys (migration 0053)", () => {
  let db: Db;
  let org: string;
  const insert = (id: string, keyHash: string, extra: { name?: string; expires?: Date } = {}) =>
    db.tx({ organizationId: org }, (q) =>
      q.query(
        "INSERT INTO api_keys (id, organization_id, kind, key_hash, prefix, last4, name, expires_at) VALUES ($1, $2, 'admin', $3, 'aro_ab', 'wxyz', $4, $5)",
        [id, org, keyHash, extra.name ?? null, extra.expires ?? null],
      ),
    );
  const lookUp = (keyHash: string, now: Date) =>
    db.tx("none", (q) =>
      q
        .query<{ key_id: string }>("SELECT key_id FROM auth_lookup_key($1, $2)", [keyHash, now])
        .then(({ rows }) => rows[0]?.key_id),
    );

  beforeAll(async () => {
    db = await openDb();
    org = newId("org");
    await db.tx({ organizationId: org }, (q) =>
      q.query("INSERT INTO organizations (id, name) VALUES ($1, 'Acme')", [org]),
    );
  });

  afterAll(async () => {
    await db.close();
  });

  it("finds a key without an expiry at any time, and a key with one until it ends", async () => {
    const forever = `key_${"1".repeat(24)}`;
    const timed = `key_${"2".repeat(24)}`;
    await insert(forever, hash(1));
    await insert(timed, hash(2), { name: "CI", expires: at(100) });
    expect(await lookUp(hash(1), at(1_000_000))).toBe(forever);
    expect(await lookUp(hash(2), at(99))).toBe(timed);
    expect(await lookUp(hash(2), at(100))).toBeUndefined();
    expect(await lookUp(hash(2), at(101))).toBeUndefined();
  });

  it("refuses a revoked key, and records who made and revoked it", async () => {
    const id = `key_${"3".repeat(24)}`;
    const owner = newId("usr");
    await insert(id, hash(3));
    await db.tx({ organizationId: org }, (q) =>
      q.query("UPDATE api_keys SET created_by = $2 WHERE id = $1", [id, owner]),
    );
    expect(await lookUp(hash(3), at(1))).toBe(id);
    await db.tx({ organizationId: org }, (q) =>
      q.query("UPDATE api_keys SET revoked_at = $2, revoked_by = $3 WHERE id = $1", [id, at(5), owner]),
    );
    expect(await lookUp(hash(3), at(6))).toBeUndefined();
  });

  it("keeps the one-argument lookup, which judges expiry by the database's own clock", async () => {
    const id = `key_${"4".repeat(24)}`;
    await insert(id, hash(4), { expires: new Date(Date.now() - 60_000) });
    const live = `key_${"5".repeat(24)}`;
    await insert(live, hash(5), { expires: new Date(Date.now() + 3_600_000) });
    const one = (keyHash: string) =>
      db.tx("none", (q) =>
        q
          .query<{ key_id: string }>("SELECT key_id FROM auth_lookup_key($1)", [keyHash])
          .then(({ rows }) => rows[0]?.key_id),
      );
    expect(await one(hash(4))).toBeUndefined();
    expect(await one(hash(5))).toBe(live);
  });

  it("refuses a name that is empty or too long", async () => {
    const run = (name: string | null) =>
      db.tx({ organizationId: org }, (q) =>
        q.query(
          "INSERT INTO api_keys (id, organization_id, kind, key_hash, prefix, last4, name) VALUES ($1, $2, 'admin', $3, 'aro_ab', 'wxyz', $4)",
          [
            `key_${Math.random().toString(16).slice(2).padEnd(24, "0").slice(0, 24)}`,
            org,
            hash(Math.floor(Math.random() * 1e9) + 100),
            name,
          ],
        ),
      );
    await expect(run("")).rejects.toThrow(/check constraint/);
    await expect(run("x".repeat(65))).rejects.toThrow(/check constraint/);
    await run("x".repeat(64));
  });
});
