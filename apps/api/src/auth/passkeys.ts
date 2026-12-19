import { AUTH_LIMITS } from "@antireverse/protocol";
import { newId } from "@antireverse/protocol/server";
import type { Db } from "../db/db.ts";

// Slice 24b: the passkey, challenge and step-up questions of migration 0054, each through its definer function and
// bound to the user it is asked for. A passkey is its credential id and its public key; nothing secret exists here.

export interface PasskeyRow {
  id: string;
  name: string;
  credentialId: string;
  createdAt: Date;
  lastUsedAt: Date | null;
}

export type ChallengePurpose = "register" | "step-up";

export async function addPasskey(
  db: Db,
  input: { userId: string; credentialId: string; publicKey: string; signCount: number; name: string; at: Date },
): Promise<{ outcome: "added"; id: string } | { outcome: "duplicate" | "limit" }> {
  const id = newId("pk");
  const outcome = await db.tx("none", async (q) => {
    const { rows } = await q.query<{ outcome: "added" | "duplicate" | "limit" }>(
      "SELECT auth_passkey_add($1, $2, $3, $4, $5, $6, $7, $8) AS outcome",
      [
        id,
        input.userId,
        input.credentialId,
        input.publicKey,
        input.signCount,
        input.name,
        input.at,
        AUTH_LIMITS.passkeysPerUser,
      ],
    );
    return rows[0]?.outcome ?? "limit";
  });
  return outcome === "added" ? { outcome, id } : { outcome };
}

export async function listPasskeys(db: Db, userId: string): Promise<PasskeyRow[]> {
  return db.tx("none", async (q) => {
    const { rows } = await q.query<{
      id: string;
      name: string;
      credential_id: string;
      created_at: Date;
      last_used_at: Date | null;
    }>("SELECT * FROM auth_passkey_list($1)", [userId]);
    return rows.map((row) => ({
      id: row.id,
      name: row.name,
      credentialId: row.credential_id,
      createdAt: row.created_at,
      lastUsedAt: row.last_used_at,
    }));
  });
}

export async function removePasskey(db: Db, userId: string, id: string): Promise<boolean> {
  return db.tx("none", async (q) => {
    const { rows } = await q.query<{ r: boolean }>("SELECT auth_passkey_remove($1, $2) AS r", [userId, id]);
    return rows[0]?.r === true;
  });
}

/** Slice 24k: what a reset of a member's passkeys did. */
export type PasskeyReset =
  | { outcome: "reset"; passkeysRemoved: number; sessionsEnded: number }
  | { outcome: "not-member" | "other-organization" };

/**
 * Removes every passkey of the user and ends their live sessions, but only for a person whose one membership is in
 * `organizationId` (a passkey is the person's: with another Organization the reset would reach into it).
 */
export async function resetPasskeys(db: Db, organizationId: string, userId: string, at: Date): Promise<PasskeyReset> {
  return db.tx("none", async (q) => {
    const { rows } = await q.query<{ outcome: string; passkeys_removed: number; sessions_ended: number }>(
      "SELECT outcome, passkeys_removed, sessions_ended FROM auth_passkeys_reset($1, $2, $3)",
      [organizationId, userId, at],
    );
    const row = rows[0];
    if (row?.outcome === "reset") {
      return { outcome: "reset", passkeysRemoved: row.passkeys_removed, sessionsEnded: row.sessions_ended };
    }
    return { outcome: row?.outcome === "other-organization" ? "other-organization" : "not-member" };
  });
}

export interface StoredCredential {
  id: string;
  publicKey: string;
  signCount: number;
}

/** The user's own credential with this id, or null. */
export async function findCredential(db: Db, userId: string, credentialId: string): Promise<StoredCredential | null> {
  return db.tx("none", async (q) => {
    const { rows } = await q.query<{ id: string; public_key: string; sign_count: string }>(
      "SELECT * FROM auth_passkey_find($1, $2)",
      [userId, credentialId],
    );
    const row = rows[0];
    return row === undefined ? null : { id: row.id, publicKey: row.public_key, signCount: Number(row.sign_count) };
  });
}

/** Records a use if the stored counter is still `oldCount`; false when another use got there first. */
export async function useCredential(
  db: Db,
  input: { userId: string; id: string; oldCount: number; newCount: number; at: Date },
): Promise<boolean> {
  return db.tx("none", async (q) => {
    const { rows } = await q.query<{ r: boolean }>("SELECT auth_passkey_use($1, $2, $3, $4, $5) AS r", [
      input.userId,
      input.id,
      input.oldCount,
      input.newCount,
      input.at,
    ]);
    return rows[0]?.r === true;
  });
}

export async function issueChallenge(
  db: Db,
  userId: string,
  purpose: ChallengePurpose,
  challenge: string,
  at: Date,
): Promise<void> {
  await db.tx("none", (q) =>
    q.query("SELECT auth_challenge_issue($1, $2, $3, $4, $5)", [
      userId,
      purpose,
      challenge,
      at,
      AUTH_LIMITS.challengeTtlSeconds,
    ]),
  );
}

/** Spends the challenge if it is the user's open one for the purpose and still good. */
export async function consumeChallenge(
  db: Db,
  userId: string,
  purpose: ChallengePurpose,
  challenge: string,
  at: Date,
): Promise<boolean> {
  return db.tx("none", async (q) => {
    const { rows } = await q.query<{ r: boolean }>("SELECT auth_challenge_consume($1, $2, $3, $4) AS r", [
      userId,
      purpose,
      challenge,
      at,
    ]);
    return rows[0]?.r === true;
  });
}

// --- Slice 24g: sign-in challenges (migration 0057), tied to no one ---------------------------------------------

/** How many sign-in challenges may be open at once: the route is public, so the table must not grow without bound. */
const LOGIN_CHALLENGES_MAX = 5_000;

/** Live sign-in challenges one client network may hold (slice 24j); the challenge lives five minutes. */
export const LOGIN_CHALLENGES_PER_CLIENT = 30;

/** Stores a sign-in challenge; false when too many are open, in all or for this client network. */
export async function issueLoginChallenge(db: Db, challenge: string, at: Date, client: string): Promise<boolean> {
  return db.tx("none", async (q) => {
    const { rows } = await q.query<{ ok: boolean }>("SELECT auth_login_challenge_issue($1, $2, $3, $4, $5, $6) AS ok", [
      challenge,
      at,
      AUTH_LIMITS.challengeTtlSeconds,
      LOGIN_CHALLENGES_MAX,
      client,
      LOGIN_CHALLENGES_PER_CLIENT,
    ]);
    return rows[0]?.ok === true;
  });
}

/** Spends a sign-in challenge if it is open and still good. */
export async function consumeLoginChallenge(db: Db, challenge: string, at: Date): Promise<boolean> {
  return db.tx("none", async (q) => {
    const { rows } = await q.query<{ ok: boolean }>("SELECT auth_login_challenge_consume($1, $2) AS ok", [
      challenge,
      at,
    ]);
    return rows[0]?.ok === true;
  });
}
