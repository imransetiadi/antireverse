import type { Environment } from "@antireverse/protocol";
import type { GeneratedKey } from "@antireverse/protocol/server";
import { hashKey } from "@antireverse/protocol/server";
import type { Principal } from "../auth/authenticate.ts";
import type { Queryable } from "../db/db.ts";

export type NewKey = { id: string; organizationId: string; generated: GeneratedKey } & (
  | { kind: "admin" }
  | { kind: "shield"; appId: string; environment: Environment }
);

/** Stores a key as its SHA-256 hash plus the two display fragments. The key itself is not stored. */
export async function insertKey(q: Queryable, key: NewKey): Promise<void> {
  await q.query(
    `INSERT INTO api_keys (id, organization_id, kind, app_id, environment, key_hash, prefix, last4)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
    [
      key.id,
      key.organizationId,
      key.kind,
      key.kind === "shield" ? key.appId : null,
      key.kind === "shield" ? key.environment : null,
      hashKey(key.generated.key),
      key.generated.prefix,
      key.generated.last4,
    ],
  );
}

interface LookupRow {
  key_id: string;
  organization_id: string;
  kind: "admin" | "shield";
  app_id: string | null;
  environment: Environment | null;
}

/**
 * The principal of the key with this hash, or null when there is none, it was revoked or it expired at `at` (the API's
 * clock). Needs no tenant.
 */
export async function findActiveKey(q: Queryable, keyHash: string, at: Date): Promise<Principal | null> {
  const { rows } = await q.query<LookupRow>("SELECT * FROM auth_lookup_key($1, $2)", [keyHash, at]);
  const row = rows[0];
  if (row === undefined) return null;
  if (row.kind === "admin") {
    return {
      kind: "admin",
      organizationId: row.organization_id,
      actor: { kind: "admin_key", keyId: row.key_id },
      actorId: row.key_id,
      // Slice 26g: an admin key made for one App acts like a Member with an admin grant on it.
      ...(row.app_id === null ? {} : { role: "member" as const }),
    };
  }
  if (row.app_id === null || row.environment === null) return null;
  return {
    kind: "shield",
    keyId: row.key_id,
    organizationId: row.organization_id,
    appId: row.app_id,
    environment: row.environment,
  };
}

// --- Slice 24c2: the API keys page ----------------------------------------------------------------------------------

export interface KeyRow {
  id: string;
  kind: "admin" | "shield";
  name: string | null;
  prefix: string;
  last4: string;
  appId: string | null;
  environment: Environment | null;
  createdAt: Date;
  createdBy: string | null;
  expiresAt: Date | null;
  revokedAt: Date | null;
}

interface KeyDbRow {
  id: string;
  kind: "admin" | "shield";
  name: string | null;
  prefix: string;
  last4: string;
  app_id: string | null;
  environment: Environment | null;
  created_at: Date;
  created_by: string | null;
  expires_at: Date | null;
  revoked_at: Date | null;
}

const KEY_COLUMNS =
  "id, kind, name, prefix, last4, app_id, environment, created_at, created_by, expires_at, revoked_at";

const keyRow = (row: KeyDbRow): KeyRow => ({
  id: row.id,
  kind: row.kind,
  name: row.name,
  prefix: row.prefix,
  last4: row.last4,
  appId: row.app_id,
  environment: row.environment,
  createdAt: row.created_at,
  createdBy: row.created_by,
  expiresAt: row.expires_at,
  revokedAt: row.revoked_at,
});

/** Every key of the transaction's Organization, newest first. Never the key or its hash. */
export async function listKeys(q: Queryable): Promise<KeyRow[]> {
  const { rows } = await q.query<KeyDbRow>(`SELECT ${KEY_COLUMNS} FROM api_keys ORDER BY created_at DESC, id DESC`);
  return rows.map(keyRow);
}

/**
 * Makes an admin key named by a member, unless the Organization already has `limit` active admin keys (not revoked,
 * not expired at `at`). The Organization's row is locked first, so two makers cannot both take the last place.
 */
export async function createNamedAdminKey(
  q: Queryable,
  input: {
    id: string;
    organizationId: string;
    generated: GeneratedKey;
    name: string;
    createdBy: string;
    at: Date;
    expiresAt: Date | null;
    limit: number;
    /** Slice 26g: the App the key is for; absent: the whole Organization. */
    appId?: string | undefined;
  },
): Promise<KeyRow | "limit"> {
  await q.query("SELECT 1 FROM organizations WHERE id = $1 FOR UPDATE", [input.organizationId]);
  const { rows: counted } = await q.query<{ n: number }>(
    `SELECT count(*)::int AS n FROM api_keys
     WHERE kind = 'admin' AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > $1)`,
    [input.at],
  );
  if ((counted[0]?.n ?? 0) >= input.limit) return "limit";
  const { rows } = await q.query<KeyDbRow>(
    `INSERT INTO api_keys (id, organization_id, kind, key_hash, prefix, last4, created_at, name, created_by, expires_at, app_id)
     VALUES ($1, $2, 'admin', $3, $4, $5, $6, $7, $8, $9, $10)
     RETURNING ${KEY_COLUMNS}`,
    [
      input.id,
      input.organizationId,
      hashKey(input.generated.key),
      input.generated.prefix,
      input.generated.last4,
      input.at,
      input.name,
      input.createdBy,
      input.expiresAt,
      input.appId ?? null,
    ],
  );
  return keyRow(rows[0] as KeyDbRow);
}

/** Revokes an admin key that is not revoked yet; the key as it was, or null when there is no such key to revoke. */
export async function revokeAdminKey(q: Queryable, id: string, by: string, at: Date): Promise<KeyRow | null> {
  const { rows } = await q.query<KeyDbRow>(
    `UPDATE api_keys SET revoked_at = $2, revoked_by = $3
     WHERE id = $1 AND kind = 'admin' AND revoked_at IS NULL
     RETURNING ${KEY_COLUMNS}`,
    [id, at, by],
  );
  return rows[0] === undefined ? null : keyRow(rows[0]);
}
