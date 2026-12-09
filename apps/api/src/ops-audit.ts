import {
  AUDIT_GENESIS_HASH,
  type OpsAuditAction,
  type OpsAuditEntry,
  type OpsAuditTargetKind,
  type OpsAuditVerifyResponse,
} from "@antireverse/protocol";
import { newId, opsAuditHash } from "@antireverse/protocol/server";
import { cleanSummary } from "./audit.ts";
import type { Db, Queryable } from "./db/db.ts";

// The operator chain (slice 18i, step A; D-205). Every operator switch calls `opsAudit` inside the transaction of its
// change, both ways: the entry commits with the switch or not at all. The head row is locked first
// (`ops_audit_head_lock()`), so concurrent switches get consecutive `seq` values; the database's trigger refuses an
// entry that does not follow the head and moves the head (migration 0049). The tables are owner-only: every read and
// write goes through the definer functions of that migration, in a transaction without a tenant.

/** What an operator-chain entry says about a switch. The actor is always the operator. */
export interface OpsAuditChange {
  action: OpsAuditAction;
  target: { kind: OpsAuditTargetKind; id: string };
  organizationId?: string | undefined;
  appId?: string | undefined;
  /** The operator's reason: every operator switch takes one. */
  reason: string;
  /** Short and without secrets: identifiers and counts. */
  summary: string;
  requestId: string;
  at: Date;
}

interface HeadRow {
  seq: string | number;
  hash: string;
}

/**
 * Appends one entry to the operator chain, in the caller's transaction. Throws when it cannot: the transaction then
 * rolls back, switch included.
 */
export async function opsAudit(q: Queryable, change: OpsAuditChange): Promise<OpsAuditEntry> {
  const { rows } = await q.query<HeadRow>("SELECT seq, hash FROM ops_audit_head_lock()");
  const head = rows[0];
  if (head === undefined) throw new Error("The operator chain's head is missing.");
  const unhashed: Omit<OpsAuditEntry, "hash"> = {
    id: newId("opa"),
    seq: Number(head.seq) + 1,
    at: change.at.toISOString(),
    action: change.action,
    ...(change.organizationId === undefined ? {} : { organization_id: change.organizationId }),
    ...(change.appId === undefined ? {} : { app_id: change.appId }),
    target: change.target,
    reason: change.reason,
    summary: cleanSummary(change.summary),
    request_id: change.requestId,
    prev_hash: head.hash,
  };
  const entry: OpsAuditEntry = { ...unhashed, hash: opsAuditHash(unhashed) };
  await q.query("SELECT ops_audit_append($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)", [
    entry.id,
    entry.seq,
    change.at,
    entry.action,
    entry.organization_id ?? null,
    entry.app_id ?? null,
    entry.target.kind,
    entry.target.id,
    entry.reason,
    entry.summary,
    entry.request_id,
    entry.prev_hash,
    entry.hash,
  ]);
  return entry;
}

// --- Reading ---------------------------------------------------------------------------------------------------

interface EntryRow {
  id: string;
  seq: string | number;
  at: Date;
  action: string;
  org_id: string | null;
  app_id: string | null;
  target_kind: string;
  target_id: string;
  reason: string;
  summary: string;
  request_id: string;
  prev_hash: string;
  hash: string;
}

const COLUMNS = `id, seq, at, action, org_id, app_id, target_kind, target_id, reason, summary,
  request_id::text AS request_id, prev_hash, hash`;

/** A stored row as the protocol's entry. Optional members that are null are left out (the hash covers no null). */
function toEntry(row: EntryRow): OpsAuditEntry {
  return {
    id: row.id,
    seq: Number(row.seq),
    at: row.at.toISOString(),
    action: row.action as OpsAuditAction,
    ...(row.org_id === null ? {} : { organization_id: row.org_id }),
    ...(row.app_id === null ? {} : { app_id: row.app_id }),
    target: { kind: row.target_kind as OpsAuditTargetKind, id: row.target_id },
    reason: row.reason,
    summary: row.summary,
    request_id: row.request_id,
    prev_hash: row.prev_hash,
    hash: row.hash,
  };
}

/** Entries with a lower `seq` than `beforeSeq` (all when undefined), newest first. */
export async function listOpsAudit(
  q: Queryable,
  beforeSeq: number | undefined,
  limit: number,
): Promise<OpsAuditEntry[]> {
  const { rows } = await q.query<EntryRow>(`SELECT ${COLUMNS} FROM ops_audit_before($1, $2)`, [
    beforeSeq ?? null,
    limit,
  ]);
  return rows.map(toEntry);
}

/** Entries with `after < seq <= upto`, oldest first, at most `limit`. */
export async function opsAuditAfter(
  q: Queryable,
  after: number,
  limit: number,
  upto: number,
): Promise<OpsAuditEntry[]> {
  const { rows } = await q.query<EntryRow>(`SELECT ${COLUMNS} FROM ops_audit_after($1, $2, $3)`, [after, limit, upto]);
  return rows.map(toEntry);
}

export async function opsAuditHead(q: Queryable): Promise<{ seq: number; hash: string }> {
  const { rows } = await q.query<HeadRow>("SELECT seq, hash FROM ops_audit_head_read()");
  const head = rows[0];
  return head === undefined ? { seq: 0, hash: AUDIT_GENESIS_HASH } : { seq: Number(head.seq), hash: head.hash };
}

/** Entries read per transaction while verifying. */
export const OPS_AUDIT_PAGE = 500;

/** True when the stored entry's hash is the hash of its members. An entry that no longer validates is broken. */
function hashHolds(entry: OpsAuditEntry): boolean {
  const { hash, ...rest } = entry;
  try {
    return opsAuditHash(rest) === hash;
  } catch {
    return false;
  }
}

/** Lets other requests run between two pages. */
const yieldToOthers = () => new Promise<void>((resolve) => setImmediate(resolve));

/**
 * Recomputes the operator chain from the first entry up to the head read first, in pages of `OPS_AUDIT_PAGE`, one
 * transaction each, as `GET /v1/audit/verify` does for an Organization: the first seq at which it no longer holds (an
 * entry missing, altered or out of chain, a head beyond the last entry, or an entry beyond the head), or null.
 */
export async function verifyOpsAudit(db: Db, now: Date): Promise<OpsAuditVerifyResponse> {
  const head = await db.tx("none", (q) => opsAuditHead(q));
  let expected = 1;
  let prev = AUDIT_GENESIS_HASH;
  let entries = 0;
  let broken: number | null = null;
  let after = 0;
  while (after < head.seq) {
    await yieldToOthers();
    const page = await db.tx("none", (q) => opsAuditAfter(q, after, OPS_AUDIT_PAGE, head.seq));
    for (const entry of page) {
      entries++;
      if (broken !== null) continue;
      if (entry.seq === expected && entry.prev_hash === prev && hashHolds(entry)) {
        prev = entry.hash;
        expected++;
      } else {
        broken = expected;
      }
    }
    const last = page.at(-1);
    if (page.length < OPS_AUDIT_PAGE || last === undefined) break;
    after = last.seq;
  }
  const beyond = await db.tx("none", async (q) => {
    const { rows } = await q.query<{ n: string | number }>("SELECT ops_audit_count_after($1) AS n", [head.seq]);
    return Number(rows[0]?.n ?? 0);
  });
  entries += beyond;
  const verified = expected - 1;
  if (broken === null) {
    if (head.seq > verified) broken = verified + 1;
    else if (head.hash !== prev) broken = verified === 0 ? 1 : verified;
    else if (beyond > 0) broken = head.seq + 1;
  }
  return {
    verify: { valid: broken === null, entries, last_seq: head.seq, first_broken_seq: broken },
    head: { seq: head.seq, hash: head.hash, at: now.toISOString() },
  };
}
