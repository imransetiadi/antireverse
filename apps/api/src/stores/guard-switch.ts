import type { AppGuardSwitch, GlobalGuardSwitch, GuardLevel, SwitchActor } from "@antireverse/protocol";
import type { Queryable } from "../db/db.ts";

// The Guard kill switch (slice 18i, step D; D-202, D-203; migration 0049). `guard_switches`: one row per App whose level
// was ever set, its level now (a row at `on` stays); tenant transactions, row-level security. The global level is the
// operator's, reached through 0049's definer functions in any transaction. The App's effective level is the stricter of
// its own and the global one (the global one never for a system Organization, as D-201).

/** Who sets an App's level: an admin key (by its id), or the operator. */
export type GuardActor = { kind: "admin_key"; keyId: string } | { kind: "operator" };

const STRICTNESS: Readonly<Record<GuardLevel, number>> = { on: 0, integrity_off: 1, off: 2 };

/** The stricter of two levels. */
export function stricterLevel(a: GuardLevel, b: GuardLevel): GuardLevel {
  return STRICTNESS[a] >= STRICTNESS[b] ? a : b;
}

interface Row {
  app_id: string;
  level: GuardLevel;
  since: Date;
  reason: string;
  actor_kind: "admin_key" | "operator";
  actor_key_id: string | null;
  held_by: "admin_key" | "operator";
}

const COLUMNS = "app_id, level, since, reason, actor_kind, actor_key_id, held_by";

/** The App's own switch while not on; null at `on`. */
function toSwitch(row: Row): AppGuardSwitch | null {
  if (row.level === "on") return null;
  const actor: SwitchActor =
    row.actor_kind === "admin_key" ? { kind: "admin_key", key_id: row.actor_key_id as string } : { kind: "operator" };
  return {
    app_id: row.app_id,
    level: row.level,
    since: row.since.toISOString(),
    reason: row.reason,
    actor,
    held_by: row.held_by,
  };
}

/** The App's own row: its level (`on` without one) and who holds it. Locks it with `lock`. */
async function ownRow(q: Queryable, organizationId: string, appId: string, lock: boolean): Promise<Row | null> {
  const { rows } = await q.query<Row>(
    `SELECT ${COLUMNS} FROM guard_switches WHERE organization_id = $1 AND app_id = $2${lock ? " FOR UPDATE" : ""}`,
    [organizationId, appId],
  );
  return rows[0] ?? null;
}

/** The App's own switch while not on, or null. Tenant transaction. */
export async function appGuardSwitch(
  q: Queryable,
  organizationId: string,
  appId: string,
): Promise<AppGuardSwitch | null> {
  const row = await ownRow(q, organizationId, appId, false);
  return row === null ? null : toSwitch(row);
}

/** The Organization's Apps whose own switch is not on, oldest first. Tenant transaction. */
export async function listAppGuardSwitches(q: Queryable, organizationId: string): Promise<AppGuardSwitch[]> {
  const { rows } = await q.query<Row>(
    `SELECT ${COLUMNS} FROM guard_switches WHERE organization_id = $1 AND level <> 'on' ORDER BY since, app_id`,
    [organizationId],
  );
  return rows.map(toSwitch).filter((entry): entry is AppGuardSwitch => entry !== null);
}

export interface GuardSwitchOutcome {
  /** The level before the request. */
  previous: GuardLevel;
  /** Whether the level changed. */
  changed: boolean;
  /** An admin key asked to change a level the operator holds: refused, nothing changed. */
  held: boolean;
  /**
   * The operator asked for the level an admin key had set (not `on`): the level stays, the hold becomes the operator's
   * (as D-210, review L1). `changed` is true: the hold is a change, audited in both chains.
   */
  tookOver?: true;
  /** The App's own switch after the request; null at `on`. */
  state: AppGuardSwitch | null;
}

/**
 * Sets the App's own level in the caller's transaction, whose tenant is the App's Organization. A request for the level
 * in force changes nothing. A level the operator set (not `on`) is the operator's to change: the admin key's request is
 * refused (`held`). Writes no audit entry: the caller does.
 */
export async function setAppGuardLevel(
  q: Queryable,
  scope: { organizationId: string; appId: string },
  change: { level: GuardLevel; at: Date; reason: string; actor: GuardActor },
): Promise<GuardSwitchOutcome> {
  const current = await ownRow(q, scope.organizationId, scope.appId, true);
  const previous: GuardLevel = current?.level ?? "on";
  const state = current === null ? null : toSwitch(current);
  if (change.actor.kind === "admin_key" && current !== null && previous !== "on" && current.held_by === "operator") {
    return { previous, changed: false, held: true, state };
  }
  if (previous === change.level) {
    const takeOver =
      change.actor.kind === "operator" && current !== null && previous !== "on" && current.held_by !== "operator";
    if (!takeOver) return { previous, changed: false, held: false, state };
    // The level and its `since` stay; the actor, the reason and the hold become the operator's.
    const { rows } = await q.query<Row>(
      `UPDATE guard_switches SET reason = $3, actor_kind = 'operator', actor_key_id = NULL, held_by = 'operator'
       WHERE organization_id = $1 AND app_id = $2 RETURNING ${COLUMNS}`,
      [scope.organizationId, scope.appId, change.reason],
    );
    const row = rows[0];
    if (row === undefined) throw new Error("Guard switch: the row to take over is gone.");
    return { previous, changed: true, held: false, tookOver: true, state: toSwitch(row) };
  }
  const keyId = change.actor.kind === "admin_key" ? change.actor.keyId : null;
  const { rows } = await q.query<Row>(
    `INSERT INTO guard_switches (organization_id, app_id, level, since, reason, actor_kind, actor_key_id, held_by)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $6)
     ON CONFLICT (organization_id, app_id) DO UPDATE SET level = EXCLUDED.level, since = EXCLUDED.since,
       reason = EXCLUDED.reason, actor_kind = EXCLUDED.actor_kind, actor_key_id = EXCLUDED.actor_key_id,
       held_by = EXCLUDED.held_by
     RETURNING ${COLUMNS}`,
    [scope.organizationId, scope.appId, change.level, change.at, change.reason, change.actor.kind, keyId],
  );
  const row = rows[0];
  if (row === undefined) throw new Error("Guard switch: neither inserted nor updated.");
  return { previous, changed: true, held: false, state: toSwitch(row) };
}

function toGlobal(row: { level: GuardLevel; since: Date; reason: string }): GlobalGuardSwitch | null {
  if (row.level === "on") return null;
  return { level: row.level, since: row.since.toISOString(), reason: row.reason, actor: { kind: "operator" } };
}

/**
 * The global switch as it applies to an Organization: null when on, and always for an exempt (system) Organization.
 * `organizationId` null: the switch as it stands, for the operator. Any transaction.
 */
export async function globalGuardSwitch(
  q: Queryable,
  organizationId: string | null,
): Promise<GlobalGuardSwitch | null> {
  const { rows } = await q.query<{ level: GuardLevel; since: Date; reason: string }>(
    "SELECT level, since, reason FROM platform_guard_open($1)",
    [organizationId],
  );
  const row = rows[0];
  return row === undefined ? null : toGlobal(row);
}

/** Sets the global level (operator, no tenant). A request for the level in force changes nothing. */
export async function setGlobalGuardLevel(
  q: Queryable,
  change: { level: GuardLevel; at: Date; reason: string },
): Promise<{ previous: GuardLevel; changed: boolean; state: GlobalGuardSwitch | null }> {
  const { rows } = await q.query<{
    changed: boolean;
    previous: GuardLevel;
    level: GuardLevel;
    since: Date;
    reason: string;
  }>("SELECT changed, previous, level, since, reason FROM platform_guard_set($1, $2, $3)", [
    change.level,
    change.at,
    change.reason,
  ]);
  const row = rows[0];
  if (row === undefined) throw new Error("Global Guard switch: no row.");
  return { previous: row.previous, changed: row.changed, state: toGlobal(row) };
}

/** The App's effective level, for the public attestation endpoints (no tenant): null when there is no such App. */
export async function attestGuardLevel(q: Queryable, appId: string): Promise<GuardLevel | null> {
  const { rows } = await q.query<{ level: GuardLevel | null }>("SELECT attest_guard_level($1) AS level", [appId]);
  return rows[0]?.level ?? null;
}

/** The effective level from an App's own switch and the global one as it applies to its Organization. */
export function effectiveGuardLevel(own: AppGuardSwitch | null, global: GlobalGuardSwitch | null): GuardLevel {
  return stricterLevel(own?.level ?? "on", global?.level ?? "on");
}
