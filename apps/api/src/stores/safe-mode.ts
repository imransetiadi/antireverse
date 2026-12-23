import type { AppSafeMode, BundleSafeMode, Environment, GlobalSafeMode, SwitchActor } from "@antireverse/protocol";
import type { Queryable } from "../db/db.ts";

// App safe mode (slice 18i, step B; migration 0049). One row per interval of an App Environment in safe mode; the open
// one (not lifted) is its state. Tenant transactions: every function reads and writes the transaction's Organization's
// rows only (row-level security), and `organizationId` must be that Organization.

export interface SafeModeScope {
  organizationId: string;
  appId: string;
  environment: Environment;
}

/** Who throws or lifts: an admin key (named by its id), a signed-in member (slice 24a, by user id), or the operator. */
export type SafeModeActor =
  | { kind: "admin_key"; keyId: string }
  | { kind: "user"; userId: string }
  | { kind: "operator" };

/** The id stored with the actor's kind: the key id of an admin key, the user id of a member, nothing for the operator. */
export function switchActorId(actor: SafeModeActor): string | null {
  if (actor.kind === "admin_key") return actor.keyId;
  if (actor.kind === "user") return actor.userId;
  return null;
}

/** The stored actor columns as the protocol's actor. */
export function toSwitchActor(kind: "admin_key" | "user" | "operator", id: string | null): SwitchActor {
  if (kind === "admin_key") return { kind: "admin_key", key_id: id as string };
  if (kind === "user") return { kind: "user", user_id: id as string };
  return { kind: "operator" };
}

interface Row {
  app_id: string;
  environment: Environment;
  since: Date;
  reason: string;
  actor_kind: "admin_key" | "user" | "operator";
  actor_key_id: string | null;
  held_by: "admin_key" | "user" | "operator";
}

function toSafeMode(row: Row): AppSafeMode {
  const actor = toSwitchActor(row.actor_kind, row.actor_key_id);
  return {
    app_id: row.app_id,
    environment: row.environment,
    since: row.since.toISOString(),
    reason: row.reason,
    actor,
    held_by: row.held_by,
  };
}

const COLUMNS = "app_id, environment, since, reason, actor_kind, actor_key_id, held_by";

/** The App Environment's safe mode in force, or null. Locks the row with `lock` (the switch's own transaction). */
export async function activeSafeMode(q: Queryable, scope: SafeModeScope, lock = false): Promise<AppSafeMode | null> {
  const { rows } = await q.query<Row>(
    `SELECT ${COLUMNS} FROM safe_modes
     WHERE organization_id = $1 AND app_id = $2 AND environment = $3 AND lifted_at IS NULL${lock ? " FOR UPDATE" : ""}`,
    [scope.organizationId, scope.appId, scope.environment],
  );
  const row = rows[0];
  return row === undefined ? null : toSafeMode(row);
}

/** Every App Environment of the Organization in safe mode, oldest first. */
export async function listActiveSafeModes(q: Queryable, organizationId: string): Promise<AppSafeMode[]> {
  const { rows } = await q.query<Row>(
    `SELECT ${COLUMNS} FROM safe_modes WHERE organization_id = $1 AND lifted_at IS NULL
     ORDER BY since, app_id, environment`,
    [organizationId],
  );
  return rows.map(toSafeMode);
}

/**
 * Puts the App Environment in safe mode at `at`, held by the thrower, unless it is already: then nothing changes —
 * except that the operator's throw over a period an admin key holds makes the operator its holder (D-210; `takenOver`). Serialised by the open
 * interval's unique index: of two concurrent throws one inserts and the other finds and locks the open interval in the
 * same statement (`ON CONFLICT DO UPDATE`, a no-op update), so a lift committed between a "found" and a later read
 * cannot leave the throw with nothing (review of step B).
 * `since` is `at`, or later when the clock has not moved past what the App Environment already holds: 1 ms after the
 * latest interval's start, its lift, and 1 ms after the latest receipt of a stored Event — what migration 0049's
 * insert trigger requires, so that a new interval never marks an Event already stored. An Event received earlier than
 * 1 ms before `at` moves nothing, and is not looked for: the last one of a quiet Environment may be far back.
 */
export async function enableSafeMode(
  q: Queryable,
  scope: SafeModeScope,
  change: { at: Date; reason: string; actor: SafeModeActor },
): Promise<{ changed: boolean; takenOver: boolean; state: AppSafeMode }> {
  const { rows } = await q.query<Row & { inserted: boolean }>(
    `INSERT INTO safe_modes (organization_id, app_id, environment, since, reason, actor_kind, actor_key_id, held_by)
     SELECT $1, $2, $3,
       GREATEST(
         $4::timestamptz,
         (SELECT GREATEST(max(p.since) + interval '1 millisecond', max(p.lifted_at)) FROM safe_modes p
           WHERE p.organization_id = $1 AND p.app_id = $2 AND p.environment = $3),
         (SELECT max(e.received_at) + interval '1 millisecond' FROM events e
           WHERE e.organization_id = $1 AND e.app_id = $2 AND e.environment = $3
             AND e.received_at >= $4::timestamptz - interval '1 millisecond')),
       $5, $6, $7, $6
     ON CONFLICT (organization_id, app_id, environment) WHERE lifted_at IS NULL
       DO UPDATE SET held_by = safe_modes.held_by
     RETURNING ${COLUMNS}, (xmax = 0) AS inserted`,
    [
      scope.organizationId,
      scope.appId,
      scope.environment,
      change.at,
      change.reason,
      change.actor.kind,
      switchActorId(change.actor),
    ],
  );
  const row = rows[0];
  if (row === undefined) throw new Error("App safe mode: neither inserted nor found.");
  if (row.inserted === true) return { changed: true, takenOver: false, state: toSafeMode(row) };
  const existing = toSafeMode(row);
  if (change.actor.kind === "operator" && existing.held_by !== "operator") {
    const { rows: taken } = await q.query<Row>(
      `UPDATE safe_modes SET held_by = 'operator'
       WHERE organization_id = $1 AND app_id = $2 AND environment = $3 AND lifted_at IS NULL
       RETURNING ${COLUMNS}`,
      [scope.organizationId, scope.appId, scope.environment],
    );
    const held = taken[0];
    if (held === undefined) throw new Error("App safe mode: the open period vanished under its lock.");
    return { changed: false, takenOver: true, state: toSafeMode(held) };
  }
  return { changed: false, takenOver: false, state: existing };
}

/**
 * Lifts the App Environment's safe mode at `at`, or 1 ms after the last receipt of an Event during the interval when
 * the clock is not past it (0049's update trigger: a lift never unmarks a stored Event). Answers the interval it closed,
 * null when none was open, or `"held"` when an admin key asks to lift a period the operator holds (D-210): then nothing
 * changes.
 */
export async function disableSafeMode(
  q: Queryable,
  scope: SafeModeScope,
  change: { at: Date; reason: string; actor: SafeModeActor },
): Promise<AppSafeMode | null | "held"> {
  if (change.actor.kind !== "operator") {
    const open = await activeSafeMode(q, scope, true);
    if (open?.held_by === "operator") return "held";
  }
  const { rows } = await q.query<Row>(
    `UPDATE safe_modes
     SET lifted_at = GREATEST($4::timestamptz, since,
         (SELECT max(e.received_at) + interval '1 millisecond' FROM events e
           WHERE e.organization_id = $1 AND e.app_id = $2 AND e.environment = $3 AND e.received_at >= safe_modes.since
             AND e.received_at >= $4::timestamptz - interval '1 millisecond')),
       lifted_reason = $5, lifted_actor_kind = $6,
       lifted_actor_key_id = $7
     WHERE organization_id = $1 AND app_id = $2 AND environment = $3 AND lifted_at IS NULL
     RETURNING ${COLUMNS}`,
    [
      scope.organizationId,
      scope.appId,
      scope.environment,
      change.at,
      change.reason,
      change.actor.kind,
      switchActorId(change.actor),
    ],
  );
  const row = rows[0];
  return row === undefined ? null : toSafeMode(row);
}

/**
 * The SQL condition that an Event (`e`, a row of `events`) was recorded inside a safe-mode interval of its App
 * Environment (D-207), by the Event's mark time: the earlier of its `ts` and its receipt, so that a Shield clock ahead
 * cannot place an Event in an interval thrown after it arrived (review of step B). The live stream and the read-back
 * use this one condition. Uses the primary key (organization, App, Environment, since).
 * Step C: or inside a period of global safe mode, as it applies to the Event's Organization (none for the probe's,
 * D-201), by the same mark time (migration 0049's `platform_safe_mode_periods`).
 */
export const RECORDED_IN_SAFE_MODE_SQL = `(EXISTS (
  SELECT 1 FROM safe_modes s
  WHERE s.organization_id = e.organization_id AND s.app_id = e.app_id AND s.environment = e.environment
    AND s.since <= LEAST(e.ts, e.received_at) AND (s.lifted_at IS NULL OR LEAST(e.ts, e.received_at) < s.lifted_at))
  OR EXISTS (
  SELECT 1 FROM platform_safe_mode_periods(e.organization_id) g
  WHERE g.since <= LEAST(e.ts, e.received_at) AND (g.lifted_at IS NULL OR LEAST(e.ts, e.received_at) < g.lifted_at)))`;

// --- Global safe mode (slice 18i, step C; migration 0049's definer functions, any transaction) --------------------

function toGlobal(row: { since: Date; reason: string }): GlobalSafeMode {
  return { since: row.since.toISOString(), reason: row.reason, actor: { kind: "operator" } };
}

/**
 * Global safe mode as it applies to an Organization: null when it is off, or for an exempt Organization (the probe's,
 * D-201). `organizationId` null: the state as it stands, for the operator.
 */
export async function globalSafeMode(q: Queryable, organizationId: string | null): Promise<GlobalSafeMode | null> {
  const { rows } = await q.query<{ since: Date; reason: string }>(
    "SELECT since, reason FROM platform_safe_mode_open($1)",
    [organizationId],
  );
  const row = rows[0];
  return row === undefined ? null : toGlobal(row);
}

/** Throws global safe mode at `at` (or just after what is stored), unless it is on: then nothing changes. */
export async function enableGlobalSafeMode(
  q: Queryable,
  change: { at: Date; reason: string },
): Promise<{ changed: boolean; state: GlobalSafeMode }> {
  const { rows } = await q.query<{ changed: boolean; since: Date; reason: string }>(
    "SELECT changed, since, reason FROM platform_safe_mode_enable($1, $2)",
    [change.at, change.reason],
  );
  const row = rows[0];
  if (row === undefined) throw new Error("Global safe mode: neither thrown nor found.");
  return { changed: row.changed, state: toGlobal(row) };
}

/** Lifts global safe mode at `at` (or just after the last receipt during it); the period it closed, or null. */
export async function disableGlobalSafeMode(
  q: Queryable,
  change: { at: Date; reason: string },
): Promise<{ since: string; liftedAt: string } | null> {
  const { rows } = await q.query<{ since: Date; lifted_at: Date }>(
    "SELECT since, lifted_at FROM platform_safe_mode_disable($1, $2)",
    [change.at, change.reason],
  );
  const row = rows[0];
  return row === undefined ? null : { since: row.since.toISOString(), liftedAt: row.lifted_at.toISOString() };
}

/**
 * The bundle's `safe_mode` member from the two switches (D-197): App OR global. `since` is when the earliest switch in
 * force was thrown; `scope` names which are in force. Null when neither is.
 */
export function effectiveSafeMode(app: AppSafeMode | null, global: GlobalSafeMode | null): BundleSafeMode | null {
  if (app === null && global === null) return null;
  if (app === null) return { scope: "global", since: (global as GlobalSafeMode).since };
  if (global === null) return { scope: "app", since: app.since };
  return { scope: "both", since: Date.parse(app.since) <= Date.parse(global.since) ? app.since : global.since };
}

/**
 * The Organization of an App, or null when there is no such App: for the operator's switch, which names an App only.
 * Any transaction (a definer function of migration 0049).
 */
export async function appOrganization(q: Queryable, appId: string): Promise<string | null> {
  const { rows } = await q.query<{ organization_id: string | null }>(
    "SELECT ops_app_organization($1) AS organization_id",
    [appId],
  );
  return rows[0]?.organization_id ?? null;
}
