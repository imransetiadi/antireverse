// The spend ledger of model Campaigns (slice 15b, step C; migration 0047). Every amount is an integer of
// micro-dollars: the database holds bigint, and it is read back into a safe integer — an amount that is not one is an
// error, never a rounded number. The request role reaches the ledger through the functions here only; the caps are
// the database owner's to write (`setSpendCaps`, at the API's start).
import type { ModelTokens } from "@antireverse/protocol";
import type { Queryable } from "../db/db.ts";

function micro(value: unknown): number {
  const n =
    typeof value === "string" || typeof value === "number" || typeof value === "bigint" ? Number(value) : Number.NaN;
  if (!Number.isSafeInteger(n) || n < 0) throw new RangeError("An amount in the spend ledger is not an integer.");
  return n;
}

/** Why a reservation was not made. */
export type ReserveOutcome =
  | "reserved"
  | "spend_cap_campaign"
  | "spend_cap_month"
  | "spend_cap_lifetime"
  | "model_disabled"
  | "model_tripped"
  | "operator_kill"
  | "organization_suspended"
  | "deletion_pending"
  | "owner_stop"
  | "campaign_ended";

export interface SpendCaps {
  campaignCapMicro: number;
  monthCapMicro: number;
  lifetimeCapMicro: number;
}

/**
 * Writes the operator's three caps. As the database OWNER only (the API's start, from its configuration): the
 * request role has no right to this row and no function that raises a cap.
 */
export async function setSpendCaps(owner: Queryable, caps: SpendCaps): Promise<void> {
  await owner.query(
    "UPDATE prove_switch SET campaign_cap_micro = $1::bigint, month_cap_micro = $2::bigint, lifetime_cap_micro = $3::bigint",
    [String(caps.campaignCapMicro), String(caps.monthCapMicro), String(caps.lifetimeCapMicro)],
  );
}

export interface SpendReservation {
  campaignId: string;
  turn: number;
  reserveMicro: number;
  model: string;
  /** The date of the price entry the reservation was priced with. */
  priceAsOf: string;
  at: Date;
}

/**
 * Reserves one model call in the transaction's Organization, in one statement under the ledger's lock and inside
 * the caps the database holds. `monthMicro`: what the month is charged after it. `alert`: the level of the month's
 * cap reached for the first time.
 */
export async function reserveSpend(
  q: Queryable,
  input: SpendReservation,
): Promise<{ outcome: ReserveOutcome; monthMicro: number; monthCapMicro: number; alert: 50 | 80 | 100 | null }> {
  const { rows } = await q.query<{
    outcome: ReserveOutcome;
    month_micro: string;
    month_cap_micro: string;
    alert: number | null;
  }>(
    "SELECT outcome, month_micro, month_cap_micro, alert FROM prove_spend_reserve($1, $2, $3::bigint, $4, $5::date, $6::timestamptz)",
    [input.campaignId, input.turn, String(input.reserveMicro), input.model, input.priceAsOf, input.at.toISOString()],
  );
  const row = rows[0];
  if (row === undefined) throw new Error("The spend ledger did not answer.");
  return {
    outcome: row.outcome,
    monthMicro: micro(row.month_micro),
    monthCapMicro: micro(row.month_cap_micro),
    alert: row.alert as 50 | 80 | 100 | null,
  };
}

export interface SpendSettlement {
  campaignId: string;
  turn: number;
  /** `released`: the broker refused before sending anything — nothing is charged. */
  state: "settled" | "unreported" | "anomaly" | "released";
  chargedMicro: number;
  /** The tokens the provider reported, where it reported four integers. */
  tokens: ModelTokens | null;
  anomaly: "missing" | "malformed" | "over_bound" | "unpriced" | "served_model" | "answer" | null;
  at: Date;
}

/** Settles a reserved call, once. False: there is no reserved row (settled already, or closed with its Campaign). */
export async function settleSpend(q: Queryable, input: SpendSettlement): Promise<boolean> {
  const tokens = input.tokens;
  const { rows } = await q.query<{ settled: boolean }>(
    `SELECT prove_spend_settle($1, $2, $3, $4::bigint, $5::bigint, $6::bigint, $7::bigint, $8::bigint, $9,
       $10::timestamptz) AS settled`,
    [
      input.campaignId,
      input.turn,
      input.state,
      String(input.chargedMicro),
      tokens === null ? null : String(tokens.input),
      tokens === null ? null : String(tokens.output),
      tokens === null ? null : String(tokens.cache_write),
      tokens === null ? null : String(tokens.cache_read),
      input.anomaly,
      input.at.toISOString(),
    ],
  );
  return rows[0]?.settled === true;
}

/** What a Campaign of the transaction's Organization is charged so far, in micro-dollars. */
export async function campaignSpend(q: Queryable, campaignId: string): Promise<number> {
  const { rows } = await q.query<{ micro: string }>("SELECT prove_spend_campaign($1) AS micro", [campaignId]);
  return micro(rows[0]?.micro ?? 0);
}

export interface SpendOperatorState extends SpendCaps {
  monthMicro: number;
  unsettledMicro: number;
  lifetimeMicro: number;
  alertLevel: 0 | 50 | 80 | 100;
  /** The highest level of the month the operator was told of. */
  announcedLevel: 0 | 50 | 80 | 100;
  modelDisabled: boolean;
  modelDisabledAt: string | null;
  /** A spend anomaly that no operator has cleared. */
  modelTripped: boolean;
  organizations: { organization_id: string; micro_usd: number }[];
}

/** The operator's view of a month (`2026-12`), across Organizations. Without a tenant. */
export async function spendOperatorState(q: Queryable, month: string): Promise<SpendOperatorState> {
  const { rows } = await q.query<Record<string, unknown>>("SELECT * FROM prove_spend_state($1)", [month]);
  const row = rows[0];
  if (row === undefined) throw new Error("The spend state is not readable.");
  const organizations = row.organizations as { organization_id: string; micro_usd: number | string }[];
  return {
    monthMicro: micro(row.month_micro),
    unsettledMicro: micro(row.unsettled_micro),
    lifetimeMicro: micro(row.lifetime_micro),
    campaignCapMicro: micro(row.campaign_cap_micro),
    monthCapMicro: micro(row.month_cap_micro),
    lifetimeCapMicro: micro(row.lifetime_cap_micro),
    alertLevel: row.alert_level as 0 | 50 | 80 | 100,
    announcedLevel: row.announced_level as 0 | 50 | 80 | 100,
    modelDisabled: row.model_disabled === true,
    modelDisabledAt:
      row.model_disabled_at === null ? null : new Date(row.model_disabled_at as string | Date).toISOString(),
    modelTripped: row.model_tripped === true,
    organizations: organizations.map((entry) => ({
      organization_id: entry.organization_id,
      micro_usd: micro(entry.micro_usd),
    })),
  };
}

/** The operator's model switch. Answers whether it changed. */
export async function setModelSwitch(q: Queryable, disabled: boolean, at: Date, reason: string): Promise<boolean> {
  const { rows } = await q.query<{ changed: boolean }>("SELECT prove_model_switch_set($1, $2, $3) AS changed", [
    disabled,
    at.toISOString(),
    reason,
  ]);
  return rows[0]?.changed === true;
}

/** The anomaly trip: set by the ledger, cleared by the operator with a reason. Answers whether it changed. */
export async function setModelTrip(q: Queryable, tripped: boolean, at: Date, reason: string): Promise<boolean> {
  const { rows } = await q.query<{ changed: boolean }>("SELECT prove_model_trip_set($1, $2, $3) AS changed", [
    tripped,
    at.toISOString(),
    reason.slice(0, 500),
  ]);
  return rows[0]?.changed === true;
}

export interface ModelEvent {
  at: string;
  kind: "trip" | "clear" | "disable" | "enable";
  reason: string;
}

/** The last events of the model switches — trips, clearings, disablings, enablings — newest first. Without a tenant. */
export async function recentModelEvents(q: Queryable, limit = 20): Promise<ModelEvent[]> {
  const { rows } = await q.query<{ at: Date | string; kind: ModelEvent["kind"]; reason: string }>(
    "SELECT at, kind, reason FROM prove_model_events_recent($1)",
    [limit],
  );
  return rows.map((row) => ({ at: new Date(row.at).toISOString(), kind: row.kind, reason: row.reason }));
}

/** Records that the operator was told of a level of a month. */
export async function markAlertAnnounced(q: Queryable, month: string, level: 50 | 80 | 100): Promise<void> {
  await q.query("SELECT prove_spend_alert_announced($1, $2::smallint)", [month, level]);
}
