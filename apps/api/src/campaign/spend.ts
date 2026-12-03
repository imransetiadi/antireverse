// The spend ledger as the host uses it (slice 15b, step C; ticket §7). Before each model call: a reservation of the
// worst case of what the host forwards, committed in its own transaction — under the ledger's lock, with the
// switches read in the same statement — and only then is the broker asked. After the call the reservation is
// replaced by the reported cost, or stays:
//
// | What came back                                             | Row          | Charged              |
// |------------------------------------------------------------|--------------|----------------------|
// | A usage report of four integers inside the bound           | `settled`    | its cost, rounded up |
// | No answer: aborted, timeout, provider error, broker gone   | `unreported` | the reservation      |
// | Refused by the broker BEFORE sending (its ceiling, a trip, | `released`   | nothing              |
// | a transcript that is not one): provably nothing went out   |              |                      |
// | An answer without a report, or with one that is not one    | `anomaly`    | the reservation      |
// | A report beyond the bound (the claim is kept), or with a   | `anomaly`    | the reservation      |
// | class the table does not price (a one-hour cache write…)   |              |                      |
// | Another served model than the listed ones                  | `anomaly`    | the reservation      |
// | Nothing — the Campaign ended, or the API restarted         | `unreported` | the reservation      |
//
// A reservation is admitted only inside all three caps — one Campaign, the month, the lifetime of the deployment —
// which the database holds (the owner writes them at start; no caller names one). So what is recorded never passes a
// cap: by nothing (D-180). An anomaly ends the Campaign as `spend_anomaly`, trips the model engine in the database
// (no reservation is admitted until an operator clears it) and stops every running model Campaign.
//
// The caps are the operator's — one budget for the deployment. Nothing here is told to a model.
import {
  type CampaignEndReason,
  judgeModelUsage,
  type ModelCallBound,
  type ModelPrice,
  reserveModelCall,
  spendMonth,
} from "@antireverse/protocol";
import type { BrokerAnswer } from "@antireverse/prove";
import type { Db } from "../db/db.ts";
import { type ReserveOutcome, reserveSpend, type SpendSettlement, settleSpend } from "../stores/spend.ts";

export interface SpendAlert {
  /** Per cent of the month's cap reached, for the first time this month. */
  level: 50 | 80 | 100;
  month: string;
  monthMicro: number;
  capMicro: number;
}

export type SpendAnomaly = NonNullable<SpendSettlement["anomaly"]>;

/** The names the broker gave: short tokens only (the schema checked them; this is the same rule, again). */
const reportedNames = (value: unknown): string[] =>
  Array.isArray(value)
    ? value.filter((name): name is string => typeof name === "string" && /^[a-z0-9_]{1,40}$/.test(name)).slice(0, 16)
    : [];

/** One settled model call, as the ledger saw it. */
export interface SettledCall {
  campaignId: string;
  turn: number;
  /** The provider's stop reason and the model that served; null for a call without an answer. */
  stop: string | null;
  served: string | null;
  /** Why there was no answer; null when there was one. */
  error: string | null;
  /** Of a provider error: its class and HTTP status, as the broker named them (closed words; null otherwise). */
  kind: string | null;
  status: number | null;
  /** The usage members the broker could not price (their names), and where the provider says it ran (a token). */
  unpriced: string[];
  geo: string | null;
  state: SpendSettlement["state"];
  anomaly: SpendSettlement["anomaly"];
  tokens: SpendSettlement["tokens"];
  reservedMicro: number;
  chargedMicro: number;
}

/** The ledger of one Campaign, as model-host.ts uses it. */
export interface CampaignSpend {
  /**
   * Reserves the worst case of a call that forwards `forwardedBytes` bytes of messages. Not ok: nothing may be sent;
   * `end` is how the Campaign ends — null when it has ended already and its own end stands.
   */
  reserve(
    turn: number,
    forwardedBytes: number,
  ): Promise<{ ok: true; bound: ModelCallBound } | { ok: false; end: CampaignEndReason | null }>;
  /**
   * Settles the call by what came back. `anomaly`: the answer broke the spend rules — the Campaign ends as
   * `spend_anomaly` and nothing of the answer is used. `failed`: the ledger could not be written; the reservation
   * stays charged.
   */
  settle(
    turn: number,
    bound: ModelCallBound,
    answer: BrokerAnswer,
    served: readonly string[],
  ): Promise<{ anomaly: SpendAnomaly | null; failed?: true }>;
}

export interface SpendLedger {
  forCampaign(organizationId: string, campaignId: string): CampaignSpend;
}

const END_OF: Record<Exclude<ReserveOutcome, "reserved">, CampaignEndReason | null> = {
  spend_cap_campaign: "spend_cap_campaign",
  spend_cap_month: "spend_cap_month",
  spend_cap_lifetime: "spend_cap_lifetime",
  // An anomaly elsewhere tripped the engine: no model call for anyone.
  model_tripped: "model_unavailable",
  // The operator's model switch ends a model Campaign as the operator's stop.
  model_disabled: "operator_kill",
  operator_kill: "operator_kill",
  organization_suspended: "organization_suspended",
  deletion_pending: "deletion_pending",
  owner_stop: "owner_stop",
  campaign_ended: null,
};

export function createSpendLedger(options: {
  db: Pick<Db, "tx">;
  /** The configured model and its price entry. */
  model: string;
  price: ModelPrice;
  now?: (() => Date) | undefined;
  /** Told of each level of the month's cap, once. */
  alert?: ((alert: SpendAlert) => void) | undefined;
  /** Told of every anomaly: the model engine goes off. */
  onAnomaly?: ((kind: SpendAnomaly) => void) | undefined;
  /**
   * Told of every call as it is settled (step D: the evaluation command prints it): numbers and fixed words — the
   * stop reason, the served model id, the tokens the provider reported, the charge. Never a model's text.
   */
  onCall?: ((call: SettledCall) => void) | undefined;
  /** Told when the broker's own ceiling — not this ledger — refused a call (D-182): the engine goes off. */
  onCeiling?: (() => void) | undefined;
}): SpendLedger {
  const { db, model, price } = options;
  const now = options.now ?? (() => new Date());
  return {
    forCampaign(organizationId, campaignId) {
      return {
        async reserve(turn, forwardedBytes) {
          let bound: ModelCallBound;
          try {
            bound = reserveModelCall(price, forwardedBytes);
            const at = now();
            const reserved = await db.tx({ organizationId }, (q) =>
              reserveSpend(q, {
                campaignId,
                turn,
                reserveMicro: bound.micro_usd,
                model,
                priceAsOf: price.as_of,
                at,
              }),
            );
            if (reserved.alert !== null) {
              try {
                options.alert?.({
                  level: reserved.alert,
                  month: spendMonth(at),
                  monthMicro: reserved.monthMicro,
                  capMicro: reserved.monthCapMicro,
                });
              } catch {
                // An alert that cannot be raised changes nothing of the ledger.
              }
            }
            if (reserved.outcome !== "reserved") return { ok: false, end: END_OF[reserved.outcome] };
          } catch {
            // No reservation, no call.
            return { ok: false, end: "engine_error" };
          }
          return { ok: true, bound };
        },
        async settle(turn, bound, answer, served) {
          let settlement: Omit<SpendSettlement, "campaignId" | "turn" | "at">;
          if (!answer.ok) {
            if (answer.error === "ceiling") {
              try {
                options.onCeiling?.();
              } catch {
                // Telling is not part of the ledger.
              }
            }
            // The broker says so itself: it refused before sending — nothing went out, nothing is charged. Every
            // other failure may have reached the provider: the reservation stays.
            settlement =
              answer.error === "ceiling" || answer.error === "tripped" || answer.error === "malformed_request"
                ? { state: "released", chargedMicro: 0, tokens: null, anomaly: null }
                : answer.error === "answer_anomaly"
                  ? // The provider answered with content outside what the request can honestly return (D-185): it
                    // was sent and billed — the reservation — and it is an anomaly like a usage report that is one.
                    { state: "anomaly", chargedMicro: bound.micro_usd, tokens: null, anomaly: "answer" }
                  : { state: "unreported", chargedMicro: bound.micro_usd, tokens: null, anomaly: null };
          } else {
            const judged = judgeModelUsage(answer.usage, bound, price);
            if (answer.model === null || !served.includes(answer.model)) {
              // Another model's prices are not ours to assume: the reservation, whatever it reported.
              settlement = {
                state: "anomaly",
                chargedMicro: bound.micro_usd,
                tokens: judged.tokens,
                anomaly: "served_model",
              };
            } else if (judged.ok) {
              settlement = { state: "settled", chargedMicro: judged.micro_usd, tokens: judged.tokens, anomaly: null };
            } else {
              settlement = {
                state: "anomaly",
                chargedMicro: bound.micro_usd,
                tokens: judged.tokens,
                anomaly: judged.anomaly,
              };
            }
          }
          if (settlement.anomaly !== null) {
            try {
              options.onAnomaly?.(settlement.anomaly);
            } catch {
              // The Campaign still ends as an anomaly.
            }
          }
          try {
            options.onCall?.({
              campaignId,
              turn,
              stop: answer.ok ? answer.stop : null,
              served: answer.ok ? answer.model : null,
              error: answer.ok ? null : answer.error,
              kind: answer.ok ? null : (answer.kind ?? null),
              status: answer.ok ? null : (answer.status ?? null),
              unpriced: answer.ok ? reportedNames(answer.usage?.unpriced) : [],
              geo: answer.ok && typeof answer.usage?.geo === "string" ? answer.usage.geo.slice(0, 40) : null,
              state: settlement.state,
              anomaly: settlement.anomaly,
              tokens: settlement.tokens,
              reservedMicro: bound.micro_usd,
              chargedMicro: settlement.chargedMicro,
            });
          } catch {
            // Telling is not part of the ledger.
          }
          try {
            await db.tx({ organizationId }, (q) => settleSpend(q, { campaignId, turn, ...settlement, at: now() }));
          } catch {
            // The row stays reserved: charged in full, and closed with its Campaign.
            return { anomaly: settlement.anomaly, failed: true };
          }
          return { anomaly: settlement.anomaly };
        },
      };
    },
  };
}
