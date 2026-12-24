import {
  type AuthorizeResult,
  CAMPAIGN_END_REASONS,
  CAMPAIGN_LIMITS,
  type Campaign,
  type CampaignAccount,
  type CampaignCatalogProbe,
  type CampaignChecks,
  type CampaignCoverage,
  type CampaignEndReason,
  type CampaignEngine,
  campaignCatalog,
  campaignChecksSentence,
  campaignEngineKind,
  campaignSentSentence,
  canonicalCampaignPath,
  challengeRecordName,
  matchesFileChallenge,
  modelDroppedSentence,
  readWith,
  roeQueries,
  scanCoverageSentence,
  scanDroppedSentence,
  statusOfEndReason,
  VERIFICATION_FILE_PATH,
  windowClosesInMs,
} from "@antireverse/protocol";
import {
  type NetworkDenyWrapper,
  type RunCampaignEngineOptions,
  runCampaignEngine,
  standInEngine,
} from "@antireverse/prove";
import { z } from "zod";
import { audit, operatorActor, systemActor } from "../audit.ts";
import type { Db, Queryable } from "../db/db.ts";
import { consoleLogger, type Logger, redacting } from "../log.ts";
import { type Authorize, evaluateAuthorization, evaluateStartAuthorizationIn } from "../prove/authorize.ts";
import {
  checkDnsChallenge,
  type GuardedFetcherTesting,
  pinnedRequest,
  type Resolver,
  resolvePinned,
  sameAddress,
} from "../prove/verify.ts";
import {
  campaignControl,
  campaignEndpoints,
  campaignQueue,
  campaignsWithoutOperatorEntry,
  claimCampaign,
  confirmModelFinding,
  endCampaign,
  findCampaign,
  hasAnsweredRequest,
  hasOperatorEntry,
  hasOwnershipRequest,
  insertCampaignRequest,
  interruptRunningCampaigns,
  lastRequestSeq,
  openCampaignIds,
  type QueuedCampaign,
  reportFinding,
  reportModelFinding,
  settleCampaignRequest,
  startControl,
} from "../stores/campaigns.ts";
import { currentVersion } from "../stores/rules-of-engagement.ts";
import { setModelTrip } from "../stores/spend.ts";
import { findTarget } from "../stores/targets.ts";
import { type CampaignCredentials, createCredentials } from "./credentials.ts";
import { createGate } from "./gate.ts";
import { type ModelEngine, NO_MODEL_ENGINE } from "./model-engine.ts";
import {
  createModelState,
  MODEL_GATE_PROFILE,
  type ModelEvent,
  type ModelTell,
  modelJudge,
  runModelCampaign,
} from "./model-host.ts";
import {
  createScanState,
  runScanCampaign,
  SCAN_GATE_PROFILE,
  scanChecks,
  scanCoverage,
  scanJudge,
} from "./scan-host.ts";

/** The evaluation's observer of every model Campaign of this process (see `ModelObserver` in model-host.ts). */
export interface CampaignModelObserver {
  tells(campaignId: string): readonly ModelTell[];
  event(campaignId: string, event: ModelEvent): void;
}

import type { EngineChildrenState } from "./sandbox.ts";
import { createSpendLedger, type SettledCall, type SpendAlert } from "./spend.ts";

// The Campaign queue and runner (slice 15a, D-105). Queued Campaigns are taken oldest first: one per Organization (the
// database's index), one per host across Organizations and two in all. A Campaign stays queued until every start
// check passed again — Campaigns on, no kill switch or suspension, the Rules of Engagement bound at creation still
// current and at most 90 days old, `authorize.start` from the database, ownership proven now, and the host resolved
// once to public addresses and pinned. Only then does it run: the engine in a worker thread, every probe through the
// request gate (gate.ts), which is the only code that sends.
//
// Ownership at start (slice 50, D-370): the TXT record at `_airverse-challenge.<host>` is looked up again, now. When
// it holds the Organization's token, that is the proof, and the target is asked nothing before the engine's first
// probe. Only when it does not — no record, another value, a lookup of ours that failed — does the start fall back
// to the well-known file, served from the pinned address itself and requested through the gate, as before slice 50.
//
// A stop — by the owner, the operator's kill switch or suspension, or the API closing — aborts the request in flight
// (its socket is destroyed), terminates the worker and ends the Campaign; the durable flag is what the gate reads
// before every request — the ownership request of the start checks included — and what the claim itself is
// conditional on, so a stop holds even if this process's memory did not. On start, a Campaign left running by a
// previous process becomes interrupted and is never resumed; queued ones are taken again and pass every check again.
//
// Single-process assumption, as the Assessment runner: the per-host and in-all limits live in this process's memory.

/** The engine run: `runCampaignEngine` of packages/prove (a worker thread). Tests pass a scripted one. */
export type CampaignEngineRunner = (options: RunCampaignEngineOptions) => Promise<void>;

/**
 * Test-only settings of the Campaign transport: the guarded fetcher's (a local TLS server with a test CA, loopback
 * allowed) and a shorter spacing and request deadline. Never set by production configuration — no environment
 * variable, request field or `startApi` default reads it; only a test constructs it. The budgets are not here: no
 * option changes them.
 */
export interface CampaignTesting extends GuardedFetcherTesting {
  minSpacingMs?: number;
  requestTimeoutMs?: number;
  /** Milliseconds the TXT lookup of the start has, and the one resolution after it (each its own). */
  startTimeoutMs?: number;
  /** Milliseconds a stop waits for a Campaign's run to end before it goes on without it. */
  abortWaitMs?: number;
}

/** Whether engine children run inside the operating system's sandbox on this host, and why not (D-175). */
export interface EngineSandbox {
  /** Which of the three it is (step B review, M4); `not_tested` when Campaigns are off. */
  state: EngineChildrenState;
  /** True only when the self-test proved the wrapper. */
  sandboxed: boolean;
  /** The self-test's reason, `not_tested`, or null when it is proven. */
  reason: string | null;
  /** Tests only: the wrapper the self-test was run with, when it is not the platform's. */
  wrapper?: NetworkDenyWrapper | null | undefined;
}

export interface CampaignRunnerOptions {
  db: Db;
  /** Whether the service has Campaigns on (`AR_PROVE_CAMPAIGNS=1`). Off: none is created and none starts. */
  enabled: boolean;
  resolver: Resolver;
  authorize: Authorize;
  now?: (() => Date) | undefined;
  logger?: Logger | undefined;
  engine?: CampaignEngineRunner | undefined;
  /**
   * The probe catalog of the engine given (D-110). Default: the stand-in's own (`standInEngine.probes`). Only a test
   * that passes a scripted `engine` passes the catalog of what that script may send; no environment variable,
   * request field or message of a running engine reaches it.
   */
  probes?: readonly CampaignCatalogProbe[] | undefined;
  /** For tests only (see `CampaignTesting`). */
  testing?: CampaignTesting | undefined;
  /** The model engine (slice 15b). Default: not selected. */
  model?: ModelEngine | undefined;
  /**
   * The engine of new Campaigns where the model engine is not selected (slice 52): `startApi` passes its choice, the
   * scanner by default. Default here: the stand-in. A Campaign runs by the tag it was created with, whatever this is.
   */
  creates?: CampaignEngine | undefined;
  /**
   * Whether engine children run inside the operating system's sandbox on this host (D-175): what the start-up
   * self-test came to, and — tests only — another wrapper. A stand-in child is wrapped wherever there IS a wrapper,
   * proven or not (step B review, M4); the proof decides only whether the model engine may run. Default: not
   * tested; a stand-in child is then wrapped wherever the platform has a wrapper.
   */
  sandbox?: EngineSandbox | undefined;
  /** Told of every model call as it is settled (step D, the evaluation command): numbers and fixed words only. */
  onModelCall?: ((call: SettledCall) => void) | undefined;
  /**
   * The evaluation command only (D-189): the tell-tale strings of the run under way, and what the host says of each
   * model Campaign — turns, refused calls with the KINDS of tell they carried and their method as a fixed word,
   * dropped Findings. No model text.
   */
  modelObserver?: CampaignModelObserver | undefined;
  /** Told of each level of the month's spending cap, once (step C). Default: nothing is told. */
  spendAlert?: ((alert: SpendAlert) => void) | undefined;
  /** Queue entries read per page. Default 1,000; tests pass a small one. */
  queuePage?: number | undefined;
}

/** What the routes need of the runner. */
export interface CampaignService {
  readonly enabled: boolean;
  /** Whether engine children run sandboxed on this host (D-175). Absent: not tested. */
  readonly sandbox?: Pick<EngineSandbox, "state" | "sandboxed" | "reason"> | undefined;
  /** The engine of new Campaigns where the model engine is not selected (slice 52). Absent: the stand-in. */
  readonly creates?: CampaignEngine | undefined;
  /** The model engine (slice 15b): whether it is selected and on. Absent: not selected. */
  readonly model?: Pick<ModelEngine, "state" | "spend" | "setDisabled" | "trip"> | undefined;
  /**
   * Keeps the credentials of a Campaign's test accounts in this process's memory (slice 55, D-389), from right before
   * the Campaign is stored until it ends. They are written nowhere. Absent: this service takes none.
   */
  hold?(campaignId: string, accounts: readonly CampaignAccount[]): void;
  /** Drops them: the Campaign was not stored after all. */
  release?(campaignId: string): void;
  /** Told that a Campaign was queued. */
  wake(): void;
  /**
   * Stops a Campaign this process is starting or running: aborts its request in flight, terminates its engine and
   * waits until its end is written. Resolves at once for a Campaign that is not active here.
   */
  abort(campaignId: string, reason: CampaignEndReason): Promise<void>;
  /** Whether this process is starting or running the Campaign now. */
  isActive(campaignId: string): boolean;
  /**
   * Aborts, at once and without awaiting anything, every Campaign of the Organization that this process is starting
   * or running: its request in flight is cut and nothing more is sent. For the moment something is committed that
   * the gate would only see at its next read — a deletion that was requested. A running Campaign then ends with
   * `reason`. Then — the promise — every Campaign of the Organization that is still queued or in its start checks is
   * ended with `reason` too (D-112): none is left queued behind a deletion request.
   */
  cut(organizationId: string, reason: CampaignEndReason): Promise<void>;
  /**
   * The operator's stop: ends every queued or running Campaign (of one Organization, or of all), writing one operator
   * entry per affected Organization's audit chain. Answers how many Campaigns it ended.
   */
  operatorStop(input: {
    reason: "operator_kill" | "organization_suspended";
    organizationId?: string;
    requestId: string;
    operatorReason: string;
  }): Promise<number>;
  /**
   * The operator's model switch was set (slice 15b, step C): every model Campaign this process is running is cut at
   * once — its model call in flight too — and ends as `operator_kill`, with one operator entry in its
   * Organization's audit chain. Stand-in Campaigns are untouched. Answers how many it ended.
   */
  stopModel?(input: { requestId: string; operatorReason: string }): Promise<number>;
  /** Campaigns queued or running now, across Organizations. */
  activeCount(): Promise<number>;
}

export interface CampaignRunner extends CampaignService {
  /** Interrupts Campaigns left running by a previous process, then takes the queued ones. */
  start(): Promise<void>;
  /** Resolves once no Campaign is starting or running here and the queue has nothing this runner can take. */
  idle(): Promise<void>;
  /** Takes nothing more and ends running Campaigns as interrupted (`api_shutdown`). */
  stop(): Promise<void>;
  /** Whether this process holds the credentials of the Campaign's test accounts (slice 55). */
  holds(campaignId: string): boolean;
}

const QUEUE_READ = 1000;
/** Queue entries read in all per pass, page by page. */
const QUEUE_MAX = 100_000;
/**
 * Milliseconds each lookup of the start checks has: the TXT record of the ownership check, then the one resolution.
 * Each its own, so that a name server slow to say "no such record" does not take the resolution's time.
 */
const START_TIMEOUT_MS = 5000;
/** Milliseconds before a Campaign whose start checks returned without an end may be taken again by this process. */
const RELAUNCH_AFTER_MS = 60_000;

const EngineCheckSchema = z.object({
  id: z.string(),
  result: z.enum(["reported", "clean", "inconclusive", "skipped"]),
});
// What an engine may say of a Finding: which check, which path, which sent request, and the evidence window (D-107:
// at most 200 characters; the gate then requires it to be a piece of the body it holds for that request). A title or
// a severity an engine adds is not read: both are the catalog's.
const EngineFindingSchema = z.object({
  check_id: z.string().regex(/^[A-Z]{2}-[0-9]{2}$/),
  path: z.string().max(CAMPAIGN_LIMITS.pathMax),
  seq: z.int().min(1).max(CAMPAIGN_LIMITS.storedRequestsMax),
  window: z.string().max(CAMPAIGN_LIMITS.evidenceWindowMax),
});

function sleep(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    if (signal.aborted) return reject(new Error("aborted"));
    const onAbort = () => {
      clearTimeout(timer);
      reject(new Error("aborted"));
    };
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    timer.unref?.();
    signal.addEventListener("abort", onAbort, { once: true });
  });
}

function endReasonOf(value: unknown): CampaignEndReason | null {
  return (CAMPAIGN_END_REASONS as readonly unknown[]).includes(value) ? (value as CampaignEndReason) : null;
}

/** The reasons that are a stop: someone decided that the Campaign must not go on. */
const STOPS = new Set<CampaignEndReason>(["owner_stop", "operator_kill", "organization_suspended", "deletion_pending"]);

/** How a Campaign ends, as its run computed it. */
interface CampaignEnd {
  reason: CampaignEndReason;
  started: boolean;
  checks: CampaignChecks | null;
  findingsDropped?: number;
  /** A model Campaign: the model turns it used. */
  modelTurns?: number;
  /** A scanner Campaign: what was covered. */
  coverage?: CampaignCoverage;
}

/** Milliseconds a stop waits for a Campaign's run to end. The engine's worker is terminated at once; this is for a run that does not come back anyway. */
const ABORT_WAIT_MS = 10_000;

interface Active {
  organizationId: string;
  host: string;
  /** The pinned address, once resolved. */
  address: string | null;
  controller: AbortController;
  done: Promise<void>;
  /** The end the run came to, once it has: what is written again if its first write failed. */
  end?: CampaignEnd;
  /** A model Campaign (set once its engine is known): what the operator's model switch stops. */
  model?: true;
  /** What its gate holds of the test accounts (slice 55): dropped when the run ends, however it ends. */
  credentials?: CampaignCredentials | undefined;
}

export function createCampaignRunner(options: CampaignRunnerOptions): CampaignRunner {
  const { db, enabled, resolver, authorize, testing } = options;
  const now = options.now ?? (() => new Date());
  const logger = redacting(options.logger ?? consoleLogger);
  const engine = options.engine ?? runCampaignEngine;
  const modelEngine = options.model ?? NO_MODEL_ENGINE;
  const abortWaitMs = testing?.abortWaitMs ?? ABORT_WAIT_MS;
  const startTimeoutMs = testing?.startTimeoutMs ?? START_TIMEOUT_MS;
  // Validated once, here: a catalog that is not one never reaches a gate.
  const probes = campaignCatalog(options.probes ?? standInEngine.probes);
  const queuePage = Math.min(Math.max(1, Math.floor(options.queuePage ?? QUEUE_READ)), QUEUE_READ);
  // The transport's part of the test-only option; the gate's part is its two timings.
  const transportTesting: GuardedFetcherTesting | undefined =
    testing === undefined
      ? undefined
      : {
          port: testing.port,
          ...(testing.ca === undefined ? {} : { ca: testing.ca }),
          ...(testing.allowLoopback === undefined ? {} : { allowLoopback: testing.allowLoopback }),
        };
  const gateLimits =
    testing === undefined
      ? undefined
      : {
          ...(testing.minSpacingMs === undefined ? {} : { minSpacingMs: testing.minSpacingMs }),
          ...(testing.requestTimeoutMs === undefined ? {} : { requestTimeoutMs: testing.requestTimeoutMs }),
        };

  const active = new Map<string, Active>();
  /**
   * Campaigns this process will not launch again: one whose run threw (a write that failed) is ended as failed if
   * that can be written, and otherwise stays queued — for the next process, which runs every start check again. Never
   * a retry loop: each retry would be another request to the target.
   */
  const parked = new Map<string, number>();
  /** Campaigns waiting because another one runs against the same address: taken again when that one ended. */
  const waiting = new Map<string, string>();
  /**
   * When the last request went out to a host and to an address (on the gate's clock), whichever Campaign sent it:
   * the spacing of one request per second holds across Campaigns and for the start checks too.
   */
  const lastSend = new Map<string, number>();
  /**
   * The credentials of the test accounts of Campaigns that are queued or running here (slice 55, D-389): from the
   * launch to the end, in this map and in the run's own holder, and nowhere else.
   */
  const accountsHeld = new Map<string, readonly CampaignAccount[]>();
  const forget = (campaignId: string): void => {
    accountsHeld.delete(campaignId);
    active.get(campaignId)?.credentials?.drop();
  };
  let stopped = false;
  /**
   * Operator stops at work: while one is, nothing is launched. A Campaign that is still queued is then ended by the
   * stop itself — with the operator's entry and in its count — and not by start checks that the queue launched in
   * between and that would end it as the system's.
   */
  let held = 0;
  let pumping: Promise<void> | null = null;
  let again = false;

  function pump(): Promise<void> {
    if (pumping !== null) {
      again = true;
      return pumping;
    }
    pumping = (async () => {
      do {
        again = false;
        try {
          await pass();
        } catch (error) {
          logger.warn(`campaign queue failed: ${(error as Error).name}`);
        }
      } while (again && !stopped);
    })().finally(() => {
      pumping = null;
    });
    return pumping;
  }

  /** The whole queue, read page by page: however many Campaigns cannot start now, the ones behind them are seen. */
  async function readQueue(): Promise<QueuedCampaign[]> {
    const all: QueuedCampaign[] = [];
    for (let offset = 0; offset < QUEUE_MAX; offset += queuePage) {
      const page = await db.tx("none", (q) => campaignQueue(q, queuePage, offset));
      all.push(...page);
      if (page.length < queuePage) break;
    }
    return all;
  }

  async function pass(): Promise<void> {
    if (stopped || held > 0 || active.size >= CAMPAIGN_LIMITS.runningInAll) return;
    for (const entry of await readQueue()) {
      if (stopped || held > 0 || active.size >= CAMPAIGN_LIMITS.runningInAll) return;
      if (entry.status !== "queued" || active.has(entry.campaignId)) continue;
      // An Organization whose deletion is pending starts nothing — and its Campaign does not stay queued either
      // (D-112): left queued, it would start by itself after a cancel. It is ended here, whoever left it.
      if (entry.deletionPending) {
        try {
          await finish(
            entry.organizationId,
            { id: entry.campaignId },
            { reason: "deletion_pending", started: false, checks: null },
          );
        } catch (error) {
          logger.warn(`campaign under a pending deletion not ended id=${entry.campaignId} ${(error as Error).name}`);
        }
        continue;
      }
      if ((parked.get(entry.campaignId) ?? 0) > performance.now()) continue;
      const busy = [...active.values()];
      if (busy.some((other) => other.organizationId === entry.organizationId || other.host === entry.host)) continue;
      // One Campaign per address too: two names of one server do not run at once. Addresses are compared as
      // addresses, whatever their spelling.
      const address = waiting.get(entry.campaignId);
      if (
        address !== undefined &&
        busy.some((other) => other.address !== null && sameAddress(other.address, address))
      ) {
        continue;
      }
      waiting.delete(entry.campaignId);
      launch(entry.organizationId, entry.campaignId, entry.host);
    }
  }

  function launch(organizationId: string, campaignId: string, host: string): void {
    const controller = new AbortController();
    const entry: Active = { organizationId, host, address: null, controller, done: Promise.resolve() };
    active.set(campaignId, entry);
    entry.done = execute(organizationId, campaignId, entry)
      .then(() => {
        // Returned without an error. If that left the Campaign queued (its Organization's deletion became pending
        // meanwhile, a stop cut its start checks), it is not taken again at once: never a loop of start checks.
        if (!waiting.has(campaignId) && !parked.has(campaignId)) {
          parked.set(campaignId, performance.now() + RELAUNCH_AFTER_MS);
        }
      })
      .catch(async (error: unknown) => {
        // Something of ours failed (a write, most likely). Not again in this process, and nothing more is sent.
        parked.set(campaignId, Number.POSITIVE_INFINITY);
        // A stop that had reached this Campaign is still how it ended, whatever failed afterwards.
        const stop = controller.signal.aborted ? endReasonOf(controller.signal.reason) : null;
        controller.abort("engine_error");
        logger.warn(`campaign run failed id=${campaignId} ${(error as Error).name}`);
        // If the run had come to its end and only the writing of it failed, that same end is written again: its
        // reason, its counted checks and its dropped Findings — not a bare "failed" beside six stored Findings.
        const end: CampaignEnd = entry.end ?? {
          reason: stop !== null && STOPS.has(stop) ? stop : "engine_error",
          started: false,
          checks: null,
        };
        try {
          await finish(organizationId, { id: campaignId }, end);
        } catch (failure) {
          // The next process has not got them either.
          forget(campaignId);
          logger.warn(`campaign left queued until a restart id=${campaignId} ${(failure as Error).name}`);
        }
      })
      .finally(() => {
        entry.credentials?.drop();
        active.delete(campaignId);
        if (!stopped) void pump();
      });
  }

  /**
   * The model engine goes off for the whole service (step C review, M1 and M2): an answer broke the spend rules, or
   * the broker's own ceiling refused. At once, with nothing awaited: the engine and its broker refuse every further
   * call, and every OTHER running model Campaign is cut (it ends `model_unavailable`; the one that met the cause ends
   * with its own reason). An anomaly is also written to the database, where the ledger reads it before every
   * reservation — so nothing is reserved after it, in this process or the next, until an operator clears it.
   */
  function tripModel(kind: string, why: "spend_anomaly" | "broker_ceiling", cause: string): void {
    modelEngine.trip(kind, why);
    for (const [campaignId, entry] of active) {
      if (entry.model === true && campaignId !== cause) entry.controller.abort("model_unavailable");
    }
    if (why === "spend_anomaly") {
      void db
        .tx("none", (q) => setModelTrip(q, true, now(), `spend anomaly (${kind}) in Campaign ${cause}`))
        .catch((error: unknown) => logger.warn(`spend anomaly not recorded ${(error as Error).name}`));
    }
  }

  /** An operator's stop, for the entry it leaves in the audit chain of each Organization whose Campaign it ended. */
  interface OperatorStop {
    reason: "operator_kill" | "organization_suspended";
    requestId: string;
    operatorReason: string;
    /** The model switch, not the kill switch: the entry says so. */
    model?: true;
  }

  /**
   * The operator's own entry for a Campaign the stop ended, in the transaction given: written when the Campaign's end
   * reason is the stop's and its Organization's chain holds no such entry yet. One entry a Campaign, whoever asks
   * and however often. True when it was written.
   */
  async function operatorEntry(
    q: Queryable,
    organizationId: string,
    campaignId: string,
    stop: OperatorStop,
    at: Date,
  ): Promise<boolean> {
    const campaign = await findCampaign(q, campaignId);
    if (campaign === null || campaign.end_reason !== stop.reason) return false;
    if (await hasOperatorEntry(q, campaignId)) return false;
    await audit(q, operatorActor(organizationId, stop.requestId, stop.operatorReason), {
      action: "campaign.operator_kill",
      appId: campaign.app_id ?? undefined,
      target: { kind: "campaign", id: campaignId },
      summary:
        stop.model === true
          ? "The operator turned model spending off: this Organization's model Campaign was ended."
          : stop.reason === "operator_kill"
            ? "The operator stopped all Campaigns: this Organization's Campaign was ended."
            : "The operator suspended this Organization's Campaigns: its Campaign was ended.",
      at,
    });
    return true;
  }

  /**
   * Writes the end of a Campaign and its audit entry, once: `ended` is false when it had already ended. With
   * `operator`, the operator's entry is written in the same transaction when this end (or an earlier one) is the
   * stop's and the entry is not there yet: `entered`.
   */
  async function finish(
    organizationId: string,
    campaign: Pick<Campaign, "id">,
    end: CampaignEnd,
    operator?: OperatorStop,
  ): Promise<{ ended: boolean; entered: boolean }> {
    const at = now();
    const written = await db.tx({ organizationId }, async (q) => {
      const before = await findCampaign(q, campaign.id);
      if (before === null) return { status: null, reason: end.reason, entered: false };
      // What the Campaign was when it ended, not what the caller believed: it ran if the database says so.
      const started = before.status === "running";
      // A stop that is recorded when this end is written is final: a Campaign whose stop arrived while its last
      // check was being finished does not end as completed. The owner's stop request; and, read here in the end's
      // own transaction, the operator's kill switch, the Organization's suspension and its pending deletion — the
      // abort that follows such a commit may still be on its way.
      let reason = end.reason;
      if (reason === "checks_complete" || reason === "agent_done") {
        if (before.stop !== null) reason = "owner_stop";
        else {
          const control = await startControl(q, campaign.id);
          if (control.killed) reason = "operator_kill";
          else if (control.suspended) reason = "organization_suspended";
          else if (control.deletionPending) reason = "deletion_pending";
        }
      }
      // The engine came to its end and the target answered no request of the Campaign (slice 50, D-373, D-376): none
      // was sent, because every probe was refused, or none of those sent got a response. Before slice 50 the answer
      // to the ownership file's request always came first; with the DNS record as the proof nothing has to have been
      // sent, and nothing showed that the address answers for the name. Such a Campaign tested nothing and never
      // reads as completed (`campaigns_end_is_final` refuses it too when nothing was sent).
      if ((reason === "checks_complete" || reason === "agent_done") && !(await hasAnsweredRequest(q, campaign.id))) {
        reason = before.requests_sent === 0 ? "nothing_sent" : "nothing_answered";
      }
      let status: string | null = null;
      if (await endCampaign(q, campaign.id, { ...end, reason, started, at })) {
        status = statusOfEndReason(reason, started);
        const sent = before.requests_sent;
        const dropped = end.findingsDropped ?? 0;
        // A model Campaign's dropped reports are not a stand-in's lost Findings (step B review, M1): the sentence
        // says what happened, and that the Campaign went on.
        const kind = campaignEngineKind(before.engine);
        const lost =
          dropped === 0
            ? ""
            : kind === "stand-in"
              ? ` ${dropped} ${dropped === 1 ? "Finding" : "Findings"} could not be stored.`
              : ` ${kind === "scanner" ? scanDroppedSentence(dropped) : modelDroppedSentence(dropped)}`;
        const covered =
          end.coverage !== undefined
            ? scanCoverageSentence(end.coverage)
            : end.checks === null
              ? ""
              : campaignChecksSentence(end.checks);
        // Exactly what was sent, counted from the request log (every request is in it before it goes out).
        const summary = started
          ? `The Campaign ended: ${status} (${reason}); ${campaignSentSentence(sent, await hasOwnershipRequest(q, campaign.id))}, ${before.requests_refused} refused. ${covered}${lost}`
          : `The Campaign did not start: ${status} (${reason}). ${
              sent === 0 ? "Nothing was sent." : "The ownership check was requested; no probe was sent."
            }`;
        await audit(q, systemActor(organizationId), {
          action: started ? "campaign.end" : "campaign.refuse",
          appId: before.app_id ?? undefined,
          target: { kind: "campaign", id: campaign.id },
          summary,
          at,
        });
      }
      // The operator's entry in the same transaction as the end, so that neither stands without the other.
      const entered =
        operator === undefined ? false : await operatorEntry(q, organizationId, campaign.id, operator, at);
      return { status, reason, entered };
    });
    // Ended, now or before: its test accounts' credentials are of no more use.
    forget(campaign.id);
    logger.info(
      `campaign ${written.status === null ? "already ended" : "ended"} id=${campaign.id} status=${written.status ?? "-"} reason=${written.reason}`,
    );
    return { ended: written.status !== null, entered: written.entered };
  }

  async function execute(organizationId: string, campaignId: string, entry: Active): Promise<void> {
    const { controller } = entry;
    const { signal } = controller;
    const refuse = (reason: CampaignEndReason) =>
      finish(organizationId, { id: campaignId }, { reason, started: false, checks: null });

    // --- The start checks, every one of them again, whatever was true when the Campaign was created. -------------
    // A stop while they run writes nothing here: the owner's stop and the operator's write the end themselves, and
    // at shutdown the Campaign stays queued — the next process runs every check again.
    const facts = await db.tx({ organizationId }, async (q) => {
      const campaign = await findCampaign(q, campaignId);
      if (campaign === null || campaign.status !== "queued") return null;
      return {
        campaign,
        control: await campaignControl(q, campaignId),
        current: await currentVersion(q),
        token: (await findTarget(q, campaign.target_id))?.token ?? null,
        lastSeq: await lastRequestSeq(q, campaignId),
        endpoints: await campaignEndpoints(q, campaignId),
      };
    });
    if (facts === null || signal.aborted) return;
    const { campaign, control, current } = facts;
    if (!enabled) return void (await refuse("campaigns_disabled"));
    // A model Campaign runs with the broker or not at all (slice 15b): never as a stand-in's in its place.
    const kind = campaignEngineKind(campaign.engine);
    const isModel = kind === "model";
    if (isModel) entry.model = true;
    // The operator turned model spending off: a model Campaign that was still queued ends as the operator's stop.
    if (isModel && modelEngine.state().reason === "model_disabled") return void (await refuse("operator_kill"));
    const broker = isModel ? modelEngine.broker() : null;
    // No ledger, no model call: a model Campaign runs priced or not at all (step C).
    const spendConfig = isModel ? modelEngine.spendConfig(now()) : null;
    if (isModel && (broker === null || spendConfig === null || modelEngine.state().model !== campaign.engine.model)) {
      return void (await refuse("model_unavailable"));
    }
    if (control.killed) return void (await refuse("operator_kill"));
    if (control.suspended) return void (await refuse("organization_suspended"));
    if (control.deletionPending) return void (await refuse("deletion_pending"));
    if (current === null) return void (await refuse("no_rules_of_engagement"));
    if (current.id !== campaign.roe_id) return void (await refuse("rules_replaced"));
    const ageMs = now().getTime() - Date.parse(current.signed_at);
    if (!(ageMs <= CAMPAIGN_LIMITS.roeMaxAgeDays * 86_400_000)) return void (await refuse("rules_too_old"));
    // The test accounts' credentials are in this process's memory or nowhere (slice 55, D-389): after a restart a
    // Campaign that was queued has lost them, and it does not run as if it had been given none.
    const given = accountsHeld.get(campaign.id);
    if ((campaign.accounts?.length ?? 0) !== (given?.length ?? 0)) return void (await refuse("credentials_lost"));
    // The start itself, judged without a path (slice 50, D-371): the Target verified and fresh, in scope, the
    // intensity, the window — before DNS or the target is asked anything. A start is not a request: every request,
    // the ownership file's included, is authorised with its own path where it is sent.
    const start = { host: campaign.host, intensity: campaign.intensity };
    /** Why this answer refuses the start; null when it allows it under the Rules bound at creation. */
    const startRefusal = (answer: AuthorizeResult): CampaignEndReason | null => {
      // A start is never answered `path_excluded`; were it ever to be, nothing starts.
      if (!answer.allowed) return answer.reason === "path_excluded" ? "engine_error" : answer.reason;
      return answer.roe_id === campaign.roe_id ? null : "rules_replaced";
    };
    const early = startRefusal(await authorize.start(organizationId, start));
    if (early !== null) return void (await refuse(early));
    if (facts.token === null) return void (await refuse("target_unknown"));

    // Ownership, now (slice 50, D-370): the TXT record, looked up again. When it holds this Organization's token the
    // DNS record alone is the proof, and no file is asked for. A lookup that fails or never answers proves nothing.
    let byDns: boolean;
    try {
      byDns =
        (await checkDnsChallenge(campaign.host, facts.token, resolver, { timeoutMs: startTimeoutMs, signal })) === null;
    } catch {
      byDns = false;
    }
    if (signal.aborted) return;
    if (!byDns) {
      // The record does not prove it: the first request will be the ownership file's — authorised like any other,
      // before anything is resolved.
      const authorized = await authorize(organizationId, {
        host: campaign.host,
        path: VERIFICATION_FILE_PATH,
        intensity: campaign.intensity,
      });
      if (!authorized.allowed) {
        return void (await refuse(
          authorized.reason === "path_excluded" ? "verification_path_excluded" : authorized.reason,
        ));
      }
      if (authorized.roe_id !== campaign.roe_id) return void (await refuse("rules_replaced"));
    }

    // The one resolution of the run: every address must be public, and the first is pinned.
    const starting = AbortSignal.any([signal, AbortSignal.timeout(startTimeoutMs)]);
    let pinned: Awaited<ReturnType<typeof resolvePinned>>;
    try {
      pinned = await resolvePinned(campaign.host, { resolver, signal: starting, testing: transportTesting });
    } catch {
      pinned = { ok: false, reason: "resolve_failed" };
    }
    if (signal.aborted) return;
    if (!pinned.ok) return void (await refuse("target_not_reachable"));
    const address = pinned.address;
    // Another Campaign runs against this address under another name: wait for it, without asking anything.
    if (
      [...active.values()].some(
        (other) => other !== entry && other.address !== null && sameAddress(other.address, address),
      )
    ) {
      waiting.set(campaign.id, address);
      return;
    }
    entry.address = address;

    // What the host holds of a model Campaign: the links it extracts and what the model has had sent.
    const modelState = isModel ? createModelState(campaign.intensity, roeQueries(current)) : null;
    // …or of a scanner's (slice 52): the endpoints it knows, what it reported.
    // The gate holds the credentials of its test accounts; the scanner knows how many there are.
    const credentials = given === undefined ? undefined : createCredentials(given);
    entry.credentials = credentials;
    const scanState =
      kind === "scanner"
        ? createScanState(
            campaign.intensity,
            roeQueries(current),
            credentials === undefined
              ? undefined
              : {
                  given: credentials.names.length,
                  changed: credentials.header("changed") !== null,
                  header: credentials.header("A")?.[0] ?? "",
                },
          )
        : null;
    const startingAt = now();
    const closesIn = windowClosesInMs(current.window, startingAt);
    const closesAt = closesIn === null ? null : startingAt.getTime() + closesIn;
    const gate = createGate({
      campaign: { id: campaign.id, host: campaign.host, roeId: campaign.roe_id, intensity: campaign.intensity },
      // What the engine may ask for: its declared catalog, read on this side from its definition — or, for a model
      // Campaign, the request grammar with the model Campaign's budgets (D-158).
      ...(modelState !== null
        ? { judge: modelJudge(modelState), profile: MODEL_GATE_PROFILE }
        : scanState !== null
          ? {
              judge: scanJudge(scanState),
              profile: SCAN_GATE_PROFILE,
              credentials,
            }
          : { catalog: probes }),
      // An earlier process may have started this Campaign's checks: its log and its budgets go on from there.
      already: {
        seq: facts.lastSeq,
        sent: campaign.requests_sent,
        refused: campaign.requests_refused,
        bytes: campaign.response_bytes,
      },
      // The switches, from the database on every call: as a queued Campaign for the ownership request, as a running
      // one for a probe.
      control: (phase) =>
        db.tx({ organizationId }, (q) =>
          phase === "start" ? startControl(q, campaign.id) : campaignControl(q, campaign.id),
        ),
      authorize: (request) => authorize(organizationId, request),
      // The window, for as long as a request may still be running; freshness is judged now, as always.
      async windowHolds(path, aheadMs) {
        const at = now();
        const later = await evaluateAuthorization(
          db,
          organizationId,
          {
            host: campaign.host,
            path,
            intensity: campaign.intensity,
            at: new Date(at.getTime() + aheadMs).toISOString(),
          },
          at,
        );
        return later.allowed || later.reason !== "outside_window";
      },
      windowMs: () => (closesAt === null ? null : closesAt - now().getTime()),
      transport: (send) =>
        pinnedRequest({
          host: campaign.host,
          address,
          method: send.method,
          path: send.target,
          headers: send.headers,
          signIn: send.signIn,
          foreignOrigin: send.foreignOrigin,
          signal: send.signal,
          bodyBytesMax: send.bodyBytesMax,
          testing: transportTesting,
        }),
      record: (row) =>
        db.tx({ organizationId }, (q) => insertCampaignRequest(q, organizationId, campaign.id, row, now())),
      settle: async (row) => {
        const settled = await db.tx({ organizationId }, (q) => settleCampaignRequest(q, campaign.id, row));
        if (!settled) throw new Error("The request log row was not settled.");
      },
      now: () => performance.now(),
      sleep,
      signal,
      previousSendAt: Math.max(lastSend.get(campaign.host) ?? -Infinity, lastSend.get(address) ?? -Infinity),
      onSend(at) {
        lastSend.set(campaign.host, at);
        lastSend.set(address, at);
      },
      // The gate ended the Campaign: the engine is terminated at once.
      onEnd: (reason) => controller.abort(reason),
      limits: gateLimits,
    });

    if (!byDns) {
      // The fallback: ownership from the pinned address itself, through the gate. The well-known file must hold this
      // Organization's token. It is then the Campaign's first request: logged, spaced and counted like the others.
      const file = await gate.ownership();
      // The gate could not write its log: nothing more is sent, and this process does not try this Campaign again.
      if (gate.ended() === "engine_error" || (!file.ok && file.reason === "engine_error")) {
        throw new Error("The ownership check could not be recorded.");
      }
      // The target answered the ownership request with more than a response may hold: refused, on the byte budget.
      if (!file.ok && file.reason === "byte_budget") return void (await refuse("byte_budget"));
      if (signal.aborted) return;
      if (!file.ok) return void (await refuse(file.reason));
      if (!matchesFileChallenge(file.body, facts.token)) return void (await refuse("target_not_verified"));
    }

    // --- Running. ------------------------------------------------------------------------------------------------
    const startedAt = now();
    // The two lookups above may have taken seconds. The authorization is read again in the claim's own transaction
    // (slice 50, D-377), whichever way ownership was proven: the entry below never says that a check passed that no
    // longer holds — the window closed, the Rules replaced, the Target lapsed meanwhile.
    const claim = await db.tx({ organizationId }, async (q) => {
      const refused = startRefusal(
        await evaluateStartAuthorizationIn(q, { ...start, at: startedAt.toISOString() }, startedAt),
      );
      if (refused !== null) return { claimed: false, refused };
      if (!(await claimCampaign(q, campaign.id, startedAt, address))) return { claimed: false, refused: null };
      await audit(q, systemActor(organizationId), {
        action: "campaign.start",
        appId: campaign.app_id ?? undefined,
        target: { kind: "campaign", id: campaign.id },
        // How ownership was read now. The record's name is the host's; its value, the token, is never written.
        summary: byDns
          ? `The Campaign started: every start check passed, the DNS record at ${challengeRecordName(campaign.host)} held the Organization's token, and the target's address was resolved once and pinned (engine ${campaign.engine.name} ${campaign.engine.version}, ${campaign.intensity}).`
          : `The Campaign started: every start check passed, the target's address was resolved once and pinned, and the ownership file was served from it (engine ${campaign.engine.name} ${campaign.engine.version}, ${campaign.intensity}).`,
        at: startedAt,
      });
      return { claimed: true, refused: null };
    });
    if (!claim.claimed) {
      // Not claimed: it is no longer queued (stopped while the start checks ran; its end is already written), or a
      // stop, the kill switch or a suspension was committed before the claim, or it may no longer start. Then its end
      // is written here, unless the one who stopped it already did (an end is written once). A stop comes first.
      if (signal.aborted) return;
      const late = await db.tx({ organizationId }, (q) => startControl(q, campaign.id));
      if (late.killed) return void (await refuse("operator_kill"));
      if (late.suspended) return void (await refuse("organization_suspended"));
      if (late.deletionPending) return void (await refuse("deletion_pending"));
      if (late.stopRequested) return void (await refuse("owner_stop"));
      if (claim.refused !== null) return void (await refuse(claim.refused));
      return;
    }
    logger.info(`campaign started id=${campaign.id}`);

    if (modelState !== null && broker !== null) {
      // --- A model Campaign (slice 15b). The engine child relays; model-host.ts decides. --------------------------
      let failure: "none" | "TimeoutError" | "EngineMemoryError" | "EngineUnmonitoredError" | "other" = "none";
      try {
        await runModelCampaign({
          campaign: { id: campaign.id, host: campaign.host, intensity: campaign.intensity },
          queries: modelState.queries,
          exclusions: current.exclusions,
          gate,
          state: modelState,
          // The broker as the ENGINE has it now (step C review, M1): once the engine is off — an anomaly, the
          // operator's switch, the broker's ceiling — a handle taken earlier makes no call.
          broker: {
            call: (request, callSignal) =>
              modelEngine.broker() === null
                ? Promise.resolve({ ok: false as const, error: "unavailable" as const })
                : broker.call(request, callSignal),
            state: () => (modelEngine.broker() === null ? "exited" : broker.state()),
            onExit: (listener) => broker.onExit(listener),
          },
          // Findings: the class table's words and the host's evidence, stored as they are reported and confirmed.
          findings: {
            report: (finding) =>
              db.tx({ organizationId }, (q) =>
                reportModelFinding(q, organizationId, campaign.id, { ...finding, at: now() }),
              ),
            confirm: (finding) =>
              db.tx({ organizationId }, (q) => confirmModelFinding(q, campaign.id, finding.class, finding.path, now())),
          },
          model: campaign.engine.model,
          served: modelEngine.testing?.served ?? spendConfig?.served,
          // The ledger of this Campaign: a reservation before every model call, a settlement after (step C).
          spend:
            spendConfig === null
              ? undefined
              : createSpendLedger({
                  db,
                  model: spendConfig.model,
                  price: spendConfig.price,
                  now,
                  alert: options.spendAlert,
                  onCall: options.onModelCall,
                  onAnomaly: (kind) => tripModel(kind, "spend_anomaly", campaign.id),
                  onCeiling: () => tripModel("ceiling", "broker_ceiling", campaign.id),
                }).forCampaign(organizationId, campaign.id),
          signal,
          observe:
            options.modelObserver === undefined
              ? undefined
              : {
                  tells: () => options.modelObserver?.tells(campaign.id) ?? [],
                  event: (event) => options.modelObserver?.event(campaign.id, event),
                },
          engine: {
            // How the engine child ended, for the log (fixed words and a number): what a failed run is read from.
            onEnded: (end) =>
              logger.info(`campaign engine child ended id=${campaign.id} by=${end.by} code=${end.code ?? "-"}`),
            ...(modelEngine.testing === undefined
              ? {}
              : {
                  ...(modelEngine.testing.wrapper === undefined ? {} : { wrapper: modelEngine.testing.wrapper }),
                  ...(modelEngine.testing.idleMs === undefined ? {} : { idleMs: modelEngine.testing.idleMs }),
                  ...(modelEngine.testing.entry === undefined ? {} : { entry: modelEngine.testing.entry }),
                }),
          },
        });
      } catch (error) {
        const name = (error as { name?: unknown } | null)?.name;
        failure =
          name === "TimeoutError" || name === "EngineMemoryError" || name === "EngineUnmonitoredError" ? name : "other";
      }
      // As for the stand-in: a stop is final, and however the engine ended nothing more may be sent.
      const stopped = signal.aborted ? endReasonOf(signal.reason) : null;
      if (!signal.aborted) controller.abort("engine_error");
      const reason: CampaignEndReason =
        stopped !== null && STOPS.has(stopped)
          ? stopped
          : (gate.ended() ??
            (failure === "TimeoutError"
              ? "time_budget"
              : failure === "EngineMemoryError"
                ? "engine_memory"
                : failure === "EngineUnmonitoredError"
                  ? "engine_unmonitored"
                  : "engine_error"));
      // A model Campaign counts no checks: its report counts Findings by class and kind, and the turns it used.
      const end: CampaignEnd = {
        reason,
        started: true,
        checks: null,
        findingsDropped: modelState.dropped,
        modelTurns: modelState.turns,
      };
      entry.end = end;
      await finish(organizationId, campaign, end);
      return;
    }

    if (scanState !== null) {
      // --- A scanner Campaign (slice 52): host code, no child process. scan-host.ts decides, the gate sends. --------
      try {
        await runScanCampaign({
          campaign: { host: campaign.host },
          exclusions: current.exclusions,
          endpoints: facts.endpoints,
          gate,
          state: scanState,
          findings: {
            async report(finding) {
              try {
                return await db.tx({ organizationId }, (q) =>
                  reportModelFinding(q, organizationId, campaign.id, { ...finding, at: now() }),
                );
              } catch (error) {
                logger.warn(`campaign finding not stored id=${campaign.id} ${(error as Error).name}`);
                throw error;
              }
            },
            confirm: (finding) =>
              db.tx({ organizationId }, (q) => confirmModelFinding(q, campaign.id, finding.class, finding.path, now())),
          },
        });
      } catch (error) {
        // Its own code failed: nothing more is sent, and the Campaign says so.
        logger.warn(`campaign scanner failed id=${campaign.id} ${(error as Error).name}`);
      }
      // As for the others: a stop is final, and nothing more may be sent.
      const stopped = signal.aborted ? endReasonOf(signal.reason) : null;
      if (!signal.aborted) controller.abort("engine_error");
      let reason: CampaignEndReason =
        stopped !== null && STOPS.has(stopped) ? stopped : (gate.ended() ?? stopped ?? "engine_error");
      // A Finding that could not be stored: the report would silently lack it.
      if (scanState.unstored > 0 && reason === "checks_complete") reason = "engine_error";
      const end: CampaignEnd = {
        reason,
        started: true,
        checks: scanChecks(scanState),
        findingsDropped: scanState.unstored + scanState.omitted,
        coverage: scanCoverage(scanState),
      };
      entry.end = end;
      await finish(organizationId, campaign, end);
      return;
    }

    const known = new Set(standInEngine.checks);
    const catalog = standInEngine.findings;
    const checks = new Map<string, "reported" | "clean" | "inconclusive" | "skipped">();
    /** Checks with a Finding that was stored: whatever the engine got to say of them, they reported. */
    const reported = new Set<string>();
    let dropped = 0;
    let outcome: "done" | "TimeoutError" | "EngineMemoryError" | "EngineUnmonitoredError" | "other" = "done";
    try {
      await engine({
        intensity: campaign.intensity,
        // Wrapped wherever this host has a wrapper, whether or not the start-up self-test proved it (step B
        // review, M4); under the permission model alone only where there is none (D-175, accepted by the owner).
        ...(options.sandbox === undefined
          ? {}
          : {
              netDeny: options.sandbox.state !== "no_wrapper",
              ...(options.sandbox.wrapper === undefined ? {} : { wrapper: options.sandbox.wrapper }),
            }),
        request: (probe) => gate.request(probe),
        onCheck(value) {
          const parsed = readWith(EngineCheckSchema, value);
          if (parsed.success && known.has(parsed.data.id) && !checks.has(parsed.data.id)) {
            checks.set(parsed.data.id, parsed.data.result);
          }
        },
        async onFinding(value) {
          // What an engine reports is checked like anything else it says: a known check, a canonical path, and
          // evidence that is the gate's own record of a request it really sent to that path, with a window that is
          // a piece of what the gate holds. A report that does not pass is never swallowed either: whatever the
          // reason, it is counted (`findings_dropped`), and the Campaign does not end as completed.
          const parsed = readWith(EngineFindingSchema, value);
          const described = parsed.success ? catalog[parsed.data.check_id] : undefined;
          if (!parsed.success || described === undefined || !known.has(parsed.data.check_id)) return void dropped++;
          const finding = parsed.data;
          if (canonicalCampaignPath(finding.path) !== finding.path) return void dropped++;
          // …of a request that was a probe the catalog declares for this very check.
          const evidence = gate.evidence(finding.seq, finding.window, finding.check_id);
          if (evidence === null || evidence.target.split("?")[0] !== finding.path) return void dropped++;
          // A Finding that cannot be stored is counted too.
          try {
            const stored = await db.tx({ organizationId }, (q) =>
              reportFinding(q, organizationId, campaign.id, {
                checkId: finding.check_id,
                path: finding.path,
                // The catalog's words, not the engine's: a title is never text made up from a response.
                title: described.title.slice(0, CAMPAIGN_LIMITS.titleMax),
                severity: described.severity,
                evidence,
                at: now(),
              }),
            );
            if (stored === null) dropped++;
            else reported.add(finding.check_id);
          } catch (error) {
            dropped++;
            logger.warn(`campaign finding not stored id=${campaign.id} ${(error as Error).name}`);
          }
        },
        signal,
      });
    } catch (error) {
      const name = (error as { name?: unknown } | null)?.name;
      outcome =
        name === "TimeoutError" || name === "EngineMemoryError" || name === "EngineUnmonitoredError" ? name : "other";
    }
    // A stop that reached this Campaign — the owner's, the operator's kill or suspension, a deletion — before its end
    // is written: a stop is final. Even when the engine was done and only its last Finding was still being stored,
    // the Campaign ends as stopped, never as completed.
    const stop = signal.aborted ? endReasonOf(signal.reason) : null;
    // However the engine ended, nothing more may be sent.
    if (!signal.aborted) controller.abort(outcome === "done" ? "checks_complete" : "engine_error");
    let reason: CampaignEndReason =
      stop !== null && STOPS.has(stop)
        ? stop
        : (gate.ended() ??
          (outcome === "done"
            ? "checks_complete"
            : outcome === "TimeoutError"
              ? "time_budget"
              : outcome === "EngineMemoryError"
                ? "engine_memory"
                : outcome === "EngineUnmonitoredError"
                  ? "engine_unmonitored"
                  : (endReasonOf(signal.reason) ?? "engine_error")));
    if (dropped > 0 && reason === "checks_complete") reason = "engine_error";
    // A check with a stored Finding reported, even when a stop came between the storing and the engine's word on
    // the check (or the engine said otherwise): never fewer "reported" than checks with a Finding in the report.
    for (const id of reported) checks.set(id, "reported");
    const results = [...checks.values()];
    // Ran: got an answer it could judge. Inconclusive: got one it could not read. Everything else was skipped.
    const ran = results.filter((result) => result === "reported" || result === "clean").length;
    const inconclusive = results.filter((result) => result === "inconclusive").length;
    const end: CampaignEnd = {
      reason,
      started: true,
      checks: {
        ran,
        reported: results.filter((result) => result === "reported").length,
        inconclusive,
        skipped: standInEngine.checks.length - ran - inconclusive,
      },
      findingsDropped: dropped,
    };
    // Kept with the run: if this write fails, the same end is what is written again.
    entry.end = end;
    await finish(organizationId, campaign, end);
  }

  /** Operator stops, one after the other. */
  let operatorStops: Promise<void> = Promise.resolve();

  /**
   * The awaited part of an operator's stop. Every Campaign cut by it, and every other queued or running one, is
   * ended; each one the stop ended gets the operator's entry — in the transaction of its end where this call writes
   * the end — and is counted by the call that wrote the entry. A failure with one Campaign does not stop the others.
   * Last, Campaigns that ended with the stop's reason under the stop that is on now — since the switch was turned
   * on, or the Organization suspended — and still lack the entry (an earlier call failed there; the Campaign ended
   * itself when it saw the switch) get it now: pressing again completes the record. A Campaign that ended under an
   * earlier stop, since lifted, is not entered or counted in this one's name.
   */
  async function operatorStopWork(
    input: OperatorStop & { organizationId?: string },
    cut: ReadonlyMap<string, string>,
  ): Promise<number> {
    // Nothing is launched while this stop is at work: a Campaign still queued is ended here, by the operator.
    held++;
    try {
      const affected = new Map(cut);
      try {
        for (const entry of await readQueue()) {
          if (input.organizationId === undefined || entry.organizationId === input.organizationId) {
            affected.set(entry.campaignId, entry.organizationId);
          }
        }
      } catch (error) {
        logger.warn(`campaign queue not read for the operator's stop ${(error as Error).name}`);
      }
      let entered = 0;
      for (const [campaignId, organizationId] of affected) {
        try {
          // Its request in flight is cut, its engine terminated, and its end written: by the Campaign itself if it
          // was running here, else here — with the operator's entry in the same transaction.
          await abort(campaignId, input.reason);
          const end = { reason: input.reason, started: false, checks: null };
          try {
            if ((await finish(organizationId, { id: campaignId }, end, input)).entered) entered++;
          } catch (error) {
            // The end and the entry could not be written together. The end matters more: a Campaign is not left
            // queued under a kill. Its entry is tried again below, and by the next stop.
            logger.warn(`operator entry not written with the end id=${campaignId} ${(error as Error).name}`);
            await finish(organizationId, { id: campaignId }, end);
          }
        } catch (error) {
          logger.warn(`campaign not ended by the operator's stop id=${campaignId} ${(error as Error).name}`);
        }
      }
      try {
        // Only what this stop itself ended: since the switch was turned on, or the Organization suspended.
        const missing = await db.tx("none", (q) =>
          campaignsWithoutOperatorEntry(q, { reason: input.reason, organizationId: input.organizationId }),
        );
        for (const { organizationId, campaignId } of missing) {
          try {
            const at = now();
            if (await db.tx({ organizationId }, (q) => operatorEntry(q, organizationId, campaignId, input, at))) {
              entered++;
            }
          } catch (error) {
            logger.warn(`operator entry not written id=${campaignId} ${(error as Error).name}`);
          }
        }
      } catch (error) {
        logger.warn(`campaigns without an operator entry not read ${(error as Error).name}`);
      }
      return entered;
    } finally {
      held--;
      if (!stopped) void pump();
    }
  }

  /**
   * The queued and running Campaigns of one Organization: from the queue; if that cannot be read (twice), from the
   * Organization's own Campaigns, in a transaction of its own.
   */
  async function openCampaignsOf(organizationId: string): Promise<string[]> {
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const queue = await readQueue();
        return queue.filter((entry) => entry.organizationId === organizationId).map((entry) => entry.campaignId);
      } catch (error) {
        logger.warn(`campaign queue not read ${(error as Error).name}`);
      }
    }
    return db.tx({ organizationId }, (q) => openCampaignIds(q));
  }

  async function abort(campaignId: string, reason: CampaignEndReason): Promise<void> {
    // Whoever stops it writes its end if it is only queued: it does not come back for them.
    accountsHeld.delete(campaignId);
    const entry = active.get(campaignId);
    if (entry === undefined) return;
    entry.controller.abort(reason);
    // Its request in flight is cut and its engine's worker terminated; its run ends within moments. A run that does
    // not come back (an engine that is not the worker's and ignores its signal) is not waited for without end: the
    // one who stops goes on, writes the end, and the run is no longer counted as active here.
    let timer: ReturnType<typeof setTimeout> | undefined;
    const waited = new Promise<"late">((resolve) => {
      timer = setTimeout(() => resolve("late"), abortWaitMs);
      timer.unref?.();
    });
    const outcome = await Promise.race([entry.done.then(() => "done" as const), waited]);
    clearTimeout(timer);
    if (outcome === "late" && active.get(campaignId) === entry) {
      forget(campaignId);
      active.delete(campaignId);
      parked.set(campaignId, Number.POSITIVE_INFINITY);
      logger.warn(`campaign run did not end after its stop id=${campaignId}`);
    }
  }

  return {
    enabled,
    creates: options.creates,
    model: modelEngine,
    sandbox: options.sandbox,
    hold(campaignId, accounts) {
      if (!stopped) accountsHeld.set(campaignId, accounts);
    },
    release: forget,
    holds: (campaignId) => accountsHeld.has(campaignId),
    async start() {
      const at = now();
      const interrupted = await db.tx("none", (q) => interruptRunningCampaigns(q, at));
      for (const { organizationId, campaignId } of interrupted) {
        await db.tx({ organizationId }, async (q) =>
          audit(q, systemActor(organizationId), {
            action: "campaign.end",
            appId: (await findCampaign(q, campaignId))?.app_id ?? undefined,
            target: { kind: "campaign", id: campaignId },
            summary:
              "The Campaign ended: interrupted (api_restart). The API restarted while it was running; it is not resumed.",
            at,
          }),
        );
      }
      if (interrupted.length > 0) logger.warn(`campaigns interrupted count=${interrupted.length}`);
      void pump();
    },
    wake() {
      if (!stopped) void pump();
    },
    abort,
    isActive: (campaignId) => active.has(campaignId),
    cut(organizationId, reason) {
      // First, before anything is awaited: the Organization's Campaigns that are active here are aborted.
      for (const entry of active.values()) {
        if (entry.organizationId === organizationId) entry.controller.abort(reason);
      }
      // Then every Campaign of it that is queued or running is ended with that reason (D-112): one cut in its start
      // checks or still waiting for a slot does not stay queued — it would never be taken again. A running one has
      // written its own end by the time its abort is awaited.
      // It never rejects: the deletion it follows is committed, whatever becomes of this.
      return (async () => {
        held++;
        try {
          for (const campaignId of await openCampaignsOf(organizationId)) {
            try {
              await abort(campaignId, reason);
              await finish(organizationId, { id: campaignId }, { reason, started: false, checks: null });
            } catch (error) {
              logger.warn(`campaign not ended id=${campaignId} ${(error as Error).name}`);
            }
          }
        } catch (error) {
          // What is left queued is ended by the queue: a Campaign under a pending deletion never starts.
          logger.warn(`campaigns of an Organization not read for its cut ${(error as Error).name}`);
        } finally {
          held--;
          if (!stopped) void pump();
        }
      })();
    },
    async operatorStop(input) {
      // First, before anything is awaited: every Campaign this process is starting or running (of the Organization,
      // or of all) is aborted — its request in flight is cut and nothing more is sent. The kill is committed when
      // this is called; the audit entries and the ends below take several transactions.
      const cut = new Map<string, string>();
      for (const [campaignId, entry] of active) {
        if (input.organizationId === undefined || entry.organizationId === input.organizationId) {
          entry.controller.abort(input.reason);
          cut.set(campaignId, entry.organizationId);
        }
      }
      // The rest runs one operator stop at a time: two at once would each end, enter and count the same Campaigns.
      const work = operatorStops.then(() => operatorStopWork(input, cut));
      operatorStops = work.then(
        () => {},
        () => {},
      );
      return work;
    },
    async stopModel(input) {
      // First, before anything is awaited: every model Campaign running here is cut.
      const cut: [string, Active][] = [];
      for (const [campaignId, entry] of active) {
        if (entry.model === true) {
          entry.controller.abort("operator_kill");
          cut.push([campaignId, entry]);
        }
      }
      let ended = 0;
      for (const [campaignId, entry] of cut) {
        // The Campaign writes its own end (its abort reason); then the operator's entry, once.
        await entry.done.catch(() => {});
        try {
          const entered = await db.tx({ organizationId: entry.organizationId }, (q) =>
            operatorEntry(
              q,
              entry.organizationId,
              campaignId,
              {
                reason: "operator_kill",
                requestId: input.requestId,
                operatorReason: input.operatorReason,
                model: true,
              },
              now(),
            ),
          );
          if (entered) ended++;
        } catch (error) {
          logger.warn(`operator entry not written for the model switch id=${campaignId} ${(error as Error).name}`);
        }
      }
      return ended;
    },
    async activeCount() {
      return (await readQueue()).length;
    },
    async idle() {
      for (;;) {
        if (pumping !== null) await pumping;
        const running = [...active.values()];
        if (running.length === 0 && pumping === null) return;
        await Promise.all(running.map((entry) => entry.done));
      }
    },
    async stop() {
      stopped = true;
      if (pumping !== null) await pumping;
      const running = [...active.values()];
      for (const entry of running) entry.controller.abort("api_shutdown");
      await Promise.all(running.map((entry) => entry.done));
      accountsHeld.clear();
    },
  };
}
