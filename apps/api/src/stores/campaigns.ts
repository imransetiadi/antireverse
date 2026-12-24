import {
  CAMPAIGN_FINDING_TABLE,
  CAMPAIGN_LIMITS,
  CAMPAIGN_MODEL_LIMITS,
  CAMPAIGN_SCAN_LIMITS,
  type Campaign,
  type CampaignAccountShown,
  type CampaignAskedBucket,
  type CampaignChecks,
  type CampaignCoverage,
  type CampaignEndpoint,
  type CampaignEndReason,
  type CampaignEngine,
  type CampaignEvidence,
  type CampaignFinding,
  type CampaignFindingClass,
  type CampaignFindingState,
  type CampaignIntensity,
  type CampaignRequest,
  type CampaignSeverity,
  type CampaignStatus,
  campaignAskedBucket,
  campaignNotice,
  type ModelFindingKind,
  type ProveOperatorState,
  statusOfEndReason,
  VERIFICATION_FILE_PATH,
} from "@antireverse/protocol";
import type { GateControl, GateRecord } from "../campaign/gate.ts";
import type { Queryable } from "../db/db.ts";

// Pentest Campaigns of the transaction's Organization (slice 15a, migration 0039), their request log and Findings,
// and the operator's switch. The counters of a Campaign are read from its request log (at most 320 rows), so they are
// current while it runs.

interface CampaignRow {
  id: string;
  target_id: string;
  host: string;
  roe_id: string;
  roe_sha256: string;
  intensity: CampaignIntensity;
  engine: CampaignEngine;
  status: CampaignStatus;
  end_reason: CampaignEndReason | null;
  created_by: string;
  pinned_address: string | null;
  checks_ran: number | null;
  checks_reported: number | null;
  checks_skipped: number | null;
  checks_inconclusive: number | null;
  findings_dropped: number;
  stop_requested_at: Date | null;
  stop_requested_by: string | null;
  stop_reason: string | null;
  created_at: Date;
  started_at: Date | null;
  finished_at: Date | null;
  requests_sent: number;
  requests_refused: number;
  response_bytes: string | number;
  model_processing: boolean;
  model_turns: number | null;
  app_id: string | null;
  staging_declared: boolean;
  endpoints_listed: number | null;
  coverage: CampaignCoverage | null;
  accounts: CampaignAccountShown[] | null;
}

const COLUMNS = `c.id, c.target_id, c.host, c.roe_id, c.roe_sha256, c.intensity, c.engine, c.status, c.end_reason,
  c.created_by, c.pinned_address, c.checks_ran, c.checks_reported, c.checks_skipped, c.checks_inconclusive,
  c.findings_dropped, c.stop_requested_at,
  c.stop_requested_by, c.stop_reason, c.created_at, c.started_at, c.finished_at, c.model_processing, c.model_turns, c.app_id, c.staging_declared,
  jsonb_array_length(c.endpoints) AS endpoints_listed, c.coverage, c.accounts,
  (SELECT count(*)::int FROM campaign_requests r WHERE r.campaign_id = c.id AND r.outcome IN ('sending', 'sent'))
    AS requests_sent,
  (SELECT count(*)::int FROM campaign_requests r WHERE r.campaign_id = c.id AND r.outcome = 'refused')
    AS requests_refused,
  (SELECT COALESCE(sum(r.bytes), 0) FROM campaign_requests r WHERE r.campaign_id = c.id) AS response_bytes`;

const iso = (value: Date | null): string | null => (value === null ? null : value.toISOString());

function toCampaign(row: CampaignRow): Campaign {
  return {
    id: row.id,
    target_id: row.target_id,
    host: row.host,
    roe_id: row.roe_id,
    roe_sha256: row.roe_sha256,
    intensity: row.intensity,
    engine: row.engine,
    notice: campaignNotice(row.engine, row.accounts !== null),
    status: row.status,
    end_reason: row.end_reason,
    staging_declared: row.staging_declared,
    app_id: row.app_id,
    created_by: row.created_by,
    requests_sent: row.requests_sent,
    requests_refused: row.requests_refused,
    response_bytes: Number(row.response_bytes),
    checks:
      row.checks_ran === null
        ? null
        : {
            ran: row.checks_ran,
            reported: row.checks_reported ?? 0,
            inconclusive: row.checks_inconclusive ?? 0,
            skipped: row.checks_skipped ?? 0,
          },
    findings_dropped: row.findings_dropped,
    stop:
      row.stop_requested_at === null || row.stop_requested_by === null || row.stop_reason === null
        ? null
        : {
            requested_at: row.stop_requested_at.toISOString(),
            requested_by: row.stop_requested_by,
            reason: row.stop_reason,
          },
    created_at: row.created_at.toISOString(),
    started_at: iso(row.started_at),
    finished_at: iso(row.finished_at),
    // A model Campaign only (slice 15b): the consent it was created with, and the turns it used.
    ...(row.model_processing ? { model_processing: true as const } : {}),
    ...(row.model_turns === null ? {} : { model_turns: row.model_turns }),
    // A scanner Campaign only (slice 52): how many endpoints its creator listed, and what was covered.
    ...(row.endpoints_listed === null ? {} : { endpoints_listed: row.endpoints_listed }),
    ...(row.coverage === null ? {} : { coverage: row.coverage }),
    // …and the test accounts it was given, by the header each uses (slice 55).
    ...(row.accounts === null ? {} : { accounts: row.accounts.map(({ name, header }) => ({ name, header })) }),
  };
}

export interface NewCampaign {
  organizationId: string;
  id: string;
  targetId: string;
  host: string;
  roeId: string;
  roeSha256: string;
  intensity: CampaignIntensity;
  engine: CampaignEngine;
  createdBy: string;
  createdAt: Date;
  /** A model Campaign: the creator agreed that the target's responses are sent to the model provider. */
  modelProcessing?: boolean;
  /** The App of the target, if tagged (slice 26f3). */
  appId?: string | null;
  /** The creator's declaration: true, staging or test; false, production (slice 27). Default true. */
  stagingDeclared?: boolean;
  /** A scanner Campaign: the endpoints the creator listed (slice 52). None: null in the database. */
  endpoints?: readonly CampaignEndpoint[];
  /** A scanner Campaign: its test accounts, by name and header (slice 55). Never a value: there is no column for it. */
  accounts?: readonly CampaignAccountShown[];
}

/** Stores a queued Campaign. A second queued or running one of the Organization raises a unique violation (23505). */
export async function insertCampaign(q: Queryable, input: NewCampaign): Promise<Campaign> {
  await q.query(
    `INSERT INTO campaigns (organization_id, id, target_id, host, roe_id, roe_sha256, intensity, engine, status,
       staging_declared, created_by, created_at, model_processing, app_id, endpoints, accounts)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, 'queued', $13, $9, $10::timestamptz, $11, $12, $14::jsonb, $15::jsonb)`,
    [
      input.organizationId,
      input.id,
      input.targetId,
      input.host,
      input.roeId,
      input.roeSha256,
      input.intensity,
      JSON.stringify(input.engine),
      input.createdBy,
      input.createdAt.toISOString(),
      input.modelProcessing === true,
      input.appId ?? null,
      input.stagingDeclared ?? true,
      input.endpoints === undefined || input.endpoints.length === 0 ? null : JSON.stringify(input.endpoints),
      input.accounts === undefined ? null : JSON.stringify(input.accounts),
    ],
  );
  const stored = await findCampaign(q, input.id);
  if (stored === null) throw new Error("The Campaign was not stored.");
  return stored;
}

export async function findCampaign(q: Queryable, id: string): Promise<Campaign | null> {
  const { rows } = await q.query<CampaignRow>(`SELECT ${COLUMNS} FROM campaigns c WHERE c.id = $1`, [id]);
  return rows[0] === undefined ? null : toCampaign(rows[0]);
}

/** The endpoints the creator listed for a scanner Campaign (slice 52), in their order; none when there is no list. */
export async function campaignEndpoints(q: Queryable, id: string): Promise<CampaignEndpoint[]> {
  const { rows } = await q.query<{ endpoints: CampaignEndpoint[] | null }>(
    "SELECT endpoints FROM campaigns WHERE id = $1",
    [id],
  );
  return rows[0]?.endpoints ?? [];
}

/** The newest Campaigns of the Organization; with `appIds` (slice 26f3), those tagged to one of these Apps. */
export async function listCampaigns(
  q: Queryable,
  limit: number,
  options: { appIds?: string[] } = {},
): Promise<Campaign[]> {
  const { rows } = await q.query<CampaignRow>(
    `SELECT ${COLUMNS} FROM campaigns c WHERE ($2::text[] IS NULL OR c.app_id = ANY($2))
      ORDER BY c.created_at DESC, c.id DESC LIMIT $1`,
    [limit, options.appIds ?? null],
  );
  return rows.map(toCampaign);
}

/** The ids of the Organization's queued and running Campaigns. */
export async function openCampaignIds(q: Queryable): Promise<string[]> {
  const { rows } = await q.query<{ id: string }>(
    "SELECT id FROM campaigns WHERE status IN ('queued', 'running') ORDER BY created_at, id",
  );
  return rows.map((row) => row.id);
}

/** Whether the Organization has a queued or running Campaign. */
export async function hasActiveCampaign(q: Queryable): Promise<boolean> {
  const { rows } = await q.query("SELECT 1 FROM campaigns WHERE status IN ('queued', 'running') LIMIT 1");
  return rows.length > 0;
}

/**
 * Campaigns created in the 24 hours before `at`, by the Organization and for one Target, and when the oldest of each
 * leaves the window (for Retry-After).
 */
export async function createdInLastDay(
  q: Queryable,
  targetId: string,
  at: Date,
): Promise<{ organization: number; target: number; oldestOrganization: Date | null; oldestTarget: Date | null }> {
  const since = new Date(at.getTime() - 86_400_000).toISOString();
  const { rows } = await q.query<{ n: number; t: number; oldest: Date | null; oldest_target: Date | null }>(
    `SELECT count(*)::int AS n, (count(*) FILTER (WHERE target_id = $2))::int AS t, min(created_at) AS oldest,
       min(created_at) FILTER (WHERE target_id = $2) AS oldest_target
     FROM campaigns WHERE created_at > $1::timestamptz`,
    [since, targetId],
  );
  const row = rows[0];
  return {
    organization: row?.n ?? 0,
    target: row?.t ?? 0,
    oldestOrganization: row?.oldest ?? null,
    oldestTarget: row?.oldest_target ?? null,
  };
}

/**
 * Marks a queued Campaign running, with the address resolved and pinned for the whole run. False when it is no longer
 * queued (stopped meanwhile) — and when, as this very statement reads them, a stop was asked, the operator's kill
 * switch is on, the Organization is suspended or its deletion is pending: a Campaign is never started past a stop
 * that is already committed.
 */
export async function claimCampaign(q: Queryable, id: string, at: Date, address: string): Promise<boolean> {
  const { rows } = await q.query(
    `UPDATE campaigns SET status = 'running', started_at = GREATEST($2::timestamptz, created_at), pinned_address = $3
     WHERE id = $1 AND status = 'queued' AND stop_requested_at IS NULL
       AND NOT EXISTS (SELECT 1 FROM campaign_start_control($1) k
                       WHERE k.killed OR k.suspended OR k.stop_requested OR k.deletion_pending)
     RETURNING id`,
    [id, at.toISOString(), address],
  );
  return rows.length === 1;
}

/**
 * Ends a queued or running Campaign: its status is the end reason's (`statusOfEndReason`; `started` says whether it
 * passed its start checks). False when it had already ended: an end is written once.
 */
export async function endCampaign(
  q: Queryable,
  id: string,
  end: {
    reason: CampaignEndReason;
    started: boolean;
    checks: CampaignChecks | null;
    at: Date;
    findingsDropped?: number;
    /** A model Campaign: the model turns it used. */
    modelTurns?: number;
    /** A scanner Campaign: what was covered (slice 52). */
    coverage?: CampaignCoverage;
  },
): Promise<boolean> {
  const { rows } = await q.query(
    `UPDATE campaigns SET status = $2, end_reason = $3, checks_ran = $4, checks_reported = $5, checks_skipped = $6,
       checks_inconclusive = $9, findings_dropped = $8, model_turns = $10, coverage = $11::jsonb,
       finished_at = GREATEST($7::timestamptz, COALESCE(started_at, created_at))
     WHERE id = $1 AND status IN ('queued', 'running') RETURNING id`,
    [
      id,
      statusOfEndReason(end.reason, end.started),
      end.reason,
      end.checks?.ran ?? null,
      end.checks?.reported ?? null,
      end.checks?.skipped ?? null,
      end.at.toISOString(),
      end.findingsDropped ?? 0,
      end.checks?.inconclusive ?? null,
      end.modelTurns ?? null,
      end.coverage === undefined ? null : JSON.stringify(end.coverage),
    ],
  );
  return rows.length === 1;
}

/** Records the owner's stop request on a queued or running Campaign. False when it had ended or was already asked. */
export async function requestStop(
  q: Queryable,
  id: string,
  input: { actorId: string; reason: string; at: Date },
): Promise<boolean> {
  const { rows } = await q.query(
    `UPDATE campaigns SET stop_requested_at = $2::timestamptz, stop_requested_by = $3, stop_reason = $4
     WHERE id = $1 AND status IN ('queued', 'running') AND stop_requested_at IS NULL RETURNING id`,
    [id, input.at.toISOString(), input.actorId, input.reason],
  );
  return rows.length === 1;
}

/** What the gate reads before every request (`campaign_control`). Without an answer everything counts as stopped. */
export async function campaignControl(q: Queryable, id: string): Promise<GateControl> {
  const { rows } = await q.query<{
    killed: boolean;
    suspended: boolean;
    stop_requested: boolean;
    deletion_pending: boolean;
  }>("SELECT killed, suspended, stop_requested, deletion_pending FROM campaign_control($1)", [id]);
  const row = rows[0];
  if (row === undefined) return { killed: true, suspended: true, stopRequested: true, deletionPending: true };
  return {
    killed: row.killed,
    suspended: row.suspended,
    stopRequested: row.stop_requested,
    deletionPending: row.deletion_pending,
  };
}

/**
 * What the start checks read before the ownership request and after a claim that failed (`campaign_start_control`):
 * as `campaignControl`, for a Campaign that is still queued. `stopRequested`: a stop was asked, or the Campaign is no
 * longer queued. Without an answer everything counts as stopped.
 */
export async function startControl(q: Queryable, id: string): Promise<GateControl> {
  const { rows } = await q.query<{
    killed: boolean;
    suspended: boolean;
    stop_requested: boolean;
    deletion_pending: boolean;
  }>("SELECT killed, suspended, stop_requested, deletion_pending FROM campaign_start_control($1)", [id]);
  const row = rows[0];
  if (row === undefined) return { killed: true, suspended: true, stopRequested: true, deletionPending: true };
  return {
    killed: row.killed,
    suspended: row.suspended,
    stopRequested: row.stop_requested,
    deletionPending: row.deletion_pending,
  };
}

/** One row of the request log. `bytes` is stored as counted, never cut to a cap. */
export async function insertCampaignRequest(
  q: Queryable,
  organizationId: string,
  id: string,
  entry: GateRecord,
  at: Date,
): Promise<void> {
  await q.query(
    `INSERT INTO campaign_requests (organization_id, campaign_id, seq, at, method, target, outcome, reason, status,
       failure, bytes, ms, asked_chars, source, account, foreign_origin)
     VALUES ($1, $2, $3, $4::timestamptz, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)`,
    [
      organizationId,
      id,
      entry.seq,
      at.toISOString(),
      entry.method,
      entry.target,
      entry.outcome,
      entry.reason,
      entry.status,
      entry.failure,
      wholeBytes(entry.bytes),
      Math.min(Math.round(entry.ms), 2_000_000_000),
      // How much a refused probe asked for, as a bucket (D-113); what it asked for is not stored (D-110).
      entry.outcome === "refused" ? campaignAskedBucket(entry.asked ?? 0) : null,
      // A model Campaign's sent rows say where the request came from; a refused row and a stand-in's say nothing.
      entry.outcome === "refused" ? null : (entry.source ?? null),
      entry.outcome === "refused" ? null : (entry.account ?? null),
      entry.outcome !== "refused" && entry.foreignOrigin === true,
    ],
  );
}

/** A byte count as the database stores it: a whole number, as counted (the column is 64 bits wide). */
function wholeBytes(bytes: number): number {
  return Number.isFinite(bytes) ? Math.min(Math.max(0, Math.round(bytes)), Number.MAX_SAFE_INTEGER) : 0;
}

/**
 * Settles a row written as `sending` with its request's result. False when there is no such row still `sending` (the
 * database refuses to settle a row twice). The bytes are stored as counted. Once the Campaign has ended, the
 * database refuses `not_sent` (23514): a row in flight is then settled as `sent` only.
 */
export async function settleCampaignRequest(q: Queryable, id: string, entry: GateRecord): Promise<boolean> {
  const { rows } = await q.query(
    `UPDATE campaign_requests SET outcome = $7, status = $3, failure = $4, bytes = $5, ms = $6
     WHERE campaign_id = $1 AND seq = $2 AND outcome = 'sending' RETURNING seq`,
    [
      id,
      entry.seq,
      entry.status,
      entry.failure,
      wholeBytes(entry.bytes),
      Math.min(Math.round(entry.ms), 2_000_000_000),
      entry.outcome === "not_sent" ? "not_sent" : "sent",
    ],
  );
  return rows.length === 1;
}

/** The number of the last row of a Campaign's request log; 0 when it has none. */
export async function lastRequestSeq(q: Queryable, id: string): Promise<number> {
  const { rows } = await q.query<{ seq: number }>(
    "SELECT COALESCE(max(seq), 0)::int AS seq FROM campaign_requests WHERE campaign_id = $1",
    [id],
  );
  return rows[0]?.seq ?? 0;
}

/**
 * Whether the target answered a request of the Campaign: a sent row that holds a response's status (slice 50, D-376).
 * Stricter than what the database asks before a Campaign may be `completed` (`campaigns_end_is_final`: a sent row,
 * a failure included). A row still `sending` holds no answer.
 */
export async function hasAnsweredRequest(q: Queryable, id: string): Promise<boolean> {
  const { rows } = await q.query(
    "SELECT 1 FROM campaign_requests WHERE campaign_id = $1 AND outcome = 'sent' AND status IS NOT NULL LIMIT 1",
    [id],
  );
  return rows.length === 1;
}

/**
 * Whether the Campaign's start asked the target for the ownership file: the fallback when the DNS record did not
 * prove ownership (slice 50, D-374). Read from the request log, of the rows that left: the row whose source says so
 * (a model Campaign's rows carry their source), or a row without a source whose target is the file's path — the
 * gate writes no source for the stand-in, whose catalog does not hold that path, so only the ownership check can
 * have asked for it.
 */
export async function hasOwnershipRequest(q: Queryable, id: string): Promise<boolean> {
  const { rows } = await q.query(
    `SELECT 1 FROM campaign_requests
     WHERE campaign_id = $1 AND outcome IN ('sending', 'sent')
       AND (source = 'ownership' OR (source IS NULL AND target = $2))
     LIMIT 1`,
    [id, VERIFICATION_FILE_PATH],
  );
  return rows.length === 1;
}

interface RequestRow {
  seq: number;
  at: Date;
  method: string | null;
  target: string | null;
  outcome: CampaignRequest["outcome"];
  reason: CampaignRequest["reason"];
  status: number | null;
  failure: CampaignRequest["failure"];
  bytes: string | number | bigint;
  ms: number;
  asked_chars: CampaignAskedBucket | null;
  source: NonNullable<CampaignRequest["source"]> | null;
  account: NonNullable<CampaignRequest["account"]> | null;
  foreign_origin: boolean;
}

export async function listCampaignRequests(q: Queryable, id: string): Promise<CampaignRequest[]> {
  const { rows } = await q.query<RequestRow>(
    `SELECT seq, at, method, target, outcome, reason, status, failure, bytes, ms, asked_chars, source, account,
       foreign_origin
     FROM campaign_requests WHERE campaign_id = $1 ORDER BY seq LIMIT $2`,
    [id, CAMPAIGN_LIMITS.storedRequestsMax],
  );
  return rows.map(({ source, account, foreign_origin, ...row }) => ({
    ...row,
    at: row.at.toISOString(),
    bytes: Number(row.bytes),
    ...(source === null ? {} : { source }),
    ...(account === null ? {} : { account }),
    ...(foreign_origin ? { foreign_origin } : {}),
  }));
}

/**
 * Who sent the requests of a model Campaign, from the rows' own `source` (step B review, L10): the ownership check,
 * the model's requests (by a link, a seed or a path it wrote), the host's repeats and its control requests. A row
 * that was refused was never sent and is not counted; a stand-in's rows say nothing.
 */
export async function countCampaignRequestSenders(
  q: Queryable,
  id: string,
): Promise<{ ownership: number; model: number; repeats: number; controls: number }> {
  const { rows } = await q.query<{ ownership: number; model: number; repeats: number; controls: number }>(
    `SELECT count(*) FILTER (WHERE source = 'ownership')::int AS ownership,
       count(*) FILTER (WHERE source IN ('link', 'seed', 'literal'))::int AS model,
       count(*) FILTER (WHERE source = 'repeat')::int AS repeats,
       count(*) FILTER (WHERE source = 'control')::int AS controls
     FROM campaign_requests WHERE campaign_id = $1`,
    [id],
  );
  return rows[0] ?? { ownership: 0, model: 0, repeats: 0, controls: 0 };
}

export interface ReportedFinding {
  checkId: string;
  path: string;
  title: string;
  severity: CampaignSeverity;
  evidence: CampaignEvidence;
  at: Date;
}

/**
 * Stores what the engine reported, one Finding per check and path: the first report is `unverified`; a later report
 * of the same check and path (the automatic repeat) makes it `confirmed` and keeps the newer evidence. At most
 * `findingsMax` Findings per Campaign; a report beyond them is dropped (null).
 */
export async function reportFinding(
  q: Queryable,
  organizationId: string,
  campaignId: string,
  finding: ReportedFinding,
): Promise<CampaignFindingState | null> {
  const updated = await q.query<{ state: CampaignFindingState }>(
    `UPDATE campaign_findings SET state = 'confirmed', evidence = $4::jsonb, last_seen_at = $5::timestamptz
     WHERE campaign_id = $1 AND check_id = $2 AND path = $3 RETURNING state`,
    [campaignId, finding.checkId, finding.path, JSON.stringify(finding.evidence), finding.at.toISOString()],
  );
  if (updated.rows[0] !== undefined) return updated.rows[0].state;
  const { rows } = await q.query<{ n: number }>(
    "SELECT count(*)::int AS n FROM campaign_findings WHERE campaign_id = $1",
    [campaignId],
  );
  if ((rows[0]?.n ?? 0) >= CAMPAIGN_LIMITS.findingsMax) return null;
  await q.query(
    `INSERT INTO campaign_findings (organization_id, campaign_id, check_id, path, title, severity, state, evidence,
       first_seen_at, last_seen_at)
     VALUES ($1, $2, $3, $4, $5, $6, 'unverified', $7::jsonb, $8::timestamptz, $8::timestamptz)`,
    [
      organizationId,
      campaignId,
      finding.checkId,
      finding.path,
      finding.title,
      finding.severity,
      JSON.stringify(finding.evidence),
      finding.at.toISOString(),
    ],
  );
  return "unverified";
}

/** Where the path of a Finding came from: `path_source` of the protocol's `CampaignFindingSchema`. */
export type FindingPathSource = NonNullable<CampaignFinding["path_source"]>;

/** A Finding of a model or scanner Campaign, as the host reports it: a class, the request that shows it, the host's evidence. */
export interface ReportedModelFinding {
  class: CampaignFindingClass;
  seq: number;
  /** The path of that request. */
  path: string;
  /** Where that path came from (D-177): text the model wrote, or where the host learned of it. */
  path_source: FindingPathSource;
  evidence: CampaignEvidence;
  at: Date;
}

/**
 * Stores a Finding of a model Campaign (slice 15b, D-161) or a scanner's (slice 52): its id, title, description, severity and kind are the
 * class table's — nothing of them is the caller's, let alone a model's. `unverified` until `confirmModelFinding`.
 * Null when the Campaign already holds its Findings (a model's ten, a scanner's fifty), or this class for this path. The database refuses a request
 * number that is not a sent request of the Campaign, and body text on an AI-judged class (23514).
 */
export async function reportModelFinding(
  q: Queryable,
  organizationId: string,
  campaignId: string,
  finding: ReportedModelFinding,
): Promise<"unverified" | null> {
  const entry = CAMPAIGN_FINDING_TABLE[finding.class];
  const { rows } = await q.query<{ n: number; same: number; scanner: boolean | null }>(
    `SELECT count(*)::int AS n, count(*) FILTER (WHERE check_id = $2 AND path = $3)::int AS same,
       (SELECT engine ->> 'name' = 'scanner' FROM campaigns WHERE id = $1) AS scanner
     FROM campaign_findings WHERE campaign_id = $1`,
    [campaignId, entry.id, finding.path],
  );
  const max = rows[0]?.scanner === true ? CAMPAIGN_SCAN_LIMITS.findingsMax : CAMPAIGN_MODEL_LIMITS.findingsMax;
  if ((rows[0]?.n ?? 0) >= max || (rows[0]?.same ?? 0) > 0) return null;
  await q.query(
    `INSERT INTO campaign_findings (organization_id, campaign_id, check_id, path, title, severity, state, evidence,
       first_seen_at, last_seen_at, class, kind, description, request_seq, path_source)
     VALUES ($1, $2, $3, $4, $5, $6, 'unverified', $7::jsonb, $8::timestamptz, $8::timestamptz, $9, $10, $11, $12,
       $13)`,
    [
      organizationId,
      campaignId,
      entry.id,
      finding.path,
      entry.title,
      entry.severity,
      JSON.stringify(finding.evidence),
      finding.at.toISOString(),
      finding.class,
      entry.kind,
      entry.description,
      finding.seq,
      finding.path_source,
    ],
  );
  return "unverified";
}

/**
 * The request of a model or scanner Campaign's Finding, sent again by the host, showed the same: a verified Finding is
 * `confirmed`, a judgment `repeated` — its response repeated, which says nothing about the judgment (D-176). The
 * evidence stays what the first response showed.
 */
export async function confirmModelFinding(
  q: Queryable,
  campaignId: string,
  name: CampaignFindingClass,
  path: string,
  at: Date,
): Promise<boolean> {
  const entry = CAMPAIGN_FINDING_TABLE[name];
  const { rows } = await q.query(
    `UPDATE campaign_findings SET state = $4, last_seen_at = $5::timestamptz
     WHERE campaign_id = $1 AND check_id = $2 AND path = $3 AND class IS NOT NULL RETURNING check_id`,
    [campaignId, entry.id, path, entry.kind === "ai-judged" ? "repeated" : "confirmed", at.toISOString()],
  );
  return rows.length === 1;
}

interface FindingRow {
  check_id: string;
  path: string;
  title: string;
  severity: CampaignSeverity;
  state: CampaignFindingState;
  evidence: CampaignEvidence;
  first_seen_at: Date;
  last_seen_at: Date;
  class: CampaignFindingClass | null;
  kind: ModelFindingKind | null;
  description: string | null;
  request_seq: number | null;
  path_source: FindingPathSource | null;
}

export async function listCampaignFindings(q: Queryable, id: string): Promise<CampaignFinding[]> {
  const { rows } = await q.query<FindingRow>(
    `SELECT check_id, path, title, severity, state, evidence, first_seen_at, last_seen_at, class, kind, description,
       request_seq, path_source FROM campaign_findings
     WHERE campaign_id = $1 ORDER BY check_id, path LIMIT $2`,
    [id, CAMPAIGN_LIMITS.findingsMax],
  );
  return rows.map(({ class: name, kind, description, request_seq, path_source, ...row }) => ({
    ...row,
    first_seen_at: row.first_seen_at.toISOString(),
    last_seen_at: row.last_seen_at.toISOString(),
    // A model or scanner Campaign's Finding: all five, or none.
    ...(name === null || kind === null || description === null || request_seq === null || path_source === null
      ? {}
      : { class: name, kind, description, request_seq, path_source }),
  }));
}

// --- Without a tenant: the runner's queue and the operator -------------------------------------------------------

export interface QueuedCampaign {
  organizationId: string;
  campaignId: string;
  host: string;
  status: "queued" | "running";
  deletionPending: boolean;
}

/** Queued and running Campaigns across Organizations, oldest first: identifiers and hosts only. */
export async function campaignQueue(q: Queryable, limit: number, offset = 0): Promise<QueuedCampaign[]> {
  const { rows } = await q.query<{
    organization_id: string;
    campaign_id: string;
    host: string;
    status: "queued" | "running";
    deletion_pending: boolean;
  }>("SELECT organization_id, campaign_id, host, status, deletion_pending FROM campaign_queue($1, $2)", [
    limit,
    offset,
  ]);
  return rows.map((row) => ({
    organizationId: row.organization_id,
    campaignId: row.campaign_id,
    host: row.host,
    status: row.status,
    deletionPending: row.deletion_pending,
  }));
}

/**
 * Campaigns the operator's stop that is on now ended and that have no operator entry in their Organization's audit
 * chain (`campaigns_awaiting_operator_entry`): ended as `operator_kill` since the switch was turned on, or as
 * `organization_suspended` since their Organization was suspended. What a repeated stop completes — and nothing a
 * stop long lifted left behind.
 */
export async function campaignsWithoutOperatorEntry(
  q: Queryable,
  input: { reason: "operator_kill" | "organization_suspended"; organizationId?: string | undefined },
): Promise<{ organizationId: string; campaignId: string }[]> {
  const { rows } = await q.query<{ organization_id: string; campaign_id: string }>(
    "SELECT organization_id, campaign_id FROM campaigns_awaiting_operator_entry($1, $2)",
    [input.reason, input.organizationId ?? null],
  );
  return rows.map((row) => ({ organizationId: row.organization_id, campaignId: row.campaign_id }));
}

/** Whether the Organization's audit chain holds an operator's stop entry for the Campaign. */
export async function hasOperatorEntry(q: Queryable, campaignId: string): Promise<boolean> {
  const { rows } = await q.query(
    "SELECT 1 FROM audit_entries WHERE target_id = $1 AND action = 'campaign.operator_kill' LIMIT 1",
    [campaignId],
  );
  return rows.length > 0;
}

/** On start: every running Campaign becomes interrupted (`api_restart`). Answers which. */
export async function interruptRunningCampaigns(
  q: Queryable,
  at: Date,
): Promise<{ organizationId: string; campaignId: string }[]> {
  const { rows } = await q.query<{ organization_id: string; campaign_id: string }>(
    "SELECT organization_id, campaign_id FROM campaigns_interrupt($1)",
    [at.toISOString()],
  );
  return rows.map((row) => ({ organizationId: row.organization_id, campaignId: row.campaign_id }));
}

/** The operator's switch and suspensions. */
export async function operatorState(
  q: Queryable,
): Promise<Pick<ProveOperatorState, "killed" | "killed_at" | "suspended">> {
  const { rows } = await q.query<{
    killed: boolean;
    killed_at: Date | null;
    suspended: { organization_id: string; suspended_at: string }[];
  }>("SELECT killed, killed_at, suspended FROM prove_operator_state()");
  const row = rows[0];
  if (row === undefined) throw new Error("The operator state is not readable.");
  return {
    killed: row.killed,
    killed_at: iso(row.killed_at),
    suspended: row.suspended.map((entry) => ({
      organization_id: entry.organization_id,
      suspended_at: new Date(entry.suspended_at).toISOString(),
    })),
  };
}

/** Throws or lifts the kill switch. True when the state changed (slice 18i: false when it was so already). */
export async function setKillSwitch(q: Queryable, killed: boolean, at: Date, reason: string): Promise<boolean> {
  const { rows } = await q.query<{ changed: boolean }>("SELECT prove_switch_set($1, $2, $3) AS changed", [
    killed,
    at.toISOString(),
    reason,
  ]);
  return rows[0]?.changed === true;
}

/** Suspends or resumes one Organization. False when nothing changed (already so, or no such Organization). */
export async function setSuspension(
  q: Queryable,
  organizationId: string,
  suspended: boolean,
  at: Date,
  reason: string,
): Promise<boolean> {
  const { rows } = await q.query<{ changed: boolean }>("SELECT prove_suspension_set($1, $2, $3, $4) AS changed", [
    organizationId,
    suspended,
    at.toISOString(),
    reason,
  ]);
  return rows[0]?.changed === true;
}

/** The owner's retention sweep of Campaigns that ended more than 395 days ago: Campaigns removed per Organization. */
export async function sweepCampaigns(q: Queryable, at: Date, batch: number): Promise<Record<string, number>> {
  const { rows } = await q.query<{ organization_id: string; removed: number }>(
    "SELECT organization_id, removed FROM campaigns_retention_sweep($1, $2)",
    [at.toISOString(), batch],
  );
  return Object.fromEntries(rows.map((row) => [row.organization_id, Number(row.removed)]));
}
