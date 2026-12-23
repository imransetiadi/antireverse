import {
  canarySignalId,
  type Detection,
  type DetectionRule,
  type DetectionRuleKey,
  type Environment,
  type Incident,
  type IncidentStatus,
  type PolicyRule,
  type Severity,
  type ShieldEvent,
  type StoredEvent,
} from "@antireverse/protocol";
import { newId } from "@antireverse/protocol/server";
import type { Queryable } from "../db/db.ts";
import { type CoverageEntry, coverageEntries } from "../detect/coverage.ts";
import {
  type LoginScope,
  NEEDS_COVERAGE_SQL,
  ruleConditionSql,
  STUFFING_WINDOW_S,
  WAVE_COVERS_MS,
} from "../detect/rules.ts";
import type { PatchCatalog } from "../patches/catalog.ts";
import { RECORDED_IN_SAFE_MODE_SQL } from "./safe-mode.ts";

interface IncidentRow {
  id: string;
  app_id: string;
  environment: Environment;
  rule: DetectionRuleKey;
  severity: Severity;
  title: string;
  status: IncidentStatus;
  ip_prefix: string | null;
  first_seen: Date;
  last_seen: Date;
  detection_count: number;
  created_at: Date;
  updated_at: Date;
  canary_id: string | null;
  build_id: string | null;
  origin: string | null;
  advisory_id: string | null;
  artifact_path: string | null;
  observed_sha256: string | null;
  capped_at: Date | null;
  route: string | null;
}

interface DetectionRow {
  id: string;
  rule: DetectionRuleKey;
  app_id: string;
  environment: Environment;
  ip_prefix: string | null;
  count: number;
  window_start: Date;
  window_end: Date;
  detected_at: Date;
  canary_id: string | null;
  origin: string | null;
  artifact_path: string | null;
  observed_sha256: string | null;
  route: string | null;
  networks: number | null;
}

/**
 * The file and the observed hash of a `tampered-build` Incident are those of its first Detection (slice 21a: the
 * two columns live on `detections` only, D-100): the earliest, and of Detections of one instant (two files of one
 * report) the first by path. Null for every other rule, whose Detections are not even read.
 */
const firstDetection = (column: "artifact_path" | "observed_sha256") =>
  `(SELECT d.${column} FROM detections d
     WHERE incidents.rule = 'tampered-build' AND d.organization_id = incidents.organization_id
       AND d.incident_id = incidents.id
     ORDER BY d.detected_at, d.artifact_path, d.observed_sha256, d.id LIMIT 1) AS ${column}`;
const INCIDENT_COLUMNS = `id, app_id, environment, rule, severity, title, status, ip_prefix, first_seen, last_seen, detection_count, created_at, updated_at, canary_id, build_id, origin, advisory_id, ${firstDetection("artifact_path")}, ${firstDetection("observed_sha256")}, capped_at, route`;
const DETECTION_COLUMNS =
  "id, rule, app_id, environment, ip_prefix, count, window_start, window_end, detected_at, canary_id, origin, artifact_path, observed_sha256, route, networks";

function toIncident(row: IncidentRow): Incident {
  return {
    id: row.id,
    app_id: row.app_id,
    environment: row.environment,
    rule: row.rule,
    severity: row.severity,
    title: row.title,
    status: row.status,
    ip_prefix: row.ip_prefix,
    first_seen: row.first_seen.toISOString(),
    last_seen: row.last_seen.toISOString(),
    detection_count: row.detection_count,
    created_at: row.created_at.toISOString(),
    updated_at: row.updated_at.toISOString(),
    canary_id: row.canary_id,
    build_id: row.build_id,
    origin: row.origin,
    advisory_id: row.advisory_id,
    artifact_path: row.artifact_path,
    observed_sha256: row.observed_sha256,
    detections_capped: row.capped_at !== null,
    route: row.route,
  };
}

function toDetection(row: DetectionRow): Detection {
  return {
    id: row.id,
    rule: row.rule,
    app_id: row.app_id,
    environment: row.environment,
    ip_prefix: row.ip_prefix,
    count: row.count,
    window_start: row.window_start.toISOString(),
    window_end: row.window_end.toISOString(),
    detected_at: row.detected_at.toISOString(),
    canary_id: row.canary_id,
    origin: row.origin,
    artifact_path: row.artifact_path,
    observed_sha256: row.observed_sha256,
    route: row.route,
    networks: row.networks,
  };
}

export interface DetectionInput {
  organizationId: string;
  appId: string;
  environment: Environment;
  rule: DetectionRule;
  /**
   * The network prefix counted; for `clone-origin` the reporter's prefix, or null when unknown. A clone
   * Incident has no prefix: only its Detections carry the reporter's. Null for `distributed-stuffing`, and for a
   * `replayed-request` when Shield did not know the address.
   */
  ipPrefix: string | null;
  count: number;
  /** `ts` of the oldest and newest counted Event (ISO-8601); for `clone-origin`, the time of the report. */
  windowStart: string;
  windowEnd: string;
  detectedAt: Date;
  /**
   * For `canary-touched` only: the Canary, checked to be the App Environment's own, and its Build. It is part
   * of the group: one Incident per Canary and prefix.
   */
  canary?: { id: string; buildId: string } | undefined;
  /**
   * For `clone-origin` only: the foreign origin and the Build whose beacon reported it. The origin is the group:
   * one Incident per (App, Environment, origin), whichever Build reported it; the Incident names the first Build.
   */
  clone?: { origin: string; buildId: string } | undefined;
  /**
   * For `vulnerable-component` only: the advisory a new Critical or High Finding matched, the Finding's severity
   * (the Incident's) and its Build (null for a runtime Finding). The advisory is the group: one Incident per (App,
   * Environment, advisory); the Incident names the first Finding's Build.
   */
  vulnerability?: { advisoryId: string; severity: "critical" | "high"; buildId: string | null } | undefined;
  /**
   * For `exploit-attempt` only (slice 20): the advisory of the Virtual patch the Event names. The advisory is the
   * group: one Incident per (App, Environment, advisory), without a prefix or Build; the Detection keeps the Event's
   * prefix (or none).
   */
  exploit?: { advisoryId: string } | undefined;
  /**
   * For `tampered-build` only (slice 21a): the Build, the file of its integrity marker, the SHA-256 a browser
   * observed for it (lowercase hex) and the page's origin. The Build is the group: one Incident per (App,
   * Environment, Build), without a prefix or an origin of its own; the Detection keeps the origin and the reporter's
   * prefix (or none).
   */
  tamper?: { buildId: string; artifactPath: string; observedSha256: string; origin: string } | undefined;
  /**
   * For `distributed-stuffing` (slice 33b), and for `fake-accounts` of many networks (slice 40): the route, which is the
   * group: one Incident per (App, Environment, route); and the different networks counted.
   */
  wave?: { route: string; networks: number } | undefined;
  /**
   * For `enumeration` (slice 34), `scraping` (slice 37) and `fake-accounts` of one network (slice 40) only: the route that
   * was walked, read or used. Its Detection names it; the Incident is about the network, whichever routes the client takes.
   */
  walk?: { route: string } | undefined;
  /**
   * For `replayed-request` only (slice 41): the route of the copies, which is the group: one Incident per (App,
   * Environment, route), without a prefix; the Detection keeps the client's (or none).
   */
  replay?: { route: string } | undefined;
  /** The severity of the Incident where it is not the rule's. */
  severity?: Severity | undefined;
}

/**
 * Records one Detection and groups it: it joins the open or acknowledged Incident of the same (App,
 * Environment, rule, Canary, origin, advisory, prefix, route) — and, for `tampered-build`, Build —, else a new Incident opens. `opened` says which, so that only a new
 * Incident alerts. Run in one transaction of the Detection's Organization.
 */
export async function recordDetection(
  q: Queryable,
  input: DetectionInput,
): Promise<{ incident: Incident; detection: Detection; opened: boolean }> {
  const at = input.detectedAt.toISOString();
  const canaryId = input.canary?.id ?? null;
  const origin = input.clone?.origin ?? null;
  const advisoryId = input.vulnerability?.advisoryId ?? input.exploit?.advisoryId ?? null;
  const buildId =
    input.canary?.buildId ?? input.clone?.buildId ?? input.vulnerability?.buildId ?? input.tamper?.buildId ?? null;
  // A clone Incident is grouped by origin and has no prefix of its own; a vulnerable-component Incident by advisory;
  // a tampered-build Incident by Build; a replayed-request Incident by route.
  const incidentPrefix =
    input.clone === undefined &&
    input.vulnerability === undefined &&
    input.exploit === undefined &&
    input.tamper === undefined &&
    input.replay === undefined
      ? input.ipPrefix
      : null;
  // A tampered-build Detection names the page's origin; its Incident has none (the Build is the group).
  const detectionOrigin = input.tamper?.origin ?? origin;
  const groupBuildId = input.tamper?.buildId ?? null;
  const route = input.wave?.route ?? input.replay?.route ?? null;
  const severity = input.vulnerability?.severity ?? input.severity ?? input.rule.severity;
  // The row is locked, so that a status change and a Detection never interleave.
  const found = await q.query<IncidentRow>(
    `SELECT ${INCIDENT_COLUMNS} FROM incidents
     WHERE organization_id = $1 AND app_id = $2 AND environment = $3 AND rule = $4
       AND ip_prefix IS NOT DISTINCT FROM $5::text
       AND canary_id IS NOT DISTINCT FROM $6::text
       AND origin IS NOT DISTINCT FROM $7::text
       AND advisory_id IS NOT DISTINCT FROM $8::text
       AND ($9::text IS NULL OR build_id = $9::text)
       AND route IS NOT DISTINCT FROM $10::text
       AND status IN ('open', 'acknowledged')
     FOR UPDATE`,
    [
      input.organizationId,
      input.appId,
      input.environment,
      input.rule.key,
      incidentPrefix,
      canaryId,
      origin,
      advisoryId,
      groupBuildId,
      route,
    ],
  );
  let row: IncidentRow | undefined;
  let opened: boolean;
  const current = found.rows[0];
  if (current !== undefined) {
    const updated = await q.query<IncidentRow>(
      `UPDATE incidents SET
         first_seen = LEAST(first_seen, $2::timestamptz),
         last_seen = GREATEST(last_seen, $3::timestamptz),
         detection_count = detection_count + 1,
         updated_at = $4::timestamptz
       WHERE id = $1
       RETURNING ${INCIDENT_COLUMNS}`,
      [current.id, input.windowStart, input.windowEnd, at],
    );
    row = updated.rows[0];
    opened = false;
  } else {
    const inserted = await q.query<IncidentRow>(
      `INSERT INTO incidents (id, organization_id, app_id, environment, rule, severity, title, status, ip_prefix,
         first_seen, last_seen, detection_count, created_at, updated_at, canary_id, build_id, origin, advisory_id, route)
       VALUES ($1, $2, $3, $4, $5, $6, $7, 'open', $8::text, $9::timestamptz, $10::timestamptz, 1, $11::timestamptz,
         $11::timestamptz, $12::text, $13::text, $14::text, $15::text, $16::text)
       RETURNING ${INCIDENT_COLUMNS}`,
      [
        newId("inc"),
        input.organizationId,
        input.appId,
        input.environment,
        input.rule.key,
        severity,
        input.rule.title,
        incidentPrefix,
        input.windowStart,
        input.windowEnd,
        at,
        canaryId,
        buildId,
        origin,
        advisoryId,
        route,
      ],
    );
    row = inserted.rows[0];
    opened = true;
  }
  if (row === undefined) throw new Error("The Incident was not stored.");

  const detection = await q.query<DetectionRow>(
    `INSERT INTO detections (id, organization_id, incident_id, app_id, environment, rule, ip_prefix, count,
       window_start, window_end, detected_at, canary_id, origin, advisory_id, artifact_path, observed_sha256,
       route, networks)
     VALUES ($1, $2, $3, $4, $5, $6, $7::text, $8, $9::timestamptz, $10::timestamptz, $11::timestamptz, $12::text,
       $13::text, $14::text, $15::text, $16::text, $17::text, $18::int)
     RETURNING ${DETECTION_COLUMNS}`,
    [
      newId("dtc"),
      input.organizationId,
      row.id,
      input.appId,
      input.environment,
      input.rule.key,
      input.ipPrefix,
      input.count,
      input.windowStart,
      input.windowEnd,
      at,
      canaryId,
      detectionOrigin,
      advisoryId,
      input.tamper?.artifactPath ?? null,
      input.tamper?.observedSha256 ?? null,
      input.walk?.route ?? route,
      input.wave?.networks ?? null,
    ],
  );
  const detectionRow = detection.rows[0];
  if (detectionRow === undefined) throw new Error("The Detection was not stored.");
  const incident = toIncident(row);
  // A newly opened tampered-build Incident was returned before its first Detection existed: it is this one.
  if (opened && input.tamper !== undefined) {
    incident.artifact_path = input.tamper.artifactPath;
    incident.observed_sha256 = input.tamper.observedSha256;
  }
  return { incident, detection: toDetection(detectionRow), opened };
}

/**
 * When the last Incident about copies on the route was resolved (slice 41); null when one is open or acknowledged, or none
 * ever was. A resolved Incident is final: its `updated_at` is that time.
 */
export async function replaysResolvedAt(
  q: Queryable,
  { appId, environment, route }: { appId: string; environment: StoredEvent["environment"]; route: string },
): Promise<Date | null> {
  const { rows } = await q.query<{ at: Date | null }>(
    `SELECT CASE WHEN bool_and(status = 'resolved') THEN max(updated_at) END AS at FROM incidents
     WHERE app_id = $1 AND environment = $2 AND rule = 'replayed-request' AND route = $3`,
    [appId, environment, route],
  );
  return rows[0]?.at ?? null;
}

/** The Incidents of the transaction's Organization, newest first by `last_seen`, then by id; optionally filtered. */
export async function listIncidents(
  q: Queryable,
  filter: { appId?: string; status?: IncidentStatus; limit: number; appIds?: readonly string[] },
): Promise<Incident[]> {
  const { rows } = await q.query<IncidentRow>(
    `SELECT ${INCIDENT_COLUMNS} FROM incidents
     WHERE ($1::text IS NULL OR app_id = $1::text) AND ($2::text IS NULL OR status = $2::text)
       AND ($4::text[] IS NULL OR app_id = ANY($4::text[]))
     ORDER BY last_seen DESC, id DESC
     LIMIT $3`,
    [filter.appId ?? null, filter.status ?? null, filter.limit, filter.appIds ?? null],
  );
  return rows.map(toIncident);
}

/** One Incident of the transaction's Organization, or null. With `lock`, the row stays locked until commit. */
export async function findIncident(q: Queryable, id: string, lock = false): Promise<Incident | null> {
  const { rows } = await q.query<IncidentRow>(
    `SELECT ${INCIDENT_COLUMNS} FROM incidents WHERE id = $1${lock ? " FOR UPDATE" : ""}`,
    [id],
  );
  return rows[0] === undefined ? null : toIncident(rows[0]);
}

/** Sets the status of an Incident and stamps `updated_at`. The caller decides whether the transition is allowed. */
export async function setIncidentStatus(
  q: Queryable,
  id: string,
  status: IncidentStatus,
  at: Date,
): Promise<Incident | null> {
  const { rows } = await q.query<IncidentRow>(
    `UPDATE incidents SET status = $2, updated_at = $3::timestamptz WHERE id = $1 RETURNING ${INCIDENT_COLUMNS}`,
    [id, status, at.toISOString()],
  );
  return rows[0] === undefined ? null : toIncident(rows[0]);
}

/** The newest `limit` Detections of an Incident: by `detected_at`, then id, both descending. */
export async function listDetections(q: Queryable, incidentId: string, limit: number): Promise<Detection[]> {
  const { rows } = await q.query<DetectionRow>(
    `SELECT ${DETECTION_COLUMNS} FROM detections WHERE incident_id = $1 ORDER BY detected_at DESC, id DESC LIMIT $2`,
    [incidentId, limit],
  );
  return rows.map(toDetection);
}

interface EvidenceRow {
  organization_id: string;
  app_id: string;
  environment: Environment;
  received_at: Date;
  payload: ShieldEvent;
  safe_mode: boolean;
}

/**
 * The time in which the Events behind an Incident were received, for a rule with a window of an hour: from an hour before
 * its first Detection to its last. It takes nothing away. It is for the indexes that hold only the Events of the rule and
 * have the time of receipt in them (`events_by_patch`, `events_sign_ups`, `events_copies`): PostgreSQL does not know how few those are, and
 * without this it read another index over all Events of the App. `param` holds the Incident's id.
 */
const receivedFor = (param: `$${number}`) => {
  const told = (end: string) => `(SELECT ${end} FROM detections WHERE incident_id = ${param})`;
  return `received_at BETWEEN ${told("min(detected_at) - interval '1 hour'")} AND ${told("max(detected_at)")}`;
};

/**
 * The Events behind an Incident, as an SQL condition over `events` with its parameters: its App, Environment
 * and network prefix, with `ts` within `first_seen..last_seen`, that the Incident's rule counts (for a Canary
 * Incident: the Events carrying that Canary's signal). A caller appends its own parameters after these. Null
 * for a Canary Incident without its Canary (the table's check rules it out): it has no evidence. Null for a clone
 * or vulnerable-component Incident too: it counts Clone Beacon reports or Findings, not Events, so it has no
 * evidence and no Actors.
 * An exploit-attempt Incident (slice 20) has no prefix: its Events are those of its App and Environment, in its span,
 * whose `decision.patch_id` is a patch of `catalog` covering its advisory (the id or one of the advisory's aliases).
 * Without a catalog, or without such a patch, it has none.
 * A distributed-stuffing Incident (slice 33b) has no prefix either: its Events are the refused sign-ins of its route.
 * An enumeration Incident (slice 34) has the refused objects of its network on the routes that its Detections name, a
 * scraping Incident (slice 37) those that the app gave.
 * A fake-accounts Incident (slice 40) has the accounts made on its routes: by its network, or without one by everybody.
 * A replayed-request Incident (slice 41) has the counted copies on its route, of everybody.
 * A credential-stuffing Incident (slice 08) counts, beside throttle decisions, failed and refused responses on routes
 * a limit Rule covers: the condition takes the limit Rules of the Policy versions those Events name (`coveredBy`).
 */
async function evidenceScope(
  q: Queryable,
  incident: Incident,
  catalog?: PatchCatalog,
): Promise<{ where: string; params: unknown[] } | null> {
  if (incident.rule === "exploit-attempt") {
    if (catalog === undefined || incident.advisory_id === null) return null;
    const patchIds = await coveringPatches(q, catalog, incident.advisory_id);
    if (patchIds.length === 0) return null;
    return {
      where: `app_id = $1 AND environment = $2
       AND ts BETWEEN $3::timestamptz AND $4::timestamptz AND ${receivedFor("$6")}
       AND payload->'decision'->>'patch_id' = ANY($5::text[])
       AND COALESCE(payload->'decision'->>'patch_body', 'checked') NOT IN ('unchecked', 'undecodable')`,
      params: [incident.app_id, incident.environment, incident.first_seen, incident.last_seen, patchIds, incident.id],
    };
  }
  if (incident.rule === "distributed-stuffing") {
    return {
      // Every Event has this type. Named, because the index that begins with the time holds those of it (`events_replay`).
      where: `app_id = $1 AND environment = $2 AND type = 'request.decision'
       AND ts BETWEEN $3::timestamptz AND $4::timestamptz AND ${ruleConditionSql(incident.rule, "$5")}`,
      params: [incident.app_id, incident.environment, incident.first_seen, incident.last_seen, incident.route],
    };
  }
  if (incident.rule === "replayed-request") {
    return {
      where: `app_id = $1 AND environment = $2
       AND ts BETWEEN $3::timestamptz AND $4::timestamptz AND ${receivedFor("$6")}
       AND ${ruleConditionSql(incident.rule, "$5")}`,
      params: [
        incident.app_id,
        incident.environment,
        incident.first_seen,
        incident.last_seen,
        incident.route,
        incident.id,
      ],
    };
  }
  if (incident.rule === "fake-accounts") {
    const network = incident.ip_prefix === null ? [] : [incident.ip_prefix];
    return {
      where: `app_id = $1 AND environment = $2
       AND ts BETWEEN $3::timestamptz AND $4::timestamptz AND ${receivedFor("$5")}
       AND ${ruleConditionSql(incident.rule, "$5")}${network.length === 0 ? "" : " AND ip_prefix = $6"}`,
      params: [incident.app_id, incident.environment, incident.first_seen, incident.last_seen, incident.id, ...network],
    };
  }
  if (incident.rule === "clone-origin" || incident.rule === "vulnerable-component" || incident.ip_prefix === null) {
    return null;
  }
  const params: unknown[] = [
    incident.app_id,
    incident.environment,
    incident.ip_prefix,
    incident.first_seen,
    incident.last_seen,
  ];
  let condition: string;
  if (incident.rule === "canary-touched") {
    if (incident.canary_id === null) return null;
    params.push(canarySignalId(incident.canary_id));
    condition = ruleConditionSql(incident.rule, "$6");
  } else if (incident.rule === "credential-stuffing" || incident.rule === "failed-signin-burst") {
    // The one counts the failures a login protection matched (stamped by Shield, or guessed by coverage for an older
    // Shield), the other leaves exactly those out. A throttle is evidence of the one as its client's first in its
    // window, of the other from the second on and outside a wave, as the Detector counted it.
    const entries = await coveredBy(q, params);
    params.push(JSON.stringify(entries));
    condition = ruleConditionSql(incident.rule, "$6", LOGIN_SCOPE);
  } else if (incident.rule === "enumeration" || incident.rule === "scraping") {
    params.push(incident.id);
    condition = ruleConditionSql(incident.rule, "$6");
  } else {
    condition = ruleConditionSql(incident.rule);
  }
  return {
    where: `app_id = $1 AND environment = $2 AND ip_prefix = $3
       AND ts BETWEEN $4::timestamptz AND $5::timestamptz
       AND ${condition}`,
    params,
  };
}

/**
 * `LoginScope` over the parameters of `evidenceScope`. A wave is taken from a second before its Detection, because the
 * Events that arrived in the same batch were received a moment before it, to `WAVE_COVERS_MS` after it. The Detector may
 * have renewed the time without a Detection; then the evidence shows more of the network's logins than were counted.
 */
const LOGIN_SCOPE: LoginScope = {
  events: `app_id = $1 AND environment = $2 AND ip_prefix = $3
      AND ts BETWEEN $4::timestamptz - interval '${STUFFING_WINDOW_S} seconds' AND $5::timestamptz`,
  waves: `(SELECT range_agg(tstzrange(detected_at - interval '1 second', detected_at + interval '${WAVE_COVERS_MS} milliseconds'))
      FROM detections WHERE incident_id IN (SELECT id FROM incidents
        WHERE app_id = $1 AND environment = $2 AND rule = 'credential-stuffing' AND ip_prefix = $3))`,
};

/** Policy versions whose limit Rules one evidence query takes: the newest that its Events name. */
export const EVIDENCE_POLICY_VERSIONS = 20;

/**
 * The limit Rules that judge a credential-stuffing or failed-signin-burst Incident's Events: those of the Policy versions named by the
 * Events of its App, Environment, prefix and span whose counting depends on coverage (`NEEDS_COVERAGE_SQL`). Each
 * Event is judged by the version it names, as the Detector judged it, so the evidence stays what was counted when a
 * later version changes the limit Rules. `scope` holds App, Environment, prefix, first and last seen, in this
 * order. Row-level security keeps the read to the transaction's Organization. An attack that spans more than
 * `EVIDENCE_POLICY_VERSIONS` versions is judged by the newest of them only.
 */
async function coveredBy(q: Queryable, scope: unknown[]): Promise<CoverageEntry[]> {
  const { rows } = await q.query<{ version: number; rules: PolicyRule[] }>(
    `SELECT version, rules FROM policy_versions
     WHERE app_id = $1 AND environment = $2 AND version::text IN (
       SELECT DISTINCT payload->'decision'->>'policy_version' FROM events
       WHERE app_id = $1 AND environment = $2 AND ip_prefix = $3
         AND ts BETWEEN $4::timestamptz AND $5::timestamptz
         AND ${NEEDS_COVERAGE_SQL})
     ORDER BY version DESC
     LIMIT ${EVIDENCE_POLICY_VERSIONS}`,
    scope,
  );
  return rows.flatMap((row) => coverageEntries(row.version, row.rules));
}

/** The ids of the catalog patches whose advisories name `advisoryId` or one of its aliases (as last synced). */
async function coveringPatches(q: Queryable, catalog: PatchCatalog, advisoryId: string): Promise<string[]> {
  const { rows } = await q.query<{ aliases: string[] }>("SELECT aliases FROM advisories WHERE id = $1", [advisoryId]);
  const names = new Set([advisoryId, ...(rows[0]?.aliases ?? [])]);
  return catalog.patches.filter((patch) => patch.advisories.some((id) => names.has(id))).map((patch) => patch.id);
}

/** `$n` of the parameter that follows `params`. */
const nextParam = (params: unknown[]): `$${number}` => `$${params.length + 1}`;

/**
 * The Actors of an Incident: the distinct actor hashes of its evidence (`evidenceScope`) with their Event
 * counts, by count descending, then hash; at most `limit`. Events without a hash are left out.
 */
export async function listActors(
  q: Queryable,
  incident: Incident,
  limit: number,
  catalog?: PatchCatalog,
): Promise<{ ip_hash: string; events: number }[]> {
  const scope = await evidenceScope(q, incident, catalog);
  if (scope === null) return [];
  const { rows } = await q.query<{ ip_hash: string; events: number }>(
    `SELECT ip_hash, count(*)::int AS events FROM events
     WHERE ${scope.where} AND ip_hash IS NOT NULL
     GROUP BY 1
     ORDER BY 2 DESC, 1
     LIMIT ${nextParam(scope.params)}`,
    [...scope.params, limit],
  );
  return rows.map((row) => ({ ip_hash: row.ip_hash, events: row.events }));
}

/** Whether the actor hash occurs in the Incident's evidence (`evidenceScope`): an Actor of the Incident. */
export async function hasActor(
  q: Queryable,
  incident: Incident,
  ipHash: string,
  catalog?: PatchCatalog,
): Promise<boolean> {
  const scope = await evidenceScope(q, incident, catalog);
  if (scope === null) return false;
  const { rows } = await q.query(
    `SELECT 1 FROM events WHERE ${scope.where} AND ip_hash = ${nextParam(scope.params)} LIMIT 1`,
    [...scope.params, ipHash],
  );
  return rows.length > 0;
}

/**
 * Ways of reading that are quicker where all of a span is needed, and slower where its newest few are: PostgreSQL takes
 * them when it expects to find fewer than that few. `jit` compiles the query, which takes longer than to run it.
 */
const WHOLE_SPAN = ["enable_bitmapscan", "enable_seqscan", "jit"];

/** Runs `read` with PostgreSQL kept to an index that gives the newest first, and puts its settings back. */
async function newestFirst<T>(q: Queryable, read: () => Promise<T>): Promise<T> {
  const { rows } = await q.query<{ was: string[] }>(
    "SELECT array_agg(current_setting(name) ORDER BY n) AS was FROM unnest($1::text[]) WITH ORDINALITY AS s(name, n)",
    [WHOLE_SPAN],
  );
  const set = (values: readonly string[]) =>
    q.query("SELECT set_config(name, value, true) FROM unnest($1::text[], $2::text[]) AS s(name, value)", [
      WHOLE_SPAN,
      values,
    ]);
  await set(WHOLE_SPAN.map(() => "off"));
  const found = await read();
  // A read that fails ends the transaction, and the settings with it.
  await set(rows[0]?.was ?? []);
  return found;
}

/**
 * The stored Events behind an Incident (`evidenceScope`), newest first (by `ts`, then id), at most `limit`.
 * As stored: the Event allowlist. An Event recorded during safe mode carries `safe_mode: true` (slice 18i, D-212): the
 * same rule as `listEvents`.
 */
export async function listEvidence(
  q: Queryable,
  incident: Incident,
  limit: number,
  catalog?: PatchCatalog,
): Promise<StoredEvent[]> {
  const scope = await evidenceScope(q, incident, catalog);
  if (scope === null) return [];
  const read = () =>
    q.query<EvidenceRow>(
      `SELECT e.organization_id, e.app_id, e.environment, e.received_at, e.payload,
       ${RECORDED_IN_SAFE_MODE_SQL} AS safe_mode
     FROM (SELECT organization_id, app_id, environment, ts, received_at, event_id, payload FROM events
       WHERE ${scope.where}
       ORDER BY ts DESC, event_id DESC
       LIMIT ${nextParam(scope.params)}) e
     ORDER BY e.ts DESC, e.event_id DESC`,
      [...scope.params, limit],
    );
  // The Events of a route are those of all networks: the span holds all that the App answered.
  const { rows } = await (incident.rule === "distributed-stuffing" ? newestFirst(q, read) : read());
  return rows.map((row) => ({
    ...row.payload,
    organization_id: row.organization_id,
    app_id: row.app_id,
    environment: row.environment,
    received_at: row.received_at.toISOString(),
    ...(row.safe_mode ? { safe_mode: true as const } : {}),
  }));
}
