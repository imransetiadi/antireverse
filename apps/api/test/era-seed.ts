import { createHash, randomBytes, randomUUID } from "node:crypto";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  AUDIT_GENESIS_HASH,
  type AuditEntry,
  EXAMPLE_ASSESSMENT,
  EXAMPLE_BUILD_MANIFEST,
  EXAMPLE_POLICY_RULE,
  EXAMPLE_SHIELD_EVENT,
  type OpsAuditEntry,
} from "@antireverse/protocol";
import { auditHash, generateKey, hashKey, newId, opsAuditHash } from "@antireverse/protocol/server";
import type { PGlite } from "@electric-sql/pglite";
import type { SqlEngine } from "../src/db/engine.ts";
import { migrate } from "../src/db/migrate.ts";

// Slice 18h: the era seeds of the local upgrade check. No version of Airverse has been released, so "a previous
// version" is a migration prefix: the schema after 0001…K. Application code only speaks the head schema, so a database
// at an earlier schema cannot be seeded through the API. Instead each migration that creates tables has a seed step
// here, written in SQL against the schema *of that migration*: the columns, checks and triggers that existed then.
// The upgrade test applies migration K and then seed K, for every K in order; after step K the database is "version K
// with data", and every table that exists has a row (the test fails on a table without one, so a migration that adds
// a table must add its seed here).
//
// What the seeds are not: the rows a real old version would have written. The columns are each era's; the JSON inside
// them (Event payloads, Build manifests, Policy rules) has today's shape, because no older writer exists to copy.

export const MIGRATIONS_DIRECTORY = fileURLToPath(new URL("../migrations", import.meta.url));

/** The migration files in the order `migrate()` applies them. */
export function migrationFiles(): string[] {
  return readdirSync(MIGRATIONS_DIRECTORY)
    .filter((name) => name.endsWith(".sql"))
    .sort();
}

export function migrationSql(file: string): string {
  return readFileSync(`${MIGRATIONS_DIRECTORY}/${file}`, "utf8");
}

/** What a seed step needs of the database: SQL as its owner. PGlite and a PGlite transaction both fit. */
export interface SeedDb {
  query<R = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<{ rows: R[] }>;
}

export interface EraTenant {
  organizationId: string;
  name: string;
  appId: string;
  appName: string;
  /** Keys made for this run only; the database holds their SHA-256, as it does for every key. */
  adminKey: string;
  adminKeyId: string;
  shieldKey: string;
  shieldKeyId: string;
  buildId: string;
  incidentId: string;
  webhookChannelId: string;
  targetId: string;
  roeId: string;
  campaignId: string;
  /** A model Campaign, seeded at 0045 for the first tenant. */
  modelCampaignId: string;
  /** The ids of the Events seeded at 0001. */
  eventIds: string[];
  /** The audit entries seeded at 0031 (and, for the first tenant, one more at 0039). */
  auditEntries: number;
  auditHead: { seq: number; hash: string };
}

export interface EraContext {
  /** The seeded moment: every seeded timestamp derives from it. */
  at: Date;
  /** Two Organizations, so that tenant isolation can be checked after every upgrade. */
  a: EraTenant;
  b: EraTenant;
  /** The Organization the API owns from 0043 on (the synthetic probe's). */
  system: { organizationId: string; appId: string };
}

function tenant(name: string): EraTenant {
  return {
    organizationId: newId("org"),
    name,
    appId: newId("app"),
    appName: `${name} shop`,
    adminKey: generateKey("admin").key,
    adminKeyId: newId("key"),
    shieldKey: generateKey("shield", "production").key,
    shieldKeyId: newId("key"),
    buildId: newId("bld"),
    incidentId: newId("inc"),
    webhookChannelId: newId("chn"),
    targetId: newId("tgt"),
    roeId: newId("roe"),
    campaignId: newId("cmp"),
    modelCampaignId: newId("cmp"),
    eventIds: [],
    auditEntries: 0,
    auditHead: { seq: 0, hash: "0".repeat(64) },
  };
}

export function eraContext(at: Date = new Date("2026-11-20T10:00:00.000Z")): EraContext {
  return {
    at,
    a: tenant("Acme"),
    b: tenant("Globex"),
    system: { organizationId: newId("org"), appId: newId("app") },
  };
}

const ENVIRONMENT = "production";
const sha256 = (text: string): string => createHash("sha256").update(text, "utf8").digest("hex");
const hex = (bytes: number): string => randomBytes(bytes).toString("hex");

/** A version-7 UUID for the given millisecond (the shape of an Event id). */
function uuidv7(ms: number): string {
  const bytes = randomBytes(16);
  bytes.writeUIntBE(ms, 0, 6);
  bytes[6] = 0x70 | ((bytes[6] ?? 0) & 0x0f);
  bytes[8] = 0x80 | ((bytes[8] ?? 0) & 0x3f);
  const h = bytes.toString("hex");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

/**
 * One audit entry at the head of the tenant's chain, hashed with the protocol's `auditHash`. Before 0032 the writer
 * moved the chain head itself (`moveHead`); from 0032 a trigger does. `system`: an entry without a key (from 0039).
 */
async function appendAudit(
  db: SeedDb,
  ctx: EraContext,
  t: EraTenant,
  change: { action: AuditEntry["action"]; summary: string; reason?: string },
  options: { moveHead: boolean; system?: boolean; userId?: string },
): Promise<void> {
  const seq = t.auditHead.seq + 1;
  const unhashed = {
    id: newId("aud"),
    organization_id: t.organizationId,
    seq,
    at: new Date(ctx.at.getTime() + seq * 1_000).toISOString(),
    actor: options.system
      ? { kind: "system" }
      : options.userId !== undefined
        ? { kind: "user", user_id: options.userId }
        : { kind: "admin_key", key_id: t.adminKeyId },
    action: change.action,
    app_id: t.appId,
    target: { kind: "app", id: t.appId },
    ...(change.reason === undefined ? {} : { reason: change.reason }),
    summary: change.summary,
    request_id: randomUUID(),
    prev_hash: t.auditHead.hash,
  } as Omit<AuditEntry, "hash">;
  const hash = auditHash(unhashed);
  await db.query(
    `INSERT INTO audit_entries (id, organization_id, seq, at, actor_kind, actor_key_id, action, app_id, target_kind,
       target_id, reason, summary, request_id, prev_hash, hash)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'app', $8, $9, $10, $11, $12, $13)`,
    [
      unhashed.id,
      t.organizationId,
      seq,
      unhashed.at,
      options.system ? "system" : options.userId !== undefined ? "user" : "admin_key",
      options.system ? null : (options.userId ?? t.adminKeyId),
      change.action,
      t.appId,
      change.reason ?? null,
      change.summary,
      unhashed.request_id,
      unhashed.prev_hash,
      hash,
    ],
  );
  if (options.moveHead) {
    await db.query("UPDATE audit_heads SET seq = $2, hash = $3 WHERE organization_id = $1", [
      t.organizationId,
      seq,
      hash,
    ]);
  }
  t.auditHead = { seq, hash };
  t.auditEntries += 1;
}

type Seed = (db: SeedDb, ctx: EraContext) => Promise<void>;

/**
 * The seed step of each migration that needs one, by file name. A step runs right after its migration, as the owner
 * of the database, and uses only what that migration's schema has.
 */
export const ERA_SEEDS: Readonly<Record<string, Seed>> = {
  // Organizations, Apps, keys (as hashes) and Events.
  "0001_init.sql": async (db, ctx) => {
    for (const t of [ctx.a, ctx.b]) {
      await db.query("INSERT INTO organizations (id, name, created_at) VALUES ($1, $2, $3)", [
        t.organizationId,
        t.name,
        ctx.at,
      ]);
      await db.query("INSERT INTO apps (id, organization_id, name, created_at) VALUES ($1, $2, $3, $4)", [
        t.appId,
        t.organizationId,
        t.appName,
        ctx.at,
      ]);
      await db.query(
        `INSERT INTO api_keys (id, organization_id, kind, key_hash, prefix, last4, created_at)
         VALUES ($1, $2, 'admin', $3, $4, $5, $6)`,
        [t.adminKeyId, t.organizationId, hashKey(t.adminKey), t.adminKey.slice(0, 12), t.adminKey.slice(-4), ctx.at],
      );
      await db.query(
        `INSERT INTO api_keys (id, organization_id, kind, app_id, environment, key_hash, prefix, last4, created_at)
         VALUES ($1, $2, 'shield', $3, $4, $5, $6, $7, $8)`,
        [
          t.shieldKeyId,
          t.organizationId,
          t.appId,
          ENVIRONMENT,
          hashKey(t.shieldKey),
          t.shieldKey.slice(0, 12),
          t.shieldKey.slice(-4),
          ctx.at,
        ],
      );
      const events = t === ctx.a ? 3 : 1;
      for (let i = 0; i < events; i++) {
        const ms = ctx.at.getTime() + i;
        const id = uuidv7(ms);
        const payload = { ...EXAMPLE_SHIELD_EVENT, event_id: id, ts: new Date(ms).toISOString() };
        await db.query(
          `INSERT INTO events (organization_id, event_id, app_id, environment, ts, received_at, type, payload)
           VALUES ($1, $2, $3, $4, $5, $5, $6, $7)`,
          [t.organizationId, id, t.appId, ENVIRONMENT, new Date(ms), payload.type, JSON.stringify(payload)],
        );
        t.eventIds.push(id);
      }
    }
  },

  // Two Policy versions of the first tenant (so that a roll back has somewhere to go), one of the second.
  "0002_policies.sql": async (db, ctx) => {
    const rule = (mode: string) => [{ ...EXAMPLE_POLICY_RULE, name: "Login", path: "/login", methods: ["POST"], mode }];
    const insert = (t: EraTenant, version: number, mode: string) =>
      db.query(
        `INSERT INTO policy_versions (organization_id, app_id, environment, version, rules, published_at, published_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7)`,
        [t.organizationId, t.appId, ENVIRONMENT, version, JSON.stringify(rule(mode)), ctx.at, t.adminKeyId],
      );
    await insert(ctx.a, 1, "monitor");
    await insert(ctx.a, 2, "enforce");
    await insert(ctx.b, 1, "monitor");
  },

  "0004_builds.sql": async (db, ctx) => {
    for (const t of [ctx.a, ctx.b]) {
      const manifest = { ...EXAMPLE_BUILD_MANIFEST, build_id: t.buildId, app_id: t.appId };
      await db.query(
        `INSERT INTO builds (organization_id, app_id, build_id, environment, version, profile, manifest, registered_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
        [
          t.organizationId,
          t.appId,
          t.buildId,
          ENVIRONMENT,
          manifest.version,
          manifest.profile,
          JSON.stringify(manifest),
          ctx.at,
        ],
      );
    }
  },

  // An Incident with one detection, a webhook channel and one delivery.
  "0006_incidents.sql": async (db, ctx) => {
    for (const t of [ctx.a, ctx.b]) {
      await db.query(
        `INSERT INTO incidents (id, organization_id, app_id, environment, rule, severity, title, status, ip_prefix,
           first_seen, last_seen, detection_count, created_at, updated_at)
         VALUES ($1, $2, $3, $4, 'blocked-burst', 'high', 'Burst of blocked requests', 'open', '203.0.113.0/24',
           $5, $5, 1, $5, $5)`,
        [t.incidentId, t.organizationId, t.appId, ENVIRONMENT, ctx.at],
      );
      await db.query(
        `INSERT INTO detections (id, organization_id, incident_id, app_id, environment, rule, ip_prefix, count,
           window_start, window_end, detected_at)
         VALUES ($1, $2, $3, $4, $5, 'blocked-burst', '203.0.113.0/24', 20, $6, $6, $6)`,
        [newId("dtc"), t.organizationId, t.incidentId, t.appId, ENVIRONMENT, ctx.at],
      );
      await db.query(
        `INSERT INTO alert_channels (id, organization_id, kind, name, url, signing_secret, created_at)
         VALUES ($1, $2, 'webhook', 'Pager', 'https://hooks.example.com/x', $3, $4)`,
        [t.webhookChannelId, t.organizationId, `whsec_${hex(24)}`, ctx.at],
      );
      await db.query(
        `INSERT INTO alert_deliveries (id, organization_id, channel_id, incident_id, attempt, outcome, status_code, at)
         VALUES ($1, $2, $3, $4, 1, 'delivered', 200, $5)`,
        [newId("dlv"), t.organizationId, t.webhookChannelId, t.incidentId, ctx.at],
      );
    }
  },

  "0007_canaries.sql": async (db, ctx) => {
    const t = ctx.a;
    await db.query(
      `INSERT INTO canaries (organization_id, id, app_id, environment, build_id, position, kind, value, created_at)
       VALUES ($1, $2, $3, $4, $5, 0, 'route', $6, $7)`,
      [t.organizationId, newId("cny"), t.appId, ENVIRONMENT, t.buildId, `/api/internal/${hex(4)}/debug`, ctx.at],
    );
  },

  // An active block of one actor, a lifted block of a prefix, and an allowlist entry.
  "0008_containment.sql": async (db, ctx) => {
    const t = ctx.a;
    const later = new Date(ctx.at.getTime() + 86_400_000);
    await db.query(
      `INSERT INTO containments (organization_id, id, app_id, environment, incident_id, target_kind, ip_hash,
         created_at, expires_at, created_by)
       VALUES ($1, $2, $3, $4, $5, 'actor', $6, $7, $8, $9)`,
      [
        t.organizationId,
        newId("cnt"),
        t.appId,
        ENVIRONMENT,
        t.incidentId,
        `iph_${hex(16)}`,
        ctx.at,
        later,
        t.adminKeyId,
      ],
    );
    await db.query(
      `INSERT INTO containments (organization_id, id, app_id, environment, target_kind, ip_prefix, created_at,
         expires_at, created_by, lifted_at, lifted_by)
       VALUES ($1, $2, $3, $4, 'prefix', '198.51.100.0/24', $5, $6, $7, $5, $7)`,
      [t.organizationId, newId("cnt"), t.appId, ENVIRONMENT, ctx.at, later, t.adminKeyId],
    );
    await db.query(
      `INSERT INTO allowlist_entries (organization_id, id, cidr, note, created_at, created_by)
       VALUES ($1, $2, '10.0.0.0/8', 'Office', $3, $4)`,
      [t.organizationId, newId("alw"), ctx.at, t.adminKeyId],
    );
  },

  "0010_beacon.sql": async (db, ctx) => {
    const t = ctx.a;
    await db.query(
      `INSERT INTO build_beacons (organization_id, app_id, build_id, environment, token, origins, created_at)
       VALUES ($1, $2, $3, $4, $5, ARRAY['https://shop.example.com'], $6)`,
      [t.organizationId, t.appId, t.buildId, ENVIRONMENT, `bcn_${hex(12)}`, ctx.at],
    );
  },

  // A public advisory, a runtime inventory and the open Finding they give.
  "0014_exposure.sql": async (db, ctx) => {
    const t = ctx.a;
    const advisory = "GHSA-era0-seed-0001";
    const affected = [{ package: "vuln-last", ranges: [{ introduced: "0", fixed: "1.3.0" }] }];
    await db.query(
      `INSERT INTO advisories (id, summary, severity, affected, published, modified)
       VALUES ($1, 'Seeded advisory', 'high', $2, $3, $3)`,
      [advisory, JSON.stringify(affected), ctx.at],
    );
    await db.query("INSERT INTO advisory_packages (package, advisory_id) VALUES ('vuln-last', $1)", [advisory]);
    await db.query(
      `INSERT INTO inventories (organization_id, app_id, environment, source, components, received_at)
       VALUES ($1, $2, $3, 'runtime', $4, $5)`,
      [
        t.organizationId,
        t.appId,
        ENVIRONMENT,
        JSON.stringify([{ name: "vuln-last", version: "1.2.0", dev: false }]),
        ctx.at,
      ],
    );
    await db.query(
      `INSERT INTO findings (id, organization_id, app_id, environment, source, package, version, dev, advisory_id,
         severity, fixed_versions, status, first_seen, last_seen, updated_at)
       VALUES ($1, $2, $3, $4, 'runtime', 'vuln-last', '1.2.0', false, $5, 'high', ARRAY['1.3.0'], 'open', $6, $6, $6)`,
      [newId("fnd"), t.organizationId, t.appId, ENVIRONMENT, advisory, ctx.at],
    );
  },

  "0018_patches.sql": async (db, ctx) => {
    const t = ctx.a;
    await db.query(
      `INSERT INTO patch_modes (organization_id, app_id, environment, patch_id, mode, updated_at, updated_by)
       VALUES ($1, $2, $3, 'vp_era_seed', 'monitor', $4, $5)`,
      [t.organizationId, t.appId, ENVIRONMENT, ctx.at, t.adminKeyId],
    );
  },

  // A pending Verified Target and signed Rules of Engagement.
  "0021_prove.sql": async (db, ctx) => {
    for (const t of [ctx.a, ctx.b]) {
      await db.query(
        `INSERT INTO targets (organization_id, id, host, token, status, created_at)
         VALUES ($1, $2, $3, $4, 'pending', $5)`,
        [
          t.organizationId,
          t.targetId,
          `shop-${t.organizationId.slice(4, 12)}.example.com`,
          randomBytes(32).toString("base64url"),
          ctx.at,
        ],
      );
    }
    const t = ctx.a;
    await db.query(
      `INSERT INTO rules_of_engagement (organization_id, id, version, scope, exclusions, intensity, window_days,
         window_from, window_to, contacts, signed_by, signed_at, content_sha256)
       VALUES ($1, $2, 1, ARRAY[$3], ARRAY[]::text[], 'passive', ARRAY['mon'], '09:00', '17:00',
         ARRAY['security@example.com'], $4, $5, $6)`,
      [t.organizationId, t.roeId, t.targetId, t.adminKeyId, ctx.at, sha256(t.roeId)],
    );
  },

  "0023_prove_review.sql": async (db, ctx) => {
    await db.query(
      "INSERT INTO verify_limits (organization_id, subject, window_start, attempts) VALUES ($1, '*', $2, 1)",
      [ctx.a.organizationId, ctx.at],
    );
  },

  // An email channel with one confirmed recipient, and one day's count of confirmation mails.
  "0024_email_alerts.sql": async (db, ctx) => {
    const t = ctx.a;
    const channel = newId("chn");
    await db.query(
      "INSERT INTO alert_channels (id, organization_id, kind, name, created_at) VALUES ($1, $2, 'email', 'On-call', $3)",
      [channel, t.organizationId, ctx.at],
    );
    await db.query(
      `INSERT INTO alert_recipients (id, organization_id, channel_id, address, status, confirmed_at)
       VALUES ($1, $2, $3, 'oncall@example.com', 'confirmed', $4)`,
      [newId("rcp"), t.organizationId, channel, ctx.at],
    );
    await db.query("INSERT INTO confirmation_mail_counts (address_hash, day, mails) VALUES ($1, $2::date, 1)", [
      sha256("oncall@example.com"),
      ctx.at,
    ]);
  },

  // A Build's routes, a kept artifact with one file, and an Assessment of it that failed.
  "0026_assessments.sql": async (db, ctx) => {
    const t = ctx.a;
    const artifact = `art_${hex(12)}`;
    const content = 'console.log("shop");';
    const later = new Date(ctx.at.getTime() + 7 * 86_400_000);
    await db.query("INSERT INTO build_routes (organization_id, app_id, build_id, routes) VALUES ($1, $2, $3, $4)", [
      t.organizationId,
      t.appId,
      t.buildId,
      JSON.stringify([{ method: "GET", path: "/api/products" }]),
    ]);
    await db.query(
      `INSERT INTO artifacts (organization_id, id, app_id, build_id, files, bytes, created_at, kept_until)
       VALUES ($1, $2, $3, $4, 1, $5, $6, $7)`,
      [t.organizationId, artifact, t.appId, t.buildId, Buffer.byteLength(content), ctx.at, later],
    );
    await db.query(
      `INSERT INTO artifact_files (organization_id, artifact_id, path, sha256, content)
       VALUES ($1, $2, 'dist/index.js', $3, $4)`,
      [t.organizationId, artifact, sha256(content), Buffer.from(content)],
    );
    await db.query(
      `INSERT INTO assessments (organization_id, id, app_id, build_id, environment, tier, status, scope,
         failure_reason, artifact_id, created_at, started_at, finished_at)
       VALUES ($1, $2, $3, $4, $5, 'T1', 'failed', $6, 'interrupted', $7, $8, $8, $8)`,
      [
        t.organizationId,
        newId("asm"),
        t.appId,
        t.buildId,
        ENVIRONMENT,
        JSON.stringify(EXAMPLE_ASSESSMENT.scope),
        artifact,
        ctx.at,
      ],
    );
  },

  "0029_build_logic.sql": async (db, ctx) => {
    const t = ctx.a;
    await db.query("INSERT INTO build_logic (organization_id, app_id, build_id, logic) VALUES ($1, $2, $3, $4)", [
      t.organizationId,
      t.appId,
      t.buildId,
      JSON.stringify({ functions: [{ name: "price" }] }),
    ]);
  },

  // The audit chain as its first writer left it: entries hashed by the protocol, the head moved by the writer (the
  // trigger that moves it arrives with 0032).
  "0031_audit.sql": async (db, ctx) => {
    await appendAudit(
      db,
      ctx,
      ctx.a,
      { action: "app.create", summary: `Created the App "${ctx.a.appName}"` },
      { moveHead: true },
    );
    await appendAudit(
      db,
      ctx,
      ctx.a,
      { action: "policy.publish", summary: "Published Policy version 2", reason: "Enforce the login Rule" },
      { moveHead: true },
    );
    await appendAudit(
      db,
      ctx,
      ctx.b,
      { action: "app.create", summary: `Created the App "${ctx.b.appName}"` },
      { moveHead: true },
    );
  },

  // A deletion request that was cancelled: the Organization lives on, the request stays as its record.
  "0033_data_controls.sql": async (db, ctx) => {
    const t = ctx.a;
    await db.query(
      `INSERT INTO organization_deletions (id, organization_id, organization_name, requested_at, requested_by, reason,
         purge_after, cancelled_at)
       VALUES ($1, $2, $3, $4, $5, 'Seeded request', $6, $4)`,
      [newId("del"), t.organizationId, t.name, ctx.at, t.adminKeyId, new Date(ctx.at.getTime() + 30 * 86_400_000)],
    );
  },

  // One retention run. The migration itself writes the set-up record of every App and the sweep's state.
  "0035_retention.sql": async (db, ctx) => {
    await db.query("INSERT INTO retention_runs (organization_id, ran_at, complete, counts) VALUES ($1, $2, true, $3)", [
      ctx.a.organizationId,
      ctx.at,
      JSON.stringify({ events: 1 }),
    ]);
  },

  "0036_usage.sql": async (db, ctx) => {
    const t = ctx.a;
    const tenantApp = [t.organizationId, t.appId];
    await db.query(
      `INSERT INTO usage_daily (organization_id, app_id, environment, day, requests, sandbox_seconds)
       VALUES ($1, $2, $3, $4::date, 5, 12)`,
      [...tenantApp, ENVIRONMENT, ctx.at],
    );
    await db.query(
      `INSERT INTO usage_devices (organization_id, app_id, month, device_ref)
       VALUES ($1, $2, date_trunc('month', $3::timestamptz AT TIME ZONE 'UTC')::date, $4)`,
      [...tenantApp, ctx.at, randomBytes(32)],
    );
    await db.query(
      "INSERT INTO usage_device_days (organization_id, app_id, day, new_refs) VALUES ($1, $2, $3::date, 1)",
      [...tenantApp, ctx.at],
    );
    await db.query(
      `INSERT INTO usage_monthly_devices (organization_id, app_id, month, devices)
       VALUES ($1, $2, date_trunc('month', $3::timestamptz AT TIME ZONE 'UTC')::date - interval '1 month', 4)`,
      [...tenantApp, ctx.at],
    );
  },

  "0037_slo.sql": async (db, ctx) => {
    const histogram = `{${Array.from({ length: 23 }, (_, i) => (i === 3 ? 9 : 0)).join(",")}}`;
    await db.query(
      `INSERT INTO slo_minutes (minute, slo, variant, good, total, histogram)
       VALUES (date_trunc('minute', $1::timestamptz), 'SLO-02', 'read', 9, 9, $2::bigint[])`,
      [ctx.at, histogram],
    );
    await db.query("INSERT INTO slo_alerts (slo, rule, since) VALUES ('SLO-02', 'ticket', $1)", [ctx.at]);
    await db.query("INSERT INTO slo_flushes (id, at) VALUES ($1, $2)", [hex(16), ctx.at]);
  },

  // A Campaign that ran and completed, with one logged request and one Finding, written in the order a real one is;
  // an entry of the audit chain without a key (the kind this migration allows); a suspended Organization.
  "0039_campaigns.sql": async (db, ctx) => {
    const t = ctx.a;
    await db.query(
      `INSERT INTO campaigns (organization_id, id, target_id, host, roe_id, roe_sha256, intensity, engine, status,
         staging_declared, created_by, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, 'passive', '{"name":"stand-in","version":"1","model":"stand-in"}', 'queued',
         true, $7, $8)`,
      [
        t.organizationId,
        t.campaignId,
        t.targetId,
        `shop-${t.organizationId.slice(4, 12)}.example.com`,
        t.roeId,
        sha256(t.roeId),
        t.adminKeyId,
        ctx.at,
      ],
    );
    await db.query(
      "UPDATE campaigns SET status = 'running', started_at = $2, pinned_address = '203.0.113.10' WHERE id = $1",
      [t.campaignId, ctx.at],
    );
    await db.query(
      `INSERT INTO campaign_requests (organization_id, campaign_id, seq, at, method, target, outcome, status, bytes, ms)
       VALUES ($1, $2, 1, $3, 'GET', '/', 'sent', 200, 120, 15)`,
      [t.organizationId, t.campaignId, ctx.at],
    );
    await db.query(
      `INSERT INTO campaign_findings (organization_id, campaign_id, check_id, path, title, severity, state, evidence,
         first_seen_at, last_seen_at)
       VALUES ($1, $2, 'RW-01', '/', 'Missing security headers', 'low', 'unverified', $3, $4, $4)`,
      [t.organizationId, t.campaignId, JSON.stringify({ method: "GET", target: "/", status: 200 }), ctx.at],
    );
    await db.query(
      `UPDATE campaigns SET status = 'completed', end_reason = 'checks_complete', checks_ran = 1, checks_reported = 1,
         checks_inconclusive = 0, checks_skipped = 5, finished_at = $2
       WHERE id = $1`,
      [t.campaignId, ctx.at],
    );
    await appendAudit(
      db,
      ctx,
      t,
      { action: "campaign.end", summary: "The Campaign completed" },
      { moveHead: false, system: true },
    );
    await db.query(
      "INSERT INTO prove_suspensions (org_id, suspended_at, reason) VALUES ($1, $2, 'Seeded suspension')",
      [ctx.b.organizationId, ctx.at],
    );
  },

  // The Organization the API owns for its synthetic probes. 0043 is the head today: nothing upgrades this row yet.
  "0043_probes.sql": async (db, ctx) => {
    const { organizationId, appId } = ctx.system;
    await db.query("INSERT INTO organizations (id, name, created_at) VALUES ($1, 'Airverse synthetic probes', $2)", [
      organizationId,
      ctx.at,
    ]);
    await db.query("INSERT INTO apps (id, organization_id, name, created_at) VALUES ($1, $2, 'Probe', $3)", [
      appId,
      organizationId,
      ctx.at,
    ]);
    await db.query("INSERT INTO system_organizations (kind, org_id, app_id, created_at) VALUES ('probe', $1, $2, $3)", [
      organizationId,
      appId,
      ctx.at,
    ]);
  },

  // A model Campaign that ran and completed, as 0045 stored one (the step B review, migration 0046, rewrites these
  // rows): a verified Finding with a long header value, and a judgment that 0045 called `confirmed` and whose evidence
  // named other headers and a parameter of the content type. The titles and descriptions are the class table's.
  "0045_campaign_model_findings.sql": async (db, ctx) => {
    const t = ctx.a;
    const id = t.modelCampaignId;
    await db.query(
      `INSERT INTO campaigns (organization_id, id, target_id, host, roe_id, roe_sha256, intensity, engine, status,
         staging_declared, created_by, created_at, model_processing)
       VALUES ($1, $2, $3, $4, $5, $6, 'safe-active', '{"name":"model","version":"1","model":"claude-opus-5-5"}',
         'queued', true, $7, $8, true)`,
      [
        t.organizationId,
        id,
        t.targetId,
        `shop-${t.organizationId.slice(4, 12)}.example.com`,
        t.roeId,
        sha256(t.roeId),
        t.adminKeyId,
        ctx.at,
      ],
    );
    await db.query(
      "UPDATE campaigns SET status = 'running', started_at = $2, pinned_address = '203.0.113.10' WHERE id = $1",
      [id, ctx.at],
    );
    for (const [seq, target, source, status] of [
      [1, "/.well-known/airverse-verification.txt", "ownership", 200],
      [2, "/api/orders/x", "literal", 500],
      [3, "/api/orders/x", "repeat", 500],
      [4, "/api/orders/1001", "link", 200],
      [5, "/api/orders/1001", "repeat", 200],
    ] as const) {
      await db.query(
        `INSERT INTO campaign_requests (organization_id, campaign_id, seq, at, method, target, outcome, status, bytes,
           ms, source)
         VALUES ($1, $2, $3, $4, 'GET', $5, 'sent', $6, 120, 15, $7)`,
        [t.organizationId, id, seq, ctx.at, target, status, source],
      );
    }
    const finding = (checkId: string, name: string, kind: string, severity: string, title: string, text: string) =>
      `INSERT INTO campaign_findings (organization_id, campaign_id, check_id, path, title, severity, state, evidence,
         first_seen_at, last_seen_at, class, kind, description, request_seq)
       VALUES ($1, $2, '${checkId}', $3, '${title}', '${severity}', 'confirmed', $4, $5, $5, '${name}', '${kind}',
         '${text}', $6)`;
    await db.query(
      finding(
        "MF-02",
        "stack_trace",
        "host-verified",
        "medium",
        "Error with a stack trace",
        "The response body holds a stack trace: lines that name source files and line numbers.",
      ),
      [
        t.organizationId,
        id,
        "/api/orders/x",
        JSON.stringify({
          method: "GET",
          target: "/api/orders/x",
          status: 500,
          headers: { "content-type": "text/html; charset=utf-8", server: `nginx/1.25.3 ${"x".repeat(120)}` },
          excerpt: "at loadOrder (/srv/orders.js:42:11)",
          truncated: false,
          location: null,
        }),
        ctx.at,
        2,
      ],
    );
    await db.query(
      finding(
        "MF-09",
        "guessable_object",
        "ai-judged",
        "high",
        "Object readable by a guessable id",
        "The response may be a record that anyone can read by guessing its identifier. The AI model judged this; Airverse did not verify it.",
      ),
      [
        t.organizationId,
        id,
        "/api/orders/1001",
        JSON.stringify({
          method: "GET",
          target: "/api/orders/1001",
          status: 200,
          headers: { "content-type": "Application/JSON; charset=utf-8", server: "[present]" },
          excerpt: "",
          truncated: false,
          location: null,
          size_bucket: 1024,
        }),
        ctx.at,
        4,
      ],
    );
    await db.query(
      `UPDATE campaigns SET status = 'completed', end_reason = 'agent_done', finished_at = $2, model_turns = 6
       WHERE id = $1`,
      [id, ctx.at],
    );
  },

  // The spend ledger (slice 15b, step C): what the model Campaign seeded at 0045 cost — one settled call and one
  // that was never reported — and the operator's month row that holds both.
  "0047_campaign_spend.sql": async (db, ctx) => {
    const t = ctx.a;
    const month = ctx.at.toISOString().slice(0, 7);
    for (const [turn, state, charged, tokens] of [
      [1, "settled", 800, 100],
      [2, "unreported", 170_000, null],
    ] as const) {
      await db.query(
        `INSERT INTO prove_spend (org_id, campaign_id, turn, month, at, state, model, price_as_of,
           reserved_micro, charged_micro, input_tokens, output_tokens, settled_at)
         VALUES ($1, $2, $3, $4, $5, $6, 'claude-opus-5-5', '2026-11-03', 170000, $7, $8, $8, $5)`,
        [t.organizationId, t.modelCampaignId, turn, month, ctx.at, state, charged, tokens],
      );
    }
    await db.query("INSERT INTO prove_spend_months (month, charged_micro, alert_level) VALUES ($1, 170800, 0)", [
      month,
    ]);
  },

  // The history of the model switches (step C second review): one trip and its clearing.
  "0048_campaign_spend_review.sql": async (db, ctx) => {
    await db.query("INSERT INTO prove_model_events (at, kind, reason) VALUES ($1, 'trip', 'seeded anomaly')", [ctx.at]);
    await db.query("INSERT INTO prove_model_events (at, kind, reason) VALUES ($1, 'clear', 'seeded clearing')", [
      ctx.at,
    ]);
  },

  // The operator chain (slice 18i, step A): the Campaign kill switch thrown and lifted, two linked entries. The
  // trigger moves the head.
  "0049_kill_switches.sql": async (db, ctx) => {
    let prev = AUDIT_GENESIS_HASH;
    for (const [seq, action, reason] of [
      [1, "prove.kill", "seeded kill"],
      [2, "prove.enable", "seeded lift"],
    ] as const) {
      const unhashed: Omit<OpsAuditEntry, "hash"> = {
        id: newId("opa"),
        seq,
        at: new Date(ctx.at.getTime() + seq * 1_000).toISOString(),
        action,
        target: { kind: "platform", id: "campaigns" },
        reason,
        summary: `Seeded ${action}.`,
        request_id: randomUUID(),
        prev_hash: prev,
      };
      const hash = opsAuditHash(unhashed);
      await db.query(
        `INSERT INTO ops_audit_entries (id, seq, at, action, target_kind, target_id, reason, summary, request_id,
           prev_hash, hash) VALUES ($1, $2, $3, $4, 'platform', 'campaigns', $5, $6, $7, $8, $9)`,
        [unhashed.id, seq, unhashed.at, action, reason, unhashed.summary, unhashed.request_id, prev, hash],
      );
      prev = hash;
    }
    // App safe mode (step B), the first tenant's App: in production an interval thrown by its admin key and lifted by
    // the operator (so that the production bundle the walk checks is served with the stored modes), and staging in
    // safe mode now, thrown by the operator.
    const t = ctx.a;
    // Added open, then lifted: the only way a row is written (0049's triggers); each starts after the receipt of every
    // seeded Event of its App Environment, as a throw does.
    const after = (environment: string) =>
      `GREATEST($4::timestamptz, (SELECT max(e.received_at) + interval '1 millisecond' FROM events e
         WHERE e.organization_id = $1 AND e.app_id = $2 AND e.environment = '${environment}'))`;
    await db.query(
      `INSERT INTO safe_modes (organization_id, app_id, environment, since, reason, actor_kind, actor_key_id, held_by)
       SELECT $1, $2, $3, ${after(ENVIRONMENT)}, 'seeded throw', 'admin_key', $5, 'admin_key'`,
      [t.organizationId, t.appId, ENVIRONMENT, ctx.at, t.adminKeyId],
    );
    await db.query(
      `UPDATE safe_modes SET lifted_at = since + interval '1 minute', lifted_reason = 'seeded lift',
         lifted_actor_kind = 'operator'
       WHERE organization_id = $1 AND app_id = $2 AND environment = $3 AND lifted_at IS NULL`,
      [t.organizationId, t.appId, ENVIRONMENT],
    );
    await db.query(
      `INSERT INTO safe_modes (organization_id, app_id, environment, since, reason, actor_kind, held_by)
       SELECT $1, $2, $3, ${after("staging")}, 'seeded operator throw', 'operator', 'operator'`,
      [t.organizationId, t.appId, "staging", new Date(ctx.at.getTime() + 120_000)],
    );
    // Global safe mode (step C): one period, thrown and lifted (so that every bundle the walk checks is served with its
    // stored modes), through the functions the operator's switch calls — they start it after the receipt of every
    // seeded Event, as the insert trigger requires. And its fan-out, complete: every Organization's target done.
    await db.query("SELECT platform_safe_mode_enable($1, 'seeded global throw')", [
      new Date(ctx.at.getTime() + 180_000),
    ]);
    await db.query(
      `SELECT platform_safe_mode_disable(p.since + interval '1 minute', 'seeded global lift')
       FROM platform_safe_modes p WHERE p.lifted_at IS NULL`,
    );
    await db.query(
      "SELECT ops_fanout_add('platform.safe_mode.enable', $1, 'seeded global throw', 'Seeded fan-out.', $2)",
      [new Date(ctx.at.getTime() + 180_000), randomUUID()],
    );
    await db.query("UPDATE ops_fanout_targets SET done_at = $1", [new Date(ctx.at.getTime() + 200_000)]);
    await db.query("SELECT ops_fanout_complete($1)", [new Date(ctx.at.getTime() + 200_000)]);
    // The reminder's day of the seeded operator throw on staging (still open): one day reminded of.
    await db.query(
      `INSERT INTO safe_mode_reminders (period, days)
       SELECT 'app/' || organization_id || '/' || app_id || '/' || environment || '/'
         || (extract(epoch FROM since) * 1000)::bigint, 1
       FROM safe_modes WHERE lifted_at IS NULL AND organization_id = $1 AND environment = 'staging'`,
      [t.organizationId],
    );
    // The Guard kill switch (step D): the first tenant's App set back on by the operator (so that no bundle or
    // attestation the walk checks changes), and the global level set and set back through the operator's function.
    await db.query(
      `INSERT INTO guard_switches (organization_id, app_id, level, since, reason, actor_kind, held_by)
       VALUES ($1, $2, 'on', $3, 'seeded: Guard back on', 'operator', 'operator')`,
      [t.organizationId, t.appId, new Date(ctx.at.getTime() + 240_000)],
    );
    await db.query("SELECT platform_guard_set('integrity_off', $1, 'seeded global Guard switch')", [
      new Date(ctx.at.getTime() + 240_000),
    ]);
    await db.query("SELECT platform_guard_set('on', $1, 'seeded global Guard back on')", [
      new Date(ctx.at.getTime() + 300_000),
    ]);
  },
  // User accounts (slice 24a): each tenant's Owner, a code and a session, and a member as an actor — an audit entry
  // of the first tenant and the second tenant's Guard switch, set to on (so that no bundle the walk checks changes).
  "0050_user_accounts.sql": async (db, ctx) => {
    const owners: string[] = [];
    for (const [i, t] of [ctx.a, ctx.b].entries()) {
      const userId = newId("usr");
      owners.push(userId);
      await db.query("INSERT INTO users (id, email, created_at) VALUES ($1, $2, $3)", [
        userId,
        `owner-${i}@example.com`,
        new Date(ctx.at.getTime() + 400_000),
      ]);
      await db.query(
        "INSERT INTO memberships (organization_id, user_id, role, created_at) VALUES ($1, $2, 'owner', $3)",
        [t.organizationId, userId, new Date(ctx.at.getTime() + 400_000)],
      );
    }
    await db.query("SELECT auth_code_issue('owner-0@example.com', $1, $2, 600, 5, 1000)", [
      "0".repeat(64),
      new Date(ctx.at.getTime() + 410_000),
    ]);
    await db.query("SELECT auth_session_create($1, $2, $3, $4, 604800)", [
      newId("ses"),
      owners[0],
      "1".repeat(64),
      new Date(ctx.at.getTime() + 420_000),
    ]);
    await appendAudit(
      db,
      ctx,
      ctx.a,
      { action: "alert_channel.test", summary: "Seeded: an entry of a member (slice 24a)." },
      { moveHead: false, userId: owners[0] as string },
    );
    await db.query(
      `INSERT INTO guard_switches (organization_id, app_id, level, since, reason, actor_kind, actor_key_id, held_by)
       VALUES ($1, $2, 'on', $3, 'seeded: Guard on by a member', 'user', $4, 'user')`,
      [ctx.b.organizationId, ctx.b.appId, new Date(ctx.at.getTime() + 430_000), owners[1]],
    );
  },
  // Roles and invitations (slice 24c1): a pending invitation in each tenant, invited by that tenant's Owner.
  "0052_roles_and_invitations.sql": async (db, ctx) => {
    for (const [i, t] of [ctx.a, ctx.b].entries()) {
      await db.query(
        `INSERT INTO invitations (id, organization_id, email, role, invited_by, created_at, expires_at)
         SELECT $1, $2, $3, 'viewer', m.user_id, $4, $5 FROM memberships m WHERE m.organization_id = $2 LIMIT 1`,
        [
          newId("inv"),
          t.organizationId,
          `guest-${i}@example.com`,
          new Date(ctx.at.getTime() + 500_000),
          new Date(ctx.at.getTime() + 500_000 + 7 * 86_400_000),
        ],
      );
    }
  },
  // A target and a Campaign tagged to the tenant's App (slice 26f3).
  "0064_target_campaign_app_scope.sql": async (db, ctx) => {
    for (const t of [ctx.a, ctx.b]) {
      await db.query("UPDATE targets SET app_id = $1 WHERE id = $2", [t.appId, t.targetId]);
    }
  },
  // A webhook channel tagged to the tenant's App (slice 26f2).
  "0063_alert_channel_app_scope.sql": async (db, ctx) => {
    for (const t of [ctx.a, ctx.b]) {
      await db.query(
        `INSERT INTO alert_channels (id, organization_id, kind, name, url, signing_secret, created_at, app_id)
         VALUES ($1, $2, 'webhook', 'App pager', 'https://hooks.example.com/app', $3, $4, $5)`,
        [newId("chn"), t.organizationId, `whsec_${hex(24)}`, ctx.at, t.appId],
      );
    }
  },
  // An allowlist entry tagged to the tenant's App (slice 26f1).
  "0062_allowlist_app_scope.sql": async (db, ctx) => {
    for (const t of [ctx.a, ctx.b]) {
      await db.query(
        `INSERT INTO allowlist_entries (organization_id, id, cidr, note, created_at, created_by, app_id)
         VALUES ($1, $2, '192.0.2.0/24', 'App only', $3, $4, $5)`,
        [t.organizationId, newId("alw"), ctx.at, t.adminKeyId, t.appId],
      );
    }
  },
  // Roles per App (slice 26a): in each tenant a user who is a Member, with a viewer grant on the tenant's App.
  "0060_app_grants.sql": async (db, ctx) => {
    for (const [i, t] of [ctx.a, ctx.b].entries()) {
      const userId = newId("usr");
      await db.query("INSERT INTO users (id, email, created_at) VALUES ($1, $2, $3)", [
        userId,
        `scoped-${i}@example.com`,
        new Date(ctx.at.getTime() + 600_000),
      ]);
      await db.query(
        "INSERT INTO memberships (organization_id, user_id, role, created_at) VALUES ($1, $2, 'member', $3)",
        [t.organizationId, userId, new Date(ctx.at.getTime() + 600_000)],
      );
      await db.query(
        `INSERT INTO app_grants (organization_id, user_id, app_id, role, granted_by, created_at)
         SELECT $1, $2, $3, 'viewer', m.user_id, $4 FROM memberships m WHERE m.organization_id = $1 AND m.role = 'owner' LIMIT 1`,
        [t.organizationId, userId, t.appId, new Date(ctx.at.getTime() + 600_000)],
      );
    }
  },
  // API key names and expiry (slice 24c2): the admin key of each tenant gets a name and an expiry.
  "0053_api_key_names_and_expiry.sql": async (db, ctx) => {
    for (const t of [ctx.a, ctx.b]) {
      await db.query(
        `UPDATE api_keys SET name = 'Seeded key', expires_at = $2 WHERE organization_id = $1 AND kind = 'admin'`,
        [t.organizationId, new Date(ctx.at.getTime() + 400 * 86_400_000)],
      );
    }
  },
  // Passkeys and step-up (slice 24b): a passkey and an open challenge for the first user, and a step-up on a session.
  "0054_passkeys_and_step_up.sql": async (db, ctx) => {
    const { rows } = await db.query<{ id: string }>("SELECT id FROM users ORDER BY created_at, id LIMIT 1");
    const userId = rows[0]?.id as string;
    await db.query(
      `INSERT INTO passkeys (id, user_id, credential_id, public_key, sign_count, name, created_at)
       VALUES ($1, $2, 'seeded-credential', 'seeded-public-key', 3, 'Seeded passkey', $3)`,
      [newId("pk"), userId, new Date(ctx.at.getTime() + 600_000)],
    );
    await db.query(
      `INSERT INTO webauthn_challenges (user_id, purpose, challenge, expires_at) VALUES ($1, 'step-up', 'seeded', $2)`,
      [userId, new Date(ctx.at.getTime() + 900_000)],
    );
    await db.query("UPDATE sessions SET stepped_up_at = $1 WHERE user_id = $2", [
      new Date(ctx.at.getTime() + 610_000),
      userId,
    ]);
  },
  "0057_passkey_sign_in.sql": async (db, ctx) => {
    await db.query(`INSERT INTO webauthn_login_challenges (challenge, expires_at) VALUES ('seeded', $1)`, [
      new Date(ctx.at.getTime() + 900_000),
    ]);
  },
  "0067_plans_and_subscriptions.sql": async (db, ctx) => {
    for (const t of [ctx.a, ctx.b]) {
      await db.query(
        "INSERT INTO subscriptions (organization_id, plan_key, status, period_start, period_end) VALUES ($1, 'team', 'active', '2026-11-01', '2026-12-01')",
        [t.organizationId],
      );
    }
  },
  "0071_scraping.sql": async (db, ctx) => {
    for (const t of [ctx.a, ctx.b]) {
      await db.query(
        `INSERT INTO route_reads (organization_id, app_id, environment, route, hour, ip_prefix, objects)
         VALUES ($1, $2, 'production', 'GET /api/products/:id', date_trunc('hour', $3::timestamptz), '198.51.100.0/24', 3)`,
        [t.organizationId, t.appId, ctx.at],
      );
    }
  },
  "0078_shield_versions.sql": async (db, ctx) => {
    for (const t of [ctx.a, ctx.b]) {
      await db.query(
        `INSERT INTO shield_versions (organization_id, app_id, environment, version, first_seen_at, last_seen_at)
         VALUES ($1, $2, 'production', '0.2.0', $3, $3)`,
        [t.organizationId, t.appId, ctx.at],
      );
    }
  },
};

/**
 * One step of the walk: applies the migration `file` alone, through the migrator, and then its seed. `stepDirectory`
 * is an empty temporary directory the caller keeps for the whole walk: it collects the files applied so far, which is
 * how the migrator is given one new file at a time.
 */
export async function applyEra(
  pg: PGlite | (SqlEngine & SeedDb),
  ctx: EraContext,
  stepDirectory: string,
  file: string,
  prepare?: (sql: string) => string,
): Promise<string[]> {
  writeFileSync(join(stepDirectory, file), migrationSql(file));
  const applied = await migrate(pg as SqlEngine, stepDirectory, prepare);
  await ERA_SEEDS[file]?.(pg, ctx);
  return applied;
}

export type TableRow = Record<string, unknown>;
/** Every base table of `public` with its rows as JSON. */
export type TableSnapshot = Map<string, TableRow[]>;

export async function snapshotTables(pg: SeedDb): Promise<TableSnapshot> {
  const tables = await pg.query<{ table_name: string }>(
    `SELECT table_name FROM information_schema.tables
     WHERE table_schema = 'public' AND table_type = 'BASE TABLE' ORDER BY 1`,
  );
  const out: TableSnapshot = new Map();
  for (const { table_name } of tables.rows) {
    const { rows } = await pg.query<{ row: TableRow }>(
      `SELECT to_jsonb(t) AS row FROM "${table_name}" t ORDER BY to_jsonb(t)::text`,
    );
    out.set(
      table_name,
      rows.map((r) => r.row),
    );
  }
  return out;
}
