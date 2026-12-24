import { EventBatchSchema, type IngestResponse, reportedShieldVersion, type StoredEvent } from "@antireverse/protocol";
import { Hono } from "hono";
import { type AppEnv, requireKey } from "../auth/authenticate.ts";
import { limitBody } from "../body.ts";
import type { EventBus } from "../bus.ts";
import type { Db } from "../db/db.ts";
import type { SloSink } from "../slo/recorder.ts";
import { insertEvents } from "../stores/events.ts";
import { validateJson } from "../validate.ts";

/** SLO-04's bound: an Event is fresh when published within this many ms of being received (PB-13). */
const FRESH_MS = 5_000;

export function ingestRoutes(deps: {
  db: Db;
  bus: EventBus;
  now?: () => Date;
  slo?: SloSink | undefined;
  /** Slice 18g (D-116): Events of a system Organization (the synthetic probes') are not SLO-04 samples here. */
  systemOrganizations?: { has(organizationId: string): boolean } | undefined;
}): Hono<AppEnv> {
  const { db, bus } = deps;
  const now = deps.now ?? (() => new Date());
  const routes = new Hono<AppEnv>();

  // A batch is atomic: one invalid Event refuses all of it (validation), one failed insert stores none of it.
  routes.post("/v1/events", requireKey(db, "shield"), limitBody(), validateJson(EventBatchSchema), async (c) => {
    // Organization, App and Environment come from the key. The validated batch has no such members left:
    // the schema stripped every key outside the privacy allowlist.
    const { organizationId, appId, environment } = c.var.principal;
    const receivedAt = now();
    // PostgreSQL compares identifiers case-insensitively; one spelling keeps the payload consistent with it.
    const batch = c.req.valid("json");
    const events = batch.events.map((event) => ({ ...event, event_id: event.event_id.toLowerCase() }));
    const origin = { organizationId, appId, environment, receivedAt, shieldVersion: reportedShieldVersion(batch.sdk) };

    const stored = await db.tx({ organizationId }, (q) => insertEvents(q, origin, events));
    const accepted = stored.size;

    // Only now, after the commit, and only for what was newly stored: a live stream never shows an Event
    // that was rolled back, and never shows one twice (an identifier may repeat inside a batch).
    const stamp = {
      organization_id: organizationId,
      app_id: appId,
      environment,
      received_at: receivedAt.toISOString(),
    };
    for (const event of events) {
      const safeMode = stored.get(event.event_id);
      if (safeMode === undefined) continue;
      stored.delete(event.event_id);
      // Marked as `listEvents` marks it (slice 18i, D-207): the insert computed the mark, no query per Event.
      bus.publish({ ...event, ...stamp, ...(safeMode ? { safe_mode: true as const } : {}) } satisfies StoredEvent);
      // Slice 18d, SLO-04: received to published on the live bus, per Event.
      // Not the synthetic probes' own Events: the prober records their end-to-end sample itself.
      if (deps.slo !== undefined && deps.systemOrganizations?.has(organizationId) !== true) {
        const ms = now().getTime() - receivedAt.getTime();
        deps.slo.record("SLO-04", ms <= FRESH_MS, ms);
      }
    }

    return c.json({ accepted, duplicates: events.length - accepted } satisfies IngestResponse, 202);
  });

  return routes;
}
