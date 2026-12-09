import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  BundlePayloadSchema,
  CreateAppResponseSchema,
  CreateOrganizationResponseSchema,
  ListAuditResponseSchema,
  OpsSafeModeStateSchema,
  SignedBundleSchema,
  SloReportSchema,
} from "@antireverse/protocol";
import { describe, expect, it } from "vitest";
import type { OwnedDb } from "../src/db/db.ts";
import { startApi } from "../src/server.ts";
import { bearer, captureLogger, json } from "./helpers.ts";

// Slice 18i, step C (D-201, for the owner): global safe mode exempts the synthetic probe's Organization. Its marked
// block keeps being enforced, so a probe cycle under global safe mode still records a good SLO-06 sample — while every
// tenant's bundle is served in Monitor. A real API, its real probe and Shield (timers shortened as in
// probe-server.test.ts).

const TOKEN = "ops-token-".padEnd(44, "Q");
const FAST = { startDelayMs: 3_600_000, shield: { policyPollIntervalMs: 100, flushIntervalMs: 50 } };

describe("synthetic probes under global safe mode", () => {
  it("a cycle under global safe mode still records a good SLO-06 sample; a tenant's bundle is served in Monitor", async () => {
    const api = await startApi({
      logger: captureLogger(),
      smtp: null,
      ops: { token: TOKEN, webhook: null },
      probes: { enabled: true, ...FAST },
    });
    try {
      const org = CreateOrganizationResponseSchema.parse(
        await (await fetch(`${api.url}/v1/organizations`, json({ name: "Acme" }))).json(),
      );
      const admin = org.admin_key.key;
      const app = CreateAppResponseSchema.parse(
        await (
          await fetch(`${api.url}/v1/apps`, json({ name: "Shop", environment: "production" }, bearer(admin)))
        ).json(),
      );
      // A first cycle provisions the probe's Organization.
      expect((await api.probes?.runOnce())?.enforcement.outcome).toBe("good");

      const thrown = await fetch(`${api.url}/v1/ops/safe-mode/enable`, json({ reason: "Release 7" }, bearer(TOKEN)));
      expect(thrown.status, await thrown.clone().text()).toBe(200);
      expect(OpsSafeModeStateSchema.parse(await thrown.json()).safe_mode?.reason).toBe("Release 7");

      const run = await api.probes?.runOnce();
      expect(run?.enforcement.outcome).toBe("good");
      expect(run?.freshness.outcome).toBe("good");
      const report = SloReportSchema.parse(
        await (await fetch(`${api.url}/v1/ops/slo`, { headers: bearer(TOKEN) })).json(),
      );
      expect(report.slos.find((s) => s.id === "SLO-06")).toMatchObject({ good: 2, total: 2 });

      const res = await fetch(`${api.url}/v1/policy-bundle`, { headers: bearer(app.shield_key.key) });
      const payload = BundlePayloadSchema.parse(JSON.parse(SignedBundleSchema.parse(await res.json()).bundle));
      expect(payload.safe_mode?.scope).toBe("global");
      // The fan-out runs in the background after the switch: give it its turn, then nothing is pending.
      await api.opsFanout.flush();
      const state = OpsSafeModeStateSchema.parse(
        await (await fetch(`${api.url}/v1/ops/safe-mode`, { headers: bearer(TOKEN) })).json(),
      );
      expect(state.fanout_pending).toBe(0);
    } finally {
      await api.close();
    }
  });

  // D-205: the fan-out is resumed at start. A process that stopped with a fan-out pending (here: added, nothing
  // written, as a process cut right after the switch's commit leaves it) has it completed by the next start.
  it("a fan-out the last process left pending is completed at the next start, once", async () => {
    const root = mkdtempSync(join(tmpdir(), "ar-api-fanout-"));
    try {
      const dataDir = join(root, "pg");
      const options = { dataDir, logger: captureLogger(), smtp: null, ops: { token: TOKEN, webhook: null } } as const;
      const first = await startApi(options);
      let admin: string;
      try {
        const org = CreateOrganizationResponseSchema.parse(
          await (await fetch(`${first.url}/v1/organizations`, json({ name: "Acme" }))).json(),
        );
        admin = org.admin_key.key;
        await first.opsFanout.flush();
        await (first.db as OwnedDb).owner((q) =>
          q.query(
            "SELECT ops_fanout_add('platform.safe_mode.enable', now(), 'cut', 'Cut fan-out.', gen_random_uuid())",
          ),
        );
      } finally {
        await first.close();
      }
      for (let start = 0; start < 2; start++) {
        const api = await startApi(options);
        try {
          await api.opsFanout.flush();
          const state = OpsSafeModeStateSchema.parse(
            await (await fetch(`${api.url}/v1/ops/safe-mode`, { headers: bearer(TOKEN) })).json(),
          );
          expect(state.fanout_pending).toBe(0);
          const audit = ListAuditResponseSchema.parse(
            await (await fetch(`${api.url}/v1/audit?limit=200`, { headers: bearer(admin) })).json(),
          );
          expect(
            audit.entries.filter((entry) => entry.action === "platform.safe_mode.enable"),
            `start ${start}`,
          ).toEqual([expect.objectContaining({ actor: { kind: "operator" }, reason: "cut" })]);
        } finally {
          await api.close();
        }
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
