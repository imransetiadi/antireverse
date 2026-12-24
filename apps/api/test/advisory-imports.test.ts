import {
  type AdvisoryInput,
  type Component,
  EXAMPLE_ADVISORY,
  type Incident,
  ListFindingsResponseSchema,
} from "@antireverse/protocol";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { OwnedDb } from "../src/db/db.ts";
import { type ComparisonJob, createComparisonJob } from "../src/exposure/comparison.ts";
import { matchInventory } from "../src/exposure/match.ts";
import { type RunningApi, startApi } from "../src/server.ts";
import { fixtureSource, type SourceStats, type VulnerabilitySource } from "../src/vulns/source.ts";
import { syncAdvisories } from "../src/vulns/sync.ts";
import {
  bearer,
  type CapturedLogger,
  captureLogger,
  createAppFor,
  createOrganization,
  makeTestApi,
  type TestApi,
  tick,
} from "./helpers.ts";

// Slice 65: what an import of the advisories leaves behind, and what the API makes of it.

const T0 = Date.parse("2026-12-24T09:00:00.000Z");
const MINUTE_MS = 60_000;
const HOUR_MS = 60 * MINUTE_MS;
const DAY_MS = 24 * HOUR_MS;

/** An advisory for every version of `name` below 9. */
function advisory(id: string, name: string, over: Partial<AdvisoryInput> = {}): AdvisoryInput {
  return {
    ...EXAMPLE_ADVISORY,
    id,
    aliases: [],
    affected: [
      {
        package: { ecosystem: "npm", name },
        ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "9.0.0" }] }],
      },
    ],
    ...over,
  };
}

/** As OSV publishes a stolen release: a list of versions, no range, no severity. */
const stolen = {
  id: "MAL-2025-46969",
  aliases: ["GHSA-2v46-p5h4-248w"],
  summary: "Malicious code in chalk (npm)",
  affected: [{ package: { ecosystem: "npm", name: "chalk" }, versions: ["5.6.1"] }],
  published: "2025-09-08T17:11:19Z",
  modified: "2025-09-12T01:13:34Z",
} as unknown as AdvisoryInput;
/** As OSV publishes a package made to attack: every version. */
const mistyped = {
  id: "MAL-2022-0001",
  summary: "Malicious code in requestt (npm)",
  affected: [
    { package: { ecosystem: "npm", name: "requestt" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }] }] },
  ],
  published: "2022-06-01T00:00:00Z",
  modified: "2022-06-02T00:00:00Z",
} as unknown as AdvisoryInput;

describe("imports of the advisories", () => {
  let api: TestApi;
  let clock = T0;
  const now = () => new Date(clock);
  const organizations: { id: string; appId: string; key: string }[] = [];
  const alerts: { incident: Incident; organizationId: string }[] = [];
  const notifier = {
    incidentOpened: (incident: Incident, organizationId: string): void => {
      alerts.push({ incident, organizationId });
    },
  };

  beforeAll(async () => {
    api = await makeTestApi({ now });
    for (const name of ["A", "B", "C"]) {
      const made = await createOrganization(api, name);
      const { app } = await createAppFor(api, made.admin_key.key, { name });
      organizations.push({ id: made.organization.id, appId: app.id, key: made.admin_key.key });
    }
  });
  afterAll(async () => {
    await api.close();
  });
  beforeEach(async () => {
    clock = T0;
    alerts.length = 0;
    await api.db.owner(async (q) => {
      for (const table of [
        "detections",
        "incidents",
        "findings",
        "inventories",
        "advisory_packages",
        "advisories",
        "advisory_imports",
      ]) {
        await q.query(`DELETE FROM ${table}`);
      }
    });
  });

  const org = (index: number) => organizations[index] as { id: string; appId: string; key: string };
  const runs = (index: number, components: Component[]) =>
    api.db.tx({ organizationId: org(index).id }, (q) =>
      matchInventory(q, {
        organizationId: org(index).id,
        appId: org(index).appId,
        environment: "production",
        source: "runtime",
        buildId: null,
        components,
        at: now(),
      }),
    );
  const imports = async () =>
    (
      await api.db.owner((q) =>
        q.query<{
          finished_at: Date;
          received: number;
          stored: number;
          left_out: number;
          claimed_until: Date | null;
          compared_at: Date | null;
        }>(
          "SELECT finished_at, received, stored, left_out, claimed_until, compared_at FROM advisory_imports ORDER BY id",
        ),
      )
    ).rows;
  const incidentsOf = async (index: number) =>
    (
      await api.db.tx({ organizationId: org(index).id }, (q) =>
        q.query<{ severity: string; advisory_id: string }>(
          "SELECT severity, advisory_id FROM incidents ORDER BY advisory_id",
        ),
      )
    ).rows;
  const load = (records: AdvisoryInput[]) => syncAdvisories(api.db, fixtureSource(records), { now });
  const job = (over: { db?: OwnedDb; logger?: CapturedLogger; notifier?: typeof notifier } = {}): ComparisonJob =>
    createComparisonJob({ db: api.db, notifier, now, logger: captureLogger(), ...over });
  const item = (name: string, version = "1.0.0"): Component => ({ name, version, dev: false });

  describe("what an import records", () => {
    it("writes one row with its counts, in the transaction that stores the advisories", async () => {
      await load([
        advisory("GHSA-aaaa-0000-0001", "one"),
        advisory("GHSA-aaaa-0000-0002", "two"),
        { id: "?" } as AdvisoryInput,
      ]);
      clock += DAY_MS;
      await load([
        advisory("GHSA-aaaa-0000-0001", "one"),
        advisory("GHSA-aaaa-0000-0002", "two", { modified: "2026-12-24T00:00:00Z" }),
      ]);
      expect(await imports()).toEqual([
        { finished_at: new Date(T0), received: 2, stored: 2, left_out: 1, claimed_until: null, compared_at: null },
        {
          finished_at: new Date(T0 + DAY_MS),
          received: 2,
          stored: 1,
          left_out: 0,
          claimed_until: null,
          compared_at: null,
        },
      ]);
    });

    it("records nothing and stores nothing when the source fails in the middle", async () => {
      const failing: VulnerabilitySource = {
        async *advisories() {
          for (let index = 0; index < 1_200; index++) {
            yield* fixtureSource([advisory(`GHSA-aaaa-${index}`, `p${index}`)]).advisories();
          }
          throw new Error("damaged");
        },
      };
      await expect(syncAdvisories(api.db, failing, { now })).rejects.toThrow("damaged");
      expect(await imports()).toEqual([]);
      const { rows } = await api.db.owner((q) => q.query<{ n: number }>("SELECT count(*)::int AS n FROM advisories"));
      expect(rows[0]?.n).toBe(0);
    });

    it("records nothing when the source held no advisory: an empty list is not a list that was loaded", async () => {
      expect(await load([{ id: "?" } as AdvisoryInput])).toMatchObject({ received: 0, invalid: 1 });
      expect(await imports()).toEqual([]);
    });

    it("keeps the rows of 90 days", async () => {
      await load([mistyped]);
      clock += 60 * DAY_MS;
      await load([mistyped]);
      clock += 31 * DAY_MS;
      await load([mistyped]);
      expect((await imports()).map((row) => (row.finished_at.getTime() - T0) / DAY_MS)).toEqual([60, 91]);
    });

    it("stores more than one batch, counts a second record of one id, and what the reader left out", async () => {
      const records = Array.from({ length: 1_101 }, (_, index) => advisory(`GHSA-bbbb-${index}`, `p${index % 7}`));
      const source = fixtureSource([...records, advisory("GHSA-bbbb-3", "other")]) as VulnerabilitySource & {
        stats: SourceStats;
      };
      source.stats.tooLarge = 4;
      expect(await syncAdvisories(api.db, source, { now })).toEqual({
        received: 1_101,
        inserted: 1_101,
        updated: 0,
        unchanged: 0,
        invalid: 1,
        tooLarge: 4,
      });
      expect((await imports())[0]).toMatchObject({ received: 1_101, left_out: 5 });
      const { rows } = await api.db.owner((q) =>
        q.query<{ package: string; n: number }>(
          "SELECT package, count(*)::int AS n FROM advisory_packages GROUP BY 1 ORDER BY 1",
        ),
      );
      expect(rows.map((row) => row.package)).toEqual(["p0", "p1", "p2", "p3", "p4", "p5", "p6"]);
      expect(rows.reduce((sum, row) => sum + row.n, 0)).toBe(1_101);
    });

    it("replaces the package names of an advisory that changed, and leaves the others", async () => {
      await load([advisory("GHSA-cccc-1", "old-name"), advisory("GHSA-cccc-2", "kept")]);
      await load([
        advisory("GHSA-cccc-1", "new-name", { modified: "2026-12-24T00:00:00Z" }),
        advisory("GHSA-cccc-2", "ignored"),
      ]);
      const { rows } = await api.db.owner((q) =>
        q.query<{ package: string }>("SELECT package FROM advisory_packages ORDER BY 1"),
      );
      expect(rows.map((row) => row.package)).toEqual(["kept", "new-name"]);
    });

    it("takes a withdrawal although the date of the change stayed", async () => {
      await load([advisory("GHSA-dddd-1", "one")]);
      const withdrawn = advisory("GHSA-dddd-1", "one", { withdrawn: "2026-12-24T00:00:00Z" });
      expect(await load([withdrawn])).toMatchObject({ updated: 1 });
      expect(await load([withdrawn])).toMatchObject({ updated: 0, unchanged: 1 });
    });

    it("tells the request role when an import was made and compared, and nothing else", async () => {
      await load([mistyped]);
      await expect(
        api.db.tx("none", (q) => q.query("SELECT finished_at, compared_at FROM advisory_imports")),
      ).resolves.toBeDefined();
      for (const sql of [
        "SELECT received FROM advisory_imports",
        "UPDATE advisory_imports SET compared_at = now()",
        "INSERT INTO advisory_imports (finished_at, received, stored, left_out) VALUES (now(), 1, 1, 0)",
        "DELETE FROM advisory_imports",
      ]) {
        await expect(
          api.db.tx("none", (q) => q.query(sql)),
          sql,
        ).rejects.toThrow(/permission denied/);
      }
    });
  });

  describe("malicious packages (D-531)", () => {
    it("rates them critical, whether a version or the whole package is bad, and rates again what was stored otherwise", async () => {
      await load([stolen, mistyped]);
      const severities = async () =>
        (
          await api.db.owner((q) =>
            q.query<{ id: string; severity: string }>("SELECT id, severity FROM advisories ORDER BY id"),
          )
        ).rows;
      expect(await severities()).toEqual([
        { id: "MAL-2022-0001", severity: "critical" },
        { id: "MAL-2025-46969", severity: "critical" },
      ]);
      await api.db.owner((q) => q.query("UPDATE advisories SET severity = 'unknown'"));
      expect(await load([stolen, mistyped])).toMatchObject({ updated: 2, unchanged: 0 });
      expect((await severities()).map((row) => row.severity)).toEqual(["critical", "critical"]);
    });

    it("opens a critical Incident for a stolen version and for a mistyped name, and none for the honest versions", async () => {
      await runs(0, [item("chalk", "5.6.1"), item("requestt", "2.0.0")]);
      await runs(1, [item("chalk", "5.6.0"), item("request", "2.0.0")]);
      await load([stolen, mistyped]);
      expect(await job().runOnce()).toBe("compared");
      expect(await incidentsOf(0)).toEqual([
        { severity: "critical", advisory_id: "MAL-2022-0001" },
        { severity: "critical", advisory_id: "MAL-2025-46969" },
      ]);
      expect(await incidentsOf(1)).toEqual([]);
      expect(alerts.map((alert) => alert.organizationId)).toEqual([org(0).id, org(0).id]);
    });
  });

  describe("comparing after an import (D-533)", () => {
    const VULN = advisory("GHSA-dddd-0000-0001", "vuln");

    it("does nothing before an import, compares one once, and the next one again", async () => {
      await runs(0, [item("vuln")]);
      const one = job();
      expect(await one.runOnce()).toBe("none");
      await load([VULN]);
      clock += MINUTE_MS;
      expect(await one.runOnce()).toBe("compared");
      expect(await imports()).toMatchObject([{ claimed_until: null, compared_at: new Date(T0 + MINUTE_MS) }]);
      expect(alerts).toHaveLength(1);
      expect(await one.runOnce()).toBe("none");
      await load([VULN, advisory("GHSA-dddd-0000-0002", "vuln")]);
      expect(await one.runOnce()).toBe("compared");
      expect(alerts.map((alert) => alert.incident.advisory_id)).toEqual(["GHSA-dddd-0000-0001", "GHSA-dddd-0000-0002"]);
    });

    it("takes the newest of several imports, and the older ones are done with it", async () => {
      await load([VULN]);
      await load([VULN]);
      expect(await job().runOnce()).toBe("compared");
      expect((await imports()).every((row) => row.compared_at !== null)).toBe(true);
      expect(await job().runOnce()).toBe("none");
    });

    it("leaves an import to the API that holds it, until its time is up", async () => {
      await runs(0, [item("vuln")]);
      await load([VULN]);
      // Another API took it and ended without a word.
      await api.db.owner((q) =>
        q.query("UPDATE advisory_imports SET claimed_until = $1", [new Date(T0 + 10 * MINUTE_MS)]),
      );
      const one = job();
      expect(await one.runOnce()).toBe("none");
      clock = T0 + 10 * MINUTE_MS;
      expect(await one.runOnce()).toBe("compared");
      expect(await incidentsOf(0)).toHaveLength(1);
    });

    it("writes an Incident with its Finding: when the Incident fails, the Finding is not there either, and both come later", async () => {
      await runs(0, [item("vuln")]);
      await runs(1, [item("vuln")]);
      await runs(2, [item("vuln")]);
      await load([VULN]);
      // The second Organization's Incident cannot be written.
      const broken: OwnedDb = {
        ...api.db,
        tx: (scope, fn) =>
          api.db.tx(scope, (q) =>
            fn({
              query: (sql, params) => {
                if (scope !== "none" && scope.organizationId === org(1).id && /INSERT INTO incidents/.test(sql)) {
                  return Promise.reject(new Error("no space"));
                }
                return q.query(sql, params);
              },
            }),
          ),
      };
      const logger = captureLogger();
      expect(await job({ db: broken, logger }).runOnce()).toBe("failed");
      const findings = async (index: number) =>
        (await api.db.tx({ organizationId: org(index).id }, (q) => q.query("SELECT 1 FROM findings"))).rows.length;
      // One Organization's failure keeps nobody else waiting.
      expect([await findings(0), await findings(1), await findings(2)]).toEqual([1, 0, 1]);
      expect((await imports())[0]?.compared_at).toBeNull();
      expect(logger.lines.join("\n")).toMatch(/failed=1/);
      expect(logger.lines.join("\n")).not.toMatch(/vuln\b|GHSA-|no space|org_/);

      // Not at once again, and then only what is missing.
      expect(await job().runOnce()).toBe("none");
      clock += HOUR_MS;
      expect(await job().runOnce()).toBe("compared");
      expect(await incidentsOf(1)).toHaveLength(1);
      expect(alerts.map((alert) => alert.organizationId).sort()).toEqual([org(0).id, org(1).id, org(2).id].sort());
    });

    it("keeps its hold while it works, and stops when another API has taken over", async () => {
      for (const index of [0, 1, 2]) await runs(index, [item("vuln")]);
      await load([VULN]);
      const seen: (number | undefined)[] = [];
      const slow = {
        // Each Organization takes eight of the ten minutes that a hold lasts.
        incidentOpened: (incident: Incident, organizationId: string) => {
          alerts.push({ incident, organizationId });
          clock += 8 * MINUTE_MS;
        },
      };
      const watched: OwnedDb = {
        ...api.db,
        tx: async (scope, fn) => {
          const row = (await imports())[0];
          if (scope !== "none")
            seen.push(row?.claimed_until ? (row.claimed_until.getTime() - clock) / MINUTE_MS : undefined);
          return api.db.tx(scope, fn);
        },
      };
      expect(await job({ db: watched, notifier: slow }).runOnce()).toBe("compared");
      expect(seen.length).toBeGreaterThanOrEqual(3);
      for (const left of seen) expect(left).toBeGreaterThan(0);

      await load([VULN, advisory("GHSA-dddd-0000-0009", "vuln")]);
      alerts.length = 0;
      const taken = {
        incidentOpened: (incident: Incident, organizationId: string) => {
          alerts.push({ incident, organizationId });
          clock += 11 * MINUTE_MS; // stalled past its hold, and meanwhile:
        },
      };
      const other = async () => {
        await api.db.owner((q) =>
          q.query("UPDATE advisory_imports SET claimed_until = $1 WHERE compared_at IS NULL", [
            new Date(clock + HOUR_MS),
          ]),
        );
      };
      const stalled: OwnedDb = {
        ...api.db,
        owner: async (fn) => {
          if (alerts.length === 1) {
            await other();
            alerts.length = 1;
          }
          return api.db.owner(fn);
        },
      };
      expect(await job({ db: stalled, notifier: taken }).runOnce()).toBe("failed");
      expect(alerts).toHaveLength(1);
      expect((await imports()).at(-1)?.compared_at).toBeNull();
    });

    it("gives its hold back when the API stops in the middle", async () => {
      for (const index of [0, 1, 2]) await runs(index, [item("vuln")]);
      await load([VULN]);
      let stop = () => {};
      const stopping = {
        incidentOpened: (incident: Incident, organizationId: string) => {
          alerts.push({ incident, organizationId });
          stop();
        },
      };
      const one = createComparisonJob({
        db: api.db,
        notifier: stopping,
        now,
        logger: captureLogger(),
        setTimer: (fn) => setImmediate(fn),
        clearTimer: (handle) => clearImmediate(handle as NodeJS.Immediate),
      });
      stop = one.start();
      await expect.poll(() => alerts.length).toBe(1);
      await one.flush();
      expect(alerts).toHaveLength(1);
      expect((await imports())[0]).toMatchObject({ claimed_until: null, compared_at: null });
      expect(await job().runOnce()).toBe("compared");
      expect(alerts).toHaveLength(3);
    });
  });

  describe("GET /v1/findings says how old the list is (D-534)", () => {
    async function told(): Promise<unknown> {
      const response = await api.app.request("/v1/findings", { headers: bearer(org(0).key) });
      return ListFindingsResponseSchema.parse(await response.json()).advisories;
    }

    it("never loaded; loaded but not compared yet; compared; three days later", async () => {
      expect(await told()).toEqual({ loaded_at: null, outdated: true });
      await load([mistyped]);
      expect(await told()).toEqual({ loaded_at: null, outdated: true });
      clock += MINUTE_MS;
      await job().runOnce();
      expect(await told()).toEqual({ loaded_at: "2026-12-24T09:00:00.000Z", outdated: false });
      clock = T0 + 3 * DAY_MS - 1;
      expect(await told()).toMatchObject({ outdated: false });
      clock = T0 + 3 * DAY_MS;
      expect(await told()).toEqual({ loaded_at: "2026-12-24T09:00:00.000Z", outdated: true });
    });
  });

  describe("an old list, or none, is said in the log once a day", () => {
    async function lines(loadedAt: number | null, hours: number): Promise<string[]> {
      if (loadedAt !== null) {
        clock = loadedAt;
        await load([mistyped]);
        await job().runOnce();
      }
      clock = T0;
      const logger = captureLogger();
      const one = job({ logger });
      for (let hour = 0; hour <= hours; hour++) {
        await one.runOnce();
        clock += HOUR_MS;
      }
      return logger.lines.filter((line) => /never loaded|days ago/.test(line));
    }

    it("never loaded: not in the first minutes of an installation, then once a day", async () => {
      expect(await lines(null, 0)).toEqual([]);
      const said = await lines(null, 30);
      expect(said).toHaveLength(2);
      expect(said[0]).toMatch(/never/);
    });

    it("three days old: said; two days old: not", async () => {
      const said = await lines(T0 - 3 * DAY_MS, 1);
      expect(said).toHaveLength(1);
      expect(said[0]).toMatch(/3 days/);
      await api.db.owner((q) => q.query("DELETE FROM advisory_imports"));
      expect(await lines(T0 - 2 * DAY_MS, 1)).toEqual([]);
    });
  });
});

describe("the comparison in the server", () => {
  let api: RunningApi | undefined;
  afterAll(async () => {
    await api?.close();
  });

  it("starts with the server, looks again and again, and ends with it", async () => {
    const logger = captureLogger();
    api = await startApi({ port: 0, logger, smtp: null, comparison: { firstRunMs: 10, everyMs: 10 } });
    // The server reads its clock while the timer runs, so this import comes after its first look.
    await tick(100);
    await syncAdvisories(api.db, fixtureSource([mistyped]));
    const compared = () => logger.lines.filter((line) => line.startsWith("exposure rematch")).length;
    for (let i = 0; i < 500 && compared() === 0; i++) await tick(10);
    expect(compared()).toBe(1);
    const flush = vi.spyOn(api.comparison, "flush");
    await api.close();
    expect(flush).toHaveBeenCalledOnce();
    api = undefined;
    await tick(100);
    expect(logger.lines.filter((line) => line.includes("comparison error"))).toEqual([]);
  });
});
