import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { type AdvisoryInput, EXAMPLE_ADVISORY, type Incident } from "@antireverse/protocol";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { type OwnedDb, openDb } from "../src/db/db.ts";
import { createComparisonJob } from "../src/exposure/comparison.ts";
import { matchInventory } from "../src/exposure/match.ts";
import { FIXTURE_ADVISORIES_FILE, fixtureSource, type VulnerabilitySource } from "../src/vulns/source.ts";
import { syncAdvisories } from "../src/vulns/sync.ts";
import { captureLogger } from "./helpers.ts";
import { asAdministrator, createPlainDatabase } from "./plain-user.ts";

// Slice 65 on a PostgreSQL server: the import is another process beside a running API there. Runs only where a server
// is given (db-server.test.ts), as an ordinary user, on a database of its own.
const ADMIN_URL = process.env.AR_TEST_DATABASE_URL;
vi.setConfig({ testTimeout: 60_000, hookTimeout: 60_000 });

const tsx = createRequire(import.meta.url).resolve("tsx/cli");
const cli = fileURLToPath(new URL("../src/vulns/cli.ts", import.meta.url));

describe.skipIf(!ADMIN_URL)("imports of the advisories on a PostgreSQL server", () => {
  const name = `ar_test_adv_${Date.now()}_${Math.floor(Math.random() * 1e6)}`;
  const organizationId = "org_0123456789abcdef01234567";
  const appId = "app_0123456789abcdef01234567";
  let url: string;
  let db: OwnedDb;

  beforeAll(async () => {
    url = await createPlainDatabase(ADMIN_URL as string, name);
    db = await openDb({ databaseUrl: url });
    await db.tx({ organizationId }, async (q) => {
      await q.query("INSERT INTO organizations (id, name) VALUES ($1, 'A')", [organizationId]);
      await q.query("INSERT INTO apps (id, organization_id, name) VALUES ($1, $2, 'A')", [appId, organizationId]);
    });
  });
  afterAll(async () => {
    await db?.close();
    await asAdministrator(ADMIN_URL as string, [`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`]);
  });

  const runs = (names: string[], environment: "production" | "staging" = "production") =>
    db.tx({ organizationId }, (q) =>
      matchInventory(q, {
        organizationId,
        appId,
        environment,
        source: "runtime",
        buildId: null,
        components: names.map((one) => ({ name: one, version: "1.0.0", dev: false })),
        at: new Date(),
      }),
    );
  const advisory = (id: string, over: Partial<AdvisoryInput> = {}): AdvisoryInput => ({
    ...EXAMPLE_ADVISORY,
    id,
    ...over,
  });

  function command(
    args: string[],
    env: Record<string, string> = {},
  ): { done: Promise<{ code: number | null; output: string }>; stop: () => void; output: () => string } {
    const child = spawn(process.execPath, [tsx, cli, ...args], {
      env: { ...process.env, AR_DATABASE_URL: url, PGAPPNAME: `${name}_command`, ...env },
    });
    let output = "";
    child.stdout.on("data", (data) => (output += data));
    child.stderr.on("data", (data) => (output += data));
    const done = new Promise<{ code: number | null; output: string }>((resolve) =>
      child.on("close", (code) => resolve({ code, output })),
    );
    return { done, stop: () => child.kill("SIGTERM"), output: () => output };
  }

  it("the command imports into the server's database, and the API beside it finds and compares", async () => {
    await runs(["vuln-critical"]);
    const { code, output } = await command(["--fixture", FIXTURE_ADVISORIES_FILE]).done;
    expect(output).toMatch(/received=10 inserted=10/);
    expect(code).toBe(0);
    const alerts: Incident[] = [];
    const notifier = { incidentOpened: (incident: Incident) => void alerts.push(incident) };
    // Two API processes look at the same moment: one compares.
    const jobs = [1, 2].map(() => createComparisonJob({ db, notifier, logger: captureLogger() }));
    expect((await Promise.all(jobs.map((job) => job.runOnce()))).sort()).toEqual(["compared", "none"]);
    expect(alerts.every((incident) => incident.rule === "vulnerable-component")).toBe(true);
  });

  it("the command fails when the source holds no advisory, and --daily without a server", async () => {
    const empty = join(mkdtempSync(join(tmpdir(), "ar-empty-")), "none.json");
    writeFileSync(empty, "[]");
    try {
      const nothing = await command(["--fixture", empty]).done;
      expect(nothing).toEqual({ code: 1, output: expect.stringMatching(/holds no advisory/) });
      // In a directory of its own: the default one may be another process's.
      const local = await command(["--daily"], { AR_DATABASE_URL: "", AR_DATA_DIR: join(dirname(empty), "pg") }).done;
      expect(local).toEqual({ code: 1, output: expect.stringMatching(/--daily needs AR_DATABASE_URL/) });
    } finally {
      rmSync(dirname(empty), { recursive: true, force: true });
    }
  });

  it("a second import at the same time is refused, and one that ended makes way", async () => {
    let first: () => void = () => {};
    let release: () => void = () => {};
    const started = new Promise<void>((resolve) => (first = resolve));
    const held = new Promise<void>((resolve) => (release = resolve));
    const slow: VulnerabilitySource = {
      async *advisories() {
        yield* fixtureSource([advisory("GHSA-slow-0000-0001")]).advisories();
        first();
        await held;
      },
    };
    const running = syncAdvisories(db, slow);
    await started;
    await expect(syncAdvisories(db, fixtureSource([advisory("GHSA-slow-0000-0002")]))).rejects.toThrow(/running/);
    release();
    expect((await running).received).toBe(1);
    expect((await syncAdvisories(db, fixtureSource([advisory("GHSA-slow-0000-0002")]))).received).toBe(1);
  });

  it("a Finding is made while an import holds a changed advisory: no request waits for it", async () => {
    const affected = [
      {
        package: { ecosystem: "npm", name: "busy" },
        ranges: [{ type: "SEMVER" as const, events: [{ introduced: "0" }] }],
      },
    ];
    await syncAdvisories(db, fixtureSource([advisory("GHSA-busy-0000-0001", { affected })]));
    let first: () => void = () => {};
    let release: () => void = () => {};
    const stored = new Promise<void>((resolve) => (first = resolve));
    const held = new Promise<void>((resolve) => (release = resolve));
    const slow: VulnerabilitySource = {
      async *advisories() {
        const changed = [advisory("GHSA-busy-0000-0001", { affected, modified: "2026-12-24T00:00:00Z" })];
        // A full batch, so that it is written before the source goes on.
        for (let index = 0; index < 499; index++) changed.push(advisory(`GHSA-fill-${index}`));
        yield* fixtureSource(changed).advisories();
        yield* fixtureSource([advisory("GHSA-fill-last")]).advisories();
        first();
        await held;
      },
    };
    const running = syncAdvisories(db, slow);
    await stored;
    try {
      const made = await Promise.race([
        runs(["busy"], "staging"),
        new Promise<"waits">((resolve) => setTimeout(resolve, 5_000, "waits")),
      ]);
      expect(made).not.toBe("waits");
    } finally {
      release();
      await running;
    }
  });

  it("--daily with a fresh list downloads nothing, stays, and ends when it is told", async () => {
    const [probe, lock] = [url, url].map((connectionString) => new pg.Client({ connectionString })) as [
      pg.Client,
      pg.Client,
    ];
    await Promise.all([probe.connect(), lock.connect()]);
    // Its look at the table waits for this transaction, so that it cannot be missed on a slow machine.
    await lock.query("BEGIN");
    await lock.query("LOCK TABLE advisory_imports IN ACCESS EXCLUSIVE MODE");
    const daily = command(["--daily"]);
    let over = false;
    void daily.done.then(() => (over = true));
    try {
      const connections = async () =>
        (
          await probe.query("SELECT count(*)::int AS n FROM pg_stat_activity WHERE application_name = $1", [
            `${name}_command`.slice(0, 63),
          ])
        ).rows[0].n as number;
      await expect.poll(connections, { timeout: 40_000 }).toBeGreaterThan(0);
      await lock.query("ROLLBACK");
      // It looked, closed the database and sleeps.
      await expect.poll(connections, { timeout: 20_000 }).toBe(0);
      await new Promise((resolve) => setTimeout(resolve, 500));
      expect(over).toBe(false);
    } finally {
      await Promise.all([probe.end(), lock.end()]);
      daily.stop();
    }
    expect(await daily.done).toEqual({ code: 0, output: "" });
  });

  // Without this option of Node the command would not ask the proxy below, and download the real archive.
  const asksProxy = process.allowedNodeEnvironmentFlags.has("--use-env-proxy");
  it.skipIf(!asksProxy)("--daily imports in a process of its own: one that fails is tried again", async () => {
    await db.owner((q) => q.query("DELETE FROM advisory_imports"));
    // A proxy that nothing listens on: the download fails at once.
    const nowhere = "http://127.0.0.1:9";
    const daily = command(["--daily"], { NODE_USE_ENV_PROXY: "1", HTTPS_PROXY: nowhere, https_proxy: nowhere });
    let over = false;
    void daily.done.then(() => (over = true));
    await expect.poll(daily.output, { timeout: 20_000 }).toMatch(/next try in 1 minute$/m);
    // The import says why, and the service that it was a process of its own.
    expect(daily.output()).toMatch(/failed: fetch failed \(ECONNREFUSED\)/);
    expect(daily.output()).toMatch(/failed: the import ended with code 1; next try/);
    expect(over).toBe(false);
    daily.stop();
    expect((await daily.done).code).toBe(0);
  });
});
