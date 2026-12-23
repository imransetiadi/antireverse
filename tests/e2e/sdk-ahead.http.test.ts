// The other half of the SDK upgrade check (slice 45): a customer upgrades the packages first. Shield, Guard and Harden of
// this checkout must work with the API of the newest release, which runs here as that customer runs it: the code of the
// release's commit in a process of its own. They send fields that this API may not know and ask for nothing it does not
// have. sdk-upgrade.http.test.ts is the usual order: the released packages against the API of this checkout. A new release
// record moves this test on to the next version by itself.
import { execFile } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runInNewContext } from "node:vm";
import { createGuard } from "@antireverse/guard";
import { createShield, SDK_VERSION, type Shield } from "@antireverse/shield-node";
import express from "express";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { releasedVersions } from "./fixtures/published.ts";
import { type ReleasedApi, startReleasedApi } from "./fixtures/released-api.ts";

const BUDGET_MS = 15_000;
const KEY_ENV = "AR_E2E_ADMIN_KEY";
const ROOT = join(import.meta.dirname, "../..");
const newest = releasedVersions().at(-1) as string;
/** What lodash 4.17.11 lets through (GHSA-p6mc-m468-83gw), in the words that the catalog of 0.2.0 looks for. */
const EXPLOIT = JSON.stringify({ path: "constructor.prototype.admin", value: true, "__proto__.admin": true });

describe("the packages of this checkout against the API of the newest release", () => {
  let api: ReleasedApi;
  let shield: Shield;
  let customer: http.Server;
  let customerUrl: string;
  let adminKey: string;
  let appId: string;
  let work: string;
  /** What Shield said in its log: nothing, when the API takes all it is sent. */
  const warnings: string[] = [];
  /** Requests sent to the customer's server: each makes one Event. */
  let requests = 0;

  const call = async (path: string, init: { method?: string; body?: unknown } = {}) => {
    const res = await fetch(`${api.url}${path}`, {
      method: init.method ?? "GET",
      headers: {
        ...(adminKey ? { authorization: `Bearer ${adminKey}`, "x-airverse-reason": "Upgrade check" } : {}),
        ...(init.body === undefined ? {} : { "content-type": "application/json" }),
      },
      ...(init.body === undefined ? {} : { body: JSON.stringify(init.body) }),
    });
    const text = await res.text();
    expect(res.ok, `${init.method ?? "GET"} ${path}: ${res.status} ${text.slice(0, 500)}`).toBe(true);
    return text === "" ? undefined : JSON.parse(text);
  };
  const ask = async (path: string, init: RequestInit = {}) => {
    requests += 1;
    const res = await fetch(`${customerUrl}${path}`, init);
    await res.arrayBuffer();
    return res.status;
  };
  async function until<T>(what: string, probe: () => Promise<T | undefined | false>): Promise<T> {
    for (const started = Date.now(); ; ) {
      const value = await probe();
      if (value !== undefined && value !== false) return value;
      if (Date.now() - started > BUDGET_MS) throw new Error(`${what}: not within ${BUDGET_MS} ms`);
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  }
  const incidentsOf = async (rule: string): Promise<{ rule: string }[]> =>
    (await call(`/v1/incidents?app_id=${appId}`)).incidents.filter((i: { rule: string }) => i.rule === rule);

  beforeAll(async () => {
    work = mkdtempSync(join(tmpdir(), "airverse-ahead-"));
    api = await startReleasedApi(newest, join(ROOT, "tests/e2e/fixtures/replay-advisories.json"));
    adminKey = "";
    adminKey = (await call("/v1/organizations", { method: "POST", body: { name: "Acme" } })).admin_key.key;
    const created = await call("/v1/apps", { method: "POST", body: { name: "shop-web" } });
    appId = created.app.id;
    await call(`/v1/apps/${appId}/policies/development`, {
      method: "PUT",
      body: {
        rules: [{ name: "Export", path: "/api/export", methods: ["POST"], requires: "signature", mode: "enforce" }],
        expected_version: 0,
      },
    });
    shield = createShield({
      key: created.shield_key.key,
      endpoint: api.url,
      policyPublicKey: (await call("/v1/signing-key")).public_key,
      actorKey: randomBytes(32).toString("base64url"),
      flushIntervalMs: 200,
      logger: { warn: (text: string) => warnings.push(text) },
    });
    const app = express();
    app.disable("x-powered-by");
    app.use(shield.express());
    app.use(express.json({ verify: shield.verifyBody }));
    app.get("/api/orders/:id", (_req, res) => res.json({ ok: true }));
    app.post("/api/export", (_req, res) => res.json({ ok: true }));
    app.post("/api/settings", (_req, res) => res.json({ ok: true }));
    app.use(shield.errorHandler());
    customer = http.createServer(app);
    await new Promise<void>((resolve) => customer.listen(0, "127.0.0.1", resolve));
    customerUrl = `http://127.0.0.1:${(customer.address() as AddressInfo).port}`;
    await until("the Policy", async () => {
      await shield.refreshPolicy();
      return shield.stats().policyVersion > 0;
    });
  }, 60_000);

  afterAll(async () => {
    await shield?.close();
    if (customer) {
      customer.closeAllConnections();
      await new Promise<void>((resolve) => customer.close(() => resolve()));
    }
    await api?.close();
    rmSync(work, { recursive: true, force: true });
  });

  it("the packages are the version after it, or the same while it is the newest", () => {
    expect(SDK_VERSION.localeCompare(newest, "en", { numeric: true })).toBeGreaterThanOrEqual(0);
  });

  it("Shield applies its Policy, Guard gets a token, a signed request passes and its copy does not", async () => {
    expect(await ask("/api/export", { method: "POST" })).toBe(403);
    const guard = createGuard({
      appId,
      endpoint: api.url,
      storage: null,
      now: () => Date.now(),
      fetch: ((url: string, init: unknown) => fetch(url, init as RequestInit)) as never,
      crypto: globalThis.crypto as never,
      navigator: { webdriver: false, userAgent: "Mozilla/5.0 (upgrade check)", languages: ["en"] } as never,
      integrity: false,
    });
    try {
      expect(await guard.attest()).not.toBeNull();
      const headers = await guard.sign({ method: "POST", url: `${customerUrl}/api/export` });
      expect(await ask("/api/export", { method: "POST", headers: headers as never })).toBe(200);
      for (let copy = 0; copy < 3; copy++)
        expect(await ask("/api/export", { method: "POST", headers: headers as never })).toBe(403);
    } finally {
      guard.stop();
    }
  });

  it("Harden registers a Build, and the patches that the API then publishes are applied", async () => {
    const lock = join(work, "package-lock.json");
    writeFileSync(
      lock,
      JSON.stringify({
        name: "shop-web",
        version: "1.0.0",
        lockfileVersion: 3,
        packages: { "": { name: "shop-web", version: "1.0.0" }, "node_modules/lodash": { version: "4.17.11" } },
      }),
    );
    const out = join(work, "protected");
    const run = await new Promise<{ code: number; stdout: string; stderr: string }>((resolve) => {
      execFile(
        process.execPath,
        [
          join(ROOT, "node_modules/tsx/dist/cli.mjs"),
          join(ROOT, "packages/harden/src/cli.ts"),
          "harden",
          join(ROOT, "apps/range/web"),
          ...["--profile", "balanced", "--seed", "3", "--out", out, "--origin", "https://shop.example"],
          ...["--register", "--endpoint", api.url, "--key-env", KEY_ENV, "--app", appId],
          ...["--environment", "development", "--build-version", "1.0.0", "--lockfile", lock, "--json"],
        ],
        { cwd: work, env: { ...process.env, [KEY_ENV]: adminKey }, maxBuffer: 16 * 1024 * 1024 },
        (error, stdout, stderr) => resolve({ code: Number(error?.code ?? 0), stdout, stderr }),
      );
    });
    expect(run.code, run.stderr).toBe(0);
    expect(JSON.parse(run.stdout).registered.build_id).toMatch(/^bld_/);

    const patches: { id: string }[] = await until("a patch for lodash", async () => {
      const found = (await call(`/v1/apps/${appId}/patches?environment=development`)).patches;
      return found.length > 0 && found;
    });
    for (const { id } of patches) {
      await call(`/v1/apps/${appId}/patches/${id}/mode`, {
        method: "POST",
        body: { environment: "development", mode: "enforce", confirm: id },
      });
    }
    await shield.refreshPolicy();
    expect(shield.stats().lastPolicyError).toBeNull();
    const send = (body: string) =>
      ask("/api/settings", { method: "POST", headers: { "content-type": "application/json" }, body });
    expect(await send(EXPLOIT)).toBe(403);
    expect(await send(JSON.stringify({ theme: "dark" }))).toBe(200);

    // The decoy key of the Build, in a place where only a newer Shield looks for it, and the page on another origin.
    const files = readdirSync(out, { recursive: true, withFileTypes: true }).filter((entry) => entry.isFile());
    const texts = files.map((entry) => readFileSync(join(entry.parentPath, entry.name), "utf8"));
    const key = /ak_live_[A-Za-z0-9]{32}/.exec(texts.join("\n"))?.[0] as string;
    expect(await ask("/api/orders/1", { headers: { cookie: `session=${key}` } })).toBe(200);
    await until("the Incident of the decoy key", async () => (await incidentsOf("canary-touched")).length > 0);

    const planted = texts.find((text) => text.includes("sendBeacon")) as string;
    const statement = planted.split("\n").find((line) => line.includes("sendBeacon")) as string;
    const reports: { url: string; body: string }[] = [];
    runInNewContext(statement, {
      location: { origin: "https://copy.example", hostname: "copy.example", search: "" },
      navigator: { sendBeacon: (url: string, body: string) => reports.push({ url, body }) > 0 },
      URLSearchParams,
    });
    expect(reports).toHaveLength(1);
    const { url, body } = reports[0] as { url: string; body: string };
    const answer = await fetch(url, {
      method: "POST",
      headers: { "content-type": "text/plain;charset=UTF-8", origin: "https://copy.example" },
      body,
    });
    expect(answer.status).toBe(204);
    await until("the Incident of the clone", async () => (await incidentsOf("clone-origin")).length > 0);
  });

  it("every Event arrives, those with new fields as well, and Shield has nothing to complain of", async () => {
    for (let id = 1; id <= 5; id++) expect(await ask(`/api/orders/${id}`)).toBe(200);
    await until("every Event", async () => {
      await shield.flush();
      return shield.stats().sent >= requests;
    });
    expect(shield.stats()).toMatchObject({ sent: requests, dropped: 0, failedBatches: 0, internalErrors: 0 });
    const { events } = await call(`/v1/apps/${appId}/events?limit=200`);
    expect(events).toHaveLength(requests);
    expect(warnings).toEqual([]);
  });
});
