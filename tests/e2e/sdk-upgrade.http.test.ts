// GA upgrade check for the SDKs: every released version of Guard and Shield (releases/<version>/sdk-manifest.json, the
// code of that release's commit) must still work against the API of this checkout, which customers upgrade first.
// Each version: Shield fetches and verifies the signed Policy and enforces it, Guard attests, a signed request passes,
// and Shield's Events reach the API, and Harden registers a Build. A new release record adds its version to this matrix without a change here.
import { execFile } from "node:child_process";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { promisify } from "node:util";
import { type RunningApi, startApi } from "@antireverse/api";
import { CreateAppResponseSchema, CreateOrganizationResponseSchema } from "@antireverse/protocol";
import type { Shield } from "@antireverse/shield-node";
import express from "express";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { loadReleased, releasedVersions } from "./fixtures/published.ts";
import { plainEnvironment, releasedCheckout } from "./fixtures/released-api.ts";

const ROOT = join(import.meta.dirname, "../..");
const BUDGET_MS = 10_000;
const versions = releasedVersions();

describe("the released SDK versions", () => {
  it("lists at least 0.1.0", () => {
    expect(versions).toContain("0.1.0");
  });
});

describe.each(versions)("Guard and Shield %s against this API", (version) => {
  let api: RunningApi;
  let released: Awaited<ReturnType<typeof loadReleased>>;
  let shield: Shield;
  let customer: http.Server;
  let customerUrl: string;
  let adminKey: string;
  let appId: string;

  const call = (path: string, init: { method?: string; key?: string; body?: unknown; reason?: string } = {}) =>
    fetch(`${api.url}${path}`, {
      method: init.method ?? "GET",
      headers: {
        ...(init.key ? { authorization: `Bearer ${init.key}` } : {}),
        ...(init.reason ? { "x-airverse-reason": init.reason } : {}),
        ...(init.body === undefined ? {} : { "content-type": "application/json" }),
      },
      ...(init.body === undefined ? {} : { body: JSON.stringify(init.body) }),
    });

  beforeAll(async () => {
    released = await loadReleased(version);
    api = await startApi({ logger: { info() {}, warn() {} }, smtp: null, probes: { enabled: false } });
    const organization = CreateOrganizationResponseSchema.parse(
      await (await call("/v1/organizations", { method: "POST", body: { name: "Acme" } })).json(),
    );
    adminKey = organization.admin_key.key;
    const created = CreateAppResponseSchema.parse(
      await (await call("/v1/apps", { method: "POST", key: adminKey, body: { name: "shop-web" } })).json(),
    );
    appId = created.app.id;
    const published = await call(`/v1/apps/${appId}/policies/development`, {
      method: "PUT",
      key: adminKey,
      reason: "Upgrade check policy",
      body: {
        rules: [{ name: "Export", path: "/api/export", methods: ["POST"], requires: "signature", mode: "enforce" }],
        expected_version: 0,
      },
    });
    expect(published.status, await published.clone().text()).toBe(201);
    const signingKey = (await (await call("/v1/signing-key")).json()) as { public_key: string };
    shield = released.shield.createShield({
      key: created.shield_key.key,
      endpoint: api.url,
      policyPublicKey: signingKey.public_key,
      flushIntervalMs: 200,
      logger: { warn() {} },
    });
    const app = express();
    app.disable("x-powered-by");
    app.use(shield.express());
    app.post("/api/export", (_req, res) => res.json({ ok: true }));
    customer = http.createServer(app);
    await new Promise<void>((resolve) => customer.listen(0, "127.0.0.1", resolve));
    customerUrl = `http://127.0.0.1:${(customer.address() as AddressInfo).port}`;
  });

  afterAll(async () => {
    await shield?.close();
    if (customer) {
      customer.closeAllConnections();
      await new Promise<void>((resolve) => customer.close(() => resolve()));
    }
    await api?.close();
    released?.close();
  });

  it("runs the code of that release", () => {
    expect(released.shield.SDK_VERSION as string).toBe(version);
  });

  it("Shield applies the signed Policy: a request without a token is refused", async () => {
    const started = Date.now();
    for (;;) {
      await shield.refreshPolicy();
      const res = await fetch(`${customerUrl}/api/export`, { method: "POST" });
      await res.arrayBuffer();
      if (res.status === 403) return;
      if (Date.now() - started > BUDGET_MS) throw new Error(`never refused (last ${res.status})`);
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
  });

  it("Guard attests and its signed request passes Shield", async () => {
    const guard = released.guard.createGuard({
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
      const signed = await guard.fetch(`${customerUrl}/api/export`, { method: "POST" });
      expect(signed.status).toBe(200);
    } finally {
      guard.stop();
    }
  });

  it("Shield's Events reach the API", async () => {
    const started = Date.now();
    for (;;) {
      const res = await call(`/v1/apps/${appId}/events`, { key: adminKey });
      const body = (await res.json()) as { events?: unknown[] };
      if ((body.events?.length ?? 0) > 0) return;
      if (Date.now() - started > BUDGET_MS) throw new Error("no Event arrived");
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  });

  it("Harden registers a Build", async () => {
    const { dir, remove } = releasedCheckout(version);
    try {
      const { stdout } = await promisify(execFile)(
        process.execPath,
        [
          ...["--import", "tsx", "packages/harden/src/cli.ts", "harden", join(ROOT, "apps/range/web")],
          ...["--seed", "3", "--origin", "https://shop.example", "--json"],
          ...["--register", "--endpoint", api.url, "--key-env", "UPGRADE_ADMIN_KEY", "--app", appId],
          ...["--environment", "development", "--build-version", version],
        ],
        { cwd: dir, env: { ...plainEnvironment(), UPGRADE_ADMIN_KEY: adminKey }, timeout: BUDGET_MS },
      );
      const { build_id: id } = JSON.parse(stdout).registered;
      const { builds } = (await (await call(`/v1/apps/${appId}/builds`, { key: adminKey })).json()) as {
        builds: { build_id: string; version: string }[];
      };
      expect(builds.map((build) => [build.build_id, build.version])).toEqual([[id, version]]);
    } finally {
      remove();
    }
  });
});
