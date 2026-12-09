// Slice 18i, step D over HTTP: the Guard kill switch as the pages and Shields in the field meet it today. Guard 0.1.0
// and Shield 0.1.0 are published (built from bf1767a); `packages/guard/src` and `packages/shield-node/src` are unchanged
// since then (`git diff bf1767a -- packages/guard packages/shield-node` touches tests only), so the workspace packages
// imported here ARE the published 0.1.0 code. Step E (Guard 0.2.0) changes `packages/guard`: this file must then load
// the 0.1.0 code from elsewhere (the tarball), or it stops proving what it says.
//
// - Guard 0.1.0 reads only the challenge's nonce and ignores the signed configuration. While the App's Guard is `off`
//   the API refuses `POST /v1/attest` with 403: a 0.1.0 page keeps its current token until it ends (it is not told),
//   then holds none, and its requests go out unsigned — which Shield 0.1.0 lets through, because the App's signature
//   Rules are served as Monitor while Guard is off.
// - A 0.1.0 page tries again on its next use. The attestation limiter bounds what reaches the API: at most 60
//   requests per caller prefix per minute, challenges and attestations together (measured below).

import { createPublicKey, verify } from "node:crypto";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { type RunningApi, startApi } from "@antireverse/api";
import { createGuard, type GuardFetch, type GuardResponse } from "@antireverse/guard";
import {
  AUDIT_REASON_HEADER,
  ChallengeResponseSchema,
  CreateAppResponseSchema,
  CreateOrganizationResponseSchema,
  GuardConfigSchema,
  guardConfigMessage,
  ProblemSchema,
} from "@antireverse/protocol";
import { createShield, type Shield } from "@antireverse/shield-node";
import express from "express";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const APPLIED_BUDGET_MS = 10_000;
const PER_PREFIX_PER_MINUTE = 60;

let api: RunningApi;
let adminKey: string;
let appId: string;
let shield: Shield;
let customer: http.Server;
let customerUrl: string;
/** The page's clock: Guard's `now`. Moved forward to let a token run out without waiting five minutes. */
const page = { ms: Date.now() };
/** Every answer of the attestation endpoints to the page, in order. */
const answers: { path: string; status: number; at: number }[] = [];

/** The page's fetch: the real one, recording the attestation endpoints' answers. */
const pageFetch: GuardFetch = async (url, init) => {
  const response = await fetch(url, init as RequestInit);
  const path = new URL(url).pathname;
  if (path.startsWith("/v1/attest")) answers.push({ path, status: response.status, at: Date.now() });
  return response as unknown as GuardResponse;
};

function call(path: string, init: { method?: string; key?: string; body?: unknown; reason?: string } = {}) {
  const headers: Record<string, string> = {};
  if (init.key) headers.authorization = `Bearer ${init.key}`;
  if (init.reason) headers[AUDIT_REASON_HEADER] = init.reason;
  if (init.body !== undefined) headers["content-type"] = "application/json";
  return fetch(`${api.url}${path}`, {
    method: init.method ?? "GET",
    headers,
    ...(init.body === undefined ? {} : { body: JSON.stringify(init.body) }),
  });
}

async function setLevel(level: string): Promise<void> {
  const res = await call(`/v1/apps/${appId}/guard-switch`, {
    method: "PUT",
    key: adminKey,
    reason: `Drill: Guard ${level}`,
    body: { level },
  });
  expect(res.status, await res.clone().text()).toBe(200);
}

/** Polls Shield until a request without a token gets `status` (Shield applies a bundle at its next poll). */
async function untilUnsigned(status: number): Promise<number> {
  const started = Date.now();
  for (;;) {
    await shield.refreshPolicy();
    const res = await fetch(`${customerUrl}/api/export`, { method: "POST" });
    await res.arrayBuffer();
    if (res.status === status) return Date.now() - started;
    if (Date.now() - started > APPLIED_BUDGET_MS) {
      throw new Error(`Shield never answered ${status} (last ${res.status}, ${JSON.stringify(shield.stats())})`);
    }
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
}

function newGuard() {
  return createGuard({
    appId,
    endpoint: api.url,
    storage: null,
    now: () => page.ms,
    fetch: pageFetch,
    crypto: globalThis.crypto as never,
    navigator: { webdriver: false, userAgent: "Mozilla/5.0 (drill)", languages: ["en"] } as never,
    integrity: false,
  });
}

beforeAll(async () => {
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
    reason: "Drill policy",
    body: {
      rules: [
        { name: "Export", path: "/api/export", methods: ["POST"], requires: "signature", mode: "enforce" },
        { name: "Admin", path: "/api/admin", methods: ["GET"], mode: "enforce" },
      ],
      expected_version: 0,
    },
  });
  expect(published.status, await published.clone().text()).toBe(201);

  const signingKey = (await (await call("/v1/signing-key")).json()) as { public_key: string };
  shield = createShield({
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
  app.get("/api/admin", (_req, res) => res.json({ ok: true }));
  customer = http.createServer(app);
  await new Promise<void>((resolve) => customer.listen(0, "127.0.0.1", resolve));
  customerUrl = `http://127.0.0.1:${(customer.address() as AddressInfo).port}`;
  // Enforced: a request without a token is refused.
  await untilUnsigned(403);
});

afterAll(async () => {
  await shield?.close();
  if (customer) {
    customer.closeAllConnections();
    await new Promise<void>((resolve) => customer.close(() => resolve()));
  }
  await api?.close();
});

describe("the Guard kill switch with the published 0.1.0 Guard and Shield (slice 18i, step D)", () => {
  it("the challenge carries the signed configuration, verifiable with the published key; 0.1.0 is unaffected by it", async () => {
    const key = (await (await call("/v1/guard-config-key")).json()) as { public_key: string };
    const res = await call("/v1/attest/challenge", { method: "POST", body: { app_id: appId } });
    const { config } = ChallengeResponseSchema.parse(await res.json());
    if (config === undefined) throw new Error("no configuration");
    const publicKey = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: key.public_key }, format: "jwk" });
    expect(
      verify(
        null,
        Buffer.from(guardConfigMessage(config.payload)),
        publicKey,
        Buffer.from(config.signature, "base64url"),
      ),
    ).toBe(true);
    expect(GuardConfigSchema.parse(JSON.parse(config.payload))).toMatchObject({ app_id: appId, level: "on" });

    const guard = newGuard();
    try {
      expect(await guard.attest()).not.toBeNull();
      const signed = await guard.fetch(`${customerUrl}/api/export`, { method: "POST" });
      expect(signed.status).toBe(200);
    } finally {
      guard.stop();
    }
  });

  it("off: a 0.1.0 page keeps its token until it ends, then holds none; Shield 0.1.0 lets its unsigned requests through", async () => {
    const guard = newGuard();
    try {
      expect(await guard.attest()).not.toBeNull();
      await setLevel("off");
      const appliedMs = await untilUnsigned(200);
      // The configuration says off; the plain Rule still blocks (only signature Rules observe).
      const blocked = await fetch(`${customerUrl}/api/admin`);
      expect(blocked.status).toBe(403);
      // Not told: the page still holds its token while it lasts.
      expect(guard.token()).not.toBeNull();
      // Five minutes later (the token's lifetime): no token, and none to be had.
      page.ms += 301_000;
      expect(guard.token()).toBeNull();
      expect(await guard.attest()).toBeNull();
      expect(answers.at(-1)).toMatchObject({ path: "/v1/attest", status: 403 });
      const last = await fetch(`${api.url}/v1/attest/challenge`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ app_id: appId }),
      });
      expect(last.status).toBe(200);
      // Its requests go out unsigned and pass.
      const sent = await guard.fetch(`${customerUrl}/api/export`, { method: "POST" });
      expect(sent.status).toBe(200);
      expect(guard.token()).toBeNull();
      expect(appliedMs).toBeLessThan(APPLIED_BUDGET_MS);
    } finally {
      guard.stop();
    }
  });

  it("on again: the next attempt gets a token and signature Rules enforce again", async () => {
    await setLevel("on");
    await untilUnsigned(403);
    // A new page, its clock the real one again (a signature dated five minutes ahead is refused by Shield).
    page.ms = Date.now();
    const guard = newGuard();
    try {
      expect(await guard.attest()).not.toBeNull();
      expect((await guard.fetch(`${customerUrl}/api/export`, { method: "POST" })).status).toBe(200);
    } finally {
      guard.stop();
    }
  });

  it("a 0.1.0 page that retries is bounded by the attestation limiter (measured)", async () => {
    await setLevel("off");
    const guard = newGuard();
    const from = answers.length;
    const attempts = 80;
    try {
      for (let i = 0; i < attempts; i++) expect(await guard.attest()).toBeNull();
    } finally {
      guard.stop();
    }
    const seen = answers.slice(from);
    const count = (path: string, status: number) =>
      seen.filter((answer) => answer.path === path && answer.status === status).length;
    const measured = {
      attempts,
      requests: seen.length,
      challenge200: count("/v1/attest/challenge", 200),
      attest403: count("/v1/attest", 403),
      refused429: seen.filter((answer) => answer.status === 429).length,
    };
    // Each attempt is a challenge and, when it got a nonce, an attestation refused with 403: no token, ever.
    expect(measured.attest403).toBe(measured.challenge200);
    expect(measured.requests).toBe(measured.challenge200 + measured.attest403 + measured.refused429);
    // Every answer of the file not refused by the limiter came within one minute from one prefix: at most 60.
    const window = answers.filter((answer) => answer.status !== 429);
    expect(window.at(-1)?.at ?? 0).toBeLessThan((window[0]?.at ?? 0) + 60_000);
    expect(window.length).toBeLessThanOrEqual(PER_PREFIX_PER_MINUTE);
    expect(measured.refused429).toBeGreaterThan(0);
    process.stderr.write(
      `guard-switch retry load ${JSON.stringify({ ...measured, servedThisMinute: window.length })}\n`,
    );
    const refused = seen.find((answer) => answer.status === 429);
    expect(refused).toBeDefined();
    // The 429 a refused challenge carries is the documented problem.
    const problem = await fetch(`${api.url}/v1/attest/challenge`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ app_id: appId }),
    });
    expect(ProblemSchema.parse(await problem.json()).status).toBe(429);
  });
});
