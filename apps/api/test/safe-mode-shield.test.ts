import { setTimeout as sleep } from "node:timers/promises";
import { createShield, type Shield, type Transport } from "@antireverse/shield-node";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  bearer,
  createAppFor,
  createOrganization,
  makeTestApi,
  publishPolicy,
  put,
  type TestApi,
  withReason,
} from "./helpers.ts";

// Slice 18i, step B, timed once (ticket 18i §4, PB-15): a real Shield — the current code, whose bundle check is the
// published 0.1.0's byte for byte (`git show bf1767a:packages/shield-node/src/policy/verify.ts` is identical; it ignores
// unknown members, so it strips `safe_mode`) — polling the API at its default interval (5 s), stops blocking at its
// next poll after App safe mode is thrown, and blocks again at its next poll after the lift. The bound is the one the
// ticket states, 30 s; the expectation is about one poll (≤ 6 s with jitter).

const BOUND_MS = 30_000;
const ADMIN_REQUEST = { method: "GET", path: "/api/admin/reports" };

describe("App safe mode at a real Shield, default poll (slice 18i, step B)", () => {
  let api: TestApi;
  let shield: Shield;
  let admin: string;
  let appId: string;
  const measured: Record<string, number> = {};

  // Shield's requests go to the API in this process: no socket, the real routes.
  const transport: Transport = async (request) => {
    const url = new URL(request.url);
    const res = await api.app.request(`${url.pathname}${url.search}`, {
      method: request.method ?? "POST",
      headers: request.headers,
      ...(request.body === undefined ? {} : { body: request.body }),
    });
    const etag = res.headers.get("etag");
    return { status: res.status, body: await res.text(), ...(etag === null ? {} : { etag }) };
  };

  /** Milliseconds until `decide` gives `mode` for the admin request, polled every 50 ms, or throws after the bound. */
  async function until(mode: "monitor" | "enforce"): Promise<number> {
    const start = performance.now();
    for (;;) {
      const decision = shield.decide(ADMIN_REQUEST);
      if (decision.action === "block" && decision.mode === mode) return performance.now() - start;
      if (performance.now() - start > BOUND_MS) throw new Error(`Shield did not apply ${mode} within ${BOUND_MS} ms.`);
      await sleep(50);
    }
  }

  beforeAll(async () => {
    api = await makeTestApi();
    const organization = await createOrganization(api, "Safe mode at Shield");
    admin = organization.admin_key.key;
    const created = await createAppFor(api, admin, { name: "Storefront", environment: "production" });
    appId = created.app.id;
    await publishPolicy(api, admin, appId, "production", [
      { name: "Admin area", path: "/api/admin/**", mode: "enforce" },
    ]);
    shield = createShield({
      key: created.shield_key.key,
      endpoint: "http://api.test",
      transport,
      policyPublicKey: api.signer.publicKey,
      inventory: false,
      logger: { warn() {} },
    });
    await until("enforce");
  });
  afterAll(async () => {
    await shield?.close();
    await api.close();
    // Recorded for the ticket's As built: what one throw and one lift took at the default poll.
    console.info(`safe mode at a real Shield, default poll: ${JSON.stringify(measured)}`);
  });

  it(
    "stops blocking at its next poll after the throw, and blocks again at its next poll after the lift",
    async () => {
      // A poll has just happened: the measurement covers at most one poll interval and its jitter.
      await shield.refreshPolicy();
      const path = `/v1/apps/${appId}/environments/production/safe-mode`;
      const thrown = await api.app.request(path, put({ on: true }, withReason(bearer(admin))));
      expect(thrown.status, await thrown.clone().text()).toBe(200);
      measured.throw_ms = Math.round(await until("monitor"));
      expect(measured.throw_ms).toBeLessThanOrEqual(BOUND_MS);
      expect(shield.stats().policyVersion).toBe(1);

      const lifted = await api.app.request(path, put({ on: false }, withReason(bearer(admin))));
      expect(lifted.status, await lifted.clone().text()).toBe(200);
      measured.lift_ms = Math.round(await until("enforce"));
      expect(measured.lift_ms).toBeLessThanOrEqual(BOUND_MS);
      expect(shield.stats().policyVersion).toBe(1);
    },
    2 * BOUND_MS + 10_000,
  );
});
