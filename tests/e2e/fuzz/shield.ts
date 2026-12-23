// Slice 43: a Shield with everything switched on, whose batches go to the API's own schema instead of to the API.
import { setTimeout as sleep } from "node:timers/promises";
import { type BundlePayload, EventBatchSchema, type ShieldEvent } from "@antireverse/protocol";
import { createShield, type Shield, type ShieldConfig } from "@antireverse/shield-node";
import { createAttestationKey } from "../../../packages/shield-node/test/attestation-helpers.ts";
import { createSigner, fakeApi, payload, rule, signed } from "../../../packages/shield-node/test/policy-helpers.ts";

const KEY = `ark_dev_${"A".repeat(43)}`;
export const DECOY = `ak_live_${"0Ab".repeat(11).slice(0, 32)}`;
export const DECOY_ROUTE = "/api/internal/0a1b2c3d/export";

type Mode = "monitor" | "enforce";
const patch = (n: number, mode: Mode, conditions: object[]) => ({
  id: `vp_fuzz_${n}`,
  mode,
  conditions,
  advisory: "GHSA-aaaa-bbbb-cccc",
});

/** Rules, limits, a signature requirement, patches over every target, decoys and blocks of others. */
export function everything(mode: Mode): Partial<BundlePayload> {
  const limit = { requests: 1, window_s: 60, key: "ip", count: "requests" } as const;
  return {
    rules: [rule(1, { path: "/api/admin/**", mode }), rule(2, { path: "/files/*/b", mode, methods: ["GET"] })],
    signature_rules: [rule(3, { path: "/api/products/*", mode, methods: ["POST"] })],
    limit_rules: [
      { ...rule(4, { path: "/login", mode }), action: "throttle", limit },
      { ...rule(5, { path: "/files/**", mode }), action: "throttle", limit: { ...limit, count: "failures" } },
    ],
    canaries: [
      { id: "cny_0123456789abcdef01234567", kind: "key", value: DECOY },
      { id: "cny_89abcdef0123456789abcdef", kind: "route", value: DECOY_ROUTE },
    ],
    blocks: [
      {
        id: "cnt_0123456789abcdef01234567",
        kind: "prefix",
        ip_prefix: "198.51.100.0/24",
        expires_at: "2099-01-01T00:00:00.000Z",
      },
    ],
    allowlist: ["198.51.100.8/32", "2001:db8::/32"],
    attestation_keys: [createAttestationKey().entry],
    patches: [
      patch(1, mode, [{ target: "path", op: "contains", value: "..;" }]),
      patch(2, mode, [{ target: "query_value", name: "a", op: "contains", value: "x" }]),
      patch(3, mode, [{ target: "query_key", op: "contains", value: "__proto__" }]),
      patch(4, mode, [{ target: "header", name: "x-a", op: "length_over", value: "4" }]),
      patch(5, mode, [{ target: "header_name", op: "starts_with", value: "x-f" }]),
      patch(6, mode, [{ target: "body", op: "json_key", value: "__proto__" }]),
      patch(7, mode, [{ target: "body", op: "form_key", value: "constructor" }]),
      patch(8, mode, [{ target: "body", op: "object_path", value: "constructor.prototype" }]),
      patch(9, mode, [{ target: "query", op: "object_path", value: "__proto__" }]),
      patch(10, mode, [{ target: "body", op: "contains", value: "token" }]),
    ] as BundlePayload["patches"],
  };
}

export interface Watched {
  shield: Shield;
  /**
   * The Events since the last call, each as the API's schema reads it; throws on one that it refuses. Waits a moment
   * for `count` of them: an Event is recorded when the server has noticed the end of the connection.
   */
  events(count: number): Promise<ShieldEvent[]>;
}

export async function watchedShield(
  policy: Partial<BundlePayload>,
  config: Partial<ShieldConfig> = {},
): Promise<Watched> {
  const signer = createSigner();
  const api = fakeApi();
  const issued = new Date(Date.now() - 1_000).toISOString();
  api.publish(signed(signer, payload(KEY, { issued_at: issued, ...policy })));
  const shield = createShield({
    key: KEY,
    endpoint: "http://api.test",
    transport: api.transport,
    policyPublicKey: signer.publicKey,
    actorKey: "a".repeat(48),
    // An application behind a proxy hands over what stands in a header.
    clientAddress: (req) => String((req as { headers: Record<string, unknown> }).headers["x-forwarded-for"] ?? "::1"),
    bodyVerified: { types: ["application/json"] },
    flushIntervalMs: 3_600_000,
    inventory: false,
    logger: { warn: () => undefined },
    ...config,
  });
  await shield.refreshPolicy();
  if (shield.stats().policyVersion !== 1) throw new Error(`no Policy: ${shield.stats().lastPolicyError}`);
  let read = 0;
  return {
    shield,
    async events(count) {
      for (let waited = 0; shield.stats().buffered < count && waited < 1_000; waited += 1) await sleep(1);
      await shield.flush();
      const batches = api.posts.slice(read);
      read = api.posts.length;
      return batches.flatMap(({ body }) => EventBatchSchema.parse(JSON.parse(body ?? "")).events);
    },
  };
}
