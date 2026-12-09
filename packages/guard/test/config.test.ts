// Slice 18i, step E (D-202 to D-204, TC-GRD-008): Guard 0.2.0 obeys the signed configuration the challenge carries.
// `off` stops the whole runtime at the next handshake (no attestation, no token, no signing, no signals, no
// integrity) and keeps one challenge every 5 minutes to learn when it is back on; `on` resumes. A configuration that is
// unsigned, forged, for another App, expired or older than the one applied is ignored, and so is every configuration
// without `configKey`. Expiry is judged against the challenge it came with, not the page's wall clock (L2).
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { GuardLevel } from "../../protocol/src/index.ts";
import { createGuard, type GuardOptions } from "../src/index.js";
import {
  APP_ID,
  ATTEST_URL,
  CHALLENGE_URL,
  CONFIG_KEY,
  cleanNavigator,
  ENDPOINT,
  fakeService,
  memoryStorage,
  STRANGER_KEY,
  signedConfig,
  spyCrypto,
} from "./helpers.ts";

const T0 = Date.parse("2026-12-09T08:00:00.000Z");
const OFF_CHECK_MS = 300_000;
const realSetTimeout = globalThis.setTimeout;

/** Lets WebCrypto (off the fake clock) finish without moving the fake clock. */
async function settle(rounds = 20) {
  for (let i = 0; i < rounds; i += 1) {
    await new Promise((resolve) => (i < rounds - 4 ? setImmediate(resolve) : realSetTimeout(resolve, 3)));
    await vi.advanceTimersByTimeAsync(0);
  }
}

async function advance(ms: number) {
  await vi.advanceTimersByTimeAsync(ms);
  await settle();
}

/**
 * A Guard against a fake service whose challenge carries `config(atMs, configNonce)`; by default a correctly signed
 * configuration of `state.level` for the request's `config_nonce`. `challengeAt` rewrites the time the challenge
 * answer claims; `clockOffsetMs` skews the page's clock against the service's.
 */
function setup(
  options: {
    config?: (atMs: number, configNonce: string | undefined) => unknown;
    challengeAt?: (atMs: number) => number;
    guard?: Partial<GuardOptions>;
    clockOffsetMs?: number;
  } = {},
) {
  const state: { level: GuardLevel } = { level: "on" };
  const service = fakeService({
    nowMs: () => Date.now(),
    config: options.config ?? ((at, n) => signedConfig(state.level, at, n)),
    ...(options.challengeAt === undefined ? {} : { challengeAt: options.challengeAt }),
  });
  const offset = options.clockOffsetMs ?? 0;
  const guard = createGuard({
    appId: APP_ID,
    endpoint: ENDPOINT,
    fetch: service.fetch,
    crypto: spyCrypto().crypto,
    storage: memoryStorage(),
    navigator: cleanNavigator({ webdriver: true }),
    now: () => Date.now() + offset,
    integrity: false,
    configKey: CONFIG_KEY,
    ...options.guard,
  });
  const urls = () => service.requests.map((request) => request.url);
  const attests = () => urls().filter((url) => url === ATTEST_URL).length;
  return { guard, service, state, urls, attests };
}

beforeEach(() => {
  vi.useFakeTimers({ now: T0, toFake: ["setTimeout", "clearTimeout", "Date"] });
});

afterEach(() => {
  vi.useRealTimers();
});

describe("a signed off configuration", () => {
  it("stops attestation, the token, signing and signals at the next handshake, then checks once every 5 minutes", async () => {
    const { guard, service, state, urls, attests } = setup();
    expect(await guard.attest()).not.toBeNull();
    expect(guard.signals()).toEqual(["automation.webdriver"]);
    expect(Object.keys(await guard.sign({ url: "https://shop.example/api/x" }))).toContain("ar-signature");

    state.level = "off";
    // The regular re-attest, 60 s before the token ends: a challenge, and no attestation.
    await advance(240_000);
    expect(urls().slice(-1)).toEqual([CHALLENGE_URL]);
    expect(attests()).toBe(1);
    expect(guard.token()).toBeNull();
    expect(guard.headers()).toEqual({});
    expect(guard.signals()).toEqual([]);

    // The page goes on using it: nothing is signed and nothing reaches the service.
    const before = service.requests.length;
    expect(await guard.sign({ url: "https://shop.example/api/x" })).toEqual({});
    expect(await guard.attest()).toBeNull();
    expect(service.requests.length).toBe(before);

    // One challenge every 5 minutes, nothing else.
    await advance(OFF_CHECK_MS - 1);
    expect(service.requests.length).toBe(before);
    await advance(1);
    expect(service.requests.length).toBe(before + 1);
    expect(urls().at(-1)).toBe(CHALLENGE_URL);
    await advance(OFF_CHECK_MS);
    expect(service.requests.length).toBe(before + 2);
    expect(attests()).toBe(1);
    guard.stop();
  });

  it("back on: the next check attests at once and signing resumes", async () => {
    const { guard, state, attests } = setup();
    state.level = "off";
    expect(await guard.attest()).toBeNull();
    expect(attests()).toBe(0);
    state.level = "on";
    await advance(OFF_CHECK_MS);
    expect(attests()).toBe(1);
    expect(guard.token()).not.toBeNull();
    expect(guard.signals()).toEqual(["automation.webdriver"]);
    expect(Object.keys(await guard.sign({ url: "https://shop.example/api/x" }))).toContain("ar-signature");
    guard.stop();
  });

  it("integrity_off keeps the token and signing", async () => {
    const { guard, state, attests } = setup();
    state.level = "integrity_off";
    expect(await guard.attest()).not.toBeNull();
    expect(attests()).toBe(1);
    expect(Object.keys(await guard.sign({ url: "https://shop.example/api/x" }))).toContain("ar-signature");
    guard.stop();
  });

  it("applies with the page's clock a day off: expiry is judged against the challenge, not the wall clock (L2)", async () => {
    for (const offset of [86_400_000, -86_400_000]) {
      const { guard, state, attests } = setup({ clockOffsetMs: offset });
      state.level = "off";
      expect(await guard.attest()).toBeNull();
      expect(attests()).toBe(0);
      guard.stop();
    }
  });
});

describe("configurations that are ignored (TC-GRD-008)", () => {
  const ignored: Record<string, (at: number, n: string | undefined) => unknown> = {
    unsigned: (at, n) => ({ ...signedConfig("off", at, n), signature: "A".repeat(86) }),
    "without a signature": (at, n) => {
      const { signature: _signature, ...rest } = signedConfig("off", at, n);
      return rest;
    },
    forged: (at, n) => signedConfig("off", at, n, {}, STRANGER_KEY),
    "payload changed after signing": (at, n) => {
      const config = signedConfig("on", at, n);
      return { ...config, payload: config.payload.replace('"on"', '"off"') };
    },
    "for another App": (at, n) => signedConfig("off", at, n, { app_id: "app_0123456789abcdef01234567" }),
    "expired before the challenge": (at, n) =>
      signedConfig("off", at, n, {
        issued_at: new Date(at - 600_000).toISOString(),
        not_after: new Date(at - 1).toISOString(),
      }),
    "issued long before the challenge": (at, n) =>
      signedConfig("off", at, n, {
        issued_at: new Date(at - 300_000).toISOString(),
        not_after: new Date(at + 300_000).toISOString(),
      }),
    "valid for more than 10 minutes": (at, n) =>
      signedConfig("off", at, n, { not_after: new Date(at + 600_001).toISOString() }),
    "of an unknown level": (at, n) => signedConfig("off", at, n, { level: "partly" }),
    "of another format": (at, n) => signedConfig("off", at, n, { format: 2 }),
    "not an object": () => "off",
    // D-213: bound to another challenge request, or to none.
    "for another challenge request": (at) => signedConfig("off", at, "B".repeat(22)),
    "bound to no request": (at) => signedConfig("off", at, undefined),
  };

  it.each(Object.keys(ignored))("%s: Guard attests as usual", async (name) => {
    const { guard, attests } = setup({ config: ignored[name] as (at: number, n: string | undefined) => unknown });
    expect(await guard.attest()).not.toBeNull();
    expect(attests()).toBe(1);
    expect(guard.signals()).toEqual(["automation.webdriver"]);
    guard.stop();
  });

  it("an older configuration than the one applied", async () => {
    let next: (at: number, n: string | undefined) => unknown = (at, n) =>
      signedConfig("on", at, n, { issued_at: new Date(at + 3_000).toISOString() });
    const { guard, attests } = setup({ config: (at, n) => next(at, n) });
    expect(await guard.attest()).not.toBeNull();
    // Fresh for its own challenge, but issued before the configuration applied: replayed, not current.
    next = (at, n) => signedConfig("off", at, n);
    await advance(1_000);
    expect(await guard.attest()).not.toBeNull();
    expect(attests()).toBe(2);
    guard.stop();
  });

  it("without configKey every configuration is ignored, a correctly signed off included", async () => {
    const { guard, state, attests } = setup({ guard: { configKey: undefined } });
    state.level = "off";
    expect(await guard.attest()).not.toBeNull();
    expect(attests()).toBe(1);
    guard.stop();
  });

  it("a malformed configKey is no key", async () => {
    const { guard, state, attests } = setup({ guard: { configKey: "not-a-key" } });
    state.level = "off";
    expect(await guard.attest()).not.toBeNull();
    expect(attests()).toBe(1);
    guard.stop();
  });

  it("without WebCrypto verification (no importKey or verify) every configuration is ignored", async () => {
    const { crypto } = spyCrypto();
    const { importKey: _i, verify: _v, ...subtle } = crypto.subtle ?? {};
    const { guard, state, attests } = setup({ guard: { crypto: { ...crypto, subtle: subtle as never } } });
    state.level = "off";
    expect(await guard.attest()).not.toBeNull();
    expect(attests()).toBe(1);
    guard.stop();
  });
});

// D-213 (the step E review's replay): a configuration applies only to the challenge request that asked for it.
describe("binding to the challenge request (D-213)", () => {
  const DAY_MS = 86_400_000;

  it("sends a fresh config_nonce with each challenge, and none without configKey", async () => {
    const { guard, service } = setup();
    await guard.attest();
    await guard.attest();
    const sent = service.requests.filter((r) => r.url === CHALLENGE_URL).map((r) => r.body as Record<string, unknown>);
    expect(sent).toHaveLength(2);
    for (const body of sent) {
      expect(Object.keys(body).sort()).toEqual(["app_id", "config_nonce"]);
      expect(body.config_nonce).toMatch(/^[A-Za-z0-9_-]{22}$/);
    }
    expect(sent[0]?.config_nonce).not.toBe(sent[1]?.config_nonce);
    guard.stop();
    const plain = setup({ guard: { configKey: undefined } });
    await plain.guard.attest();
    expect(plain.service.requests[0]?.body).toEqual({ app_id: APP_ID });
    plain.guard.stop();
  });

  it("the reviewer's replay: a day-old signed off of another request, its challenge time rewritten to match, is ignored", async () => {
    const captured = signedConfig("off", T0 - DAY_MS, "C".repeat(22));
    const { guard, attests } = setup({ config: () => captured, challengeAt: () => T0 - DAY_MS });
    expect(await guard.attest()).not.toBeNull();
    expect(attests()).toBe(1);
    guard.stop();
  });

  it("what is left: a configuration for this very request applies, whatever time its answer claims", async () => {
    // Only the API can sign the page's own value, and only after the page sent it: a party between them can relay or
    // drop that answer, not choose its level.
    const { guard, attests } = setup({
      config: (_at, n) => signedConfig("off", T0 - DAY_MS, n),
      challengeAt: () => T0 - DAY_MS,
    });
    expect(await guard.attest()).toBeNull();
    expect(attests()).toBe(0);
    guard.stop();
  });
});

describe("an applied off that is not renewed", () => {
  it("holds while checks bring no configuration, and lapses 10 minutes after it was received", async () => {
    let signed = true;
    const { guard, state, attests } = setup({
      config: (at, n) => (signed ? signedConfig(state.level, at, n) : undefined),
    });
    state.level = "off";
    expect(await guard.attest()).toBeNull();
    signed = false;
    await advance(OFF_CHECK_MS);
    expect(attests()).toBe(0);
    expect(await guard.attest()).toBeNull();
    // 600 s after receipt the configuration has lapsed: the check then attests as Guard 0.1.0 would.
    await advance(OFF_CHECK_MS);
    expect(attests()).toBe(1);
    expect(guard.token()).not.toBeNull();
    guard.stop();
  });
});
