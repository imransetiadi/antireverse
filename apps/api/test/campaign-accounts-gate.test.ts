import type { AuthorizeResult, CampaignAccountUse, CampaignEndReason } from "@antireverse/protocol";
import { describe, expect, it } from "vitest";
import { bodyFacts } from "../src/campaign/body-facts.ts";
import { type CampaignCredentials, createCredentials } from "../src/campaign/credentials.ts";
import { createGate, type GateJudged, type GateRecord, type GateSend } from "../src/campaign/gate.ts";
import { SCAN_GATE_PROFILE } from "../src/campaign/scan-host.ts";
import type { PinnedResponse } from "../src/prove/verify.ts";

// Slice 55: the request gate with the credentials of test accounts. An engine — here the scanner's judge — says as
// whom; the gate adds the header at the last moment, and takes the credentials out of the answer before anything
// reads it.

const CAMPAIGN = "cmp_0123456789abcdef01234567";
const HOST = "shop.acme-shop.io";
const A = { header: "authorization", value: "Bearer made-up-token-of-a" };
const B = { header: "x-api-key", value: "made-up-key-of-b" };

interface Asked {
  path: string;
  account?: CampaignAccountUse;
  foreignOrigin?: true;
}

function harness(
  options: {
    credentials?: CampaignCredentials;
    answer?: (send: GateSend) => { status?: number; headers?: Record<string, string>; body?: string };
    allowed?: (path: string) => boolean;
    /** Runs while the row of a request is written. */
    whileRecording?: () => void;
  } = {},
) {
  const sent: GateSend[] = [];
  const rows: GateRecord[] = [];
  const ends: CampaignEndReason[] = [];
  let clock = 1000;
  const controller = new AbortController();
  const gate = createGate({
    campaign: { id: CAMPAIGN, host: HOST, roeId: "roe_x", intensity: "safe-active" },
    judge(asked): GateJudged {
      const { path, account, foreignOrigin } = asked as Asked;
      return {
        ok: true,
        probe: { method: "GET", path },
        source: "listed",
        ...(account === undefined ? {} : { account }),
        ...(foreignOrigin === undefined ? {} : { foreignOrigin }),
      };
    },
    profile: { ...SCAN_GATE_PROFILE, facts: bodyFacts },
    credentials: options.credentials,
    control: async () => ({ killed: false, suspended: false, stopRequested: false, deletionPending: false }),
    authorize: async ({ path }): Promise<AuthorizeResult> =>
      options.allowed?.(path) === false
        ? { allowed: false, reason: "path_excluded" }
        : { allowed: true, roe_id: "roe_x" },
    async transport(send): Promise<PinnedResponse> {
      sent.push(send);
      const { status = 200, headers = {}, body = "{}" } = options.answer?.(send) ?? {};
      return {
        ok: true,
        status,
        headers: { "content-type": "application/json", ...headers },
        headerBytes: 100,
        body: Buffer.from(body),
        truncated: false,
        remoteAddress: "203.0.113.10",
        bytesRead: 200,
      };
    },
    async record(entry) {
      rows.push({ ...entry });
      options.whileRecording?.();
    },
    async settle(entry) {
      rows[rows.findIndex((row) => row.seq === entry.seq)] = { ...entry };
    },
    now: () => clock,
    async sleep(ms) {
      clock += ms;
    },
    signal: controller.signal,
    onEnd: (reason) => void ends.push(reason),
  });
  return { gate, sent, rows, ends };
}

const FIXED = { "user-agent": "Airverse-Campaign/1", "x-airverse-campaign": CAMPAIGN, accept: "*/*" };

describe("a request as a test account", () => {
  it("carries the header of the account the judge named, beside the three fixed ones, and its row says as whom", async () => {
    const h = harness({ credentials: createCredentials([A, B]) });
    await h.gate.request({ path: "/v1/me" });
    await h.gate.request({ path: "/v1/me", account: "A" });
    await h.gate.request({ path: "/v1/me", account: "B" });
    await h.gate.request({ path: "/v1/me", account: "changed" });
    expect(h.sent.map((send) => send.headers)).toEqual([FIXED, FIXED, FIXED, FIXED]);
    expect(h.sent.slice(0, 3).map((send) => send.signIn)).toEqual([
      undefined,
      ["authorization", A.value],
      ["x-api-key", B.value],
    ]);
    expect(h.sent[3]?.signIn?.[0]).toBe("authorization");
    expect(h.sent[3]?.signIn?.[1]).toMatch(/^Bearer /);
    expect(h.sent[3]?.signIn?.[1]).not.toBe(A.value);
    expect(h.rows.map((row) => row.account)).toEqual([undefined, "A", "B", "changed"]);
    expect(h.gate.held(1)?.account).toBeNull();
    expect(h.gate.held(3)?.account).toBe("B");
    expect(JSON.stringify([h.rows, h.gate.held(2), h.gate.held(4)])).not.toMatch(/made-up/);
  });

  it("nothing that is asked for can name a header or a value", async () => {
    const h = harness({ credentials: createCredentials([A]) });
    await h.gate.request({ path: "/v1/me", headers: { authorization: "Bearer other" }, authorization: "Bearer other" });
    expect(h.sent[0]?.headers).toEqual(FIXED);
    expect(h.sent[0]).not.toHaveProperty("signIn");
  });

  it("an account that was not given is refused and never sent without a sign-in in its place", async () => {
    for (const credentials of [undefined, createCredentials([A])]) {
      const h = harness({ ...(credentials === undefined ? {} : { credentials }) });
      const exchange = await h.gate.request({ path: "/v1/me", account: "B" });
      expect(exchange).toMatchObject({ ok: false, refused: "malformed_probe" });
      expect(h.sent).toEqual([]);
      expect(h.rows[0]).not.toHaveProperty("account");
    }
  });

  it("credentials that are dropped while a request waits hold it back", async () => {
    const credentials = createCredentials([A]);
    const h = harness({ credentials, whileRecording: () => credentials.drop() });
    const exchange = await h.gate.request({ path: "/v1/me", account: "A" });
    expect(exchange.ok).toBe(false);
    expect(h.sent).toEqual([]);
    expect(h.rows[0]).toMatchObject({ outcome: "not_sent" });
    expect(h.gate.counters().sent).toBe(0);
  });

  it("is judged like any other: an excluded path is refused before a credential is touched", async () => {
    const h = harness({ credentials: createCredentials([A]), allowed: (path) => path !== "/v1/internal" });
    expect(await h.gate.request({ path: "/v1/internal", account: "A" })).toMatchObject({ refused: "path_excluded" });
    expect(h.sent).toEqual([]);
  });

  it("its repeat goes out as the same account; a control request as the one it names", async () => {
    const h = harness({ credentials: createCredentials([A, B]) });
    await h.gate.request({ path: "/v1/orders/1", account: "B" });
    await h.gate.repeat(1);
    await h.gate.control("/v1/nothing", "A");
    await h.gate.control("/v1/nothing");
    expect(h.sent.map((send) => send.signIn?.[1])).toEqual([B.value, B.value, A.value, undefined]);
    expect(h.rows.map((row) => [row.source, row.account])).toEqual([
      ["listed", "B"],
      ["repeat", "B"],
      ["control", "A"],
      ["control", undefined],
    ]);
  });
});

describe("a request as if by a script of another website (slice 57, D-399)", () => {
  it("is marked for the transport, which knows the website, and its row and what is held of it say so", async () => {
    const h = harness({ credentials: createCredentials([A]) });
    await h.gate.request({ path: "/v1/me" });
    await h.gate.request({ path: "/v1/me", foreignOrigin: true });
    await h.gate.request({ path: "/v1/me", account: "A", foreignOrigin: true });
    expect(h.sent.map((send) => send.headers)).toEqual([FIXED, FIXED, FIXED]);
    expect(h.sent.map((send) => send.foreignOrigin)).toEqual([undefined, true, true]);
    expect(h.sent.map((send) => send.signIn?.[0])).toEqual([undefined, undefined, "authorization"]);
    expect(h.rows.map((row) => row.foreignOrigin)).toEqual([undefined, true, true]);
    expect([1, 2, 3].map((seq) => h.gate.held(seq)?.foreignOrigin)).toEqual([false, true, true]);
  });

  it("its repeat is the same request; a control request never is one", async () => {
    const h = harness({ credentials: createCredentials([A]) });
    await h.gate.request({ path: "/v1/me", account: "A", foreignOrigin: true });
    await h.gate.repeat(1);
    await h.gate.control("/v1/nothing", "A");
    expect(h.sent.map((send) => [send.foreignOrigin, send.signIn?.[1]])).toEqual([
      [true, A.value],
      [true, A.value],
      [undefined, A.value],
    ]);
  });

  it("no judge can name the website: whatever it says there but `true` is no mark", async () => {
    const h = harness();
    await h.gate.request({ path: "/v1/me", foreignOrigin: "https://attacker.example" });
    expect(h.sent[0]).not.toHaveProperty("foreignOrigin");
    expect(JSON.stringify([h.sent, h.rows])).not.toContain("attacker");
  });
});

describe("an answer that repeats a credential", () => {
  it("is masked before the facts, the body, the headers and the redirect are read", async () => {
    const h = harness({
      credentials: createCredentials([A, B]),
      answer: () => ({
        status: 302,
        headers: { location: "/next/made-up-token-of-a", server: "made-up-key-of-b/1.0" },
        body: JSON.stringify({
          password: "made-up-token-of-a",
          next: "/v1/session/made-up-key-of-b",
          echo: "Bearer made-up-token-of-a",
        }),
      }),
    });
    const exchange = await h.gate.request({ path: "/v1/me", account: "A" });
    const held = h.gate.held(1);
    expect(JSON.stringify([exchange, held, h.gate.redirect(1), h.rows])).not.toMatch(/made-up/);
    expect(held?.body).toContain("credential");
    expect(held?.facts?.paths).toEqual(["/v1/session/[credential]"]);
  });

  it("is masked in the answer to a request without a sign-in too", async () => {
    const h = harness({
      credentials: createCredentials([A]),
      answer: () => ({ body: '{"last":"made-up-token-of-a"}' }),
    });
    await h.gate.request({ path: "/v1/last" });
    expect(JSON.stringify(h.gate.held(1))).not.toMatch(/made-up/);
  });
});
