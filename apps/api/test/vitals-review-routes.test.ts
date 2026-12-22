// Independent review of slice 28e (D-266), fixed in slice 28g: the API side of the page-load collector.
import { SloReportSchema } from "@antireverse/protocol";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { type OwnedDb, openDb } from "../src/db/db.ts";
import type { AlertFetch } from "../src/notify/notifier.ts";
import { createSloService } from "../src/slo/service.ts";
import { bearer, captureLogger, makeTestApi, type TestApi } from "./helpers.ts";

const OPS = "o".repeat(40);
const VITALS = "v".repeat(40);
const T0 = Date.parse("2026-12-21T08:00:00.000Z");
const URL_ = "https://ops.example.test/hooks/slo";

describe("review of slice 28e: an SLO-08 alert when the token is taken away", () => {
  let db: OwnedDb;
  beforeAll(async () => {
    db = await openDb();
  });
  afterAll(async () => {
    await db.close();
  });

  const serviceAt = (clock: { ms: number }, sent: { state: string; slo: string; rule: string }[]) => {
    const fetch: AlertFetch = async (_url, init) => {
      const body = JSON.parse(init.body) as { state: string; slo: string; rule: string };
      sent.push({ state: body.state, slo: body.slo, rule: body.rule });
      return { status: 204, body: null };
    };
    return createSloService({
      db,
      now: () => new Date(clock.ms),
      logger: captureLogger(),
      webhook: { url: URL_, secret: null },
      fetch,
      resolve: async () => [{ address: "10.0.0.7", family: 4 as const }],
    });
  };

  it("a firing SLO-08 alert is resolved once SLO-08 is no longer measured (as SLO-06's is without probes, review F3)", async () => {
    const clock = { ms: T0 };
    const sent: { state: string; slo: string; rule: string }[] = [];
    // The API with AR_VITALS_TOKEN: ten bad page loads fire the burn rules.
    const before = serviceAt(clock, sent);
    before.attachVitals();
    for (let i = 0; i < 10; i++) before.recorder.record("SLO-08", false, 5_000);
    const fired = await before.runOnce();
    await before.flush();
    expect(fired.filter((t) => t.slo === "SLO-08" && t.state === "firing").length).toBeGreaterThan(0);
    // Restarted without the token: SLO-08 reads "not measured", for days.
    const after = serviceAt(clock, sent);
    for (let i = 0; i < 5; i++) {
      clock.ms += 24 * 3_600_000;
      await after.runOnce();
    }
    await after.flush();
    const report = (await after.report()).slos.find((s) => s.id === "SLO-08");
    expect(report).toMatchObject({ measured: false, alerts: [] });
    const stored = await db.owner(
      async (q) => (await q.query("SELECT slo, rule FROM slo_alerts WHERE slo = 'SLO-08'")).rows,
    );
    expect.soft(stored, "alerts still stored as firing").toEqual([]);
    const open = sent.filter((s) => s.slo === "SLO-08" && s.state === "firing").length;
    const closed = sent.filter((s) => s.slo === "SLO-08" && s.state === "resolved").length;
    expect(closed, `webhook: ${open} firing, ${closed} resolved`).toBe(open);
  });
});

describe("review of slice 28e: the body of POST /v1/ops/vitals", () => {
  let api: TestApi;
  beforeAll(async () => {
    const first = await makeTestApi();
    const slo = createSloService({ db: first.db, now: () => new Date(T0) });
    api = await makeTestApi({ db: first.db, now: () => new Date(T0), slo, opsToken: OPS, vitalsToken: VITALS });
  });
  afterAll(async () => {
    await api.close();
  });

  const stream = (chunks: number, size: number, failAt?: number) => {
    let sent = 0;
    const body = new ReadableStream<Uint8Array>(
      {
        pull(controller) {
          if (sent === failAt) return controller.error(new Error("aborted"));
          if (sent >= chunks) return controller.close();
          sent++;
          controller.enqueue(new Uint8Array(size).fill(32));
        },
      },
      { highWaterMark: 0 },
    );
    return { body, read: () => sent * size };
  };
  const post = (body: ReadableStream<Uint8Array>, token: string) =>
    api.app.request("/v1/ops/vitals", {
      method: "POST",
      headers: { "content-type": "application/json", ...bearer(token) },
      body,
      duplex: "half",
    } as RequestInit);

  it("does not read a body before the token is checked", async () => {
    const s = stream(1_000, 65_536);
    expect((await post(s.body, "x".repeat(40))).status).toBe(401);
    expect(s.read()).toBeLessThanOrEqual(65_536);
  });

  it("stops reading a chunked body once it is over the bound (256 bytes)", async () => {
    const s = stream(400, 65_536); // 25 MB without a Content-Length
    expect((await post(s.body, VITALS)).status).toBe(413);
    // limitBody, which every other route uses, buffers at most the bound and drains a bounded rest.
    expect(s.read()).toBeLessThanOrEqual(5 * 1024 * 1024);
  });

  it("answers an upload that fails as the client's doing, not a 500 (limitBody, review H1 of 18d)", async () => {
    const s = stream(3, 10, 1);
    expect((await post(s.body, VITALS)).status).toBe(400);
  });

  it("takes no NaN, negative, huge, fractional or non-number value, and does not log the token", async () => {
    const send = (text: string) =>
      api.app.request("/v1/ops/vitals", { method: "POST", headers: bearer(VITALS), body: text });
    for (const text of [
      '{"lcp_ms":NaN}',
      '{"lcp_ms":1e999}',
      '{"lcp_ms":-0.5}',
      '{"lcp_ms":1e308}',
      '{"lcp_ms":600001}',
      '{"inp_ms":60001}',
      '{"cls":1e9}',
      '{"cls":-1}',
      '{"lcp_ms":"1"}',
      '{"lcp_ms":null}',
      "[]",
      "null",
      '{"__proto__":{"lcp_ms":1}}',
    ]) {
      expect((await send(text)).status, text).toBe(400);
    }
    const report = SloReportSchema.parse(await (await api.app.request("/v1/ops/slo", { headers: bearer(OPS) })).json());
    expect(report.slos.find((s) => s.id === "SLO-08")).toMatchObject({ measured: true, total: 0 });
    expect(api.logger.lines.join("\n")).not.toContain(VITALS);
  });
});
