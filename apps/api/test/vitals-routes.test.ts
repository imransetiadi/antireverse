import { SloReportSchema, VITALS_LIMITS } from "@antireverse/protocol";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createSloService, type SloService } from "../src/slo/service.ts";
import { bearer, makeTestApi, type TestApi } from "./helpers.ts";

// Slice 28e: real page loads of the Console feed SLO-08 through `POST /v1/ops/vitals`, with a token of its own
// (`AR_VITALS_TOKEN`), so that the Console never holds the operator token.

const OPS = "o".repeat(40);
const VITALS = "v".repeat(40);
const NOW = new Date("2026-12-21T08:00:00.000Z");

describe("POST /v1/ops/vitals (slice 28e)", () => {
  let api: TestApi;
  let slo: SloService;
  beforeAll(async () => {
    const first = await makeTestApi();
    slo = createSloService({ db: first.db, now: () => NOW });
    api = await makeTestApi({ db: first.db, now: () => NOW, slo, opsToken: OPS, vitalsToken: VITALS });
  });
  afterAll(async () => {
    await api.close();
  });

  const send = (body: unknown, token: string | null = VITALS) =>
    api.app.request("/v1/ops/vitals", {
      method: "POST",
      headers: { "content-type": "application/json", ...(token === null ? {} : bearer(token)) },
      body: typeof body === "string" ? body : JSON.stringify(body),
    });
  const slo08 = async () => {
    await slo.recorder.flush();
    await slo.runOnce();
    const res = await api.app.request("/v1/ops/slo", { headers: bearer(OPS) });
    return SloReportSchema.parse(await res.json()).slos.find((s) => s.id === "SLO-08");
  };

  it("refuses without the vitals token (the operator token is not it) and records nothing", async () => {
    expect((await send({ lcp_ms: 100 }, null)).status).toBe(401);
    expect((await send({ lcp_ms: 100 }, OPS)).status).toBe(401);
    expect((await send({ lcp_ms: 100 }, "x".repeat(40))).status).toBe(401);
    expect(await slo08()).toMatchObject({ total: 0 });
  });

  it("records good and bad page loads against PB-19, and SLO-08 reads as measured", async () => {
    expect((await send({ lcp_ms: 900, inp_ms: 50, cls: 0.01 })).status).toBe(204);
    expect((await send({ lcp_ms: VITALS_LIMITS.lcpGoodMs })).status).toBe(204);
    expect((await send({ lcp_ms: 2001 })).status).toBe(204);
    expect((await send({ inp_ms: 201 })).status).toBe(204);
    expect((await send({ cls: 0.11 })).status).toBe(204);
    const r = await slo08();
    expect(r).toMatchObject({ measured: true, not_measured_reason: null, good: 2, total: 5 });
  });

  it("refuses a report that is empty, unknown, out of range or too large, and records nothing", async () => {
    const before = (await slo08())?.total;
    for (const body of [{}, { lcp_ms: -1 }, { lcp_ms: 1.5 }, { cls: 11 }, { lcp_ms: 1, url: "/apps/app_1" }, "nope"]) {
      expect((await send(body)).status, JSON.stringify(body)).toBe(400);
    }
    expect((await send(`{"lcp_ms":1,"pad":"${"x".repeat(VITALS_LIMITS.bodyMaxBytes)}"}`)).status).toBe(413);
    expect((await slo08())?.total).toBe(before);
  });

  it("answers 429 past the per-minute cap", async () => {
    let limited = 0;
    for (let index = 0; index < 1300; index++) {
      if ((await send({ lcp_ms: 100 })).status === 429) limited++;
    }
    expect(limited).toBeGreaterThan(0);
  });
});

describe("POST /v1/ops/vitals without AR_VITALS_TOKEN", () => {
  it("does not exist, and SLO-08 stays not measured", async () => {
    const first = await makeTestApi();
    const slo = createSloService({ db: first.db, now: () => NOW });
    const api = await makeTestApi({ db: first.db, now: () => NOW, slo, opsToken: OPS });
    try {
      const res = await api.app.request("/v1/ops/vitals", {
        method: "POST",
        headers: { "content-type": "application/json", ...bearer(VITALS) },
        body: JSON.stringify({ lcp_ms: 1 }),
      });
      expect(res.status).toBe(404);
      const report = SloReportSchema.parse(
        await (await api.app.request("/v1/ops/slo", { headers: bearer(OPS) })).json(),
      );
      expect(report.slos.find((s) => s.id === "SLO-08")).toMatchObject({ measured: false });
    } finally {
      await api.close();
    }
  });
});
