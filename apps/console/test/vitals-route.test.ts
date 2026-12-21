// @vitest-environment node
// Slice 28e: the Console collects the page-load numbers of its own browser script and forwards them to the API with a
// token only the server holds. Nothing the browser sends reaches the API but the three numbers.
import { NextRequest } from "next/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as route from "@/app/api/vitals/route.ts";

const TOKEN = "v".repeat(40);
const fetchMock = vi.fn<typeof fetch>();
const post = (body: string, headers: Record<string, string> = {}) =>
  route.POST(
    new NextRequest("http://127.0.0.1:3000/api/vitals", {
      method: "POST",
      body,
      headers: { host: "127.0.0.1:3000", "content-type": "text/plain", ...headers },
    }),
  );

beforeEach(() => {
  fetchMock.mockReset();
  fetchMock.mockResolvedValue(new Response(null, { status: 204 }));
  vi.stubGlobal("fetch", fetchMock);
  vi.stubEnv("AR_API_URL", "http://api.test:9999");
  vi.stubEnv("AR_VITALS_TOKEN", TOKEN);
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

describe("POST /api/vitals", () => {
  it("exports the POST handler only", () => {
    expect(Object.keys(route)).toEqual(["POST"]);
  });

  it("forwards the three numbers, and only those, with the vitals token", async () => {
    const res = await post(JSON.stringify({ lcp_ms: 900, inp_ms: 40, cls: 0.02 }));
    expect(res.status).toBe(204);
    const [url, init] = fetchMock.mock.calls[0] ?? [];
    expect(String(url)).toBe("http://api.test:9999/v1/ops/vitals");
    expect(new Headers(init?.headers).get("authorization")).toBe(`Bearer ${TOKEN}`);
    expect(JSON.parse(String(init?.body))).toEqual({ lcp_ms: 900, inp_ms: 40, cls: 0.02 });
  });

  it("does nothing, and says so with 204, without AR_VITALS_TOKEN", async () => {
    vi.stubEnv("AR_VITALS_TOKEN", "");
    expect((await post(JSON.stringify({ lcp_ms: 1 }))).status).toBe(204);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("refuses a cross-site request, a report with anything else in it, and an oversized one, without an API call", async () => {
    expect((await post(JSON.stringify({ lcp_ms: 1 }), { "sec-fetch-site": "cross-site" })).status).toBe(403);
    expect((await post(JSON.stringify({ lcp_ms: 1, path: "/apps/app_1" }))).status).toBe(400);
    expect((await post("{}")).status).toBe(400);
    expect((await post("nope")).status).toBe(400);
    expect((await post(`{"lcp_ms":1,"pad":"${"x".repeat(300)}"}`)).status).toBe(413);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("answers 204 even when the API is down: a reporting failure is never the visitor's", async () => {
    fetchMock.mockRejectedValue(new Error("connect ECONNREFUSED"));
    expect((await post(JSON.stringify({ lcp_ms: 1 }))).status).toBe(204);
  });
});
