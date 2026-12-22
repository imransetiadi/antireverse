// @vitest-environment node
// Independent review of slice 28e, fixed in slice 28g: the public collector of the Console.
import { NextRequest } from "next/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as route from "@/app/api/vitals/route.ts";

const fetchMock = vi.fn<typeof fetch>();
beforeEach(() => {
  fetchMock.mockReset();
  fetchMock.mockResolvedValue(new Response(null, { status: 204 }));
  vi.stubGlobal("fetch", fetchMock);
  vi.stubEnv("AR_API_URL", "http://api.test:9999");
  vi.stubEnv("AR_VITALS_TOKEN", "v".repeat(40));
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

function chunked(chunks: number, size: number, failAt?: number) {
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
  const request = new NextRequest("http://127.0.0.1:3000/api/vitals", {
    method: "POST",
    body,
    headers: { host: "127.0.0.1:3000" },
    duplex: "half",
  } as ConstructorParameters<typeof NextRequest>[1]);
  return { request, read: () => sent * size };
}

describe("review of slice 28e: POST /api/vitals takes anyone's body", () => {
  it("stops reading once the body is over 256 bytes (download-guard.ts has readBounded for this)", async () => {
    const { request, read } = chunked(400, 65_536); // 25 MB, no Content-Length, no sign-in, no Origin
    expect((await route.POST(request)).status).toBe(413);
    expect(read()).toBeLessThanOrEqual(2 * 65_536);
  });

  it("does the same where the feature is off: without AR_VITALS_TOKEN nothing needs the body", async () => {
    vi.stubEnv("AR_VITALS_TOKEN", "");
    const { request, read } = chunked(400, 65_536);
    await route.POST(request);
    expect(read()).toBeLessThanOrEqual(2 * 65_536);
  });

  it("answers an upload that is cut off without throwing", async () => {
    const { request } = chunked(3, 10, 1);
    const res = await route.POST(request);
    expect(res.status).toBeLessThan(500);
  });

  it("refuses another site's request by Origin alone and by Sec-Fetch-Site alone", async () => {
    const post = (headers: Record<string, string>) =>
      route.POST(
        new NextRequest("http://127.0.0.1:3000/api/vitals", {
          method: "POST",
          body: '{"lcp_ms":1}',
          headers: { host: "127.0.0.1:3000", ...headers },
        }),
      );
    expect((await post({ origin: "https://evil.test" })).status).toBe(403);
    expect((await post({ origin: "null" })).status).toBe(403);
    expect((await post({ "sec-fetch-site": "same-site" })).status).toBe(403);
    expect((await post({ "sec-fetch-site": "cross-site", origin: "http://127.0.0.1:3000" })).status).toBe(403);
    expect(fetchMock).not.toHaveBeenCalled();
    expect((await post({ "sec-fetch-site": "same-origin", origin: "http://127.0.0.1:3000" })).status).toBe(204);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("forwards at most 600 reports a minute, whatever the number of calls", async () => {
    vi.useFakeTimers({ now: Date.parse("2026-12-21T09:00:00.000Z"), toFake: ["Date"] });
    try {
      for (let i = 0; i < 700; i++) {
        await route.POST(
          new NextRequest("http://127.0.0.1:3000/api/vitals", {
            method: "POST",
            body: '{"lcp_ms":1}',
            headers: { host: "127.0.0.1:3000" },
          }),
        );
      }
      expect(fetchMock.mock.calls.length).toBe(600);
    } finally {
      vi.useRealTimers();
    }
  });
});
