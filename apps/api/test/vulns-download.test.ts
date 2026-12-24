import { closeSync, existsSync, fstatSync, readSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { downloadTo, openTemporaryFile } from "../src/vulns/download.ts";

// The download of the archive (slice 65). No network: `fetch` is a stand-in.

const URL_ = "https://example.test/all.zip";
type Fetch = NonNullable<Parameters<typeof downloadTo>[2]>["fetch"];

function answer(
  chunks: (Uint8Array | "stall")[],
  init: { url?: string; status?: number; length?: number; encoding?: string } = {},
): Fetch {
  return async (_url, options) => {
    const signal = options?.signal as AbortSignal;
    let index = 0;
    const body = new ReadableStream<Uint8Array>({
      pull(controller) {
        const chunk = chunks[index++];
        if (chunk === undefined) return controller.close();
        if (chunk !== "stall") return controller.enqueue(chunk);
        return new Promise((_, reject) =>
          signal.addEventListener("abort", () => reject(signal.reason), { once: true }),
        );
      },
    });
    const headers = {
      ...(init.length === undefined ? {} : { "content-length": String(init.length) }),
      ...(init.encoding === undefined ? {} : { "content-encoding": init.encoding }),
    };
    const response = new Response(body, { status: init.status ?? 200, headers });
    Object.defineProperty(response, "url", { value: init.url ?? URL_ });
    return response;
  };
}

async function into(fetch: Fetch, options: { maxBytes?: number; stallMs?: number } = {}): Promise<string> {
  const descriptor = openTemporaryFile();
  try {
    const written = await downloadTo(URL_, descriptor, { fetch, ...options });
    const bytes = Buffer.alloc(fstatSync(descriptor).size);
    readSync(descriptor, bytes, 0, bytes.length, 0);
    expect(bytes.length).toBe(written);
    return bytes.toString("utf8");
  } finally {
    closeSync(descriptor);
  }
}
const text = (value: string) => new TextEncoder().encode(value);

describe("download of the advisories", () => {
  it("writes what arrives, in order", async () => {
    expect(await into(answer([text("one "), text("two "), text("three")], { length: 13 }))).toBe("one two three");
  });

  it("gives a file that has no name any more: a process that is killed leaves nothing behind", () => {
    const descriptor = openTemporaryFile();
    try {
      if (process.platform === "linux") expect(fstatSync(descriptor).nlink).toBe(0);
      expect(existsSync(`/proc/self/fd/${descriptor}`) || process.platform !== "linux").toBe(true);
    } finally {
      closeSync(descriptor);
    }
  });

  it("ends a download that stalls, however far it came, and not one that is only slow", async () => {
    await expect(into(answer([text("a"), "stall"]), { stallMs: 30 })).rejects.toThrow(/nothing arrived/);
    const slow: Fetch = async (url, options) => {
      const response = await (answer(Array.from({ length: 8 }, () => text("x"))) as NonNullable<Fetch>)(url, options);
      const reader = (response.body as ReadableStream<Uint8Array>).getReader();
      const body = new ReadableStream<Uint8Array>({
        async pull(controller) {
          await new Promise((resolve) => setTimeout(resolve, 20));
          const { done, value } = await reader.read();
          if (done) controller.close();
          else controller.enqueue(value);
        },
      });
      const out = new Response(body);
      Object.defineProperty(out, "url", { value: URL_ });
      return out;
    };
    // 160 ms in all, never 150 without a byte.
    expect(await into(slow, { stallMs: 150 })).toBe("xxxxxxxx");
  });

  it("ends a server that never answers", async () => {
    const silent: Fetch = (_url, options) =>
      new Promise((_, reject) => {
        const signal = options?.signal as AbortSignal;
        signal.addEventListener("abort", () => reject(signal.reason), { once: true });
      });
    await expect(into(silent, { stallMs: 30 })).rejects.toThrow(/nothing arrived/);
  });

  it("refuses more than the limit, announced or not, and an answer that is shorter than announced", async () => {
    await expect(into(answer([text("12345")], { length: 5 }), { maxBytes: 4 })).rejects.toThrow(/larger/);
    await expect(into(answer([text("123"), text("45")]), { maxBytes: 4 })).rejects.toThrow(/larger/);
    await expect(into(answer([text("123")], { length: 5 }))).rejects.toThrow(/incomplete/);
    // Refused by what it announces, before the first byte.
    await expect(into(answer(["stall"], { length: 5 }), { maxBytes: 4, stallMs: 2_000 })).rejects.toThrow(/larger/);
    // Packed on the way: the length that was announced is the packed one.
    expect(await into(answer([text("12345")], { length: 3, encoding: "gzip" }))).toBe("12345");
  });

  it("refuses anything but https, an error status, and a redirect away from https", async () => {
    const descriptor = openTemporaryFile();
    try {
      await expect(downloadTo("http://example.test/a", descriptor, { fetch: answer([]) })).rejects.toThrow(/https/);
    } finally {
      closeSync(descriptor);
    }
    await expect(into(answer([], { status: 503 }))).rejects.toThrow(/503/);
    await expect(into(answer([text("x")], { url: "http://example.test/a" }))).rejects.toThrow(/https/);
  });
});
