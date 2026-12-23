// Slice 43: long input that repeats itself, which is what makes a reader slow: a regular expression that tries every
// way, a loop in a loop. Shield runs inside the customer's own process, and the API answers everybody from one: while
// either reads, nobody else is served. The time of one input is bounded, so this file runs alone (vitest.timing.ts).
import type { IncomingMessage } from "node:http";
import { BundlePatchSchema } from "@antireverse/protocol";
import fc from "fast-check";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { withReason } from "../../../apps/api/test/helpers.ts";
import { parseAddress } from "../../../packages/shield-node/src/address.ts";
import * as patches from "../../../packages/shield-node/src/patches.ts";
import { escaped, madeOf, oddCharacter, word } from "./parts.ts";
import { inTarget } from "./requests.ts";
import { options, TIME_LIMIT_MS } from "./run.ts";
import { type Route, type Service, startService } from "./service.ts";
import { everything } from "./shield.ts";

/** Far more than either takes (15 ms at most on a developer's machine), far less than a quadratic reader needs. */
const LIMIT_MS = 250;

/** Text of a length: a piece over and over, with another in front and one behind that spoils the end. */
const piece = fc.oneof(
  oddCharacter,
  word,
  escaped,
  madeOf("[", "]", ".", "__proto__", "constructor", "prototype", '"', "\\", "\\u005f", "a@", "=", "&", "{", ":", "/"),
);
const repeated = fc.tuple(piece, piece, piece).map(([before, unit, behind]) => {
  const long = (length: number): string => {
    const times = Math.ceil(length / Math.max(1, unit.length));
    return `${before}${unit.repeat(times)}`.slice(0, length) + behind;
  };
  // What a failure shows.
  return Object.assign(long, { [fc.toStringMethod]: () => JSON.stringify([before, unit, behind]) });
});

/** How long `work` takes: the best of three where the first was slow, since the machine can be at fault too. */
async function timeOf(work: () => unknown): Promise<number> {
  let best = Number.POSITIVE_INFINITY;
  for (let times = 0; times < 3 && best > LIMIT_MS; times++) {
    const from = performance.now();
    await work();
    best = Math.min(best, performance.now() - from);
  }
  return best;
}

/** Where the texts of a body are. */
function textsIn(value: unknown, at: string[] = []): string[][] {
  if (typeof value === "string") return [at];
  if (typeof value !== "object" || value === null) return [];
  return Object.entries(value).flatMap(([key, each]) => textsIn(each, [...at, key]));
}

describe("long input that repeats itself", () => {
  let service: Service;
  beforeAll(async () => {
    service = await startService();
  }, TIME_LIMIT_MS);
  afterAll(() => service.api.close());

  it(
    "is read by Shield without holding the application up",
    async () => {
      const prepared = (everything("enforce").patches ?? []).map((each) => {
        const read = patches.readPatch(BundlePatchSchema.parse(each));
        if (typeof read === "string") throw new Error(read);
        return patches.preparePatch(read);
      });
      const type = fc.constantFrom("application/json", "application/x-www-form-urlencoded", "text/plain");
      const inside = fc.constantFrom(
        (text: string) => text,
        (text: string) => JSON.stringify({ a: text }),
        (text: string) => `{"${text}`,
      );
      await fc.assert(
        fc.asyncProperty(repeated, repeated, repeated, type, inside, async (path, query, body, type, written) => {
          // As long as Node takes a head, and as Shield reads a body.
          const url = `/${inTarget(path(7_000)).slice(0, 7_000)}?${inTarget(query(8_000)).slice(0, 8_000)}`;
          const headers = { "content-type": type, "x-a": query(8_000).replace(/[^\t -~]/g, "") };
          const incoming = { method: "POST", url, originalUrl: url, headers } as unknown as IncomingMessage;
          const text = body(100_000);
          const bytes = Buffer.from(written(text));
          const ms = await timeOf(() => {
            const view = new patches.RequestView(patches.patchRequestOf(incoming, "POST"));
            for (const patch of prepared) patches.matchPatch(patch, view, bytes);
            parseAddress(text);
          });
          expect(ms).toBeLessThan(LIMIT_MS);
        }),
        options(400),
      );
    },
    TIME_LIMIT_MS,
  );

  it("is read once for all the names that a Policy asks about", async () => {
    // As many conditions as a bundle holds, each with a name of its own.
    const prepared = Array.from({ length: 30 }, (_, n) =>
      patches.preparePatch({
        conditions: Array.from({ length: 8 }, (_, at) => ({
          target: "query_value" as const,
          name: `n${n * 8 + at}`,
          op: "present" as const,
        })),
      }),
    );
    const url = `/?${"[a]=]=&".repeat(2_000)}`;
    const incoming = { method: "GET", url, originalUrl: url, headers: {} } as unknown as IncomingMessage;
    const ms = await timeOf(() => {
      const view = new patches.RequestView(patches.patchRequestOf(incoming, "GET"));
      for (const patch of prepared) for (const each of patch.conditions) view.candidates(each, null);
    });
    expect(ms).toBeLessThan(LIMIT_MS / 5);
  });

  it(
    "is answered by the API without holding the others up",
    async () => {
      const places = service.routes
        .filter(({ method }) => method !== "GET")
        .flatMap((route) => textsIn(service.bodyOf(route)).map((at): [Route, string[]] => [route, at]));
      await fc.assert(
        fc.asyncProperty(fc.constantFrom(...places), repeated, async ([route, at], long) => {
          const body = service.bodyOf(route) as Record<string, unknown>;
          const parent = at.slice(0, -1).reduce((value, key) => value[key] as Record<string, unknown>, body);
          // Within the bound of the smallest body, and of every other one.
          parent[at.at(-1) as string] = long(route.path.startsWith("/v1/attest") ? 1_200 : 60_000);
          const init = {
            method: route.method,
            headers: {
              ...withReason(service.credentials[service.welcome(route).at(-1) ?? 0]),
              "content-type": "application/json",
            },
            body: JSON.stringify(body),
          };
          let status = 0;
          const ms = await timeOf(async () => {
            status = (await service.send(service.pathOf(route), init)).status;
          });
          expect(status).not.toBe(500);
          expect(ms, `${route.method} ${route.path} ${at.join(".")}`).toBeLessThan(LIMIT_MS);
        }),
        options(1_500),
      );
    },
    TIME_LIMIT_MS,
  );
});
