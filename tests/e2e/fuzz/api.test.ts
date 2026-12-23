// Slice 43: every route of the API, with bodies, paths, queries and headers that nobody meant to send. Whatever comes
// in, the API answers, and an answer that says no says why in the one form that clients read. "Something went wrong"
// (500) is never the answer to a request that anybody can write: it counts against the service's own objectives.
import { ORGANIZATION_HEADER, ProblemSchema } from "@antireverse/protocol";
import fc from "fast-check";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { withReason } from "../../../apps/api/test/helpers.ts";
import { anything, changed, json, madeOf, oddValue, placesIn, withAt } from "./parts.ts";
import { MANY, options, TIME_LIMIT_MS } from "./run.ts";
import { type Service, startService } from "./service.ts";

let service: Service;
beforeAll(async () => {
  service = await startService();
}, TIME_LIMIT_MS);
afterAll(() => service.api.close());

/** Stands for lists in lists, 20,000 deep: a value that `JSON.stringify` itself could not write. */
const DEEP = "(deep)";
const written = (value: unknown): string =>
  (JSON.stringify(value) ?? "").replaceAll(`"${DEEP}"`, () => "[".repeat(20_000) + "]".repeat(20_000));

/**
 * What a schema trips over (a length that cannot be compared), or the database behind one that lets it through (NUL,
 * half of a pair). Each was the cause of a 500 once.
 */
const TROUBLE = [
  DEEP,
  { length: { toString: null } },
  { size: { valueOf: 1 } },
  "a\u0000b",
  "a\ud800",
  "\udfff",
  "a".repeat(70_000),
  2 ** 53,
  -1e308,
  0.5,
  "",
  null,
  [[]],
  {},
];
const hostile = fc.oneof(oddValue, fc.constantFrom(...TROUBLE));
const odd = madeOf("0123456789abcdef01234567", "app_", "development", "..", "%2f", "\0", "1");
const header = fc.oneof(
  fc.tuple(fc.constantFrom("x-airverse-reason", "authorization", ORGANIZATION_HEADER, "last-event-id"), odd),
  fc.tuple(fc.constantFrom("if-none-match", "origin", "accept", "content-encoding", "cookie"), anything),
);
const query = fc
  .array(
    fc.tuple(
      fc.constantFrom(
        "limit",
        "cursor",
        "since",
        "until",
        "environment",
        "status",
        "app_id",
        "kind",
        "month",
        "format",
      ),
      fc.oneof(fc.constantFrom("0", "-1", "1e9", "development", "2026-12-23T00:00:00Z", "%00", "%ff", "null"), odd),
    ),
    { maxLength: 3 },
  )
  .map((pairs) => pairs.map(([name, value]) => `${name}=${value.replace(/[#&\s]/g, "")}`).join("&"));

/** A body that is no JSON. */
class NotJson {
  readonly text: string;
  constructor(text: string) {
    this.text = text;
  }
}

/** Sends it, and holds the answer to the two rules of this file. */
async function answerTo(route: Service["routes"][number], path: string, headers: HeadersInit, body: string) {
  const { logger } = service.api;
  const lines = logger.lines.length;
  const answer = await service.send(path, {
    method: route.method,
    headers,
    ...(route.method === "GET" ? {} : { body }),
  });
  const told = `${route.method} ${route.path} ${body.slice(0, 500)}\n${logger.lines.slice(lines).join("\n")}`;
  expect(answer.status, told).not.toBe(500);
  if (answer.status >= 400) {
    expect(answer.type, told).toBe("application/problem+json");
    expect(ProblemSchema.parse(JSON.parse(answer.text)).status).toBe(answer.status);
  }
  return answer;
}

describe("the API", () => {
  it(
    "answers each value that once was trouble, in each place of each body",
    async () => {
      let asked = 0;
      for (const route of service.routes) {
        const body = service.bodyOf(route);
        const who = service.credentials[service.welcome(route)[0] ?? 0];
        const headers = { ...withReason(who), "content-type": "application/json" };
        for (const place of placesIn(body)) {
          for (const value of TROUBLE) {
            await answerTo(route, service.pathOf(route), headers, written(withAt(body, place, value)));
            asked += 1;
          }
        }
      }
      expect(asked).toBeGreaterThan(2_000);
    },
    TIME_LIMIT_MS,
  );

  /** How often each route gave each status. */
  const given = new Map<string, Map<number, number>>();
  it(
    "answers whatever it is sent, and never with an error of its own",
    async () => {
      const { routes, credentials } = service;
      const input = fc.constantFrom(...routes).chain((route) => {
        const body = service.bodyOf(route);
        const welcome = service.welcome(route);
        const anybody = fc.nat({ max: credentials.length - 1 });
        const other = (weight: number, arbitrary: fc.Arbitrary<unknown>) => ({ weight, arbitrary });
        return fc.record({
          route: fc.constant(route),
          others: fc.oneof(
            { weight: 3, arbitrary: fc.constant([]) },
            { weight: 1, arbitrary: fc.array(fc.option(odd), { minLength: 1, maxLength: 3 }) },
          ),
          who:
            welcome.length === 0 ? anybody : fc.oneof({ weight: 9, arbitrary: fc.constantFrom(...welcome) }, anybody),
          headers: fc.array(header, { maxLength: 2 }),
          query: fc.oneof(fc.constant(""), fc.constant("environment=development"), query),
          type: fc.oneof(
            { weight: 19, arbitrary: fc.constant("application/json") },
            { weight: 1, arbitrary: anything },
          ),
          // What the route takes, that with one part changed, something else, or no JSON at all. `null`: as it is.
          body: fc.oneof(
            other(2, fc.constant(null)),
            other(6, Object.keys(body as object).length === 0 ? json : changed(body, hostile)),
            other(1, json),
            other(
              1,
              madeOf("{", "}", '"', "[", "\\u0000", "null").map((text) => new NotJson(text)),
            ),
          ),
        });
      });
      await fc.assert(
        fc.asyncProperty(input, async ({ route, others, who, headers, query, type, body }) => {
          const all = new Headers(withReason(credentials[who]));
          for (const [name, value] of [["content-type", type] as const, ...headers]) {
            all.set(name, value.replace(/[^\t -~\u0080-\u00ff]/g, ""));
          }
          const text = body instanceof NotJson ? body.text : written(body ?? service.bodyOf(route));
          const answer = await answerTo(route, `${service.pathOf(route, others)}?${query}`, all, text);
          const name = `${route.method} ${route.path}`;
          const statuses = given.get(name) ?? new Map<number, number>();
          given.set(name, statuses.set(answer.status, (statuses.get(answer.status) ?? 0) + 1));
        }),
        options(4_000),
      );
      if (!MANY) return;
      // The requests got behind the door and past the first check: most routes did what they were asked, and every
      // kind of answer came up.
      const took = [...given.values()].filter((statuses) => [...statuses.keys()].some((status) => status < 400));
      expect(took.length).toBeGreaterThan(90);
      for (const status of [200, 201, 202, 204, 400, 401, 403, 404, 409]) {
        const times = [...given.values()].reduce((sum, statuses) => sum + (statuses.get(status) ?? 0), 0);
        expect(times, `${status}`).toBeGreaterThan(10);
      }
    },
    TIME_LIMIT_MS,
  );
});
