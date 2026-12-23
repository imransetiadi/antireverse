// Slice 43: whole requests, as bytes, to one application with Shield in front and without.
import fc from "fast-check";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { bytesOf, meaningful, request } from "./requests.ts";
import { MANY, options, TIME_LIMIT_MS } from "./run.ts";
import { everything, type Watched, watchedShield } from "./shield.ts";
import { createShop, type Listening, listen, ROUTES, type Seen } from "./shop.ts";

/** What the route of an Event may say: a template of the application, or that there was none. Never a path. */
const KNOWN = new Set<string>([...ROUTES, "(unmatched)"]);

const withoutDate = (answer: Buffer): string => answer.toString("latin1").replace(/^Date: .*\r\n/m, "");

describe("a Shield that only observes", () => {
  let plain: Listening;
  let shielded: Listening;
  let watched: Watched;
  /** Requests that reached the application without Shield: Node refuses some itself. */
  let reached = 0;
  beforeAll(async () => {
    watched = await watchedShield(everything("monitor"));
    plain = await listen(createShop(undefined, () => (reached += 1)));
    shielded = await listen(createShop(watched.shield));
  });
  afterAll(async () => {
    await watched.shield.close();
    await Promise.all([plain.stop(), shielded.stop()]);
  });

  it(
    "changes nothing that the application sees or answers, fails nowhere, and tells of each request once",
    async () => {
      await fc.assert(
        fc.asyncProperty(request, async (raw) => {
          const bytes = bytesOf(raw);
          reached = 0;
          const [without, given] = await Promise.all([plain.send(bytes, raw.leaves), shielded.send(bytes, raw.leaves)]);
          // First, so that a failure leaves no Event behind for the next input.
          const events = await watched.events(reached);
          expect(withoutDate(given)).toBe(withoutDate(without));
          expect(watched.shield.stats().internalErrors).toBe(0);
          expect(events).toHaveLength(reached);
          for (const event of events) expect(KNOWN).toContain(event.request.route);
        }),
        options(3_000),
      );
    },
    TIME_LIMIT_MS,
  );
});

/** The names of the fields in a value that the application holds, however deep. */
function namesOf(value: unknown): string[] {
  if (typeof value !== "object" || value === null) return [];
  return [...(Array.isArray(value) ? [] : Object.keys(value)), ...Object.values(value).flatMap(namesOf)];
}
/** The strings in it. */
function stringsOf(value: unknown): string[] {
  if (typeof value === "string") return [value];
  return typeof value !== "object" || value === null ? [] : Object.values(value).flatMap(stringsOf);
}
const wordsOf = (value: unknown): string[] => [...namesOf(value), ...stringsOf(value)];
const hasX = (text: string): boolean => /x/i.test(text);

/** Why a Policy that is enforced (`everything`) has to refuse what the application saw: by reason, whether it holds. */
const REASONS: Readonly<Record<string, (saw: Seen) => boolean>> = {
  "Rule 1, /api/admin/**": (saw) => saw.handler.startsWith("/api/admin"),
  "Rule 2, GET /files/*/b": (saw) =>
    saw.method === "GET" &&
    saw.handler === "/files/*path" &&
    saw.params.path?.length === 2 &&
    // `*` is a segment that is not empty.
    saw.params.path[0] !== "" &&
    saw.params.path[1] === "b",
  "Rule 3, a signature": (saw) => saw.handler === "/api/products/:id" && saw.method === "POST",
  "Rule 4, the limit on /login": (saw) => saw.handler === "/login",
  "patch 1, ..; in the path": (saw) => saw.originalUrl.split(/[?#]/)[0]?.includes("..;") === true,
  "patch 2, a=x in the query": (saw) => [saw.query.a, saw.plainQuery.a].some((value) => stringsOf(value).some(hasX)),
  "patch 3, __proto__ as a name in the query": (saw) =>
    Object.keys(saw.plainQuery).some((name) => name.includes("__proto__")),
  "patch 4, a long x-a": (saw) => headerOf(saw, "x-a").join(", ").trim().length > 4,
  "patch 5, a header x-f…": (saw) => saw.headers.some((name, at) => at % 2 === 0 && /^x-f/i.test(name)),
  "patch 6, __proto__ in JSON": (saw) => saw.parsedAs === "json" && namesOf(saw.body).includes("__proto__"),
  "patch 7, constructor in a form": (saw) => saw.parsedAs === "urlencoded" && namesOf(saw.body).includes("constructor"),
  "patch 8, constructor.prototype in the body": (saw) =>
    wordsOf(saw.body).some((each) => /^(?:\w+\.)*constructor\.prototype\.\w+$/.test(each)),
  "patch 9, __proto__ as a path in the query": (saw) =>
    wordsOf(saw.query).some((each) => /^(?:\w+\.)*__proto__\.\w+$/.test(each)),
  "patch 10, token in the body": (saw) => wordsOf(saw.body).some((each) => /token/i.test(each)),
};
const headerOf = (saw: Seen, name: string): string[] =>
  saw.headers.filter((_, at) => at % 2 === 1 && saw.headers[at - 1]?.toLowerCase() === name);

/** What the application saw, from its answer; null when the request did not reach a route. */
function seenIn(answer: Buffer): Seen | null {
  const text = answer.toString("utf8");
  const at = text.indexOf('{"handler"');
  return at === -1 ? null : (JSON.parse(text.slice(at)) as Seen);
}

describe("a Shield that enforces", () => {
  let plain: Listening;
  let shielded: Listening;
  let watched: Watched;
  beforeAll(async () => {
    const now = Date.now();
    // One client and one instant: after the first request every other is over the limit.
    watched = await watchedShield(everything("enforce"), { clientAddress: () => "203.0.113.7", now: () => now });
    plain = await listen(createShop());
    shielded = await listen(createShop(watched.shield));
    await shielded.send(Buffer.from("GET /login HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n"));
  });
  afterAll(async () => {
    await watched.shield.close();
    await Promise.all([plain.stop(), shielded.stop()]);
  });

  /** How often each reason came up. */
  const times = new Map<string, number>();
  it(
    "lets nothing through to the application that the Policy names, however it is written",
    async () => {
      await fc.assert(
        fc.asyncProperty(meaningful, async (raw) => {
          const bytes = bytesOf(raw);
          const [without, given] = await Promise.all([plain.send(bytes), shielded.send(bytes)]);
          const saw = seenIn(without);
          const held = Object.keys(REASONS).filter((reason) => saw !== null && REASONS[reason]?.(saw));
          if (held.length > 0) expect(seenIn(given), held.join("; ")).toBeNull();
          for (const reason of held) times.set(reason, (times.get(reason) ?? 0) + 1);
          expect(watched.shield.stats().internalErrors).toBe(0);
        }),
        options(4_000),
      );
      // Inputs that never give a reason would prove nothing.
      if (!MANY) return;
      for (const reason of Object.keys(REASONS)) expect(times.get(reason) ?? 0, reason).toBeGreaterThan(10);
    },
    TIME_LIMIT_MS,
  );
});
