// The detection replay (ticket 33) on a small part of its corpus: that the world it runs in is right. Attacks that a
// rule finds and attacks that none finds come out as such, a benign session is flagged exactly when an Incident covers
// it, and Incidents of one session are never counted for the next. The numbers themselves: `npm run detection-replay`.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  type AttackSession,
  type AttestStep,
  attackSessions,
  type BenignSession,
  type HttpStep,
} from "./replay/corpus.ts";
import { createWorld, type World } from "./replay/world.ts";

let world: World;

beforeAll(async () => {
  world = await createWorld();
}, 120_000);
afterAll(() => world?.close());

const attacks = attackSessions(33);
const session = (variant: string, target = "shop") =>
  attacks.find((one) => one.variant === variant && one.target === target) as AttackSession;
const rulesOf = async (one: AttackSession) => [...(await world.attack(one)).rules];

const failedLogin = (at: number, client: string): HttpStep => ({
  kind: "http",
  at,
  client,
  method: "POST",
  path: "/api/login",
  type: "application/json",
  body: '{"user":"u","password":"wrong"}',
});

describe("the detection replay", () => {
  it("flags the benign sessions an Incident covers, by network, target and time, and no other", async () => {
    // 30 failed logins of one network within five minutes: the rule's threshold, reached by two people together.
    const people = (host: number, network = "198.51.100"): HttpStep[] =>
      Array.from({ length: 15 }, (_, n) => failedLogin(n * 10_000, `${network}.${host}`));
    const one = (over: Partial<BenignSession>): BenignSession => ({
      persona: "p",
      target: "plain",
      start: 0,
      steps: people(1),
      ...over,
    });
    const page = (persona: string, start: number, origin: string, files: AttestStep["files"] = "registered") =>
      one({
        persona,
        target: "shop",
        start,
        steps: [
          { kind: "beacon", at: 0, origin },
          { kind: "attest", at: 0, files },
        ],
      });
    const comment = (persona: string, start: number, host: number, text = "see foo.__proto__.bar") =>
      one({
        persona,
        target: "shop",
        start,
        steps: [
          {
            ...failedLogin(0, `192.0.2.${host}`),
            path: "/api/comments",
            type: "application/x-www-form-urlencoded",
            body: `text=${text}`,
          },
        ],
      });
    const HOUR = 3_600_000;
    const outcomes = await world.benignDay([
      one({ persona: "first" }),
      one({ persona: "second", steps: people(2) }),
      one({ persona: "another network", steps: [failedLogin(0, "192.0.2.1")] }),
      one({ persona: "another target", target: "shop", steps: [failedLogin(0, "198.51.100.3")] }),
      // The Incident of the first two is still open, and grows two hours later: who comes in between is under it.
      one({ persona: "in between", start: HOUR, steps: [failedLogin(0, "198.51.100.4")] }),
      one({ persona: "third", start: 2 * HOUR, steps: people(5) }),
      one({ persona: "fourth", start: 2 * HOUR, steps: people(6) }),
      one({ persona: "after it", start: 3 * HOUR, steps: [failedLogin(0, "198.51.100.7")] }),
      // A comment with a path that lodash follows, twice: the writers' own requests were matched, not their neighbour's.
      comment("writer", 0, 1),
      comment("their neighbour", 60_000, 2, "How do I read it?"),
      comment("another writer", 120_000, 3),
      comment("writer of a plain mention", 150_000, 4, "see obj[__proto__]"),
      // Reports of pages: by their own rules only, although requests of flagged people have the same times.
      page("allowed page", 0, "https://shop.example"),
      page("copied page", 60_000, "https://copy.example.net"),
      page("the same copy, later", 90_000, "https://copy.example.net"),
      page("before the change", 100_000, "https://shop.example", "some-skipped"),
      page("changed page", 120_000, "https://shop.example", "one-changed"),
      // The last ten seconds of the day.
      one({
        persona: "the last",
        start: 4 * HOUR,
        steps: Array.from({ length: 30 }, (_, n) => failedLogin(n * 100, "203.0.113.5")),
      }),
    ]);
    expect(Object.fromEntries(outcomes.map(({ persona, rules }) => [persona, rules]))).toEqual({
      first: ["failed-signin-burst"],
      second: ["failed-signin-burst"],
      "another network": [],
      "another target": [],
      "in between": ["failed-signin-burst"],
      third: ["failed-signin-burst"],
      fourth: ["failed-signin-burst"],
      "after it": [],
      writer: ["exploit-attempt"],
      "their neighbour": [],
      "another writer": ["exploit-attempt"],
      "writer of a plain mention": [],
      "allowed page": [],
      "copied page": ["clone-origin"],
      "the same copy, later": ["clone-origin"],
      "before the change": [],
      "changed page": ["tampered-build"],
      "the last": ["failed-signin-burst"],
    });
    expect(outcomes[0]).toMatchObject({ target: "plain", kinds: ["http"] });
    expect(outcomes.find(({ persona }) => persona === "changed page")?.kinds).toEqual(["beacon", "attest"]);
  }, 60_000);

  it("flags everyone who used a login route while an Incident is about that route, whatever their network", async () => {
    const visit = (persona: string, start: number, client: string, over: Partial<HttpStep> = {}): BenignSession => ({
      persona,
      target: "plain",
      start,
      steps: [{ ...failedLogin(0, client), ...over }],
    });
    const outcomes = await world.benignDay([
      ...Array.from({ length: 100 }, (_, n) => visit("refused", n * 1_000, `10.9.${n}.1`)),
      visit("logs in", 50_500, "10.8.1.1", { body: '{"user":"u","password":"right"}' }),
      visit("reads", 50_600, "10.8.2.1", { method: "GET", path: "/api/products/1" }),
      visit("asks for the session", 50_700, "10.8.3.1", { path: "/api/session/refresh" }),
      { ...visit("another target", 50_800, "10.8.4.1"), target: "shop" },
      visit("an hour later", 3_600_000, "10.8.5.1"),
    ]);
    const flagged = new Map(outcomes.map(({ persona, rules }) => [persona, rules]));
    expect(Object.fromEntries(flagged)).toEqual({
      refused: ["distributed-stuffing"],
      "logs in": ["distributed-stuffing"],
      reads: [],
      "asks for the session": [],
      "another target": [],
      "an hour later": [],
    });
  }, 60_000);

  it("flags the network of a walk over objects, on every route, and no other network", async () => {
    const reads = (persona: string, client: string, paths: readonly string[]): BenignSession => ({
      persona,
      target: "plain",
      start: 0,
      steps: paths.map((path, n) => ({ ...failedLogin(n * 1_000, client), method: "GET", path, user: "user-1" })),
    });
    const orders = (count: number) => Array.from({ length: count }, (_, n) => `/api/orders/${5_002 + n}`);
    const outcomes = await world.benignDay([
      reads("walks", "10.7.1.1", orders(40)),
      reads("its neighbour", "10.7.1.2", ["/", "/api/products/1"]),
      reads("reads its own", "10.7.2.1", ["/api/orders/1", "/api/orders/1001"]),
      reads(
        "asks forty times for one",
        "10.7.3.1",
        Array.from({ length: 40 }, () => "/api/notes/2"),
      ),
    ]);
    expect(Object.fromEntries(outcomes.map(({ persona, rules }) => [persona, rules]))).toEqual({
      walks: ["enumeration"],
      "its neighbour": ["enumeration"],
      "reads its own": [],
      "asks forty times for one": [],
    });
  }, 60_000);

  it("finds a walk that the app refuses, under one name, and none that it serves or that is spread over homes", async () => {
    expect(await rulesOf(session("orders of others, refused, fast"))).toEqual(["enumeration"]);
    expect(await rulesOf(session("orders of others, refused, its own after each"))).toEqual(["enumeration"]);
    expect(await rulesOf(session("notes of others, said to be missing, fast"))).toEqual(["enumeration"]);
    expect(
      await rulesOf(session("notes of others, said to be missing, its own twice after each, never spelled the same")),
    ).toEqual(["enumeration"]);
    expect(await rulesOf(session("invoices of others, served, fast"))).toEqual([]);
    expect(await rulesOf(session("orders of others, homes"))).toEqual([]);
  }, 60_000);

  it("finds a client that copies the catalogue, fast or slowly, once there are visitors to compare it with", async () => {
    expect(await rulesOf(session("every product, fast"))).toEqual(["scraping"]);
    expect(await rulesOf(session("every product, slowly"))).toEqual(["scraping"]);
    expect(await rulesOf(session("every product, fast, on a shop with forty visitors"))).toEqual([]);
    expect(await rulesOf(session("every product, fast, where nobody was before"))).toEqual([]);
    expect(await rulesOf(session("every product, homes"))).toEqual([]);
    expect(await rulesOf(session("every page of the list, data centres"))).toEqual([]);
  }, 60_000);

  it("flags the network of a scraper, and neither a known partner nor a search engine", async () => {
    const reads = (
      persona: string,
      client: string,
      count: number,
      target: "shop" | "plain" = "shop",
      start = 2 * 3_600_000,
    ): BenignSession => ({
      persona,
      target,
      start,
      steps: Array.from({ length: count }, (_, n) => ({
        ...failedLogin(n * 100, client),
        method: "GET",
        path: `/api/invoices/${n}`,
      })),
    });
    const visitors = (["shop", "plain"] as const).flatMap((target) =>
      Array.from({ length: 100 }, (_, n) => reads("visitor", `10.7.${n}.1`, 3, target, n * 1_000)),
    );
    const outcomes = await world.benignDay([
      ...visitors,
      reads("reads all", "10.6.1.1", 1_000),
      reads("its neighbour", "10.6.1.2", 5),
      reads("partner", "203.0.113.20", 1_000),
      reads("search engine", "66.249.66.33", 1_000),
      reads("partner that nobody allowed", "203.0.113.20", 1_000, "plain"),
    ]);
    expect(Object.fromEntries(outcomes.map(({ persona, rules }) => [persona, rules]))).toEqual({
      visitor: [],
      "reads all": ["scraping"],
      "its neighbour": ["scraping"],
      partner: [],
      "search engine": [],
      "partner that nobody allowed": ["scraping"],
    });
  }, 60_000);

  it("finds a published attack from thousands of networks, with a Rule and without, and not under ten real logins each", async () => {
    const whole = "4 days, 18,300 addresses: ten minutes of it";
    expect(await rulesOf(session(whole))).toEqual(["distributed-stuffing"]);
    expect(await rulesOf(session(whole, "plain"))).toEqual(["distributed-stuffing"]);
    const among = (times: string) => session(`4 days, 18,300 addresses, among ${times} real logins: two minutes of it`);
    expect(await rulesOf(among("as many"))).toEqual(["distributed-stuffing"]);
    expect(await rulesOf(among("ten times as many"))).toEqual([]);
  }, 60_000);

  it("finds what a rule finds: by requests, by a decoy, by a patch, by a page's report", async () => {
    expect(await rulesOf(session("ten minutes, data centres, 30 per address"))).toEqual(["credential-stuffing"]);
    expect(await rulesOf(session("one address, fast", "plain"))).toEqual(["failed-signin-burst"]);
    expect(await rulesOf(session("one captured order, 60 times"))).toEqual(["replayed-request"]);
    expect(await rulesOf(session("decoy: route-encoded"))).toEqual(["canary-touched"]);
    expect(await rulesOf(session("lodash, merged object, UTF-16"))).toEqual(["exploit-attempt"]);
    expect(await rulesOf(session("a look-alike domain"))).toEqual(["clone-origin"]);
    expect(await rulesOf(session("one file changed"))).toEqual(["tampered-build"]);
  }, 60_000);

  it("lets time pass between the requests of a slow attack: five a window are not thirty", async () => {
    // 240 failed logins from one address, all of them in one window if they arrived together.
    expect(await rulesOf(session("one address, once a minute", "plain"))).toEqual([]);
  }, 60_000);

  it("says so when nothing is found, also right after a session that was found, and finds the same one again", async () => {
    const found = session("another domain");
    const missed = session("the registered hashes reported");
    expect(await rulesOf(found)).toEqual(["clone-origin"]);
    expect(await rulesOf(missed)).toEqual([]);
    expect(await rulesOf(found)).toEqual(["clone-origin"]);
  }, 60_000);

  it("sends a signed order that Shield accepts, and refuses only its copies", async () => {
    const order = (n: number, signing: "fresh" | "captured"): HttpStep => ({
      ...failedLogin(n * 1_000, "203.0.113.9"),
      path: "/api/orders",
      signing,
    });
    const orders = (signing: "fresh" | "captured"): AttackSession => ({
      ...session("one captured order, 60 times"),
      steps: Array.from({ length: 25 }, (_, n) => order(n, signing)),
    });
    // 25 fresh orders make no Incident, 24 copies one, and no second one for the burst of refusals.
    expect(await rulesOf(orders("fresh"))).toEqual([]);
    expect(await rulesOf(orders("captured"))).toEqual(["replayed-request"]);
  }, 60_000);

  it("tells of copies that were answered, and of the tenth in any case, not of what a browser sends again", async () => {
    expect(await rulesOf(session("one captured order, three times"))).toEqual(["replayed-request"]);
    expect(await rulesOf(session("three captured orders, once each"))).toEqual(["replayed-request"]);
    const dropped = session("one captured cart, 30 times, each connection dropped before the answer");
    expect(await rulesOf(dropped)).toEqual(["replayed-request"]);
    expect(await rulesOf({ ...dropped, steps: dropped.steps.slice(0, 7) })).toEqual([]);
    // A limit that the ticket names.
    expect(await rulesOf(session("one captured order, once"))).toEqual([]);
  }, 60_000);
});
