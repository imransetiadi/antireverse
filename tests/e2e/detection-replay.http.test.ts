// The detection replay (ticket 33) on a small part of its corpus: that the world it runs in is right. Attacks that a
// rule finds and attacks that none finds come out as such, a benign session is flagged exactly when an Incident covers
// it, and Incidents of one session are never counted for the next. The numbers themselves: `npm run detection-replay`.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { type AttackSession, attackSessions, type BenignSession, type HttpStep } from "./replay/corpus.ts";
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
    const people = (host: number): HttpStep[] =>
      Array.from({ length: 15 }, (_, n) => failedLogin(n * 10_000, `198.51.100.${host}`));
    const one = (over: Partial<BenignSession>): BenignSession => ({
      persona: "p",
      target: "plain",
      start: 0,
      steps: people(1),
      ...over,
    });
    const outcomes = await world.benignDay([
      one({ persona: "first" }),
      one({ persona: "second", steps: people(2) }),
      one({ persona: "another network", steps: [failedLogin(0, "192.0.2.1")] }),
      one({ persona: "another target", target: "shop", steps: [failedLogin(0, "198.51.100.3")] }),
      one({ persona: "an hour later", start: 3_600_000, steps: [failedLogin(0, "198.51.100.4")] }),
      one({
        persona: "allowed page",
        target: "shop",
        steps: [{ kind: "beacon", at: 0, origin: "https://shop.example" }],
      }),
      one({
        persona: "copied page",
        target: "shop",
        start: 60_000,
        steps: [{ kind: "beacon", at: 0, origin: "https://copy.example.net" }],
      }),
    ]);
    expect(Object.fromEntries(outcomes.map(({ persona, rules }) => [persona, rules]))).toEqual({
      first: ["failed-signin-burst"],
      second: ["failed-signin-burst"],
      "another network": [],
      "another target": [],
      "an hour later": [],
      "allowed page": [],
      "copied page": ["clone-origin"],
    });
  }, 60_000);

  it("finds what a rule finds: by requests, by a decoy, by a patch, by a page's report", async () => {
    expect(await rulesOf(session("data centres, 30 per address"))).toEqual(["credential-stuffing"]);
    expect(await rulesOf(session("one address, fast", "plain"))).toEqual(["failed-signin-burst"]);
    expect(await rulesOf(session("one captured order, 60 times"))).toEqual(["blocked-burst"]);
    expect(await rulesOf(session("decoy: route-encoded"))).toEqual(["canary-touched"]);
    expect(await rulesOf(session("lodash, __proto__, UTF-16"))).toEqual(["exploit-attempt"]);
    expect(await rulesOf(session("a look-alike domain"))).toEqual(["clone-origin"]);
    expect(await rulesOf(session("one file changed"))).toEqual(["tampered-build"]);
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
    // Twenty refusals in five minutes make an Incident: 25 fresh orders make none, 24 copies do.
    expect(await rulesOf(orders("fresh"))).toEqual([]);
    expect(await rulesOf(orders("captured"))).toEqual(["blocked-burst"]);
  }, 60_000);
});
