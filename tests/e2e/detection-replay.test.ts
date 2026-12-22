// The corpus and the judge of the detection replay (ticket 33). The replay itself: detection-replay.http.test.ts, and
// whole with `npm run detection-replay`.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { DETECTION_RULES, IP_PREFIX_PATTERN, parseAddress } from "@antireverse/protocol";
import { describe, expect, it } from "vitest";
import {
  attackSessions,
  BENIGN_SESSIONS,
  benignSessions,
  CORPUS_VERSION,
  PACK_IDS,
  PACKS,
  type Step,
} from "./replay/corpus.ts";
import {
  type AttackOutcome,
  type BenignOutcome,
  baselineOf,
  compare,
  judge,
  misses,
  type ReplayBaseline,
} from "./replay/judge.ts";

const read = (path: string) => readFileSync(fileURLToPath(new URL(`../../${path}`, import.meta.url)), "utf8");
const clients = (steps: readonly Step[]) =>
  new Set(steps.flatMap((step) => (step.kind === "http" ? [step.client] : [])));
const network = (client: string) => client.split(".").slice(0, 3).join(".");

describe("the corpus", () => {
  const attacks = attackSessions(33);
  const benign = benignSessions(33);

  it("has a set for every rule pack SDD §11 names", () => {
    const line = /\*\*Managed rule packs\.\*\* (.+?) — each mapped/.exec(read("SDD.md"))?.[1] ?? "";
    const named = line.toLowerCase().split(", ");
    expect(named).toHaveLength(9);
    const titles = PACK_IDS.map((pack) => PACKS[pack].title.toLowerCase());
    for (const name of named) expect(titles).toContain(name);
  });

  it("counts every rule about traffic toward a pack: none can raise false positives unseen", () => {
    const counted = new Set(PACK_IDS.flatMap((pack) => [...PACKS[pack].rules] as string[]));
    // Findings of a Build's packages, not traffic.
    const elsewhere = ["vulnerable-component"];
    expect([...counted, ...elsewhere].sort()).toEqual(DETECTION_RULES.map((rule) => rule.key).sort());
  });

  it("is the same every time, and another one for another seed", () => {
    expect(attackSessions(33)).toEqual(attacks);
    expect(benignSessions(33)).toEqual(benign);
    expect(benignSessions(34)).not.toEqual(benign);
  });

  it("holds at least twelve sessions per pack, each with a source, and times in order", () => {
    for (const pack of PACK_IDS) {
      expect(attacks.filter((session) => session.pack === pack).length, pack).toBeGreaterThanOrEqual(12);
    }
    for (const { source, steps, variant } of attacks) {
      expect(source, variant).not.toBe("");
      expect(steps.length, variant).toBeGreaterThan(0);
      for (let i = 1; i < steps.length; i++) {
        expect((steps[i] as Step).at, variant).toBeGreaterThanOrEqual((steps[i - 1] as Step).at);
      }
    }
  });

  it("spreads the stolen passwords over addresses as the published attacks did", () => {
    const perAddress = (variant: string) => {
      const { steps } = attacks.find((session) => session.variant === variant) as (typeof attacks)[number];
      return steps.length / clients(steps).size;
    };
    expect(perAddress("homes, 1.2 per address")).toBeCloseTo(1.2, 1);
    expect(perAddress("routers, 3 per address")).toBeCloseTo(3, 1);
    expect(perAddress("homes, 5 per address")).toBeCloseTo(5, 1);
    expect(perAddress("data centres, 30 per address")).toBeCloseTo(30, 1);
    const homes = attacks.find((session) => session.variant === "homes, 5 per address") as (typeof attacks)[number];
    const addresses = clients(homes.steps);
    expect(new Set([...addresses].map(network)).size).toBe(addresses.size);
  });

  it("has 3,000 benign sessions: enough that none flagged means under 0.1 % with 95 % confidence", () => {
    expect(benign).toHaveLength(BENIGN_SESSIONS);
    expect((1 - 0.001) ** benign.length).toBeLessThan(0.05);
    for (const on of ["shop", "plain"]) {
      const share = benign.filter((session) => session.target === on).length / benign.length;
      expect(share).toBeGreaterThan(0.45);
    }
  });

  it("holds the benign traffic that looks like an attack", () => {
    const personas = new Set(benign.map((session) => session.persona));
    for (const persona of ["forgot the password", "expired tab", "writer", "crawler", "partner's export", "monitor"]) {
      expect(personas).toContain(persona);
    }
    // An office and a carrier: many people behind few networks.
    const office = benign.filter((session) => session.persona.startsWith("office") && session.target === "shop");
    expect(office).toHaveLength(80);
    expect(new Set(office.flatMap((session) => [...clients(session.steps)].map(network))).size).toBe(1);
  });

  it("uses addresses Shield can read, and no network of an attack twice", () => {
    for (const { steps } of [...attacks, ...benign]) {
      for (const client of clients(steps)) if (parseAddress(client) === null) expect.fail(client);
    }
    expect(IP_PREFIX_PATTERN.test("11.0.0.0/24")).toBe(true);
    const stuffing = attacks.filter((session) => session.pack === "credential-stuffing");
    const networks = stuffing.map((session) => new Set([...clients(session.steps)].map(network)));
    const all = networks.flatMap((set) => [...set]);
    expect(new Set(all).size).toBe(all.length);
  });
});

describe("the judge", () => {
  const attack = (over: Partial<AttackOutcome>): AttackOutcome => ({
    pack: "canary-use",
    variant: "v",
    target: "shop",
    rules: ["canary-touched"],
    ...over,
  });
  const quiet = (n: number): BenignOutcome[] => Array.from({ length: n }, () => ({ persona: "visitor", rules: [] }));

  it("finds an attack only by a rule of its own pack; another rule's Incident is noticed", () => {
    const result = judge(1, [attack({}), attack({ rules: ["blocked-burst"] }), attack({ rules: [] })], quiet(10));
    expect(result.packs["canary-use"]).toMatchObject({ sessions: 3, found: 1, noticed: 2, recall: 33.3 });
    expect(result.packs["canary-use"].variants).toEqual({ v: "1/3" });
  });

  it("rounds against us: 94.99 % is not 95 %, and 0.101 % is over 0.1 %", () => {
    const many = [
      ...Array.from({ length: 9_499 }, () => attack({})),
      ...Array.from({ length: 501 }, () => attack({ rules: [] })),
    ];
    expect(judge(1, many, quiet(1)).packs["canary-use"].recall).toBe(94.9);
    const flagged: BenignOutcome = { persona: "visitor", rules: ["canary-touched"] };
    const result = judge(1, [attack({})], [...quiet(989), flagged]);
    expect(result.packs["canary-use"]).toMatchObject({ falsePositives: 1, falsePositiveRate: 0.11 });
    expect(misses(result)).toContain("canary-use: false positives 0.11 % > 0.1 %");
    expect(result.benignFlagged).toEqual({ visitor: 1 });
  });

  it("misses the target of a pack without a rule or without a session", () => {
    const result = judge(1, [attack({}), attack({ pack: "scraping", rules: ["blocked-burst"] })], quiet(1_000));
    expect(misses(result)).not.toContainEqual(expect.stringMatching(/^canary-use/));
    expect(misses(result)).toContain("scraping: recall 0 % < 95 %");
    expect(misses(result)).toContain("clone: recall 0 % < 95 %");
  });

  it("compares with a baseline both ways, and never across corpus versions", () => {
    const good = judge(1, [attack({}), attack({})], quiet(1_000));
    const bad = judge(
      1,
      [attack({}), attack({ rules: [] })],
      [...quiet(999), { persona: "p", rules: ["clone-origin"] }],
    );
    const baseline = baselineOf(good, "D-1", "2026-12-22");
    expect(compare(good, baseline)).toEqual({ worse: [], better: [] });
    expect(compare(bad, baseline)).toEqual({
      worse: ["canary-use: recall 100 % → 50 %", "clone: false positives 0 → 1"],
      better: [],
    });
    expect(compare(good, baselineOf(bad, "D-1", "2026-12-22")).better).toHaveLength(2);
    expect(compare(good, { ...baseline, corpusVersion: 2 }).worse).toHaveLength(1);
    expect(compare(good, { ...baseline, benignSessions: 5 }).worse).toHaveLength(1);
    const { clone: _clone, ...rest } = baseline.packs;
    expect(compare(good, { ...baseline, packs: rest as ReplayBaseline["packs"] }).worse).toEqual([
      "clone: not in the baseline",
    ]);
  });
});

describe("the baseline", () => {
  it("is of this corpus", () => {
    const baseline = JSON.parse(read("tools/gate/baselines/detection-replay.json")) as ReplayBaseline;
    expect(baseline).toMatchObject({ corpusVersion: CORPUS_VERSION, benignSessions: BENIGN_SESSIONS });
    expect(Object.keys(baseline.packs).sort()).toEqual([...PACK_IDS].sort());
  });
});
