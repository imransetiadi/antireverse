// The corpus and the judge of the detection replay (ticket 33). The replay itself: detection-replay.http.test.ts, and
// whole with `npm run detection-replay`. What the counts mean: tools/gate/test/checks.test.ts.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { DETECTION_RULES, IP_PREFIX_PATTERN, parseAddress } from "@antireverse/protocol";
import { describe, expect, it } from "vitest";
import {
  DETECTION_BASELINE,
  DETECTION_PACKS,
  type DetectionBaseline,
  MIN_BENIGN_SESSIONS,
} from "../../tools/gate/src/detection.ts";
import {
  attackSessions,
  benignSessions,
  CORPUS_VERSION,
  type HttpStep,
  PACK_IDS,
  PACKS,
  PAGE_REPORTS,
  type Step,
  VISITS,
} from "./replay/corpus.ts";
import { type AttackOutcome, type BenignOutcome, count, newBaselineDecision, report } from "./replay/judge.ts";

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
    // And the release gate asks for each of them.
    expect([...DETECTION_PACKS]).toEqual(PACK_IDS);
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

  const of = (variant: string) => attacks.find((session) => session.variant === variant) as (typeof attacks)[number];

  it("replays a published attack at its own rate and spread, a piece of it", () => {
    for (const [variant, perSecond, seconds, spreading] of [
      ["4 days, 18,300 addresses: ten minutes of it", 1.61, 600, 1.05],
      ["6 days, 2.2 million homes: a minute of it", 22.8, 60, 1.01],
      ["4 days, 91 million homes: ten seconds of it", 311.7, 10, 1.01],
      ["19 hours, 500,000 homes: ten seconds of it", 226.6, 10, 1.01],
    ] as const) {
      const { steps } = of(variant);
      expect(steps.length / seconds, variant).toBeCloseTo(perSecond, 0);
      expect((steps.at(-1) as Step).at, variant).toBeLessThan(seconds * 1_000);
      expect((steps.at(-1) as Step).at, variant).toBeGreaterThan(seconds * 990);
      // Hardly an address comes twice in so short a time.
      expect(steps.length / clients(steps).size, variant).toBeLessThan(spreading);
    }
  });

  it("spreads the squeezed attacks over addresses as the published ones were", () => {
    for (const [variant, perAddress] of [
      ["ten minutes, routers, 3 per address", 3],
      ["ten minutes, homes, 5 per address", 5],
      ["ten minutes, data centres, 30 per address", 30],
    ] as const) {
      const { steps } = of(variant);
      expect(steps.length / clients(steps).size, variant).toBe(perAddress);
    }
    const addresses = clients(of("ten minutes, homes, 5 per address").steps);
    expect(new Set([...addresses].map(network)).size).toBe(addresses.size);
  });

  it("hides the 4-day attack among real logins, as many and ten times as many", () => {
    const attempts = (steps: readonly Step[], victim: boolean) =>
      (steps as HttpStep[]).filter((step) => String(step.body).includes("victim-") === victim);
    for (const [variant, times] of [
      ["4 days, 18,300 addresses, among as many real logins: two minutes of it", 1],
      ["4 days, 18,300 addresses, among ten times as many real logins: two minutes of it", 10],
    ] as const) {
      const { steps } = of(variant);
      const [stolen, real] = [attempts(steps, true), attempts(steps, false)];
      expect(stolen.length / 120, variant).toBeCloseTo(1.61, 1);
      expect(real.length / stolen.length, variant).toBeCloseTo(times, 1);
      const right = real.filter((step) => String(step.body).includes('"right"')).length;
      expect(right / real.length, variant).toBeGreaterThan(0.65);
      expect(right / real.length, variant).toBeLessThan(0.85);
    }
  });

  it("makes accounts at the pace of published cases", () => {
    const forty = of("one address, 40 in half an hour").steps;
    expect([forty.length, clients(forty).size]).toEqual([40, 1]);
    expect((forty.at(-1) as Step).at).toBeLessThan(30 * 60_000);
    const { steps } = of("homes, 476 an hour: twenty minutes of it");
    expect(steps.length / (20 / 60)).toBeCloseTo(476, -1);
    // 79 % of the accounts that researchers bought had an address of their own.
    expect(clients(steps).size / steps.length).toBeGreaterThan(0.79);
  });

  it("marks what its source does not give: only three pieces of published attacks are wholly theirs", () => {
    const paced = [
      "credential-stuffing",
      "scraping",
      "enumeration",
      "api-probing",
      "fake-accounts",
      "replayed-request",
    ];
    const published = attacks.filter(({ pack, source }) => paced.includes(pack) && !source.includes("own choice"));
    expect([...new Set(published.map((session) => session.variant))]).toEqual([
      "6 days, 2.2 million homes: a minute of it",
      "4 days, 91 million homes: ten seconds of it",
      "19 hours, 500,000 homes: ten seconds of it",
    ]);
  });

  it("sends lodash paths in more spellings than the well-known one", () => {
    const bodies = attacks
      .filter((session) => session.pack === "known-exploit")
      .map(({ steps }) => String((steps.at(-1) as HttpStep).body ?? ""));
    for (const path of ['["__proto__","polluted"]', '"__proto__[polluted]"', '"a.__proto__.polluted"']) {
      expect(bodies.some((body) => body.includes(`"path":${path}`))).toBe(true);
    }
  });

  it("has enough benign sessions for each pack to show a mistake, half of the visits on each target", () => {
    expect(benign).toHaveLength(VISITS + PAGE_REPORTS);
    const visits = benign.filter(({ steps }) => steps[0]?.kind === "http");
    expect(visits).toHaveLength(VISITS);
    for (const on of ["shop", "plain"]) {
      expect(visits.filter((session) => session.target === on).length / VISITS).toBeCloseTo(0.5, 1);
    }
    const outcomes = benign.map(({ persona, target, madeFor, steps }) => ({
      persona,
      target,
      madeFor,
      kinds: steps.map((step) => step.kind),
      rules: [],
    }));
    const { packs } = count(CORPUS_VERSION, [], outcomes);
    const madeFor = (pack: string) => benign.filter((session) => session.madeFor === pack).length;
    expect(madeFor("credential-stuffing")).toBe(3_280);
    expect(madeFor("enumeration")).toBe(734);
    expect(madeFor("canary-use")).toBe(100);
    expect(madeFor("scraping")).toBe(306);
    expect(madeFor("fake-accounts")).toBe(1_262);
    expect(madeFor("replayed-request")).toBe(421);
    for (const pack of PACK_IDS) {
      // The visits of an ordinary day, and those made for the pack.
      if (PACKS[pack].evidence === "http" && PACKS[pack].on.length === 2)
        expect(packs[pack].benign, pack).toBe(3_000 + madeFor(pack));
      else if (PACKS[pack].evidence === "http") expect(packs[pack].benign, pack).toBe(1_500 + madeFor(pack));
      else expect(packs[pack].benign, pack).toBeGreaterThanOrEqual(MIN_BENIGN_SESSIONS);
    }
  });

  it("holds the benign traffic that looks like an attack", () => {
    const personas = new Set(benign.map((session) => session.persona));
    for (const persona of [
      "forgot the password",
      "expired tab",
      "writer",
      "crawler",
      "partner's export",
      "monitor",
      "page report, translated",
      "flash sale",
      "app, signed out",
      "app with an old password",
      "page with lost pictures",
      "page that waits for a deleted job",
      "old link to a moved article",
      "crawler, moved articles",
      "partner's export of an old list",
      "error report with a line of the bundle",
      "post that quotes the bundle",
      "search engine's crawler",
      "visitor of a map",
      "viewer of a film",
      "screen on a wall",
      "class, one address",
      "newcomer of a sale",
      "newcomer of an advertisement",
      "import of users",
      "order, connection broke",
      "cart, connections broke",
      "cart, seven times over",
      "cart, a proxy tried again",
      "cart, the answer was lost",
    ]) {
      expect(personas).toContain(persona);
    }
    const files = benign.flatMap(({ steps }) => steps.flatMap((step) => (step.kind === "attest" ? [step.files] : [])));
    expect(new Set(files)).toEqual(new Set(["registered", "some-skipped"]));
    // An office and a carrier: many people behind few networks.
    const office = benign.filter((session) => session.persona.startsWith("office") && session.target === "shop");
    expect(office).toHaveLength(80);
    expect(new Set(office.flatMap((session) => [...clients(session.steps)].map(network))).size).toBe(1);
  });

  /** The most networks of a persona whose requests to `path` failed within five minutes on one target, and the share. */
  function wave(who: string, on: string, path: string, failed: (step: HttpStep) => boolean) {
    const requests = benign.flatMap(({ persona, target, start, steps }) =>
      steps.flatMap((step) =>
        persona === who && target === on && step.kind === "http" && step.method === "POST" && step.path === path
          ? [{ at: start + step.at, network: network(step.client), failed: failed(step) }]
          : [],
      ),
    );
    let most = { networks: 0, share: 0 };
    for (const { at } of requests) {
      const window = requests.filter((other) => other.at >= at && other.at < at + 300_000);
      const networks = new Set(window.filter((one) => one.failed).map((one) => one.network)).size;
      if (networks > most.networks)
        most = { networks, share: window.filter((one) => one.failed).length / window.length };
    }
    return most;
  }

  it("holds a flash sale: more than a hundred networks fail to log in within five minutes, and most people get in", () => {
    for (const on of ["shop", "plain"]) {
      const { networks, share } = wave("flash sale", on, "/api/login", (step) => String(step.body).includes('"wrong"'));
      expect(networks, on).toBeGreaterThan(110);
      expect(share, on).toBeLessThan(0.35);
    }
  });

  it("holds an app whose sessions all ended at once: every refresh of more than a hundred networks is refused", () => {
    for (const on of ["shop", "plain"]) {
      expect(wave("app, signed out", on, "/api/session/refresh", () => true).networks, on).toBeGreaterThan(110);
    }
  });

  it("holds apps that try an old password every hour: only the hours before tell them from an attack", () => {
    for (const on of ["shop", "plain"]) {
      const logins = benign
        .filter((session) => session.target === on)
        .flatMap(({ start, steps }) =>
          steps.flatMap((step) =>
            step.kind === "http" && step.path === "/api/login" && step.method === "POST"
              ? [{ at: start + step.at, network: network(step.client), wrong: String(step.body).includes('"wrong"') }]
              : [],
          ),
        );
      const hours = Array.from({ length: 8 }, (_, hour) => {
        const now = logins.filter(({ at }) => at >= hour * 3_600_000 && at < hour * 3_600_000 + 300_000);
        const failed = new Set(now.filter(({ wrong }) => wrong).map((one) => one.network));
        const right = new Set(now.filter(({ wrong }) => !wrong).map((one) => one.network));
        return { failed: failed.size, share: failed.size / new Set([...failed, ...right]).size };
      });
      // More networks than the rule asks for, and in the morning nearly nobody else; but never many more than before.
      expect(hours.filter(({ failed, share }) => failed > 100 && share > 0.9).length, on).toBeGreaterThanOrEqual(2);
      expect(hours[0]?.failed, on).toBeLessThan(90);
      for (const [n, { failed }] of hours.entries()) {
        if (n > 0) expect(failed / (hours[n - 1]?.failed ?? 0), `${on} ${n}`).toBeLessThan(2);
      }
    }
  });

  it("holds newcomers who make more accounts in ten minutes than an attack does, and look around before or after", () => {
    const made = (persona: string, on: string) =>
      benign
        .filter((session) => session.persona === persona && session.target === on)
        .map(({ start, steps }) => {
          const at = steps.findIndex((step) => step.kind === "http" && String(step.body).includes("new-"));
          return { at: start + (steps[at]?.at ?? 0), first: at === 0, alone: steps.length === 1, steps };
        });
    for (const on of ["shop", "plain"]) {
      const sale = made("newcomer of a sale", on);
      const advertised = made("newcomer of an advertisement", on);
      for (const newcomers of [sale, advertised]) {
        expect(new Set(newcomers.flatMap(({ steps }) => [...clients(steps)].map(network))).size).toBe(300);
        const times = newcomers.map(({ at }) => at);
        expect(Math.max(...times) - Math.min(...times)).toBeLessThan(11 * 60_000);
      }
      expect(sale.every(({ first }) => !first)).toBe(true);
      // They come from the advertisement straight to the form, and a few leave after it.
      expect(advertised.every(({ first }) => first)).toBe(true);
      const left = advertised.filter(({ alone }) => alone).length;
      expect(left).toBeGreaterThan(10);
      expect(left).toBeLessThan(60);
      const pupils = made("class, one address", on);
      expect([pupils.length, new Set(pupils.flatMap(({ steps }) => [...clients(steps)])).size]).toEqual([30, 1]);
    }
  });

  it("holds a walk that asks for its own object in twice as many spellings as it walks over objects", () => {
    const walk = attacks.find(({ variant }) => variant.includes("never spelled the same"));
    const paths = ((walk?.steps ?? []) as HttpStep[]).map((step) => step.path);
    const own = paths.filter((path) => decodeURIComponent(path).toLowerCase() === "/api/notes/1001");
    expect([paths.length, own.length, new Set(own).size]).toEqual([600, 400, 400]);
  });

  it("holds pages and machines that ask for many objects that are not there", () => {
    const missing = (persona: string) =>
      benign
        .filter((session) => session.persona === persona)
        .map(({ steps }) => new Set((steps as HttpStep[]).map((step) => step.path)).size);
    expect(Math.min(...missing("page with lost pictures"))).toBeGreaterThan(40);
    expect(missing("page that waits for a deleted job")).toEqual(Array.from({ length: 10 }, () => 1));
    expect(missing("crawler, moved articles")).toEqual([400, 400]);
    // Before the crawler comes, others have followed links to the same articles for an hour.
    const crawler = benign.find((session) => session.persona === "crawler, moved articles");
    const before = benign.filter(
      ({ persona, target, start }) =>
        persona === "old link to a moved article" &&
        target === crawler?.target &&
        start < crawler.start &&
        start > crawler.start - 3_600_000,
    );
    expect(before.length).toBeGreaterThan(3);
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
  const visit = (over: Partial<BenignOutcome> = {}): BenignOutcome => ({
    persona: "visitor",
    target: "shop",
    kinds: ["http"],
    rules: [],
    ...over,
  });

  it("finds an attack only by a rule of its own pack; another rule's Incident is noticed", () => {
    const attacks = [
      attack({}),
      attack({ rules: ["blocked-burst"] }),
      attack({ rules: [] }),
      attack({ target: "plain" }),
      attack({ pack: "scraping", rules: ["blocked-burst"] }),
    ];
    const counts = count(1, attacks, []);
    expect(counts.packs["canary-use"].variants).toEqual({ v: "1/3", "v (no Rule)": "1/1" });
    expect(counts.packs.scraping.variants).toEqual({ v: "0/1" });
    expect(counts.packs.clone.variants).toEqual({});
    const { lines } = report(counts, attacks, { decision: "D-1", recorded: "2026-12-22", ...counts });
    expect(lines).toContainEqual(expect.stringMatching(/^canary-use: recall 50 % \(2 of 4 found, 3 noticed/));
  });

  it("counts for each pack only the benign sessions a rule of it could flag", () => {
    const page = { kinds: ["beacon", "attest"] as const, persona: "page report" };
    const { packs } = count(
      1,
      [],
      [
        visit(),
        visit({ rules: ["blocked-burst", "failed-signin-burst"] }),
        visit({ target: "plain", rules: ["failed-signin-burst"] }),
        visit({ target: "plain" }),
        visit(page),
        visit({ ...page, persona: "translated", rules: ["clone-origin"] }),
      ],
    );
    expect(packs["credential-stuffing"]).toMatchObject({ benign: 4, flagged: { visitor: 2 } });
    expect(packs["api-probing"]).toMatchObject({ benign: 2, flagged: { visitor: 1 } });
    expect(packs["fake-accounts"]).toMatchObject({ benign: 4, flagged: {} });
    expect(packs.clone).toMatchObject({ benign: 2, flagged: { translated: 1 } });
    expect(packs["tampered-client"]).toMatchObject({ benign: 2, flagged: {} });
    // A pack that flags what it "cannot" flag is defined wrongly: its rate would come out too low.
    expect(() => count(1, [], [visit({ target: "plain", rules: ["blocked-burst"] })])).toThrow(/unable to flag/);
  });

  it("counts a session made to test one pack for that pack alone, unless another one flags it", () => {
    const sale = (rules: BenignOutcome["rules"] = []) =>
      visit({ persona: "flash sale", madeFor: "credential-stuffing", rules });
    const { packs } = count(1, [], [visit(), sale(), sale(["exploit-attempt"]), sale(["distributed-stuffing"])]);
    expect(packs["credential-stuffing"]).toMatchObject({ benign: 4, flagged: { "flash sale": 1 } });
    expect(packs["known-exploit"]).toMatchObject({ benign: 2, flagged: { "flash sale": 1 } });
    expect(packs["api-probing"]).toMatchObject({ benign: 1, flagged: {} });
  });

  it("prints the counts for the gate last, and exits 1 whenever they are not the baseline's", () => {
    const [found, missed] = [[attack({})], [attack({ rules: [] })]];
    const [good, bad] = [count(1, found, [visit()]), count(1, missed, [visit()])];
    const baseline: DetectionBaseline = { decision: "D-1", recorded: "2026-12-22", ...good };
    const same = report(good, found, baseline);
    expect(same.exitCode).toBe(0);
    expect(same.lines.at(-1)).toBe(`GATE-RESULT ${JSON.stringify(good)}`);
    expect(same.lines.join("\n")).not.toMatch(/BASELINE|better/);
    const worse = report(bad, missed, baseline);
    expect(worse.exitCode).toBe(1);
    expect(worse.lines).toContain("WORSE THAN THE BASELINE  canary-use: v: found 1/1 → 0/1");
    const better = report(good, found, { ...baseline, ...bad });
    expect(better.exitCode).toBe(1);
    expect(better.lines).toContainEqual(expect.stringMatching(/^better: .*--write-baseline.*canary-use: v/));
  });

  it("writes a baseline only for a decision that is named", () => {
    expect(newBaselineDecision([])).toBeNull();
    expect(newBaselineDecision(["--write-baseline", "D-283"])).toBe("D-283");
    for (const args of [
      ["--write-baseline"],
      ["--write-baseline", "yes"],
      ["D-283"],
      ["--write-baseline", "D-1", "x"],
    ]) {
      expect(() => newBaselineDecision(args), args.join(" ")).toThrow(/Usage/);
    }
  });
});

describe("the baseline", () => {
  it("is of this corpus, and its decision is in the log", () => {
    const baseline = JSON.parse(read(DETECTION_BASELINE)) as DetectionBaseline;
    expect(baseline.corpusVersion).toBe(CORPUS_VERSION);
    expect(Object.keys(baseline.packs)).toEqual(PACK_IDS);
    expect(read("MEMORY.md")).toContain(`| ${baseline.decision} |`);
  });
});
