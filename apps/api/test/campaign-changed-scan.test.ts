import { CAMPAIGN_SCAN_ACCOUNT_LIMITS, type CampaignAccount } from "@antireverse/protocol";
import { describe, expect, it } from "vitest";
import { type FakeAnswer, type ScanOptions, scan } from "./campaign-scan-helpers.ts";

// Slice 66: a changed copy of a credential that is accepted now and then says that a cache answered, not that nobody
// looks at the credential. Small APIs, through the real gate.

const A: CampaignAccount = { header: "authorization", value: "Bearer made-up-token-of-a-1" };
const none: FakeAnswer = { status: 404, body: '{"error":"not found"}' };
const denied: FakeAnswer = { status: 401, body: '{"error":"sign in first"}' };
const dataOf = (path: string): FakeAnswer => ({ body: JSON.stringify({ balance: 1200, currency: "EUR", page: path }) });

type Who = "A" | "changed" | "stranger";
/** Its answer, or undefined: that of an API that checks every credential. */
type Over = (who: Who, times: number, path: string, n: number) => FakeAnswer | null | undefined;
const run = (over: Over, paths = ["/ledger"], options: ScanOptions = {}) => {
  // Counted from the first changed copy on, for each path.
  const times = new Map<string, number>();
  return scan(
    (path, n, headers) => {
      if (!paths.includes(path)) return none;
      const sent = headers.authorization;
      const who = sent === undefined ? "stranger" : sent === A.value ? "A" : "changed";
      const started = times.has(`changed ${path}`) || who === "changed";
      const count = started ? (times.get(`${who} ${path}`) ?? 0) + 1 : 0;
      if (started) times.set(`${who} ${path}`, count);
      const answer = over(who, count, path, n);
      return answer === undefined ? (who === "A" ? dataOf(path) : denied) : answer;
    },
    { endpoints: paths.map((path) => ({ path })), queries: "none", accounts: [A], ...options },
  );
};
type Run = Awaited<ReturnType<typeof run>>;
const NAMES = ["credential_not_checked", "personal_answer_cacheable"];
const found = (result: Run) =>
  result.findings.filter((one) => NAMES.includes(one.class)).map((one) => [one.class, one.path, one.state]);
const check = (result: Run) => result.state.checks.get("credential_not_checked");
/** Who asked, from the first changed copy on. The last one is account A: whether its credential works still. */
const asked = (result: Run, path = "/ledger") => {
  const all = result.rows.filter((row) => row.target === path).map((row) => row.account ?? "stranger");
  return all.slice(all.indexOf("changed"));
};
const nobodyLooks: Over = (who, _times, path) => (who === "stranger" ? undefined : dataOf(path));

describe("a credential that nobody checks (SC-12)", () => {
  it("is accepted three times, with a stranger refused in between (D-540)", async () => {
    const result = await run(nobodyLooks);
    expect(found(result)).toEqual([["credential_not_checked", "/ledger", "confirmed"]]);
    expect(asked(result)).toEqual(["changed", "stranger", "changed", "stranger", "changed", "A"]);
    expect(check(result)).toBe("reported");
  });

  it.each([1, 2])("accepted %i times and refused then: no Finding, and nothing is known", async (most) => {
    const result = await run((who, times, path) => (who === "changed" && times <= most ? dataOf(path) : undefined));
    expect(found(result)).toEqual([]);
    expect(check(result)).toBe("inconclusive");
  });

  it("that is what the report says of the check, though other endpoints refuse the changed copy", async () => {
    for (const odd of ["/ledger", "/orders", "/contacts"]) {
      const result = await run(
        (who, times, path) => (who === "changed" && path === odd && times === 1 ? dataOf(path) : undefined),
        ["/ledger", "/orders", "/contacts"],
      );
      expect(found(result), odd).toEqual([]);
      expect(check(result), odd).toBe("inconclusive");
    }
  });

  it("one endpoint that does not check is a Finding, whatever the others say", async () => {
    for (const open of ["/ledger", "/orders", "/contacts"]) {
      const result = await run(
        (who, times, path) =>
          who === "changed" && (path === open || (path !== "/orders" && times === 1)) ? dataOf(path) : undefined,
        ["/ledger", "/orders", "/contacts"],
      );
      expect(found(result), open).toEqual([["credential_not_checked", open, "confirmed"]]);
      expect(check(result), open).toBe("reported");
    }
  });

  it.each([
    ["no answer", null],
    ["a failure of what stands in front", { status: 503, body: "{}" }],
    ["an error", { status: 500, body: "{}" }],
  ] as const)(
    "%s says neither yes nor no: before the second acceptance there is no Finding, after it one that is unverified (D-541)",
    async (_name, answer) => {
      for (const [odd, at] of [
        ["stranger", 1],
        ["changed", 2],
        ["stranger", 2],
        ["changed", 3],
      ] as const) {
        const result = await run((who, times, path) =>
          who === odd && times === at ? answer : who === "stranger" ? undefined : dataOf(path),
        );
        const accepted = at === 2 && odd === "stranger" ? true : at === 3;
        const expected = accepted ? [["credential_not_checked", "/ledger", "unverified"]] : [];
        expect(found(result), `${odd} ${at}`).toEqual(expected);
        expect(check(result), `${odd} ${at}`).toBe(accepted ? "reported" : "inconclusive");
      }
    },
  );

  it("where time ends, two that were accepted leave the Finding there, unverified, and one does not (D-541)", async () => {
    const seen = new Set<string>();
    // Slower and slower answers: at some of them the time ends between two of the requests.
    for (let takes = 64_000; takes <= 160_000; takes += 1000) {
      const result = await run(nobodyLooks, ["/ledger"], { takes });
      const sent = result.rows.filter((row) => row.account === "changed").length;
      const strangers = asked(result).filter((who) => who === "stranger").length;
      const state = found(result)[0]?.[2] ?? "none";
      expect(state, `${takes}`).toBe(sent < 2 ? "none" : sent === 2 ? "unverified" : "confirmed");
      if (sent > 0) expect(check(result), `${takes}`).toBe(sent < 2 ? "inconclusive" : "reported");
      if (sent > 0) seen.add(`${sent} ${strangers} ${state}`);
    }
    expect(seen).toEqual(new Set(["1 0 none", "1 1 none", "2 1 unverified", "2 2 unverified", "3 2 confirmed"]));
  });
});

describe("a Campaign that is ended on the way to a proof (review, 2 and 3)", () => {
  const paths = ["/aaa", "/ledger"];
  /** The first endpoint refuses the changed copy, the second looks at no credential. */
  const second: Over = (who, times, path, n) => (path === "/ledger" ? nobodyLooks(who, times, path, n) : undefined);

  it.each([
    ["the owner stops it", (at: number): [Over, ScanOptions] => [second, { stopAfter: at }]],
    [
      "the target asks for a pause",
      (at: number): [Over, ScanOptions] => [
        (who, times, path, n) => (n >= at ? { status: 429, body: "{}" } : second(who, times, path, n)),
        {},
      ],
    ],
    ["its window closes", (at: number): [Over, ScanOptions] => [second, { closesIn: at }]],
  ])("%s: what stands is kept, unverified, and the check is never clean", async (_name, ending) => {
    const whole = await run(second, paths);
    const from = whole.rows.findIndex((row) => row.account === "changed" && row.target === "/ledger") + 1;
    const seen = new Set<string>();
    for (let at = from + 1; at <= from + 24; at++) {
      const [over, options] = ending(at);
      const result = await run(over, paths, options);
      const accepted = result.rows.filter((row) => row.target === "/ledger" && row.account === "changed").length;
      const state = found(result)[0]?.[2] ?? "none";
      seen.add(state);
      if (accepted === 0) continue;
      expect(check(result), `${at}`).toBe(state === "none" ? "inconclusive" : "reported");
      if (accepted > 2) expect(state, `${at}`).not.toBe("none");
    }
    expect(seen).toEqual(new Set(["none", "unverified", "confirmed"]));
  });
});

describe("an endpoint whose data changes (review, 4)", () => {
  const at = (n: number, every: number, phase: number): FakeAnswer => {
    const turn = Math.floor((n + phase) / every);
    return { body: JSON.stringify({ id: 7, name: "pump", state: `s${turn}`, load: 100 + turn, heat: 5 + turn }) };
  };

  it("is compared with what A gets then, not with what A got before", async () => {
    for (const every of [4, 5, 10])
      for (let phase = 0; phase < every; phase++) {
        const result = await run((who, _times, _path, n) => (who === "stranger" ? undefined : at(n, every, phase)));
        // Where it changes between A and the first copy, that one was no acceptance.
        const copies = result.rows.filter((row) => row.account === "changed").length;
        if (copies > 1)
          expect(
            found(result).map(([name]) => name),
            `${every} ${phase}`,
          ).toEqual([NAMES[0]]);
        else expect(found(result), `${every} ${phase}`).toEqual([]);
      }
  });

  it("other data that A does not get is a guest's, and a refusal", async () => {
    const guest = { body: '{"id":1,"name":"guest","state":"new","load":1,"heat":2}' };
    const result = await run((who, times, _path, n) => {
      if (who === "stranger") return undefined;
      return who === "changed" && times > 1 ? guest : at(n, 1000, 0);
    });
    expect(found(result)).toEqual([]);
    expect(check(result)).toBe("inconclusive");
  });
});

describe("a cache that does not look at who asks (D-542)", () => {
  const checksAll: Over = (who, _times, path) => (who === "A" ? dataOf(path) : undefined);
  /** It keeps a success for that many seconds; the scanner sends one request a second. */
  const cache = (seconds: number, api = checksAll): Over => {
    const keptAt = new Map<string, number>();
    return (who, times, path, n) => {
      if (n - (keptAt.get(path) ?? Number.NEGATIVE_INFINITY) <= seconds) return dataOf(path);
      const answer = api(who, times, path, n);
      if (answer !== undefined) keptAt.set(path, n);
      return answer;
    };
  };

  it("for one second: the cache is the Finding, not the credential", async () => {
    const result = await run(cache(1));
    expect(found(result)).toEqual([["personal_answer_cacheable", "/ledger", "confirmed"]]);
    expect(check(result)).toBe("inconclusive");
    expect(result.findings.find((one) => one.class === "personal_answer_cacheable")?.evidence).not.toHaveProperty(
      "account",
    );
    // The changed copy was accepted right after A. So A again, a stranger at once, and both once more.
    expect(asked(result)).toEqual(["changed", "stranger", "changed", "A", "stranger", "A", "stranger", "A"]);
  });

  it("for longer: a stranger has the answer of A without being asked for it again", async () => {
    for (const seconds of [4, 5, 10]) {
      const result = await run(cache(seconds));
      expect(found(result)[0]?.slice(0, 2), `${seconds}`).toEqual(["personal_answer_cacheable", "/ledger"]);
      expect(found(result), `${seconds}`).toHaveLength(1);
      expect(check(result), `${seconds}`).toBe("inconclusive");
    }
  });

  it("in front of an API that checks no credential: both are Findings (review, 1; D-543)", async () => {
    for (const seconds of [1, 2, 3]) {
      const result = await run(cache(seconds, nobodyLooks));
      expect(
        found(result)
          .map(([name]) => name)
          .sort(),
        `${seconds}`,
      ).toEqual([...NAMES].sort());
      expect(found(result), `${seconds}`).toContainEqual(["credential_not_checked", "/ledger", "confirmed"]);
    }
    // The second copy fills the cache for the stranger after it. Then two are refused in a row, and the copy is not.
    expect(asked(await run(cache(1, nobodyLooks)))).toEqual([
      "changed",
      "stranger",
      "changed",
      "stranger",
      "stranger",
      "stranger",
      "stranger",
      "changed",
      "A",
    ]);
  });

  it("other visitors who fill it: strangers get the data now and then, and the copy too", async () => {
    // Refused, given, refused, given …: never two in a row that are refused, and after ten nobody asks any more.
    const result = await run((who, times, path) =>
      who !== "stranger" || (times > 0 && times % 2 === 0) ? dataOf(path) : undefined,
    );
    expect(found(result).map(([name]) => name)).toEqual(["personal_answer_cacheable"]);
    expect(check(result)).toBe("inconclusive");
    // …and the repeat of the one that got the data.
    expect(asked(result).filter((who) => who === "stranger")).toHaveLength(11);
    expect(asked(result).filter((who) => who === "changed")).toHaveLength(2);
    // The copy is refused after two strangers who were: nobody but the visitors got the data.
    const visited = await run((who, times, path) =>
      who === "A" || (who === "changed" && times <= 2) || (who === "stranger" && times === 2)
        ? dataOf(path)
        : undefined,
    );
    expect(found(visited).map(([name]) => name)).toEqual(["personal_answer_cacheable"]);
    expect(check(visited)).toBe("inconclusive");
    expect(asked(visited).slice(-2)).toEqual(["changed", "A"]);
  });

  it("is looked for as well where the copy is refused the third time, and confirmed only by the same answer", async () => {
    const result = await run((who, times, path) =>
      (who === "changed" && times <= 2) || (who === "stranger" && times === 3) ? dataOf(path) : undefined,
    );
    expect(asked(result)).toEqual([
      "changed",
      "stranger",
      "changed",
      "stranger",
      "changed",
      "A",
      "stranger",
      "A",
      "stranger",
      "A",
    ]);
    expect(found(result)).toEqual([["personal_answer_cacheable", "/ledger", "unverified"]]);
  });

  it("is not looked for again where a stranger had the data already", async () => {
    // The first stranger has it, two are refused, and then the copy is.
    const result = await run((who, times, path) =>
      who === "A" || (who === "changed" && times === 1) || (who === "stranger" && times === 1)
        ? dataOf(path)
        : undefined,
    );
    expect(asked(result)).toEqual(["changed", "stranger", "stranger", "stranger", "stranger", "changed", "A"]);
    expect(found(result)).toEqual([["personal_answer_cacheable", "/ledger", "unverified"]]);
  });

  it("counts for the most Findings that there are of caches", async () => {
    const paths = Array.from({ length: 16 }, (_, n) => `/part${String.fromCharCode(97 + n)}/statement`);
    const headers = { "cache-control": "public, max-age=300" };
    // The three on which the copy is tried say nothing of caches.
    const tried = new Set(
      (await run(checksAll, paths)).rows.filter((row) => row.account === "changed").map((r) => r.target),
    );
    expect(tried.size).toBe(3);
    const result = await run(
      cache(1, (who, _times, path) =>
        who !== "A" ? undefined : { ...dataOf(path), ...(tried.has(path) ? {} : { headers }) },
      ),
      paths,
    );
    expect(found(result).filter(([, path]) => tried.has(path as string))).toHaveLength(3);
    expect(found(result)).toHaveLength(CAMPAIGN_SCAN_ACCOUNT_LIMITS.cacheableMax);
  });

  it("is no Finding where a stranger gets something else than A right after A", async () => {
    const guest = { body: '{"balance":3,"currency":"USD","page":"for guests"}' };
    const result = await run((who, times, path) => {
      if (who === "changed") return times === 1 ? dataOf(path) : undefined;
      return who === "stranger" && times === 2 ? guest : undefined;
    });
    expect(found(result)).toEqual([]);
  });

  it("three endpoints behind it: each cache is reported, no credential", async () => {
    const paths = ["/ledger", "/orders", "/contacts"];
    const result = await run(cache(1), paths);
    expect(found(result).sort()).toEqual(paths.map((path) => ["personal_answer_cacheable", path, "confirmed"]).sort());
  });

  it("no cache is reported where the stranger gets nothing right after A either", async () => {
    const result = await run((who, times, path) => (who === "changed" && times === 1 ? dataOf(path) : undefined));
    expect(asked(result)).toEqual(["changed", "stranger", "changed", "A", "stranger", "A"]);
    expect(found(result)).toEqual([]);
  });

  it("a budget that ends in between costs nothing but the answer", async () => {
    for (let takes = 64_000; takes <= 190_000; takes += 1000) {
      const result = await run(cache(1), ["/ledger"], { takes });
      expect(
        found(result).filter(([name]) => name === "credential_not_checked"),
        `${takes}`,
      ).toEqual([]);
    }
  });
});
