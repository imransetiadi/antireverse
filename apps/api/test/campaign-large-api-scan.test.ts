import { CAMPAIGN_SCAN_LIMITS, type CampaignAccount, type CampaignEndpoint } from "@antireverse/protocol";
import { describe, expect, it } from "vitest";
import { type FakeAnswer, scan } from "./campaign-scan-helpers.ts";

// Slice 59: a usual API — half of its endpoints are lists with two parameters, half are records — is tested fully up
// to ninety endpoints, eighty with two test accounts, and a small one takes few requests. Up to ten more only the
// operators of slice 60 are left out, which come last (D-474).

const json = (value: unknown, status = 200): FakeAnswer => ({ status, body: JSON.stringify(value) });
const ACCOUNTS: CampaignAccount[] = [
  { header: "authorization", value: "Bearer made-up-token-of-a-1" },
  { header: "authorization", value: "Bearer made-up-token-of-b-2" },
];

/**
 * `open`: every n-th resource needs no sign-in, none at 0. The last list puts its value into a database query. `leaks`:
 * the kinds of which B may read a record of A.
 */
function usualApi(endpoints: number, open: number, leaks: (n: number) => boolean = () => false) {
  const kinds = Array.from(
    { length: endpoints / 2 },
    (_, n) => `res${String.fromCharCode(97 + (n % 26))}${String.fromCharCode(97 + Math.floor(n / 26))}`,
  );
  const secured = (n: number): boolean => open === 0 || n % open !== 0;
  const listed: CampaignEndpoint[] = kinds.flatMap((kind, n) => [
    { path: `/v1/${kind}`, query: [{ name: "q", example: "thing" }, { name: "sort" }], secured: secured(n) },
    { path: `/v1/${kind}/${100 + n}`, secured: secured(n) },
  ]);
  /** What `name LIKE '%…%'` finds: a condition is run where the value is put into the query. */
  const finds = (value: string, weak: boolean): boolean => {
    const [, text, one = "", other = ""] = /^(\w*)%' AND '(\w+)' > '(\w+)$/.exec(value) ?? [];
    return weak && text !== undefined ? "thing".includes(text) && one > other : "thing".includes(value);
  };
  const answer = (asked: string, _n: number, headers: Readonly<Record<string, string>>): FakeAnswer => {
    const url = new URL(asked, "https://target.example");
    const [, , kind = "", id] = url.pathname.split("/");
    const n = kinds.indexOf(kind);
    if (n === -1) return json({ error: "not found" }, 404);
    const who = ACCOUNTS.findIndex(({ value }) => value === headers.authorization);
    if (secured(n) && who === -1) return json({ error: "sign in" }, 401);
    const own = 100 + n + (secured(n) ? 5000 * who : 0);
    if (id !== undefined)
      return Number(id) === own || (Number(id) === 100 + n && leaks(n))
        ? json({ id: Number(id), name: `thing ${id}`, kind })
        : json({}, 404);
    const found = finds(url.searchParams.get("q") ?? "", n === kinds.length - 1);
    return json({ data: found ? [own, own + 1000].map((one) => ({ id: one, name: `thing ${one}`, kind })) : [] });
  };
  return { listed, answer, secured, last: `/v1/${kinds.at(-1)}` };
}

describe("a large API (slice 59)", () => {
  it.each([
    [90, "open to everybody", 1, 0, true],
    [90, "behind the sign-in, one test account", 4, 1, true],
    // Every list and every record is asked for once more, as the other account.
    [80, "behind the sign-in, two test accounts", 4, 2, true],
    [100, "open to everybody, but for the operators", 1, 0, false],
    [100, "behind the sign-in, one test account, but for the operators", 4, 1, false],
    [90, "behind the sign-in, two test accounts, but for the operators", 4, 2, false],
  ])("of %i endpoints is tested to its last value: %s", async (endpoints, _, open, accounts, whole) => {
    const kinds = endpoints / 2;
    const last = Array.from({ length: kinds }, (_, n) => n).findLast((n) => open === 0 || n % open !== 0) ?? 0;
    // The last record that nobody but A may read is open to B.
    const api = usualApi(endpoints, open, (n) => n === last);
    const result = await scan(api.answer, {
      endpoints: api.listed,
      ...(accounts === 0 ? {} : { accounts: ACCOUNTS.slice(0, accounts) }),
    });
    expect(result.end).toBe("checks_complete");
    expect(result.coverage.untested.budget).toBe(0);
    // Each list has one value with an example: where the budget ends before its operators, the report counts it.
    const withOperators = new Set(
      result.targets.filter((one) => one.includes("%5B%24")).map((one) => one.split("?")[0] as string),
    );
    if (whole) {
      expect(result.coverage.partly).toBeUndefined();
      expect(withOperators.size).toBe(endpoints / 2);
    } else {
      expect(result.coverage.partly).toBeGreaterThanOrEqual(endpoints / 2 - withOperators.size);
      expect(result.state.checks.get("operator_accepted")).toBe("inconclusive");
      expect(result.state.checks.get("value_in_query")).toBe("reported");
    }
    const behind = Array.from({ length: kinds }, (_, n) => n).filter(api.secured).length;
    if (accounts > 0) expect(result.coverage.accounts).toMatchObject({ opened: 2 * behind, uncompared: 0 });
    if (accounts === 2) {
      expect(result.coverage.accounts?.compared).toBe(behind);
      expect(result.findings.filter((finding) => finding.class === "object_access_crossed")).toMatchObject([
        { path: api.listed[2 * last + 1]?.path, state: "confirmed" },
      ]);
    }
    expect(result.targets.length).toBeLessThan(CAMPAIGN_SCAN_LIMITS.requestsMax);
    expect(result.findings.filter((finding) => finding.class === "value_in_query")).toMatchObject([
      { path: api.last, state: "confirmed" },
    ]);
    // The second parameter of the last list but one: the last value there is to try.
    const before = api.listed.at(-4)?.path as string;
    const tried = result.targets.map((one) => decodeURIComponent(one)).filter((one) => one.startsWith(`${before}?`));
    expect(tried.some((one) => /sort=.* AND /.test(one))).toBe(true);
  });

  /** The first request of each kind: conditions, files, templates, operators. */
  const kindOf = (asked: string): "sql" | "file" | "template" | "operator" | null => {
    const one = decodeURIComponent(asked);
    if (one.includes(" AND ")) return "sql";
    if (one.includes("os-release")) return "file";
    if (one.includes("29*31")) return "template";
    return one.includes("[$") ? "operator" : null;
  };

  it("the tests of slice 60 come after every SQL condition, in an order of their own (D-475, D-476)", async () => {
    // Each of its twenty lists repeats what it was asked.
    const listed = usualApi(40, 1).listed.filter(({ query = [] }) => query.length > 0);
    const result = await scan((asked) => ({ body: JSON.stringify({ id: 1, asked: decodeURIComponent(asked) }) }), {
      endpoints: [...listed, { path: "/v1/download", query: [{ name: "file" }] }],
    });
    const kinds = result.targets.map(kindOf).filter((kind) => kind !== null);
    const order = kinds.filter((kind, n) => kind !== kinds[n - 1]);
    expect(order).toEqual(["sql", "file", "template", "operator", "template"]);
    expect(kinds.indexOf("operator") - kinds.indexOf("template")).toBe(40);
    // Two parameters of each list and one of the download, four signs each.
    expect(kinds.filter((kind) => kind === "template")).toHaveLength(4 * 41);
  });

  it.each([
    [80, ["lang"]],
    [60, ["lang", "view"]],
    [100, []],
  ])(
    "no SQL condition is lost to them: %i endpoints that repeat every value and name files %j",
    async (endpoints, names) => {
      const api = usualApi(endpoints, 1);
      const more = names.map((name) => ({ name, example: "en" }));
      const result = await scan(
        (asked, n, headers) => {
          const answer = api.answer(asked, n, headers);
          const said = new URL(asked, "https://target.example").searchParams.get("q");
          if (said === null || answer.status !== 200) return answer;
          return json({ ...JSON.parse(answer.body as string), search: `Results for ${said}` });
        },
        { endpoints: api.listed.map((one) => ({ ...one, query: [...(one.query ?? []), ...more] })) },
      );
      expect(result.findings.filter((finding) => finding.class === "value_in_query")).toMatchObject([
        { path: api.last },
      ]);
      const kinds = result.targets.map(kindOf);
      const first = kinds.findIndex((kind) => kind !== null && kind !== "sql");
      if (first !== -1) expect(kinds.lastIndexOf("sql")).toBeLessThan(first);
    },
  );

  it("a check whose turn never came for every value is not clean", async () => {
    const paths = Array.from({ length: 150 }, (_, n) => `/v1/kind${String.fromCharCode(97 + (n % 26))}${n}`);
    const result = await scan((asked) => ({ body: JSON.stringify({ id: 1, asked: decodeURIComponent(asked) }) }), {
      endpoints: paths.map((path) => ({ path, query: [{ name: "file", value: "a" }] })),
    });
    const kinds = result.targets.map(kindOf);
    for (const [kind, name] of [
      ["file", "file_outside_folder"],
      ["template", "template_evaluated"],
      ["operator", "operator_accepted"],
    ] as const)
      expect(result.state.checks.get(name), kind).toBe(kinds.includes(kind) ? "inconclusive" : undefined);
    expect(result.coverage.partly).toBeGreaterThan(0);
  });

  it.each([
    [60, 2],
    // More than the first round takes.
    [170, 1],
  ])(
    "of %i endpoints that all want a sign-in is asked for as A to its last one, with %i accounts",
    async (endpoints, given) => {
      const api = usualApi(endpoints, 0);
      const result = await scan(api.answer, { endpoints: api.listed, accounts: ACCOUNTS.slice(0, given) });
      expect(result.coverage.accounts).toMatchObject({
        opened: endpoints,
        uncompared: 0,
        compared: given === 2 ? endpoints / 2 : 0,
      });
    },
  );

  it("too large for the budget still has records of A asked for as B, and values tested (D-457)", async () => {
    const every = usualApi(200, 4, () => true);
    // As many again, which only the target's API description names.
    const more = usualApi(400, 4, () => true);
    const described = JSON.stringify({
      openapi: "3.1.0",
      paths: Object.fromEntries(more.listed.slice(200).map(({ path }) => [path, { get: {} }])),
    });
    for (const [answer, description] of [
      [every.answer, "{}"],
      [more.answer, described],
    ] as const) {
      const result = await scan(
        (asked, n, headers) => (asked === "/openapi.json" ? { body: description } : answer(asked, n, headers)),
        { endpoints: every.listed, accounts: ACCOUNTS },
      );
      expect(result.end).toBe("checks_complete");
      const crossed = result.findings.filter((finding) => finding.class === "object_access_crossed");
      expect(crossed.length).toBeGreaterThan(20);
      const quoted = result.targets.map((one) => decodeURIComponent(one)).filter((one) => /=[^&]*'(?:&|$)/.test(one));
      expect(quoted.length).toBeGreaterThan(50);
      expect(result.targets.length).toBeGreaterThan(700);
    }
  });

  it("says how many endpoints were requested but not given every test (D-459)", async () => {
    const api = usualApi(200, 1);
    const result = await scan(api.answer, { endpoints: api.listed });
    expect(result.end).toBe("checks_complete");
    expect(result.coverage).toMatchObject({ tested: 200, untested: { budget: 0 } });
    // A test of a value was left out for every list whose conditions were never sent.
    const lists = api.listed.filter(({ query = [] }) => query.length > 0).map(({ path }) => path);
    const tried = lists.filter((path) =>
      result.targets.some((one) => one.startsWith(`${path}?`) && decodeURIComponent(one).includes(" AND ")),
    );
    expect(result.coverage.partly).toBeGreaterThanOrEqual(lists.length - tried.length);
    expect(result.coverage.partly).toBeLessThanOrEqual(200);
  });

  it("an endpoint that got its first request late is tested like the others", async () => {
    // 310 pages that the budget reaches in two rounds; the value of the last one is put into a query.
    const names = Array.from({ length: 310 }, (_, n) => `/p${String.fromCharCode(97 + (n % 26))}${n}`);
    const paths = Object.fromEntries(
      names.slice(200).map((path) => [
        path,
        {
          get: {
            parameters: [{ name: "q", in: "query", required: true, example: "thing", schema: { type: "string" } }],
          },
        },
      ]),
    );
    const result = await scan(
      (asked) => {
        const [path = "", query = ""] = asked.split("?");
        if (path === "/openapi.json") return json({ openapi: "3.1.0", paths });
        if (!names.includes(path)) return json({}, 404);
        return path === names.at(-1) && decodeURIComponent(query).includes("'")
          ? { status: 500, body: "ERROR: unterminated quoted string at or near" }
          : json({ ok: true });
      },
      { endpoints: names.slice(0, 200).map((path) => ({ path, query: [] })) },
    );
    expect(result.findings.filter((finding) => finding.class === "database_error")).toMatchObject([
      { path: names.at(-1) },
    ]);
  });

  it("a small one takes the requests that it took before", async () => {
    const api = usualApi(20, 4);
    const result = await scan(api.answer, { endpoints: api.listed });
    expect(result.end).toBe("checks_complete");
    expect(result.targets.length).toBeLessThan(120);
  });
});
