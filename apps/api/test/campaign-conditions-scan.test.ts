import { type CampaignAccount, type CampaignEndpoint, scanConditions } from "@antireverse/protocol";
import { PGlite } from "@electric-sql/pglite";
import { pg_trgm } from "@electric-sql/pglite/contrib/pg_trgm";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { CONDITION_ORDER } from "../src/campaign/conditions.ts";
import { type FakeAnswer, type ScanOptions, scan } from "./campaign-scan-helpers.ts";

// Slice 58: a value that becomes part of a database query, found without an error text. The queries here are put
// together from text and run by a real PostgreSQL in this process, through the real gate: whether a condition does
// what the ticket says is the database's word, not a stand-in's.

const json = (value: unknown, status = 200): FakeAnswer => ({ status, body: JSON.stringify(value) });
const none = json({ error: "not found" }, 404);
const page = (body: string): FakeAnswer => ({ headers: { "content-type": "text/html" }, body });
const escaped = (text: string) => text.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`).replace(/%/g, "&#37;");

/** Asked for as `/path?name=value`. */
type Route = (value: string, headers: Readonly<Record<string, string>>) => FakeAnswer | Promise<FakeAnswer>;
const target =
  (routes: Record<string, Route>) =>
  async (asked: string, _n: number, headers: Readonly<Record<string, string>>): Promise<FakeAnswer> => {
    const url = new URL(asked, "https://target.example");
    const route = routes[url.pathname];
    if (route !== undefined) return route([...url.searchParams.values()][0] ?? "", headers);
    const [, , kind, id] = url.pathname.split("/");
    const byId = routes[`/v1/${kind}/{id}`];
    return byId === undefined || id === undefined ? none : byId(decodeURIComponent(id), headers);
  };
const listed = (...paths: string[]): CampaignEndpoint[] =>
  paths.map((path) => {
    const [at = "", query] = path.split("?");
    const [name = "", value] = (query ?? "").split("=");
    return query === undefined ? { path: at } : { path: at, query: [{ name, ...(value ? { value } : {}) }] };
  });
const run = (routes: Record<string, Route>, paths: string[], options: ScanOptions = {}) =>
  scan(target(routes), { endpoints: listed(...paths), ...options });
const of = (result: Awaited<ReturnType<typeof run>>, name = "value_in_query") =>
  result.findings.filter((finding) => finding.class === name);
/** The values that were sent, as the target reads them. */
const values = (result: Awaited<ReturnType<typeof run>>) =>
  result.targets.map((one) => decodeURIComponent(one.includes("?") ? one.slice(one.indexOf("=") + 1) : one));

/** The first false condition in place of the 7 of `/v1/shelves/7`. */
const PATH_WITH_CONDITION = "/v1/shelves/900000010-900000002";

describe("a value in a query of a real database (SC-18)", () => {
  let db: PGlite;
  beforeAll(async () => {
    db = new PGlite({ extensions: { pg_trgm } });
    await db.exec(`
      CREATE EXTENSION pg_trgm;
      CREATE TABLE shelves (id int PRIMARY KEY, name text, kind text, tenant int);
      INSERT INTO shelves VALUES (7, 'red lamp', 'tools', 1), (8, 'blue lamp', 'tools', 1), (9, 'green chair', 'home', 1),
        (10, 'secret plan', 'tools', 2), (17, 'desk', '4', 1);
    `);
  });
  afterAll(async () => {
    await db.close();
  });

  /** The rows of a query that was put together from text; an error is hidden, as most applications do. */
  const rows = async (where: string, params: unknown[] = []) => {
    try {
      const { rows: found } = await db.query(
        `SELECT id, name FROM shelves WHERE ${where} AND tenant = 1 ORDER BY id`,
        params,
      );
      return found as { id: number; name: string }[];
    } catch {
      return null;
    }
  };
  const list = async (where: string, params?: unknown[]) => {
    const found = await rows(where, params);
    return found === null ? json({ message: "Something went wrong" }, 500) : json({ items: found });
  };
  const one = async (where: string, params?: unknown[]) => {
    const [found] = (await rows(where, params)) ?? [];
    return found === undefined ? none : json(found);
  };

  const WEAK: Record<string, Route> = {
    "/v1/by-kind": (value) => list(`kind = '${value}'`),
    "/v1/find": (value) => list(`name LIKE '%${value}%'`),
    "/v1/from": (value) => list(`id >= ${value === "" ? 0 : value}`),
    "/v1/starts": (value) => list(`name ILIKE '${value}%'`),
    "/v1/shelves/{id}": (value) => one(`id = ${value}`),
  };
  const PATHS = ["/v1/by-kind?kind=tools", "/v1/find?q=lamp", "/v1/from?id=8", "/v1/starts?with=red", "/v1/shelves/7"];

  it("is found and confirmed as a number, a text, a part of a text and in a path", async () => {
    const result = await run(WEAK, PATHS);
    expect(result.end).toBe("checks_complete");
    const found = of(result);
    expect(found.map((finding) => finding.path).sort()).toEqual(
      ["/v1/by-kind", "/v1/find", "/v1/from", PATH_WITH_CONDITION, "/v1/starts"].sort(),
    );
    for (const finding of found) expect(finding, finding.path).toMatchObject({ state: "confirmed" });
    // No error text gave it away, and nothing of the records is kept.
    expect(of(result, "database_error")).toEqual([]);
    for (const { evidence } of found) expect(evidence.excerpt).toBe("");
    expect(result.state.checks.get("value_in_query")).toBe("reported");
  });

  it("the same queries with parameters give no Finding", async () => {
    const number = (value: string) => (/^\d{1,9}$/.test(value) ? Number(value) : Number.parseInt(value, 10) || 0);
    const result = await run(
      {
        "/v1/by-kind": (value) => list("kind = $1", [value]),
        "/v1/find": (value) => list("name LIKE '%' || $1 || '%'", [value]),
        "/v1/from": (value) => list("id >= $1", [number(value)]),
        "/v1/starts": (value) => list("name ILIKE $1 || '%'", [value]),
        "/v1/shelves/{id}": (value) => one("id = $1", [number(value)]),
      },
      PATHS,
    );
    expect(of(result)).toEqual([]);
    expect(result.state.checks.get("value_in_query")).toBe("clean");
  });

  it("a value without an example is tried empty, where that gives data", async () => {
    const result = await run(WEAK, ["/v1/find?q"]);
    expect(of(result)).toMatchObject([{ path: "/v1/find", state: "confirmed" }]);
    const nothing = await run({ "/v1/by-kind": WEAK["/v1/by-kind"] as Route }, ["/v1/by-kind?kind"]);
    expect(of(nothing)).toEqual([]);
    // What gave no data was not tested, and does not count as tested.
    expect(nothing.state.checks.has("value_in_query")).toBe(false);
  });

  it("the example of a parameter that may be left out is what gets the condition, not what is always sent", async () => {
    const kind = [{ name: "kind", example: "tools" }];
    const all = (value: string) => (value === "" ? list("true") : list(`kind = '${value}'`));
    const result = await scan(target({ "/v1/by-kind": all }), { endpoints: [{ path: "/v1/by-kind", query: kind }] });
    expect(of(result)).toMatchObject([{ path: "/v1/by-kind", state: "confirmed" }]);
    expect(result.targets).toContain("/v1/by-kind");
    // An example that gives no data says nothing: the empty value is tried then.
    const wrong = [{ name: "q", example: "string" }];
    const second = await scan(target(WEAK), { endpoints: [{ path: "/v1/find", query: wrong }] });
    expect(of(second)).toMatchObject([{ path: "/v1/find", state: "confirmed" }]);
    // An example that reads like a change is not sent, and the endpoint is tested without it.
    const change = [{ name: "q", example: "delete" }];
    const third = await scan(target(WEAK), { endpoints: [{ path: "/v1/find", query: change }] });
    expect(of(third)).toMatchObject([{ path: "/v1/find", state: "confirmed" }]);
    expect(third.targets.filter((one) => one.includes("delete"))).toEqual([]);
    expect(third.rows.filter((row) => row.outcome !== "sent")).toEqual([]);
  });

  it("a page of rows shows it as well", async () => {
    const rowsPage = async (value: string) => {
      const found = await rows(`name LIKE '%${value}%'`);
      const cells = (found ?? []).map((row) => `<tr><td>${row.id}</td><td>${row.name}</td></tr>`).join("\n");
      return page(`<html><title>Find</title>
        <p>Results for ${escaped(value)}</p>
        <table>${cells}</table>
        <footer>Made at ${Math.random()}</footer></html>`);
    };
    const result = await run({ "/find": rowsPage }, ["/find?q=lamp"]);
    expect(of(result)).toMatchObject([{ path: "/find", state: "confirmed" }]);
  });

  it("a page that has nothing left for a text in the middle is tried with a % as well", async () => {
    // No name ends with "lam": a text without a % matches none, true or false, and the page around it stays the same.
    const result = await run(
      {
        "/find": async (value) => {
          const found = (await rows(`name LIKE '%${value}%'`)) ?? [];
          const around = ["Welcome to the shop", "Open every day", "Find what you need", "Contact us"].join("</p><p>");
          return page(`<html><p>${around}</p><ul>${found.map((row) => `<li>${row.name}</li>`).join("")}</ul></html>`);
        },
      },
      ["/find?q=lam"],
    );
    expect(of(result)).toMatchObject([{ path: "/find", state: "confirmed" }]);
  });

  it("is found behind the sign-in as test account A", async () => {
    const A: CampaignAccount = { header: "authorization", value: "Bearer made-up-token-of-a-1" };
    const result = await run(
      {
        "/v1/by-kind": (value, headers) =>
          headers.authorization === A.value ? list(`kind = '${value}'`) : json({ error: "sign in" }, 401),
      },
      ["/v1/by-kind?kind=tools"],
      { accounts: [A] },
    );
    expect(of(result)).toMatchObject([{ path: "/v1/by-kind", state: "confirmed", evidence: { account: "A" } }]);
  });

  it("sends only the conditions of the table, and none where the Rules or the intensity do not allow it", async () => {
    const result = await run(WEAK, PATHS);
    const known = new Set(
      ["tools", "lamp", "8", "red", "7", ""].flatMap((value) =>
        (["number", "text", "like"] as const)
          .filter((way) => way !== "number" || /^\d+$/.test(value))
          .flatMap((way) => scanConditions(value, way).flatMap(({ yes, no }) => [yes, no])),
      ),
    );
    const sent = values(result).filter((value) => / AND |\d-\d$/.test(value));
    expect(sent.length).toBeGreaterThan(20);
    for (const value of sent) expect(known.has(value.replace("/v1/shelves/", "")), value).toBe(true);

    const quiet = await run(WEAK, PATHS, { queries: "none" });
    expect(values(quiet).some((value) => value.includes("AND"))).toBe(false);
    expect(of(quiet).map((finding) => finding.path)).toEqual([PATH_WITH_CONDITION]);
    const passive = await run(WEAK, PATHS, { intensity: "passive" });
    expect(values(passive).filter((value) => / AND |\d-\d$/.test(value))).toEqual([]);
  });

  it("is found where the application gives everything after an error, and in a parameter named like an address", async () => {
    const all = json({ items: [{ id: 7 }, { id: 8 }, { id: 9 }, { id: 17 }] });
    const result = await run(
      {
        "/v1/find": async (value) => {
          const found = await rows(`name LIKE '%${value}%'`);
          return found === null ? all : json({ items: found.map(({ id }) => ({ id })) });
        },
        "/v1/links": (value) => list(`kind = '${value}'`),
      },
      ["/v1/find?q=", "/v1/links?target=tools"],
    );
    // Without an example the plain answer is everything, and a quote seems to change nothing.
    expect(of(result).map((finding) => finding.path)).toEqual(["/v1/find", "/v1/links"]);
  });

  it("a search by likeness with a parameter gives no Finding: both conditions have the same words", async () => {
    const likeness = async (value: string) => {
      const { rows: found } = await db.query<{ name: string }>("SELECT name FROM goods WHERE name % $1 ORDER BY id", [
        value,
      ]);
      return page(`<html><h1>Goods</h1><ul>${found.map((row) => `<li>${row.name}</li>`).join("\n")}</ul></html>`);
    };
    await db.exec(`
      CREATE TABLE goods (id serial, name text);
      INSERT INTO goods (name) VALUES ('notebook'), ('notebook green'), ('chair'), ('chair red'), ('table');
    `);
    for (const value of ["notebook", "chair", "table"]) {
      const result = await run({ "/goods": likeness }, [`/goods?q=${value}`]);
      expect(of(result), value).toEqual([]);
    }
  });

  it("opens no record that the Rules exclude, not by a calculation either", async () => {
    const opened: number[] = [];
    const watched: Route = async (value) => {
      const found = (await rows(`id = ${value}`)) ?? [];
      opened.push(...found.map((row) => row.id));
      return found[0] === undefined ? none : json(found[0]);
    };
    const near = await run({ "/v1/shelves/{id}": watched }, ["/v1/shelves/7"], { exclusions: ["/v1/shelves/8"] });
    expect(new Set(opened)).toEqual(new Set([7]));
    expect(of(near)).toEqual([]);
    expect(near.state.checks.has("value_in_query")).toBe(false);
    // One that reads the number a value begins with opens none that anybody has.
    const first: number[] = [];
    await run(
      {
        "/v1/shelves/{id}": (value) => {
          first.push(Number.parseInt(value, 10));
          return first.at(-1) === 7 ? json({ id: 7 }) : none;
        },
      },
      ["/v1/shelves/7"],
    );
    expect(first.filter((id) => id > 7 && id < 900_000_000)).toEqual([8]);
  });

  it("is found as the number of rows of a list", async () => {
    const rowsOf = async (size: string) => {
      const { rows: found } = await db.query(`SELECT id, name FROM shelves ORDER BY id LIMIT ${size}`);
      return json({ items: found });
    };
    const result = await run({ "/v1/first": (value) => rowsOf(value).catch(() => none) }, ["/v1/first?size=2"]);
    expect(of(result)).toMatchObject([{ path: "/v1/first", state: "confirmed" }]);
  });

  it("one weakness, one Finding, whatever addresses lead to it", async () => {
    const result = await run(WEAK, ["/v1/shelves/7", "/v1/shelves/8?fields=name"]);
    expect(of(result).map((finding) => finding.path)).toEqual([PATH_WITH_CONDITION]);
  });

  it("nothing that a condition reads belongs to another customer", async () => {
    const seen: number[] = [];
    await run(
      {
        "/v1/by-kind": async (value) => {
          const found = await rows(`kind = '${value}'`);
          seen.push(...(found ?? []).map((row) => row.id));
          return json({ items: found ?? [] });
        },
      },
      ["/v1/by-kind?kind=tools"],
    );
    expect(new Set(seen)).toEqual(new Set([7, 8]));
  });
});

const FALSE = new Set((["text", "like"] as const).flatMap((way) => scanConditions("lamp", way).map(({ no }) => no)));

describe("what only looks like it", () => {
  const items = (...ids: number[]) => json({ items: ids.map((id) => ({ id, name: `thing ${id}` })) });

  it.each<[string, Route, string]>([
    // A search by words finds what has any of them, or only what has all.
    ["a search for any word", (value) => items(...(value.includes("lamp") ? [1, 2] : [])), "/v1/s?q=lamp"],
    ["a search for all words", (value) => items(...(/^lamp$/.test(value) ? [1, 2] : [])), "/v1/s?q=lamp"],
    ["a value that is not read", () => items(1, 2), "/v1/s?q=lamp"],
    ["a reader of the first number", (value) => items(Number.parseInt(value, 10)), "/v1/s?id=7"],
    ["a reader of the last number", (value) => items(Number(/\d+$/.exec(value)?.[0] ?? 0)), "/v1/s?id=3"],
    [
      "a default for what is no number",
      (value) => items(Number.isNaN(Number(value)) ? 1 : Number(value)),
      "/v1/s?id=1",
    ],
    ["a size that a value has", (value) => items(value.length), "/v1/s?q=lamp"],
    ["a page that repeats the word", (value) => page(`<p>\n<b>Nothing for ${escaped(value)}</b>\n</p>`), "/s?q=lamp"],
  ])("%s", async (_, route, path) => {
    const at = path.split("?")[0] as string;
    const result = await run({ [at]: route }, [path]);
    expect(of(result)).toEqual([]);
    expect(result.state.checks.get("value_in_query")).toBe("clean");
  });

  it("two servers that answer in turns, whichever comes first", async () => {
    for (const first of [0, 1]) {
      let n = first;
      const result = await run({ "/v1/s": () => (n++ % 2 === 0 ? items(1, 2) : items(3)) }, ["/v1/s?q=lamp"]);
      expect(of(result)).toEqual([]);
    }
  });

  it("any number of servers that answer in turns, up to eight", async () => {
    // The order that is sent fits none of them: it does not repeat itself after one to eight requests.
    expect(CONDITION_ORDER.filter(Boolean)).toHaveLength(CONDITION_ORDER.length / 2);
    for (let servers = 1; servers <= 8; servers++)
      expect(
        CONDITION_ORDER.every((holds, n) => n < servers || holds === CONDITION_ORDER[n - servers]),
        `${servers}`,
      ).toBe(false);
    const old = page("<p>Red lamp</p><p>Blue lamp</p><p>Our shop is open</p>");
    const updated = page("<p>Our shop is open</p><p>New here</p>");
    for (const [one, other] of [
      [items(1, 2), items(3)],
      [old, updated],
    ] as const)
      for (let first = 0; first < 4; first++) {
        let n = first;
        const result = await run({ "/v1/s": () => ([0, 3].includes(n++ % 4) ? one : other) }, ["/v1/s?q=lamp"]);
        expect(of(result), `${first}`).toEqual([]);
      }
  });

  it("a page with a part that is drawn at random", async () => {
    let seed = 11;
    const random = () => {
      seed = (seed * 48271) % 2147483647;
      return seed / 2147483647;
    };
    const fixed = Array.from({ length: 40 }, (_, n) => `<p>Line ${n} of the page</p>`).join("");
    for (const [shown, all] of [
      [30, 60],
      [10, 20],
      [6, 12],
    ] as const) {
      const offers = () =>
        Array.from({ length: all }, (_, n) => ({ n, at: random() }))
          .sort((a, b) => a.at - b.at)
          .slice(0, shown)
          .map(({ n }) => `<li>Offer ${n} today</li>`)
          .join("");
      let reported = 0;
      for (let n = 0; n < 60; n++)
        reported += of(await run({ "/shop": () => page(`${fixed}<ul>${offers()}</ul>`) }, ["/shop?lang=en"])).length;
      expect(reported, `${shown} of ${all}`).toBe(0);
    }
  });

  it("an answer at random, one of two", async () => {
    let seed = 7;
    const coin = () => {
      seed = (seed * 48271) % 2147483647;
      return seed % 2 === 0;
    };
    let reported = 0;
    for (let n = 0; n < 60; n++)
      reported += of(await run({ "/v1/s": () => (coin() ? items(1) : items(2)) }, ["/v1/s?q=lamp"])).length;
    expect(reported).toBe(0);
  });

  it("a refusal or an error for the false one only says nothing", async () => {
    for (const status of [401, 403, 500, 503]) {
      const result = await run(
        { "/v1/s": (value) => (FALSE.has(value) ? json({ error: "x" }, status) : items(1, 2)) },
        ["/v1/s?q=lamp"],
      );
      expect(of(result), `${status}`).toEqual([]);
    }
  });

  it("where a condition is refused the check is inconclusive, not clean, whatever other endpoints say", async () => {
    for (const status of [401, 403, 406, 500, 503]) {
      const result = await run(
        {
          "/v1/s": (value) => (value.includes("AND") ? json({ error: "refused" }, status) : items(1, 2)),
          "/v1/t": () => items(1, 2),
        },
        ["/v1/s?q=lamp", "/v1/t?q=lamp"],
      );
      expect(result.state.checks.get("value_in_query"), `${status}`).toBe("inconclusive");
    }
    // A validator that says no has read the value.
    const read = await run({ "/v1/s": (value) => (value === "lamp" ? items(1) : json({ error: "x" }, 400)) }, [
      "/v1/s?q=lamp",
    ]);
    expect(read.state.checks.get("value_in_query")).toBe("clean");
  });

  it("a target that fails on every condition does not end the Campaign", async () => {
    const paths = Array.from({ length: 20 }, (_, n) => `/v1/kind${String.fromCharCode(97 + n)}`);
    for (const failure of [json({ error: "x" }, 500), json({ error: "x" }, 403), null]) {
      const result = await scan(
        (asked) =>
          asked.includes("AND") ? failure : paths.some((path) => asked.startsWith(`${path}?`)) ? items(1) : none,
        { endpoints: listed(...paths.map((path) => `${path}?q=lamp`)) },
      );
      expect(result.end).toBe("checks_complete");
      expect(result.state.checks.get("value_in_query")).toBe("inconclusive");
    }
  });

  it("without an answer the check is inconclusive, not clean", async () => {
    const result = await scan(
      (asked) => (asked.includes("AND") ? null : asked === "/v1/s?q=lamp" ? items(1, 2) : none),
      { endpoints: listed("/v1/s?q=lamp") },
    );
    expect(of(result)).toEqual([]);
    expect(result.state.checks.get("value_in_query")).toBe("inconclusive");
  });

  it("two endpoints of one path are two: what one answers is not compared with the other (slice 60)", async () => {
    const result = await scan(
      (asked) => {
        const { pathname, searchParams: asks } = new URL(asked, "https://target.example");
        if (pathname !== "/items") return none;
        if (asks.get("cat") === null) return json({ error: "choose a category" }, 400);
        const [, word, one = "1", other = "0"] = /^(\w*)(?:' AND '(\d+)' > '(\d+))?$/.exec(asks.get("q") ?? "") ?? [];
        return items(...(word === "lamp" && one > other ? [1] : []));
      },
      {
        endpoints: [
          { path: "/items", query: [{ name: "q", example: "lamp" }] },
          {
            path: "/items",
            query: [
              { name: "cat", value: "home" },
              { name: "q", example: "lamp" },
            ],
          },
        ],
      },
    );
    expect(result.findings.filter((finding) => finding.class === "value_in_query")).toMatchObject([
      { path: "/items", state: "confirmed" },
    ]);
  });

  it("comes after everything else, and costs two requests where a value changes nothing", async () => {
    const names = Array.from({ length: 24 }, (_, n) => `/page${String.fromCharCode(97 + n)}`);
    const quiet = page("<p>A page that nobody asked anything</p>");
    const routes: Record<string, Route> = Object.fromEntries(names.map((name) => [name, () => quiet]));
    routes["/leave"] = (value) =>
      value.startsWith("https://") ? { status: 302, headers: { location: value } } : quiet;
    routes["/say"] = (value) => page(`<p>You said ${value}</p>`);
    const result = await run(routes, [...names.map((name) => `${name}?tab=main`), "/leave?next=home", "/say?word=hi"]);
    expect(of(result, "open_redirect")).toMatchObject([{ path: "/leave" }]);
    expect(of(result, "marker_reflected")).toMatchObject([{ path: "/say" }]);
    const sent = result.targets.map((one) => decodeURIComponent(one)).filter((one) => one.includes(" AND "));
    for (const name of names) expect(sent.filter((one) => one.startsWith(`${name}?`)).length).toBeLessThanOrEqual(2);
    // Nothing else comes between them but the repeats, and after them only the tests of slice 60 and
    // the addresses for administrators that nobody told (slice 62).
    const after = result.targets.map((one) => decodeURIComponent(one));
    const from = after.slice(after.findIndex((one) => one.includes(" AND ")));
    const rest = from.slice(from.findLastIndex((one) => one.includes(" AND ")) + 1);
    expect(from.slice(0, -rest.length).every((one) => one.includes(" AND "))).toBe(true);
    expect(rest.every((one) => /29\*31|\[\$|os-release|^\/admin/.test(one))).toBe(true);
  });

  it("when the budget ends before every value was tried, the check is inconclusive; before the first, it did not run", async () => {
    // More parameters are more to test before the conditions.
    for (const [endpoints, more, state] of [
      [160, "", "inconclusive"],
      [200, "&page=1&size=2&sort=name", undefined],
    ] as const) {
      const paths = Array.from({ length: endpoints }, (_, n) => `/v1/kind${String.fromCharCode(97 + (n % 26))}${n}`);
      const some = (value: string) => items(...(value === "lamp" ? [1] : []));
      const result = await run(
        Object.fromEntries(paths.map((path) => [path, some])),
        paths.map((path) => `${path}?q=lamp${more}`),
      );
      expect(result.end).toBe("checks_complete");
      expect(result.state.checks.get("value_in_query"), `${endpoints}`).toBe(state);
    }
  });
});
