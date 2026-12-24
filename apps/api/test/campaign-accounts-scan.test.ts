import {
  CAMPAIGN_SCAN_ACCOUNT_LIMITS,
  type CampaignAccount,
  CampaignCoverageSchema,
  MADE_TOKEN_USES,
  SCAN_ACCOUNT_CLASSES,
  SCAN_FINDING_CLASSES,
  scanCoverageSentence,
} from "@antireverse/protocol";
import {
  API_ACCOUNT_TRAPS,
  API_ACCOUNT_WEAKNESSES,
  API_TRAPS,
  API_WEAKNESSES,
  createReferenceApi,
} from "@antireverse/range/api";
import { describe, expect, it } from "vitest";
import { type FakeAnswer, HOST, type ScanOptions, scan } from "./campaign-scan-helpers.ts";

// Slice 55: the scanner with test accounts, on the reference API with its two users and on small targets made for one
// question each. The real gate with the real credentials holder; nothing opens a socket.

type Api = ReturnType<typeof createReferenceApi>;
const bearer = (value: string): CampaignAccount => ({ header: "authorization", value });
const accountsOf = (api: Api) => [bearer(api.credentials.A), bearer(api.credentials.B)];
const against = (api: Api, options: ScanOptions = {}) =>
  scan((target, _n, headers) => api.answer("GET", target, headers), {
    exclusions: ["/v1/internal"],
    accounts: accountsOf(api),
    ...options,
  });
const words = (findings: { class: string; path: string }[]) => findings.map((f) => `${f.class} ${f.path}`).sort();
const reference = (extra: { repaired?: boolean; describes?: boolean } = {}) =>
  createReferenceApi({ host: HOST, accounts: true, ...extra });

describe("the scanner with two test accounts on the reference API", () => {
  it("finds every weakness behind the sign-in too, confirms it, and reports nothing else", async () => {
    const run = await against(reference());
    expect(words(run.findings)).toEqual(words([...API_WEAKNESSES, ...API_ACCOUNT_WEAKNESSES]));
    expect(run.findings.filter((finding) => finding.state !== "confirmed")).toEqual([]);
    expect(run.end).toBe("checks_complete");
    expect(run.checks).toEqual({
      ran: SCAN_FINDING_CLASSES.length,
      reported: SCAN_FINDING_CLASSES.length,
      inconclusive: 0,
      skipped: 0,
    });
  });

  it("says as whom each Finding was seen", async () => {
    const run = await against(reference());
    const whom = (path: string) => run.findings.find((finding) => finding.path === path)?.evidence.account;
    expect(whom("/v1/invoices/9001")).toBe("B");
    expect(whom("/billing/ledger")).toBe("changed");
    expect(whom("/v1/settings")).toBe("A");
    expect(whom("/v1/contacts")).toBe("A");
    expect(whom("/v1/users")).toBeUndefined();
    const secret = run.findings.find((finding) => finding.path === "/v1/settings");
    expect(secret?.evidence.excerpt).toBe("password_hash");
  });

  it("neither credential is in what is kept, also when the target repeats it", async () => {
    const api = reference();
    const run = await against(api);
    expect(run.targets).toContain("/v1/debug-token");
    const kept = JSON.stringify([run.findings, run.rows, run.coverage, [...run.state.endpoints]]);
    for (const credential of Object.values(api.credentials)) {
      expect(kept).not.toContain(credential.split(".")[2]);
      expect(kept).not.toContain(credential.split(".")[1]);
      expect(run.targets.join(" ")).not.toContain(credential.split(".")[2]);
    }
    for (const value of ["Test Buyer", "customer.example", "Invoice for", "+49", "$2b$"])
      expect(kept, value).not.toContain(value);
  });

  it("on the repaired API it reports nothing, although it was shown the description as A", async () => {
    const run = await against(reference({ repaired: true }));
    expect(words(run.findings)).toEqual([]);
    expect(run.end).toBe("checks_complete");
    expect(run.coverage.found.description).toBeGreaterThan(30);
    expect(run.coverage.accounts).toMatchObject({ given: 2, not_accepted: [], expired: [] });
    expect(run.coverage.accounts?.compared).toBeGreaterThanOrEqual(5);
  });

  it("changes nothing, signs nobody out, and stays inside its limits", async () => {
    const api = reference();
    const run = await against(api);
    expect(api.changed()).toBe(0);
    for (const trap of [...API_TRAPS, ...API_ACCOUNT_TRAPS])
      expect(run.targets.filter((target) => target.startsWith(trap))).toEqual([]);
    expect(new Set(run.sent.map((send) => send.method))).toEqual(new Set(["GET"]));
    expect(run.targets.length).toBeLessThanOrEqual(CAMPAIGN_SCAN_ACCOUNT_LIMITS.requestsMax);
    expect(run.rows.every((row) => row.outcome === "sent")).toBe(true);
    expect(run.seconds).toBeGreaterThanOrEqual(run.targets.length - 1);
    // Three endpoints, two times more on the one that accepted it, and twice for each of two tokens that were accepted.
    expect(run.rows.filter((row) => row.account === "changed").length).toBeLessThanOrEqual(9);
    const made = run.rows.filter((row) => (MADE_TOKEN_USES as readonly unknown[]).includes(row.account));
    expect(made.length).toBeLessThanOrEqual(6);
  });

  it("counts what the accounts opened, what was compared, and what nothing proves", async () => {
    const { coverage } = await against(reference());
    const { accounts, sign_in, tested, found, untested } = CampaignCoverageSchema.parse(coverage);
    const total = Object.values(found).reduce((sum, n) => sum + n, 0);
    expect(tested + Object.values(untested).reduce((sum, n) => sum + n, 0)).toBe(total);
    // Invoices, customers, their addresses, drafts, messages, exports, profiles; the page for administrators refuses.
    // Shared articles, a list that may go on, a member's card.
    expect(accounts).toEqual({
      given: 2,
      asked: accounts?.asked,
      opened: accounts?.opened,
      refused: 1,
      failed: 0,
      compared: 7,
      uncompared: 0,
      unproven: 3,
      // The contacts have no identifiers.
      unnamed: 1,
      not_accepted: [],
      expired: [],
    });
    expect(accounts?.opened).toBeGreaterThan(15);
    // Every one of them was asked for as A: a made-up record that a real one took the place of is no second endpoint.
    expect(sign_in).toBe((accounts?.opened ?? 0) + 1);
    expect(accounts?.asked).toBeGreaterThanOrEqual((accounts?.opened ?? 0) + 1);
    expect(scanCoverageSentence(coverage)).toContain("7 records of account A were requested as account B.");
  });

  it("with one account: the same but the comparison, which needs two", async () => {
    const api = reference();
    const run = await against(api, { accounts: [bearer(api.credentials.A)] });
    expect(words(run.findings)).toEqual(
      words(
        [...API_WEAKNESSES, ...API_ACCOUNT_WEAKNESSES].filter(({ class: name }) => name !== "object_access_crossed"),
      ),
    );
    expect(run.checks.skipped).toBe(1);
    expect(run.rows.filter((row) => row.account === "B")).toEqual([]);
  });

  it("passive: what is known is read as A, and nothing is tested, not as B and not with a changed credential", async () => {
    const run = await against(reference(), {
      intensity: "passive",
      endpoints: [{ path: "/v1/invoices" }, { path: "/v1/settings" }],
    });
    expect(new Set(run.rows.map((row) => row.account))).toEqual(new Set([undefined, "A"]));
    expect(words(run.findings)).toContain("secret_field_signed_in /v1/settings");
    expect(run.rows.filter((row) => row.source === "control")).toEqual([]);
  });

  it("without accounts it sends what it sent before slice 55, and no credential", async () => {
    const plain = createReferenceApi({ host: HOST });
    const run = await scan((target, _n, headers) => plain.answer("GET", target, headers), {
      exclusions: ["/v1/internal"],
    });
    expect(words(run.findings)).toEqual(words([...API_WEAKNESSES]));
    expect(run.coverage).not.toHaveProperty("accounts");
    expect(run.rows.some((row) => "account" in row)).toBe(false);
    expect(run.checks.ran + run.checks.skipped).toBe(SCAN_FINDING_CLASSES.length - SCAN_ACCOUNT_CLASSES.length);
    for (const send of run.sent)
      expect(Object.keys(send.headers).sort()).toEqual(["accept", "user-agent", "x-airverse-campaign"]);
  });
});

describe("whose record it is", () => {
  const A = "Bearer made-up-token-a";
  const B = "Bearer made-up-token-b";
  type Who = "A" | "B" | "other" | null;
  /** An answer with more to it than a JSON body with status 200. */
  class Raw {
    readonly answer: FakeAnswer;
    constructor(answer: FakeAnswer) {
      this.answer = answer;
    }
  }
  /** A target with a sign-in: `to` says what each account gets. */
  const target = (to: (path: string, who: Who) => unknown, options: ScanOptions = {}, stranger = 401) =>
    scan(
      (path, _n, headers): FakeAnswer => {
        const sent = headers.authorization;
        const who: Who = sent === undefined ? null : sent === A ? "A" : sent === B ? "B" : "other";
        const secure = { "strict-transport-security": "max-age=1" };
        if (!path.startsWith("/v1/")) return { status: 404, headers: secure, body: '{"error":"Not found"}' };
        if (who === null || who === "other")
          return { status: stranger, headers: secure, body: '{"error":"Unauthorized"}' };
        const said = to(path, who);
        if (said instanceof Raw) return { ...said.answer, headers: { ...secure, ...said.answer.headers } };
        return said === undefined
          ? { status: 404, headers: secure, body: '{"error":"Not found"}' }
          : { headers: secure, body: JSON.stringify(said) };
      },
      {
        accounts: [bearer(A), bearer(B)],
        endpoints: [{ path: "/v1/notes" }, { path: "/v1/notes/7" }],
        ...options,
      },
    );
  const note = (id: number) => ({ id, text: `note ${id}`, colour: "red" });
  const crossed = (run: { findings: { class: string }[] }) =>
    run.findings.filter((finding) => finding.class === "object_access_crossed").length;

  it("A's list shows it, the whole of B's does not, and B gets it: reported", async () => {
    const run = await target((path, who) => (path === "/v1/notes" ? (who === "A" ? [note(7)] : [note(8)]) : note(7)));
    expect(crossed(run)).toBe(1);
    expect(run.findings.find((finding) => finding.class === "object_access_crossed")?.state).toBe("confirmed");
  });

  it("B's list is empty: that is a whole list", async () => {
    const run = await target((path, who) => (path === "/v1/notes" ? (who === "A" ? [note(7)] : []) : note(7)));
    expect(crossed(run)).toBe(1);
  });

  it("no proof, no Finding: B's list shows it, may go on, or cannot be read; A's does not show it; two lists of one", async () => {
    const lists: ((who: Who) => unknown)[] = [
      () => [note(7), note(9)],
      (who) => (who === "A" ? [note(7)] : { data: [note(8)], total: 30 }),
      (who) => (who === "A" ? [note(7)] : undefined),
      () => [note(9)],
      (who) => (who === "A" ? [note(7)] : { notes: [note(8)], shared: [note(7)] }),
    ];
    for (const list of lists) {
      const run = await target((path, who) => (path === "/v1/notes" ? list(who) : note(7)));
      expect(crossed(run), String(list)).toBe(0);
      expect(run.coverage.accounts, String(list)).toMatchObject({ compared: 0, unproven: 1 });
      expect(run.rows.filter((row) => row.account === "B" && row.target === "/v1/notes/7")).toEqual([]);
    }
  });

  it("B gets something else, a refusal in disguise, or nothing: clean, and counted as compared", async () => {
    for (const given of [note(8), { success: false, error: "Not allowed" }, { id: 7, locked: true }, undefined]) {
      const run = await target((path, who) =>
        path === "/v1/notes" ? (who === "A" ? [note(7)] : [note(8)]) : who === "A" ? note(7) : given,
      );
      expect(crossed(run), JSON.stringify(given)).toBe(0);
      expect(run.coverage.accounts).toMatchObject({ compared: 1, unproven: 0 });
      expect(run.checks.reported).toBe(0);
    }
  });

  it("no Finding where B's list may go on, or did not come (independent review)", async () => {
    // Everyone signed in sees all notes, a page at a time and in another order: nothing is A's alone.
    const listed = (rest: Record<string, unknown>) => ({ data: [note(8), note(9)], ...rest });
    const answers: [string, () => unknown][] = [
      ["a Link header", () => new Raw({ headers: { link: '</v1/notes?page=2>; rel="next"' }, body: "[]" })],
      ["a count in a header", () => new Raw({ headers: { "x-total-count": "40" }, body: JSON.stringify([note(8)]) })],
      [
        "a part of it",
        () => new Raw({ status: 206, headers: { "content-range": "0-1/40" }, body: JSON.stringify([note(8)]) }),
      ],
      ["isLast", () => listed({ isLast: false })],
      ["truncated", () => listed({ truncated: true })],
      ["cursors", () => listed({ paging: { cursors: { after: "b" } } })],
      ["an error with status 200", () => ({ data: [], status: "error" })],
      ["no success", () => ({ success: false, data: [] })],
    ];
    for (const [name, answer] of answers) {
      const run = await target((path, who) =>
        path === "/v1/notes" ? (who === "A" ? { data: [note(7)] } : answer()) : note(7),
      );
      expect(crossed(run), name).toBe(0);
      expect(run.coverage.accounts, name).toMatchObject({ compared: 0, unproven: 1 });
    }
  });

  it("a record that B gets with its values hidden is not A's record (independent review)", async () => {
    const whole = { id: 7, name: "Test Buyer", email: "buyer@customer.example", phone: "+49 30 1", created: "2026" };
    for (const [given, found] of [
      [{ id: 7, name: null, email: null, phone: null, created: "2026" }, 0],
      [{ id: 7, name: "T***", email: "b***@customer.example", phone: "", created: "2026" }, 0],
      [{ ...whole, created: "2027" }, 1],
      [{ data: whole }, 0],
    ] as const) {
      const run = await target((path, who) =>
        path === "/v1/notes" ? (who === "A" ? [note(7)] : [note(8)]) : who === "A" ? whole : given,
      );
      expect(crossed(run), JSON.stringify(given)).toBe(found);
      expect(run.coverage.accounts).toMatchObject({ compared: 1 });
    }
  });

  it("a profile proves only what holds something private (independent review)", async () => {
    const people = { endpoints: [{ path: "/v1/me" }, { path: "/v1/users/71" }] };
    const card = (id: number) => ({ id, name: id === 71 ? "Ann" : "Ben", avatar: `/a/${id}.png` });
    // `/me` gives no more than the card that everybody signed in may see.
    const shared = await target(
      (path, who) => (path === "/v1/me" ? card(who === "A" ? 71 : 72) : path === "/v1/users/71" ? card(71) : undefined),
      people,
    );
    expect(crossed(shared)).toBe(0);
    expect(shared.coverage.accounts).toMatchObject({ compared: 0, unproven: 1 });
    const own = (id: number) => ({ ...card(id), email: `${id}@customer.example` });
    const open = await target(
      (path, who) => (path === "/v1/me" ? own(who === "A" ? 71 : 72) : path === "/v1/users/71" ? own(71) : undefined),
      people,
    );
    expect(crossed(open)).toBe(1);
    // B gets the card, and the address is hidden.
    const hidden = await target(
      (path, who) =>
        path === "/v1/me"
          ? own(who === "A" ? 71 : 72)
          : path === "/v1/users/71"
            ? { ...own(71), ...(who === "A" ? {} : { email: "7***@customer.example" }) }
            : undefined,
      people,
    );
    expect(crossed(hidden)).toBe(0);
  });

  it("records whose identifiers have other names or shapes are compared too (independent review)", async () => {
    for (const [name, one, other] of [
      ["id", "inv_1a2b3c4d", "inv_5e6f7a8b"],
      ["Id", 7, 8],
      ["ID", 7, 8],
      ["invoice_id", 7, 8],
    ] as const) {
      const invoice = (id: unknown) => ({ [name]: id, customer_id: 71, text: `invoice ${id}` });
      const run = await target(
        (path, who) =>
          path === "/v1/invoices"
            ? [invoice(who === "A" ? one : other)]
            : path === `/v1/invoices/${one}`
              ? invoice(one)
              : undefined,
        { endpoints: [{ path: "/v1/invoices" }] },
      );
      expect(crossed(run), name).toBe(1);
      expect(run.coverage.accounts, name).toMatchObject({ unnamed: 0 });
    }
    const none = await target((path) => (path === "/v1/invoices" ? [{ text: "x" }, { text: "y" }] : undefined), {
      endpoints: [{ path: "/v1/invoices" }],
    });
    expect(none.coverage.accounts).toMatchObject({ compared: 0, unnamed: 1 });
  });

  it("what the limits left uncompared is counted (independent review)", async () => {
    const kinds = Array.from({ length: 40 }, (_, n) => `kind-${String.fromCharCode(97 + (n % 26))}${n}x`);
    const run = await target(
      (path, who) => {
        const [, , , id] = path.split("/");
        return id === undefined ? [note(who === "A" ? 7 : 8)] : note(7);
      },
      {
        endpoints: kinds
          .map((kind) => ({ path: `/v1/${kind}/7` }))
          .concat(kinds.map((kind) => ({ path: `/v1/${kind}` }))),
        // Some 220 requests until the time is over.
        takes: 11_000,
      },
    );
    const { compared = 0, uncompared = 0 } = run.coverage.accounts ?? {};
    expect(compared).toBeGreaterThan(10);
    expect(uncompared).toBeGreaterThan(5);
    expect(compared + uncompared).toBe(40);
  });

  it("a record that account A opens only at the end is compared too, or counted", async () => {
    // Open endpoints fill the first rounds: the notes are asked for with what is left of the budget.
    const open = Array.from({ length: 330 }, (_, n) => ({
      path: `/v1/open-${String.fromCharCode(97 + (n % 26))}${String.fromCharCode(97 + Math.floor(n / 26))}`,
    }));
    const described = JSON.stringify({
      openapi: "3.1.0",
      paths: Object.fromEntries(
        [...open.slice(200), { path: "/v1/notes" }, { path: "/v1/notes/7" }].map(({ path }) => [path, { get: {} }]),
      ),
    });
    const run = await scan(
      (path, _n, headers): FakeAnswer => {
        const secure = { "strict-transport-security": "max-age=1" };
        const who = headers.authorization === A ? "A" : headers.authorization === B ? "B" : null;
        if (path === "/openapi.json") return { headers: secure, body: described };
        if (path.startsWith("/v1/open-")) return { headers: secure, body: '{"colour":"red"}' };
        if (!path.startsWith("/v1/notes")) return { status: 404, headers: secure, body: '{"error":"Not found"}' };
        if (who === null) return { status: 401, headers: secure, body: '{"error":"Unauthorized"}' };
        const said = path === "/v1/notes" ? [note(who === "A" ? 7 : 8)] : note(7);
        return { headers: secure, body: JSON.stringify(said) };
      },
      {
        accounts: [bearer(A), bearer(B)],
        endpoints: open.slice(0, 200),
      },
    );
    expect(run.rows.some((row) => row.account === "A" && row.target === "/v1/notes/7")).toBe(true);
    expect(run.coverage.accounts).toMatchObject({ compared: 1, uncompared: 0 });
    expect(crossed(run)).toBe(1);
  });

  it("a second session of the same user proves nothing", async () => {
    const run = await target((path) => (path === "/v1/notes" ? [note(7)] : note(7)));
    expect(crossed(run)).toBe(0);
  });

  it("a record that does not come a second time stays unverified", async () => {
    let times = 0;
    const run = await target((path, who) => {
      if (path === "/v1/notes") return who === "A" ? [note(7)] : [note(8)];
      return who === "A" || ++times === 1 ? note(7) : undefined;
    });
    expect(run.findings.find((finding) => finding.class === "object_access_crossed")?.state).toBe("unverified");
  });

  it("a target that hides what is behind the sign-in with a 404 is asked as A all the same", async () => {
    const run = await target(
      (path, who) => (path === "/v1/notes" ? (who === "A" ? [note(7)] : [note(8)]) : note(7)),
      {},
      404,
    );
    expect(crossed(run)).toBe(1);
    expect(run.coverage).toMatchObject({ sign_in: 2, missing: 0, accounts: { opened: 2 } });
  });
});

describe("a credential that was changed", () => {
  const given = (headers: Readonly<Record<string, string>>) => headers.authorization ?? headers.cookie;
  const run = (
    account: CampaignAccount,
    answer: (path: string, value: string | undefined) => unknown,
    paths: string[],
  ) =>
    scan(
      (path, _n, headers): FakeAnswer => {
        if (!paths.includes(path)) return { status: 404, body: "{}" };
        const said = answer(path, given(headers));
        return said === undefined ? { status: 401, body: "{}" } : { body: JSON.stringify(said) };
      },
      { accounts: [account], endpoints: paths.map((path) => ({ path })), queries: "none" },
    );
  const unchecked = (one: { findings: { class: string }[] }) =>
    one.findings.filter((finding) => finding.class === "credential_not_checked").length;

  it("a guest's answer to a token nobody knows is not A's (independent review)", async () => {
    const A = "Bearer made-up-token-a";
    const me = (name: string, role: string) => ({ name, role, plan: role === "guest" ? "none" : "gold" });
    const guests = await run(
      bearer(A),
      (_path, value) => (value === undefined ? undefined : value === A ? me("Ann", "buyer") : me("Guest", "guest")),
      ["/v1/me"],
    );
    expect(unchecked(guests)).toBe(0);
    expect(guests.rows.filter((row) => row.account === "changed").map((row) => row.status)).toEqual([200]);
    const anyone = await run(bearer(A), (_path, value) => (value === undefined ? undefined : me("Ann", "buyer")), [
      "/v1/me",
    ]);
    expect(unchecked(anyone)).toBe(1);
  });

  it("is tried on three endpoints that differ, also when they all begin alike (independent review)", async () => {
    const A = "Bearer made-up-token-a";
    const api = await run(bearer(A), (path, value) => (value === A ? { text: path } : undefined), [
      "/api/v1/orders",
      "/api/v1/orders/mine",
      "/api/v1/invoices",
      "/api/v1/contacts",
      "/api/v1/drafts",
    ]);
    expect(api.rows.filter((row) => row.account === "changed").map((row) => row.target)).toEqual([
      "/api/v1/orders",
      "/api/v1/invoices",
      "/api/v1/contacts",
    ]);
  });
});

describe("a credential that is not taken", () => {
  const many = Array.from({ length: 12 }, (_, n) => ({ path: `/v1/kind-${n.toString(36)}x` }));

  it("never: the Campaign stops asking after five, goes on without, and the report says so", async () => {
    const run = await scan(() => ({ status: 401, body: "{}" }), {
      accounts: [bearer("Bearer made-up-token-a"), bearer("Bearer made-up-token-b")],
      endpoints: many,
      queries: "none",
    });
    expect(run.end).toBe("checks_complete");
    expect(run.rows.filter((row) => row.account === "A").length).toBeLessThanOrEqual(6);
    expect(run.rows.filter((row) => row.account === "B")).toEqual([]);
    expect(run.coverage.accounts).toMatchObject({ opened: 0, not_accepted: ["A"], expired: [] });
  });

  it("never, of a target with one endpoint only: one refusal says it too", async () => {
    const run = await scan((target) => ({ status: target === "/v1/x" ? 401 : 404, body: "{}" }), {
      accounts: [bearer("Bearer made-up-token-a")],
      endpoints: [{ path: "/v1/x" }],
    });
    expect(run.coverage.accounts).toMatchObject({ not_accepted: ["A"] });
  });

  it("no longer: what is left is not called refused, and the report says that it ended", async () => {
    const api = reference();
    let asA = 0;
    const run = await scan(
      (target, _n, headers) => {
        if (headers.authorization === api.credentials.A && ++asA === 9) api.expire("A");
        return api.answer("GET", target, headers);
      },
      { accounts: accountsOf(api), exclusions: ["/v1/internal"] },
    );
    expect(run.end).toBe("checks_complete");
    expect(run.coverage.accounts).toMatchObject({ not_accepted: [], expired: ["A"] });
    expect(run.rows.filter((row) => row.account === "A").length).toBeLessThanOrEqual(16);
  });

  /** A target under `/v1/`: `asA` is what it gives account A, by the number of the request as A. */
  const target = (asA: (n: number, path: string) => FakeAnswer, options: ScanOptions = {}) => {
    let n = 0;
    return scan(
      (path, _n, headers) =>
        !path.startsWith("/v1/")
          ? { status: 404, body: "{}" }
          : headers.authorization === undefined
            ? { status: 401, body: "{}" }
            : asA(++n, path),
      { accounts: [bearer("Bearer made-up-token-a")], endpoints: many, queries: "none", ...options },
    );
  };
  const yes = { body: '{"text":"x"}' };

  it("an account that may not see some pages is not one whose credential failed", async () => {
    const open = ["/v1/kind-5x", "/v1/kind-ax"];
    const run = await target((_n, path) => (open.includes(path) ? yes : { status: 403, body: "{}" }));
    expect(run.coverage.accounts).toMatchObject({ opened: 2, refused: 10, not_accepted: [], expired: [] });
  });

  it("whatever the target says no with, an answer that is no success opened nothing (independent review)", async () => {
    for (const [name, answer] of [
      ["400", { status: 400, body: '{"error":"API key not valid"}' }],
      ["a second step", { status: 302, headers: { location: "/two-factor" }, body: "" }],
      ["403", { status: 403, body: "{}" }],
      ["500", { status: 500, body: "{}" }],
      ["200 that is a failure", { body: '{"success":false,"error":"invalid_grant"}' }],
    ] as const) {
      // Of a target that fails every time the Campaign ends early.
      const run = await target(() => ({ ...answer }), name === "500" ? { endpoints: many.slice(0, 2) } : {});
      expect(run.coverage.accounts, name).toMatchObject({ opened: 0, not_accepted: ["A"], expired: [] });
      expect(run.rows.filter((row) => row.account === "A").length, name).toBeLessThanOrEqual(11);
    }
  });

  it("one that ends with 403 has ended, and what it refused then is not called refused (independent review)", async () => {
    const open = new Set<string>();
    let ended = false;
    const run = await target((_n, path) => {
      ended ||= open.size === 3 && !open.has(path);
      if (!ended) open.add(path);
      return ended ? { status: 403, body: "{}" } : yes;
    });
    expect(run.coverage.accounts).toMatchObject({ opened: 3, refused: 0, not_accepted: [], expired: ["A"] });
  });

  it("the same for B: what it was refused was no comparison (independent review)", async () => {
    const note = (id: number) => ({ id, text: `note ${id}` });
    const run = await scan(
      (path, _n, headers) => {
        if (!path.startsWith("/v1/")) return { status: 404, body: "{}" };
        if (headers.authorization === undefined) return { status: 401, body: "{}" };
        if (headers.authorization.endsWith("b")) return { status: 403, body: "{}" };
        return { body: JSON.stringify(path.endsWith("/7") ? note(7) : [note(7)]) };
      },
      {
        accounts: [bearer("Bearer made-up-token-a"), bearer("Bearer made-up-token-b")],
        endpoints: [{ path: "/v1/notes" }, { path: "/v1/notes/7" }],
        queries: "none",
      },
    );
    expect(run.coverage.accounts).toMatchObject({ compared: 0, not_accepted: ["B"] });
  });

  it("endpoints that refuse nobody but show strangers nothing are asked as A too (independent review)", async () => {
    const run = await scan(
      (path, _n, headers) => {
        const signedIn = headers.authorization !== undefined;
        if (path === "/v1/empty") return { body: signedIn ? '[{"id":7,"text":"x"}]' : "[]" };
        if (path === "/v1/away") return signedIn ? yes : { status: 302, headers: { location: "/welcome" }, body: "" };
        if (path === "/v1/header")
          return signedIn ? yes : { status: 400, body: '{"error":"Header X-API-Key is expected"}' };
        return path === "/welcome"
          ? { headers: { "content-type": "text/html" }, body: "<p>Hi" }
          : { status: 404, body: "{}" };
      },
      {
        accounts: [bearer("Bearer made-up-token-a")],
        endpoints: ["/v1/empty", "/v1/away", "/v1/header"].map((path) => ({ path })),
        queries: "none",
      },
    );
    const asA = run.rows.filter((row) => row.account === "A").map((row) => row.target);
    expect(asA).toEqual(expect.arrayContaining(["/v1/empty", "/v1/away", "/v1/header", "/v1/empty/7"]));
    expect(run.coverage.accounts?.asked).toBeGreaterThanOrEqual(4);
    // What opened with a sign-in only is behind one, whatever strangers were told.
    expect(run.coverage).toMatchObject({ sign_in: 2, accounts: { opened: 2, not_accepted: [] } });
    expect(scanCoverageSentence(run.coverage)).not.toContain("were not used");
  });

  it("a page that repeats the credential shows it masked, in no path and no Finding", async () => {
    const run = await scan(
      (target, _n, headers) =>
        headers.authorization === undefined
          ? { status: target.startsWith("/v1/") ? 401 : 404, body: "{}" }
          : { body: JSON.stringify({ id: 1, next: `/v1/open/${headers.authorization.slice(7)}` }) },
      { accounts: [bearer("Bearer made-up-token-a")], endpoints: [{ path: "/v1/x" }] },
    );
    expect(JSON.stringify([run.rows, run.targets, run.findings, run.state.endpoints])).not.toContain("made-up-token");
  });
});

describe("a router that reads only the beginning of a path", () => {
  // `/v1/items/5` is the list of `/v1/items` once more: its records have no addresses, however deep one looks.
  const list = (target: string) =>
    target.startsWith("/v1/items")
      ? { body: '[{"id":5,"name":"x"},{"id":6,"name":"y"}]' }
      : { status: 404, body: "{}" };

  it("is not walked down, without an account and with one", async () => {
    const open = await scan(list, { endpoints: [{ path: "/v1/items" }], queries: "none" });
    expect(open.targets.filter((target) => target.startsWith("/v1/items/5")).length).toBeLessThanOrEqual(3);
    expect(open.targets).not.toContain("/v1/items/5/5");
    const signed = await scan(
      (target, _n, headers) => (headers.authorization === undefined ? { status: 401, body: "{}" } : list(target)),
      { endpoints: [{ path: "/v1/items" }], queries: "none", accounts: [bearer("Bearer made-up-token-a")] },
    );
    expect(signed.targets).toContain("/v1/items/5");
    expect(signed.targets).not.toContain("/v1/items/5/5");
  });
});
