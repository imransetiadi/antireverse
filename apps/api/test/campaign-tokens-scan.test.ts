import { createHmac } from "node:crypto";
import { type CampaignAccount, MADE_TOKEN_USES } from "@antireverse/protocol";
import { describe, expect, it } from "vitest";
import { createScanState, scanJudge } from "../src/campaign/scan-host.ts";
import { type FakeAnswer, type ScanOptions, scan } from "./campaign-scan-helpers.ts";

// Slice 63: an API that accepts a token which nobody signed, or that signs with a secret from a tutorial. Small APIs
// that check a token each in its own way, through the real gate.

const b64 = (text: string) => Buffer.from(text).toString("base64url");
const OWN = "c0rrect-h0rse-battery-staple-7391";
const hmac = (said: string, secret: string) => createHmac("sha256", secret).update(said).digest("base64url");
const tokenOf = (secret: string, sub = "user-a") => {
  const said = `${b64('{"alg":"HS256","typ":"JWT"}')}.${b64(`{"sub":"${sub}"}`)}`;
  return `${said}.${hmac(said, secret)}`;
};
const bearer = (token: string): CampaignAccount => ({ header: "authorization", value: `Bearer ${token}` });

type Check = (token: string | null) => string | null;
const read = (part: string) => JSON.parse(Buffer.from(part, "base64url").toString()) as Record<string, string>;
/** Who a token says it is, if `accepts` takes its signature. */
const who =
  (accepts: (alg: string, said: string, signature: string) => boolean): Check =>
  (token) => {
    if (token === null) return null;
    const [head = "", claims = "", signature = ""] = token.split(".");
    try {
      return accepts(read(head).alg ?? "", `${head}.${claims}`, signature) ? (read(claims).sub ?? null) : null;
    } catch {
      return null;
    }
  };
const signedWith = (secret: string) => (_alg: string, said: string, signature: string) =>
  signature === hmac(said, secret);
const strict = who(signedWith(OWN));
/** It takes a token that says it is not signed as well. */
const noneToo = (secret: string): Check =>
  who((alg, said, signature) => alg === "none" || signedWith(secret)(alg, said, signature));

const ledger = { balance: 1200, currency: "EUR", iban_last: "4471" };
const PATHS = ["/v1/ledger", "/v1/invoices", "/v1/contacts"];
const answerBy =
  (check: Check, paths = PATHS) =>
  (path: string, token: string | null): FakeAnswer => {
    if (!paths.includes(path)) return { status: 404, body: '{"error":"not found"}' };
    const user = check(token);
    return user === null
      ? { status: 401, body: '{"error":"sign in"}' }
      : { body: JSON.stringify({ ...ledger, of: user, page: path }) };
  };
const inHeader = (headers: Readonly<Record<string, string>>) => headers.authorization?.replace(/^Bearer /, "") ?? null;
const inCookie = (headers: Readonly<Record<string, string>>) =>
  /(?:^|; )jwt=([^;]*)/.exec(headers.cookie ?? "")?.[1] ?? null;

const run = (
  answer: (path: string, token: string | null) => FakeAnswer | null,
  account: CampaignAccount = bearer(tokenOf(OWN)),
  options: ScanOptions = {},
  tokenIn = inHeader,
) =>
  scan((path, _n, headers) => answer(path, tokenIn(headers)), {
    endpoints: PATHS.map((path) => ({ path })),
    queries: "none",
    accounts: [account],
    ...options,
  });
type Run = Awaited<ReturnType<typeof scan>>;
const NAMES = ["credential_not_checked", "unsigned_token_accepted", "known_secret_accepted"] as const;
const found = (result: Run) =>
  result.findings
    .filter((finding) => (NAMES as readonly string[]).includes(finding.class))
    .map(({ class: name, path, state, evidence }) => [name, path, state, evidence.account]);
const uses = (result: Run) => result.rows.map((row) => row.account).filter((use) => use !== undefined && use !== "A");
/** The changed copy on three endpoints, early in the Campaign. */
const CHANGED = ["changed", "changed", "changed"];
const UNSIGNED = ["unsigned", "unsigned_mixed", "signature_removed"] as const;
const checks = (result: Run) => NAMES.map((name) => result.state.checks.get(name));

describe("a token without a signature (SC-23)", () => {
  it.each([
    ["none", (alg: string) => alg === "none", "unsigned"],
    [
      "none in other letters, where only the small ones are refused",
      (alg: string) => /^none$/i.test(alg) && alg !== "none",
      "unsigned_mixed",
    ],
    [
      "no signature at all, whatever the header says",
      (alg: string, signature: string) => alg === "HS256" && signature === "",
      "signature_removed",
    ],
  ] as const)("is found and confirmed: %s", async (_name, takes, use) => {
    const api = who((alg, said, signature) => takes(alg, signature) || signedWith(OWN)(alg, said, signature));
    const result = await run(answerBy(api));
    expect(found(result)).toEqual([["unsigned_token_accepted", "/v1/ledger", "confirmed", use]]);
    expect(checks(result)).toEqual(["clean", "reported", "clean"]);
  });

  it("has to be accepted three times, with the changed copy refused in between: the first one that is, on one endpoint (D-516)", async () => {
    const result = await run(answerBy(noneToo(OWN)));
    // The changed copy at three endpoints, and at the end of the Campaign the token.
    expect(uses(result)).toEqual([...CHANGED, "unsigned", "changed", "unsigned", "changed", "unsigned"]);
    expect(new Set(result.rows.filter((row) => row.account === "unsigned").map((row) => row.target))).toEqual(
      new Set(["/v1/ledger"]),
    );
  });

  it("an API that refuses all of them has none: three tokens after every other test, then A once more (D-515)", async () => {
    const result = await run(answerBy(strict));
    expect(found(result)).toEqual([]);
    expect(uses(result)).toEqual([...CHANGED, ...UNSIGNED]);
    expect(result.rows.slice(-5).map((row) => [row.account, row.target])).toEqual(
      ["A", ...UNSIGNED, "A"].map((use) => [use, "/v1/ledger"]),
    );
    expect(checks(result)).toEqual(["clean", "clean", "clean"]);
  });

  it("the token that a well-known secret signs goes first: it is a valid one, if it is one", async () => {
    const known = await run(answerBy(who(signedWith("secret"))), bearer(tokenOf("secret")));
    const signed = ["known_secret", "changed", "known_secret", "changed", "known_secret"];
    expect(uses(known)).toEqual([...CHANGED, ...signed, ...UNSIGNED]);
    expect(checks(known)).toEqual(["clean", "clean", "reported"]);
  });

  it("in a cookie as well", async () => {
    const account = { header: "cookie", value: `theme=dark; jwt=${tokenOf(OWN)}` };
    expect(found(await run(answerBy(noneToo(OWN)), account, {}, inCookie))).toEqual([
      ["unsigned_token_accepted", "/v1/ledger", "confirmed", "unsigned"],
    ]);
    expect(checks(await run(answerBy(strict), account, {}, inCookie))).toEqual(["clean", "clean", "clean"]);
  });

  it("not where another cookie is the session: it is changed, and so the made-up token gets nothing", async () => {
    const answer = (path: string, session: string | null) =>
      answerBy(() => (session === "aabbccdd11" ? "user-a" : null))(path, session);
    const account = { header: "cookie", value: `sid=aabbccdd11; jwt=${tokenOf("secret")}` };
    const sid = (headers: Readonly<Record<string, string>>) => /sid=([^;]*)/.exec(headers.cookie ?? "")?.[1] ?? null;
    const result = await run(answer, account, {}, sid);
    expect(found(result)).toEqual([]);
    // It may be the other value that was refused: nothing is known of the token.
    expect(checks(result)).toEqual(["clean", "inconclusive", "inconclusive"]);
  });

  it("where the token of A is unsigned itself: one that the target never gave out is accepted as well", async () => {
    const own = `${b64('{"alg":"none","typ":"JWT"}')}.${b64('{"sub":"user-a"}')}.`;
    const seen = new Set<string>();
    const result = await run((path, token) => {
      if (token !== null) seen.add(token);
      return answerBy(who((alg) => alg === "none"))(path, token);
    }, bearer(own));
    expect(found(result)).toEqual([["unsigned_token_accepted", "/v1/ledger", "confirmed", "unsigned"]]);
    expect(checks(result)).toEqual(["clean", "reported", undefined]);
    expect([...seen].filter((token) => token.split(".")[1] === own.split(".")[1])).toHaveLength(2);
    // One that keeps a list of what it gave out has no such fault.
    const listed = await run(
      answerBy((token) => (token === own ? "user-a" : null)),
      bearer(own),
    );
    expect(found(listed)).toEqual([]);
    expect(checks(listed)).toEqual(["clean", "clean", undefined]);
  });
});

describe("a token signed with a well-known secret (SC-24)", () => {
  it("is found and confirmed, with no word of the secret", async () => {
    const result = await run(answerBy(who(signedWith("your-256-bit-secret"))), bearer(tokenOf("your-256-bit-secret")));
    expect(found(result)).toEqual([["known_secret_accepted", "/v1/ledger", "confirmed", "known_secret"]]);
    expect(checks(result)).toEqual(["clean", "clean", "reported"]);
    const kept = JSON.stringify([result.findings, result.rows, result.coverage, [...result.state.endpoints]]);
    expect(kept).not.toContain("your-256-bit-secret");
    expect(kept).not.toMatch(/eyJ/);
  });

  it("not where the token is not in use any more: a list of sessions refuses what it did not give out", async () => {
    const given = tokenOf("secret");
    const result = await run(
      answerBy((token) => (token === given ? "user-a" : null)),
      bearer(given),
    );
    expect(found(result)).toEqual([]);
    expect(checks(result)[2]).toBe("clean");
  });

  it("both faults are two Findings: each is corrected in its own way (D-512)", async () => {
    expect(found(await run(answerBy(noneToo("secret")), bearer(tokenOf("secret"))))).toEqual([
      ["known_secret_accepted", "/v1/ledger", "confirmed", "known_secret"],
      ["unsigned_token_accepted", "/v1/ledger", "confirmed", "unsigned"],
    ]);
  });
});

describe("where made-up tokens say nothing", () => {
  it("an API that does not look at the signature has one Finding for it, and gets no other token", async () => {
    const result = await run(answerBy(who(() => true)), bearer(tokenOf("secret")));
    expect(new Set(found(result).map(([name]) => name))).toEqual(new Set(["credential_not_checked"]));
    expect(new Set(uses(result))).toEqual(new Set(["changed"]));
    // Nothing was tried: the report does not call it clean, nor does it say that an answer was missing.
    expect(checks(result)).toEqual(["reported", undefined, undefined]);
  });

  it("one endpoint that does not look does not keep the others from being tried", async () => {
    const lax = answerBy(
      who(() => true),
      ["/v1/ledger"],
    );
    const rest = answerBy(noneToo(OWN), PATHS.slice(1));
    const result = await run((path, token) => (path === "/v1/ledger" ? lax : rest)(path, token));
    expect(found(result)).toEqual([
      ["credential_not_checked", "/v1/ledger", "confirmed", "changed"],
      ["unsigned_token_accepted", "/v1/invoices", "confirmed", "unsigned"],
    ]);
  });

  it("a guest's page for any token that cannot be read is not A's", async () => {
    const guest = answerBy((token) => (token === null ? null : (strict(token) ?? "guest")));
    const result = await run((path, token) => {
      const answer = guest(path, token);
      return token !== null && strict(token) === null ? { body: '{"of":"guest","offers":[]}' } : answer;
    });
    expect(found(result)).toEqual([]);
  });

  it("a failure is no refusal: the next endpoint where the changed copy is refused is taken", async () => {
    const result = await run((path, token) => {
      const answer = answerBy(noneToo(OWN))(path, token);
      return path === "/v1/ledger" && token !== null && answer.status === 401 ? { status: 503, body: "{}" } : answer;
    });
    expect(found(result)).toEqual([["unsigned_token_accepted", "/v1/invoices", "confirmed", "unsigned"]]);
    // Where every one fails so, nothing was refused and nothing is tried: not one of the three checks is clean.
    const down = await run((path, token) => {
      const answer = answerBy(strict)(path, token);
      return token !== null && answer.status === 401 ? { status: 503, body: "{}" } : answer;
    });
    expect(uses(down)).toEqual(CHANGED);
    expect(checks(down)).toEqual(["inconclusive", undefined, "clean"]);
  });

  it("an endpoint with an error of its own is taken only where no other refuses", async () => {
    const result = await run((path, token) => {
      const answer = answerBy(noneToo(OWN))(path, token);
      return path === "/v1/ledger" && token !== null && answer.status === 401 ? { status: 500, body: "{}" } : answer;
    });
    expect(found(result)).toEqual([["unsigned_token_accepted", "/v1/invoices", "confirmed", "unsigned"]]);
  });

  it("an API that fails on every bad token is tried all the same: that is how it refuses", async () => {
    const failing = (check: Check) => (path: string, token: string | null) => {
      const answer = answerBy(check)(path, token);
      return token !== null && answer.status === 401 ? { status: 500, body: "{}" } : answer;
    };
    expect(found(await run(failing(noneToo(OWN))))).toEqual([
      ["unsigned_token_accepted", "/v1/ledger", "confirmed", "unsigned"],
    ]);
    expect(checks(await run(failing(strict)))).toEqual(["clean", "clean", "clean"]);
  });

  const MADE = new Set<unknown>(MADE_TOKEN_USES);
  /** The answers of an API that checks strictly, but for some of the made-up tokens and the changed copies after them. */
  const but = (over: (use: "made" | "changed", n: number, path: string) => FakeAnswer | null | undefined) => {
    const n = { made: 0, changed: 0 };
    return (path: string, token: string | null): FakeAnswer | null => {
      if (token === null || strict(token) !== null) return answerBy(strict)(path, token);
      const [head = "", , signature = ""] = token.split(".");
      const use = /none/i.test(read(head).alg ?? "") || signature === "" ? "made" : "changed";
      if (use === "changed" && n.made === 0) return answerBy(strict)(path, token);
      n[use] += 1;
      const answer = over(use, n[use], path);
      return answer === undefined ? answerBy(strict)(path, token) : answer;
    };
  };
  const asA = (path: string) => answerBy(() => "user-a")(path, "any");

  it.each([
    ["the first token only", 1],
    ["two of them", 2],
  ])("a cache that others fill for a second and that answers now and then: %s (D-516)", async (_name, times) => {
    const result = await run(but((use, n, path) => (use === "made" && n <= times ? asA(path) : undefined)));
    expect(result.rows.filter((row) => MADE.has(row.account)).length).toBe(times + 1);
    expect(found(result)).toEqual([]);
    expect(checks(result)).toEqual(["clean", "inconclusive", "clean"]);
  });

  it.each([
    ["the first time", 1],
    ["the second time", 2],
  ])("the changed copy is accepted in between, %s: a check that is switched off for a moment", async (_name, time) => {
    const result = await run(
      but((use, n, path) => (use === "made" || (use === "changed" && n === time) ? asA(path) : undefined)),
    );
    expect(found(result)).toEqual([]);
    expect(checks(result)).toEqual(["clean", "inconclusive", "clean"]);
  });

  it.each([
    ["does not come", null],
    ["is a failure of its own", { status: 503, body: "{}" }],
    ["is an error that the first changed copy did not get", { status: 500, body: "{}" }],
  ] as const)("an answer that %s is no refusal: the check stays undecided", async (_name, answer) => {
    // Of the second token…
    const token = await run(but((use, n) => (use === "made" && n === 2 ? answer : undefined)));
    expect(checks(token)).toEqual(["clean", "inconclusive", "clean"]);
    // …and of the changed copy, once a token was accepted.
    const changed = await run(but((use, _n, path) => (use === "made" ? asA(path) : answer)));
    expect(found(changed)).toEqual([]);
    expect(checks(changed)).toEqual(["clean", "inconclusive", "clean"]);
  });

  it("nothing is known where the token of A has ended by then, before or after the others", async () => {
    // After three bad ones A gets nothing either: those are the changed copies; after four, the first token.
    for (const [most, sent] of [
      [3, []],
      [4, UNSIGNED],
    ] as const) {
      let bad = 0;
      const result = await run((path, token) => {
        if (token !== null && strict(token) === null) bad += 1;
        return answerBy(strict)(path, bad >= most ? null : token);
      });
      expect(uses(result), `${most}`).toEqual([...CHANGED, ...sent]);
      expect(checks(result), `${most}`).toEqual(["clean", "inconclusive", "clean"]);
      // What the made-up tokens did to it is none of what the report says of the account.
      expect([...(result.state.accounts?.lost ?? [])], `${most}`).toEqual(most === 3 ? [["A", "expired"]] : []);
    }
  });

  it("an endpoint that answers A with other values each time is passed over", async () => {
    const live = (paths: readonly string[]) => {
      let n = 0;
      return (path: string, token: string | null): FakeAnswer => {
        const answer = answerBy(noneToo(OWN))(path, token);
        if (answer.status !== undefined || !paths.includes(path)) return answer;
        n += 1;
        return { body: JSON.stringify({ rate: 1.1 + n / 1000, at: `2026-12-24T00:00:${n + 10}`, volume: 5000 + n }) };
      };
    };
    expect(found(await run(live(["/v1/ledger"])))).toEqual([
      ["unsigned_token_accepted", "/v1/invoices", "confirmed", "unsigned"],
    ]);
    const all = await run(live(PATHS));
    expect(found(all)).toEqual([]);
    expect(checks(all)).toEqual(["clean", "inconclusive", "clean"]);
    expect(uses(all)).toEqual(CHANGED);
  });

  it("one whose values changed once since the first test is taken all the same", async () => {
    let asked = 0;
    const result = await run((path, token) => {
      const answer = answerBy(noneToo(OWN))(path, token);
      if (answer.status !== undefined) return answer;
      asked += 1;
      const [rate, at] = asked > 6 ? [2.75, "2026-12-25"] : [1.5, "2026-12-24"];
      return { body: JSON.stringify({ rate, at, volume: rate * 1000 }) };
    });
    expect(found(result)).toEqual([["unsigned_token_accepted", "/v1/ledger", "confirmed", "unsigned"]]);
  });

  it("nothing is made up at `passive`, nor for a credential that is no such token", async () => {
    const passive = await run(answerBy(strict), undefined, { intensity: "passive" });
    expect(uses(passive)).toEqual([]);
    const opaque = "made-up-token-of-a-1";
    const other = await run(
      answerBy((token) => (token === opaque ? "user-a" : null)),
      bearer(opaque),
    );
    expect(new Set(uses(other))).toEqual(new Set(["changed"]));
    expect(checks(other)).toEqual(["clean", undefined, undefined]);
  });

  it("the judge of requests refuses one that this Campaign may not send, whoever asks", () => {
    const given = {
      given: 1,
      changed: true,
      header: "authorization",
      tokens: MADE_TOKEN_USES,
      alone: true,
      ownSecret: false,
    } as const;
    const judge = (use: string, intensity: "passive" | "safe-active", over = {}) =>
      scanJudge(createScanState(intensity, "none", { ...given, ...over }))({
        path: "/v1/ledger",
        source: "listed",
        account: use,
      }).ok;
    for (const use of MADE_TOKEN_USES) {
      expect(judge(use, "safe-active"), use).toBe(true);
      expect(judge(use, "passive"), use).toBe(false);
      expect(judge(use, "safe-active", { tokens: [] }), use).toBe(false);
    }
    expect(judge("known_secret", "safe-active", { tokens: UNSIGNED })).toBe(false);
  });

  it("a token signed with a key pair is not compared with secrets: that check is not counted", async () => {
    const rs = `${b64('{"alg":"RS256","typ":"JWT"}')}.${b64('{"sub":"user-a"}')}.${"mAdEuPsIgNaTuRe0123456789".repeat(12)}`;
    const result = await run(
      answerBy((token) => (token === rs ? "user-a" : null)),
      bearer(rs),
    );
    expect(checks(result)).toEqual(["clean", "clean", undefined]);
  });
});

describe("what is kept of a made-up token", () => {
  it("nothing, also when the target repeats it in an answer and in an address", async () => {
    const seen: string[] = [];
    const result = await run(
      (path, token) => {
        if (token !== null) seen.push(token);
        const answer = answerBy(noneToo("secret"))(path, token);
        return answer.status !== undefined
          ? { ...answer, body: JSON.stringify({ error: `bad token ${token}`, next: `/v1/again/${token}` }) }
          : { body: JSON.stringify({ ...ledger, of: "user-a", you_sent: token, next: `/v1/again/${token}` }) };
      },
      bearer(tokenOf("secret")),
    );
    const kept = JSON.stringify([result.findings, result.rows, result.coverage, [...result.state.endpoints]]);
    for (const token of new Set(seen)) {
      const [, claims = "", signature = ""] = token.split(".");
      expect(kept).not.toContain(claims);
      if (signature !== "") expect(kept).not.toContain(signature);
      for (const target of result.targets) expect(target).not.toContain(claims);
    }
    expect(seen.length).toBeGreaterThan(8);
  });

  it("nor of the well-known secret, when the target prints it in an error", async () => {
    const known = "your-256-bit-secret";
    const strictly = who(signedWith(known));
    const result = await run(
      (path, token) => {
        if (strictly(token) !== null || !PATHS.includes(path)) return answerBy(strictly)(path, token);
        const body = `Error: bad\nTypeError: HMAC ${known}\n    at x (/srv/app/a.js:1:1)\n    at next (/srv/app/r.js:3:1)`;
        return { status: 401, headers: { "content-type": "text/plain" }, body };
      },
      bearer(tokenOf(known)),
    );
    expect(result.findings.map((finding) => finding.class)).toEqual(
      expect.arrayContaining(["known_secret_accepted", "stack_trace"]),
    );
    const kept = JSON.stringify([result.findings, result.rows, result.coverage, [...result.state.endpoints]]);
    expect(kept.includes("256-bit")).toBe(false);
    expect(result.findings.find((finding) => finding.class === "stack_trace")?.evidence.excerpt).toContain(
      "HMAC [credential]",
    );
  });

  it("each says what A's token says, and none names another user (D-511)", async () => {
    const seen = new Set<string>();
    await run(
      (path, token) => {
        if (token !== null) seen.add(token.split(".")[1] as string);
        return answerBy(who(signedWith("secret")))(path, token);
      },
      bearer(tokenOf("secret")),
    );
    expect([...seen]).toEqual([b64('{"sub":"user-a"}')]);
  });
});

describe("what the made-up tokens cost the other tests: nothing, they come last (D-515)", () => {
  const PAGES = [...PATHS, "/v1/find"];
  /** An API with other weaknesses, one of them behind the sign-in, that does something about bad tokens. */
  const guarded = (check: Check, over: (bad: number, row: number) => FakeAnswer | null) => {
    let [bad, row] = [0, 0];
    return (asked: string, token: string | null): FakeAnswer => {
      const url = new URL(asked, "https://target.example");
      if (token !== null && check(token) === null) [bad, row] = [bad + 1, row + 1];
      const now = token === null ? null : over(bad, row);
      if (now !== null) return now;
      if (token !== null && check(token) !== null) row = 0;
      if (url.pathname === "/metrics") return { headers: { "content-type": "text/plain" }, body: "up 1\nhits_total 2" };
      const answer = answerBy(check, PAGES)(url.pathname, token);
      return answer.status === undefined && (url.searchParams.get("q") ?? "").includes("'")
        ? { status: 500, body: "ERROR: unterminated quoted string at or near" }
        : answer;
    };
  };
  const endpoints = [...PATHS.map((path) => ({ path })), { path: "/v1/find", query: [{ name: "q", value: "lamp" }] }];
  const options: ScanOptions = { endpoints, queries: "allowed" };
  const classes = (result: Run) => new Set(result.findings.map((finding) => finding.class));

  it("an API that says 429 after some bad tokens ends the Campaign when everything else was found", async () => {
    const all = classes(
      await run(
        guarded(strict, () => null),
        undefined,
        options,
      ),
    );
    expect(all).toContain("database_error");
    for (const most of [3, 4, 5]) {
      const result = await run(
        guarded(strict, (bad) => (bad > most ? { status: 429, body: "{}" } : null)),
        undefined,
        options,
      );
      expect(result.end).toBe("target_rate_limited");
      expect(classes(result)).toEqual(all);
      expect(checks(result)).toEqual(["clean", "inconclusive", "clean"]);
    }
  });

  it("an API that locks the account after three in a row: what comes first is found, and nothing is called clean", async () => {
    const locked = { status: 403, body: '{"error":"locked"}' };
    const runWith = (over: Parameters<typeof guarded>[1]) =>
      run(guarded(who(signedWith("secret")), over), bearer(tokenOf("secret")), options);
    const all = classes(await runWith(() => null));
    const result = await runWith((_bad, row) => (row >= 3 ? locked : null));
    expect([...all]).toEqual(expect.arrayContaining(["database_error", "known_secret_accepted"]));
    expect(classes(result)).toEqual(all);
    expect(checks(result)).toEqual(["clean", "inconclusive", "reported"]);
    expect([...(result.state.accounts?.lost ?? [])]).toEqual([]);
  });

  describe("a large API that uses all requests (D-517)", () => {
    const large = Array.from({ length: 120 }, (_, n) => `/v1/kind${String.fromCharCode(97 + (n % 26))}${n}x`);
    const every = [...PATHS, ...large];
    /** `weak`: every endpoint fails on a quote. Each such Finding takes a repeat as well. */
    const used = (check: Check, account: CampaignAccount, weak = false, paths = every) =>
      run(
        (asked, token) => {
          const url = new URL(asked, "https://target.example");
          const answer = answerBy(check, paths)(url.pathname, token);
          return weak && answer.status === undefined && (url.searchParams.get("q") ?? "").includes("'")
            ? { status: 500, body: "ERROR: unterminated quoted string at or near" }
            : answer;
        },
        account,
        { endpoints: paths.map((path) => ({ path, query: [{ name: "q", example: "thing" }] })), queries: "allowed" },
      );

    it("eight requests are left for them, and the other tests are as without them but for the last eight", async () => {
      const opaque = "made-up-token-of-a-1";
      const without = await used((token) => (token === opaque ? "user-a" : null), bearer(opaque));
      const result = await used(strict, bearer(tokenOf(OWN)));
      // The addresses that do not exist are other ones each time.
      const known = (run: Run) =>
        run.targets.map((asked) => (every.includes(asked.split("?")[0] as string) ? asked : ""));
      const first = result.rows.findIndex((row) => row.account === "unsigned") - 1;
      expect(without.targets.length - first).toBe(8);
      expect(known(result).slice(0, first)).toEqual(known(without).slice(0, first));
      expect(checks(result)).toEqual(["clean", "clean", "clean"]);
    });

    it("none are left where nothing is tried: every endpoint takes any token", async () => {
      const opaque = await used(() => "user-a", bearer("made-up-token-of-a-1"));
      const result = await used(
        who(() => true),
        bearer(tokenOf("secret")),
      );
      expect(result.targets.length).toBe(opaque.targets.length);
    });

    it.each([
      ["of plain endpoints", false, []],
      ["that fail on a quote", true, []],
      // Their tests come after the others, and may use the requests that are kept for repeats: here an odd number.
      [
        "with some for administrators that A may read",
        false,
        [`${large[0]}/admin/users`, ...large.slice(0, 20).map((path) => `${path}/admin/list`)],
      ],
    ])("both weaknesses are found in one %s", async (_name, weak, administrators) => {
      const paths = [...administrators, ...every];
      const both = await used(noneToo("secret"), bearer(tokenOf("secret")), weak, paths);
      expect(both.targets.length).toBeGreaterThan(780);
      expect(found(both).map(([name, , state]) => [name, state])).toEqual([
        ["known_secret_accepted", "confirmed"],
        ["unsigned_token_accepted", "confirmed"],
      ]);
      // The last of the three: this one takes all eight.
      const removed = who((alg, said, signature) =>
        signature === "" ? alg === "HS256" : signedWith(OWN)(alg, said, signature),
      );
      const last = await used(removed, bearer(tokenOf(OWN)), weak, paths);
      expect(found(last).map(([name, , state, use]) => [name, state, use])).toEqual([
        ["unsigned_token_accepted", "confirmed", "signature_removed"],
      ]);
    });
  });

  it("each has a place in a report that is full (D-506)", async () => {
    const people = [...Array(60).keys()].map((n) => `/v1/list${String.fromCharCode(97 + (n % 26))}x${n}`);
    const card = { body: '[{"email":"ana@acme.example"},{"email":"budi@acme.example"}]' };
    const result = await run(
      (path, token) => (people.includes(path) ? card : answerBy(noneToo("secret"))(path, token)),
      bearer(tokenOf("secret")),
      { endpoints: [...people, ...PATHS].map((path) => ({ path })) },
    );
    expect(result.findings).toHaveLength(50);
    expect([...classes(result)]).toEqual(expect.arrayContaining(["unsigned_token_accepted", "known_secret_accepted"]));
    // Where both are refused the places go to others.
    const given = tokenOf("secret");
    const listed = answerBy((token) => (token === given ? "user-a" : null));
    const without = await run((path, token) => (people.includes(path) ? card : listed(path, token)), bearer(given), {
      endpoints: [...people, ...PATHS].map((path) => ({ path })),
    });
    expect(checks(without)).toEqual(["clean", "clean", "clean"]);
    expect(without.findings).toHaveLength(50);
  });
});
