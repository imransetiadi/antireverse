import { describe, expect, it } from "vitest";
import {
  CAMPAIGN_ENDPOINTS_MAX,
  CAMPAIGN_LIMITS,
  CAMPAIGN_MODEL_NOTICE,
  CAMPAIGN_SCANNER_NOTICE,
  CAMPAIGN_STAND_IN_NOTICE,
  type CampaignCoverage,
  CampaignCoverageSchema,
  CampaignEndpointSchema,
  CampaignEvidenceSchema,
  CampaignFindingSchema,
  CampaignRequestSchema,
  CreateCampaignRequestSchema,
  campaignEngineKind,
  campaignNotice,
  canonicalCampaignPath,
  canonicalCampaignQuery,
  SCANNER_ENGINE,
  STAND_IN_ENGINE,
} from "../src/campaign.ts";
import { MODEL_FINDING_TABLE, MODEL_STATE_CHANGE_WORDS, modelEngineTag } from "../src/campaign-model.ts";
import {
  CAMPAIGN_FINDING_TABLE,
  CAMPAIGN_SCAN_LIMITS,
  SCAN_DESCRIPTION_PATHS,
  SCAN_FILE_VALUES,
  SCAN_FINDING_CLASSES,
  SCAN_FOREIGN_ORIGIN,
  SCAN_GUARD_WORDS,
  SCAN_HOST_WIDE,
  SCAN_ONLY_CLASSES,
  SCAN_OPERATOR_PATHS,
  SCAN_OPERATORS,
  SCAN_PAYLOADS,
  SCAN_ROOT_PATHS,
  SCAN_TEMPLATE_RESULT,
  SCAN_TEMPLATE_VALUES,
  scanConditions,
  scanCoverageSentence,
  scanDroppedSentence,
  scanGuards,
  scanReportSummary,
} from "../src/campaign-scan.ts";
import { EXAMPLE_TARGET } from "../src/index.ts";

// Slice 52: the contract of the scanner — its budgets, its classes, the addresses it does not touch, what a creator
// may list, and the sentences that say what was covered.

const none: CampaignCoverage = {
  found: { listed: 0, description: 0, link: 0, script: 0, seed: 0 },
  tested: 0,
  sign_in: 0,
  missing: 0,
  untested: { budget: 0, excluded: 0, guarded: 0, no_answer: 0, unknown_id: 0 },
  unreadable: 0,
  writes: 0,
};

describe("the three engines", () => {
  it("are told apart by the tag a Campaign was created with, each with its own notice", () => {
    const model = modelEngineTag("claude-opus-5-5");
    expect([STAND_IN_ENGINE, SCANNER_ENGINE, model].map(campaignEngineKind)).toEqual(["stand-in", "scanner", "model"]);
    expect([STAND_IN_ENGINE, SCANNER_ENGINE, model].map((engine) => campaignNotice(engine))).toEqual([
      CAMPAIGN_STAND_IN_NOTICE,
      CAMPAIGN_SCANNER_NOTICE,
      CAMPAIGN_MODEL_NOTICE,
    ]);
    expect(CAMPAIGN_SCANNER_NOTICE).toContain("without a sign-in");
    expect(CAMPAIGN_SCANNER_NOTICE).toContain("not a full penetration test");
  });
});

describe("the budgets of the scanner", () => {
  it("are fixed: D-454, and inside what the log and the pace allow", () => {
    expect(Object.isFrozen(CAMPAIGN_SCAN_LIMITS)).toBe(true);
    expect(CAMPAIGN_SCAN_LIMITS).toMatchObject({ requestsMax: 800, wallTimeS: 2400, refusalsMax: 19, findingsMax: 50 });
    // Every request and refusal has its row in the log, and one a second fits the time.
    expect(CAMPAIGN_SCAN_LIMITS.requestsMax + CAMPAIGN_SCAN_LIMITS.refusalsMax).toBeLessThan(
      CAMPAIGN_LIMITS.storedRequestsMax,
    );
    expect((CAMPAIGN_SCAN_LIMITS.requestsMax * CAMPAIGN_LIMITS.minSpacingMs) / 1000).toBeLessThan(
      CAMPAIGN_SCAN_LIMITS.wallTimeS,
    );
    // The plain round leaves more than half of them for the tests.
    expect(CAMPAIGN_SCAN_LIMITS.plainRequestsMax * 2).toBeLessThan(CAMPAIGN_SCAN_LIMITS.requestsMax);
    expect(CAMPAIGN_SCAN_LIMITS.wideReadsMax * CAMPAIGN_SCAN_LIMITS.wideReadBytesMax).toBeLessThanOrEqual(
      CAMPAIGN_SCAN_LIMITS.responseBytesMax,
    );
  });

  it("its fixed paths are canonical, and none looks as if it changed something", () => {
    for (const path of [...SCAN_DESCRIPTION_PATHS, ...SCAN_ROOT_PATHS, ...SCAN_OPERATOR_PATHS]) {
      expect(canonicalCampaignPath(path)).toBe(path);
      expect(scanGuards(path)).toBe(false);
    }
  });

  it("its test values are inert text: no statement, no write, no address", () => {
    expect(SCAN_PAYLOADS).toEqual({
      quote: "'",
      plain: "airverse",
      word: "airverse-probe",
      absent: "987654321",
      introspection: "{__schema{queryType{name}}}",
    });
  });

  it("its conditions only narrow: no OR, no comment, no second statement, no delay, nothing read (D-447)", () => {
    const all = (["number", "text", "like"] as const).flatMap((way) =>
      scanConditions("7", way).flatMap(({ yes, no }) => [yes, no]),
    );
    expect(all).toEqual([
      ...["900000010-900000003", "900000010-900000002", "900000012-900000005", "900000012-900000004"],
      ...["900000015-900000008", "900000015-900000007", "900000011-900000004", "900000011-900000003"],
      ...["900000013-900000006", "900000013-900000005"],
      ...["7", "7%"].flatMap((value) =>
        [4821, 7352, 2964, 6137, 8405].flatMap((n) => [
          `${value}' AND '${n + 1}' > '${n}`,
          `${value}' AND '${n}' > '${n + 1}`,
        ]),
      ),
    ]);
    // The two of a pair have the same characters and words, and the calculations begin with the same number.
    for (const { yes, no } of scanConditions("lamp", "text"))
      expect([...yes].sort().join("")).toBe([...no].sort().join(""));
    for (const { yes, no } of scanConditions("999999999", "number")) {
      expect(yes.split("-")[0]).toBe(no.split("-")[0]);
      expect(Number(yes.split("-")[0])).toBeLessThan(2 ** 31);
    }
    for (const value of all) expect(value).not.toMatch(/\bor\b|--|#|\/\*|;|\(|\|\||select|sleep|wait/i);
    // The calculation of a number is an address the gate sends, and names no change.
    for (const { yes, no } of scanConditions("1001", "number"))
      for (const part of [yes, no]) {
        expect(canonicalCampaignPath(`/orders/${part}`)).toBe(`/orders/${part}`);
        expect(scanGuards(`/orders/${part}`)).toBe(false);
      }
  });
});

describe("files, templates and document databases (slice 60)", () => {
  it("one file is asked for: the public description of a Linux system, not one that names users (D-470)", () => {
    expect(SCAN_FILE_VALUES).toHaveLength(2);
    for (const value of SCAN_FILE_VALUES) expect(value).toMatch(/^(?:(?:\.\.\/){8}|\/)etc\/os-release$/);
  });

  it("a template is given a multiplication and nothing else, and its result is in no request (D-471)", () => {
    for (const value of SCAN_TEMPLATE_VALUES) {
      expect(value).toMatch(/^airverse(?:\{\{29\*31\}\}|[$#]\{29\*31\}|<%= 29\*31 %>)probe$/);
      expect(value).not.toContain(String(29 * 31));
    }
    expect(SCAN_TEMPLATE_RESULT).toBe(`airverse${29 * 31}probe`);
  });

  it("two operators: the one that finds what the value finds, and one that does not exist (D-472)", () => {
    expect(SCAN_OPERATORS).toEqual({ equal: "$eq", unknown: "$airverse" });
  });

  it("a name ends with such an operator only where it is allowed, and is sent encoded", () => {
    const operators = Object.values(SCAN_OPERATORS);
    expect(canonicalCampaignQuery({ "user[$eq]": "ana", page: "1" }, operators)).toBe("user%5B%24eq%5D=ana&page=1");
    expect(canonicalCampaignQuery({ "user[$airverse]": "ana" }, operators)).toBe("user%5B%24airverse%5D=ana");
    expect(canonicalCampaignQuery({ "user[$eq]": "ana" })).toBeNull();
    const refused = ["user[$ne]", "user[$eq][$eq]", "[$eq]", "user[eq]", "us er[$eq]", "user[$eq]x", "user[$where]"];
    for (const name of [...refused, `${"a".repeat(60)}[$eq]`])
      expect(canonicalCampaignQuery({ [name]: "ana" }, operators), name).toBeNull();
  });
});

describe("the classes of Finding", () => {
  it("one table: the AI engine's words unchanged, the scanner's own beside them, every id once", () => {
    for (const [name, entry] of Object.entries(MODEL_FINDING_TABLE))
      expect(CAMPAIGN_FINDING_TABLE[name as keyof typeof MODEL_FINDING_TABLE]).toEqual(entry);
    const ids = Object.values(CAMPAIGN_FINDING_TABLE).map((entry) => entry.id);
    expect(new Set(ids).size).toBe(ids.length);
    expect(SCAN_ONLY_CLASSES.map((name) => CAMPAIGN_FINDING_TABLE[name].id)).toEqual(
      Array.from({ length: 21 }, (_, n) => `SC-${String(n + 1).padStart(2, "0")}`),
    );
  });

  it("the scanner reports only what the host verified itself", () => {
    expect(SCAN_FINDING_CLASSES).toHaveLength(28);
    for (const name of SCAN_FINDING_CLASSES) {
      const entry = CAMPAIGN_FINDING_TABLE[name];
      expect(entry.kind).toBe("host-verified");
      expect(entry.title.length).toBeLessThanOrEqual(CAMPAIGN_LIMITS.titleMax);
      expect(entry.description).toMatch(/\.$/);
      // What the column holds: a longer one is refused, and the Finding with it.
      expect(entry.description.length, name).toBeLessThanOrEqual(400);
    }
    for (const name of SCAN_HOST_WIDE) expect(SCAN_FINDING_CLASSES).toContain(name);
  });

  it("the four of slice 57: an id and a severity each, one of them only with a test account", () => {
    const added = [
      "cross_origin_readable",
      "old_version_open",
      "session_cookie_unprotected",
      "personal_answer_cacheable",
    ] as const;
    expect(added.map((name) => [CAMPAIGN_FINDING_TABLE[name].id, CAMPAIGN_FINDING_TABLE[name].severity])).toEqual([
      ["SC-14", "medium"],
      ["SC-15", "high"],
      ["SC-16", "low"],
      ["SC-17", "medium"],
    ]);
    // One setting of the host: reported once for it. Of cookies each has its own (D-444).
    expect(added.map((name) => SCAN_HOST_WIDE.has(name))).toEqual([true, false, false, false]);
    // What the owner has to know to judge it: it is about cookies that browsers send to other sites' requests.
    expect(CAMPAIGN_FINDING_TABLE.cross_origin_readable.description).toContain("SameSite=None");
  });

  it("the other website is one that nobody owns, and an origin as a browser writes it", () => {
    expect(SCAN_FOREIGN_ORIGIN).toBe("https://airverse-canary.example");
    expect(new URL(SCAN_FOREIGN_ORIGIN).origin).toBe(SCAN_FOREIGN_ORIGIN);
  });

  it("a request and the evidence say that they came as if from another website, or nothing of it", () => {
    for (const schema of [CampaignRequestSchema.shape.foreign_origin, CampaignEvidenceSchema.shape.foreign_origin]) {
      expect(schema.safeParse(true).success).toBe(true);
      expect(schema.safeParse(undefined).success).toBe(true);
      expect(schema.safeParse(false).success).toBe(false);
      expect(schema.safeParse(SCAN_FOREIGN_ORIGIN).success).toBe(false);
    }
  });

  it("a Finding's schema knows every class of the table and no other", () => {
    const known = CampaignFindingSchema.shape.class.unwrap().options;
    expect([...known].sort()).toEqual(Object.keys(CAMPAIGN_FINDING_TABLE).sort());
  });
});

describe("addresses that look as if they changed something", () => {
  it("are recognised by a whole word, however the words are joined", () => {
    for (const path of [
      "/v1/orders/1/delete",
      "/deleteOrder",
      "/api/user-remove",
      "/Send_Mail",
      "/logout",
      "/actuator/shutdown",
      "/jobs/42/restart",
      "/cache.flush",
      "/approveInvoice",
    ])
      expect(scanGuards(path), path).toBe(true);
    for (const path of ["/v1/orders/1", "/senders", "/stopwatch", "/settings", "/clearance", "/v1/refunds-policy"])
      expect(scanGuards(path), path).toBe(false);
  });

  it("sees a word written in two parts, glued to another, or with a number (independent review)", () => {
    for (const path of [
      "/users/sign_out",
      "/sign-out",
      "/log-out",
      "/account/log_off",
      "/shut-down",
      "/opt-out",
      "/deleteall",
      "/deleteUser7",
      "/logout2",
      "/XMLDelete",
      "/bulkdelete",
      "/user:delete",
      "/v1/orders/5;delete",
    ])
      expect(scanGuards(path), path).toBe(true);
    for (const path of [
      "/deleted",
      "/v1/deleted-items",
      "/removed",
      "/log/in",
      "/v1/sign/in",
      "/outlog",
      "/payments",
      "/dropdown",
      "/v2/items2",
    ])
      expect(scanGuards(path), path).toBe(false);
    for (const value of ["user/delete", "site/logout", "delete:5", "remove,5", "a+delete", "user delete"])
      expect(scanGuards("/index.php", ["r", value]), value).toBe(true);
    expect(scanGuards("/index.php", ["r", "site/index"])).toBe(false);
  });

  it("sees what ends a session, changes a key or closes something (slice 55, independent review)", () => {
    for (const path of [
      "/connect/endsession",
      "/oidc/end-session",
      "/session/end",
      "/sessions/7/end/",
      "/v1/tokens/rotate",
      "/v1/token/refresh",
      "/v1/keys/regenerate",
      "/account/close",
      "/invites/7/accept",
      "/v1/cart/checkout",
      "/users/7/impersonate",
    ])
      expect(scanGuards(path), path).toBe(true);
    for (const path of ["/v1/sessions", "/end-users", "/trends", "/closed", "/v1/acceptance", "/weekend"])
      expect(scanGuards(path), path).toBe(false);
    expect(scanGuards("/v1/reports", ["start", "end"])).toBe(false);
  });

  it("the names and values of a query count too", () => {
    expect(scanGuards("/cart", ["do", "delete"])).toBe(true);
    expect(scanGuards("/cart", ["page", "2"])).toBe(false);
  });

  it("the scanner's words come on top of the AI engine's", () => {
    for (const word of [...MODEL_STATE_CHANGE_WORDS, ...SCAN_GUARD_WORDS]) expect(scanGuards(`/x/${word}`)).toBe(true);
  });
});

describe("what a creator may list", () => {
  const ok = (endpoint: unknown) => CampaignEndpointSchema.safeParse(endpoint).success;

  it("a path as the gate sends it, with the names of its parameters", () => {
    expect(ok({ path: "/v1/orders/1" })).toBe(true);
    expect(ok({ path: "/v1/search", query: [{ name: "q" }, { name: "page", value: "2" }], secured: true })).toBe(true);
  });

  it("nothing that the gate would not send as it is, and nothing but a path and a query", () => {
    for (const endpoint of [
      { path: "v1" },
      { path: "//elsewhere.example/" },
      { path: "https://elsewhere.example/" },
      { path: "/a/../b" },
      { path: "/a?b=c" },
      { path: "/a b" },
      { path: "/%2e%2e/" },
      { path: `/${"a".repeat(CAMPAIGN_LIMITS.pathMax)}` },
      { path: "/a", query: [] },
      { path: "/a", query: [{ name: "a b" }] },
      { path: "/a", query: [{ name: "__proto__" }] },
      { path: "/a", query: [{ name: "a" }, { name: "a" }] },
      { path: "/a", query: [{ name: "a", value: "x&y" }] },
      { path: "/a", query: Array.from({ length: 9 }, (_, n) => ({ name: `p${n}` })) },
      { path: "/a", method: "POST" },
      { path: "/a", headers: { cookie: "a=b" } },
      { path: "/a", body: "x" },
    ])
      expect(ok(endpoint), JSON.stringify(endpoint).slice(0, 80)).toBe(false);
  });

  it("at most 200 of them, and a request with none stays what it was", () => {
    const body = { target_id: EXAMPLE_TARGET.id, intensity: "passive", confirm: "x", staging: true };
    const list = (length: number) => Array.from({ length }, (_, n) => ({ path: `/v1/${n}` }));
    const parses = (endpoints: unknown) => CreateCampaignRequestSchema.safeParse({ ...body, endpoints }).success;
    expect(CAMPAIGN_ENDPOINTS_MAX).toBe(200);
    expect(parses(list(200))).toBe(true);
    expect(parses(list(201))).toBe(false);
    expect(CreateCampaignRequestSchema.parse(body)).toEqual(body);
  });

  it("a list fits the body of one request to the API (independent review)", () => {
    const query = Array.from({ length: 8 }, (_, n) => ({ name: `${"n".repeat(63)}${n}`, value: "v".repeat(64) }));
    const long = (count: number) =>
      Array.from({ length: count }, (_, n) => ({ path: `/${"p".repeat(480)}${n}`, query, secured: true }));
    const parses = (endpoints: unknown) => CreateCampaignRequestSchema.shape.endpoints.safeParse(endpoints).success;
    expect(parses(long(100))).toBe(true);
    expect(parses(long(200))).toBe(false);
  });
});

describe("what a Campaign covered, in words", () => {
  it("says what was known, from where, and what was not tested and why", () => {
    const coverage = CampaignCoverageSchema.parse({
      found: { listed: 3, description: 20, link: 4, script: 0, seed: 1 },
      tested: 20,
      sign_in: 6,
      missing: 1,
      untested: { budget: 4, excluded: 1, guarded: 2, no_answer: 1, unknown_id: 3 },
      unreadable: 2,
      writes: 1,
    });
    expect(scanCoverageSentence(coverage)).toBe(
      "28 endpoints known (3 from the list, 20 from the API description, 4 from links and 1 at usual places), 20 tested. " +
        "6 refused access or asked for a sign-in: what is behind it was not tested. " +
        "1 does not exist on the target. " +
        "2 answered with something that is not plain text: only the status and the headers were checked. " +
        "Not tested: 4 because the Campaign reached its limits or ended first, 1 excluded by the Rules of Engagement, 2 with a name that suggests a change, 3 whose identifier would have to be made up and 1 without an answer. " +
        "1 operation that writes was seen and not sent.",
    );
  });

  it("an endpoint that was requested but not given every test is not told as tested alone (D-459)", () => {
    const tested = { ...none, found: { ...none.found, listed: 200 }, tested: 200 };
    expect(scanCoverageSentence(CampaignCoverageSchema.parse({ ...tested, partly: 83 }))).toBe(
      "200 endpoints known (200 from the list), 200 tested. 83 of them were not given every test, because the Campaign reached its limits.",
    );
    expect(scanCoverageSentence({ ...tested, partly: 1 })).toContain("1 of them was not given every test, because");
  });

  it("no finding never reads as no weakness, and nothing found says so", () => {
    expect(scanReportSummary({ coverage: none, findings: 0, sent: 1 })).toBe(
      "No endpoint was found. 1 request was sent. 0 findings. That is not a statement that the target has no weaknesses.",
    );
    const one = { ...none, found: { ...none.found, link: 1 }, tested: 1 };
    expect(scanReportSummary({ coverage: one, findings: 1, sent: 12 })).toBe(
      "1 endpoint known (1 from links), 1 tested. 12 requests were sent. 1 finding.",
    );
  });

  it("findings that were not kept are counted", () => {
    expect(scanDroppedSentence(1)).toMatch(/^1 finding was not kept: a Campaign keeps at most 50/);
    expect(scanDroppedSentence(4)).toMatch(/^4 findings were not kept/);
  });
});
