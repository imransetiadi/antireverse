import { describe, expect, it } from "vitest";
import {
  CAMPAIGN_LIMITS,
  CAMPAIGN_SCANNER_ACCOUNTS_NOTICE,
  CAMPAIGN_SCANNER_NOTICE,
  type CampaignCoverage,
  CampaignCoverageSchema,
  CampaignEvidenceSchema,
  CampaignRequestSchema,
  CreateCampaignRequestSchema,
  campaignNotice,
  SCANNER_ENGINE,
  STAND_IN_ENGINE,
  statusOfEndReason,
} from "../src/campaign.ts";
import {
  CAMPAIGN_ACCOUNT_LIMITS,
  CAMPAIGN_ACCOUNT_USES,
  CampaignAccountSchema,
  campaignAccountHeader,
  campaignAccountsShown,
  campaignSecrets,
} from "../src/campaign-accounts.ts";
import {
  CAMPAIGN_FINDING_TABLE,
  CAMPAIGN_SCAN_ACCOUNT_LIMITS,
  CAMPAIGN_SCAN_LIMITS,
  CAMPAIGN_SCAN_REPORT_LIMITS,
  SCAN_ACCOUNT_CLASSES,
  SCAN_FINDING_CLASSES,
  scanCoverageSentence,
  scanReportLimits,
} from "../src/campaign-scan.ts";
import { toProblemErrors } from "../src/index.ts";
import {
  EXAMPLE_RULES_OF_ENGAGEMENT,
  type RulesOfEngagementContent,
  RulesOfEngagementContentSchema,
  roeAccounts,
} from "../src/prove.ts";
import { rulesOfEngagementSha256 } from "../src/server.ts";

// Slice 55: the test accounts of a scanner Campaign — what a creator may give, what is shown of it, what the signed
// Rules must say, the limits, and the sentences of a report.

const A = { header: "authorization", value: "Bearer made-up-token-of-a" };
const B = { header: "authorization", value: "Bearer made-up-token-of-b" };
const launch = (accounts: unknown) =>
  CreateCampaignRequestSchema.safeParse({
    target_id: `tgt_${"0".repeat(24)}`,
    intensity: "safe-active",
    confirm: "x",
    staging: true,
    accounts,
  });

describe("the accounts of a launch", () => {
  it("are one or two, each a header that signs in and its value", () => {
    expect(launch(undefined).success).toBe(true);
    expect(launch([A]).success).toBe(true);
    expect(launch([A, B]).data?.accounts).toEqual([A, B]);
    expect(launch([]).success).toBe(false);
    expect(launch([A, B, { ...B, value: "Bearer made-up-token-of-c" }]).success).toBe(false);
  });

  it("two accounts are two: the same value twice compares nothing", () => {
    const same = launch([A, { ...A }]);
    expect(same.success).toBe(false);
    expect(JSON.stringify(same.error?.issues)).toContain("two different accounts");
  });

  it("take the headers that sign in, and no other", () => {
    for (const [given, kept] of [
      ["Authorization", "authorization"],
      ["Cookie", "cookie"],
      ["X-API-Key", "x-api-key"],
      ["apikey", "apikey"],
      ["x-auth-token", "x-auth-token"],
      ["X-Session-Id", "x-session-id"],
    ] as const)
      expect(campaignAccountHeader(given), given).toBe(kept);
    for (const header of [
      "host",
      "user-agent",
      "accept",
      "content-length",
      "transfer-encoding",
      "x-forwarded-for",
      "x-forwarded-authorization",
      "x-http-method-override",
      "proxy-authorization",
      "sec-websocket-key",
      "idempotency-key",
      "x-airverse-campaign-key",
      "x-user-id",
      "",
      "authorization ",
      "author ization",
      "x-api-key\r\nhost",
      "ключ-token",
      `x-${"a".repeat(64)}-token`,
    ])
      expect(campaignAccountHeader(header), header).toBeNull();
  });

  it("values are one line of plain characters, and never the header's name with it", () => {
    const ok = (header: string, value: string) => CampaignAccountSchema.safeParse({ header, value }).success;
    expect(ok("cookie", "session=made-up-1; theme=dark")).toBe(true);
    expect(ok("x-api-key", "k".repeat(CAMPAIGN_ACCOUNT_LIMITS.valueMin))).toBe(true);
    expect(ok("x-api-key", "k".repeat(CAMPAIGN_ACCOUNT_LIMITS.valueMax))).toBe(true);
    for (const [header, value] of [
      ["x-api-key", "k".repeat(CAMPAIGN_ACCOUNT_LIMITS.valueMin - 1)],
      ["x-api-key", "k".repeat(CAMPAIGN_ACCOUNT_LIMITS.valueMax + 1)],
      ["authorization", "Bearer made-up\r\nx-evil: 1"],
      ["authorization", "Bearer made-up\u0000token"],
      ["authorization", " Bearer made-up-token"],
      ["authorization", "Bearer made-up-token\n"],
      ["authorization", "Bearer tökenmadeup"],
      ["authorization", "Authorization: Bearer made-up-token"],
      ["cookie", "Cookie: session=made-up-1"],
      ["cookie", "a-session-without-a-name"],
    ] as const)
      expect(ok(header, value), JSON.stringify(value).slice(0, 60)).toBe(false);
  });

  it("a credential given where the header's name belongs is no name, and a name is no credential", () => {
    // Seen by the independent review: with the two fields swapped, a key passed as a name, was stored and shown.
    for (const header of [
      "key-00aa11bb22cc33dd",
      "sk-live-key-abc123def456",
      "token-00112233",
      `auth-${"abcdefghijklmnopqrstuvwxy"}`,
    ])
      expect(campaignAccountHeader(header), header).toBeNull();
    for (const header of ["x-oauth2-token", "x-amz-security-token", "Ocp-Apim-Subscription-Key", "x-s3-auth-v4"])
      expect(campaignAccountHeader(header), header).not.toBeNull();
    for (const value of ["X-API-Key", "authorization", "x-auth-token"]) {
      const read = CampaignAccountSchema.safeParse({ header: "x-session-token", value });
      expect(read.error?.issues[0]?.path, value).toEqual(["value"]);
    }
    expect(CampaignAccountSchema.safeParse({ header: "x-api-key", value: "made-up-token-of-a" }).success).toBe(true);
  });

  it("the part that signs in has eight characters or more, or it could not be masked (D-396)", () => {
    const basic = (text: string) => `Basic ${Buffer.from(text).toString("base64")}`;
    const issue = (header: string, value: string) =>
      CampaignAccountSchema.safeParse({ header, value }).error?.issues[0]?.message ?? null;
    for (const [header, value] of [
      ["authorization", "Bearer x91ab7c"],
      ["authorization", 'Token token="x91ab7c"'],
      ["authorization", basic("tester@acme.example:admin")],
      ["authorization", basic("tester@acme.example:")],
      ["cookie", "sid=x91ab7c; theme=dark"],
      ["cookie", "sid=x91ab7c; _ga=GA1.2.1234567890.1234567890"],
      ["cookie", "a=b; c=d1"],
    ] as const) {
      expect(issue(header, value), value).toMatch(/at least 8 characters/);
      expect(issue(header, value), value).not.toMatch(/x91ab7c|admin/);
    }
    for (const [header, value] of [
      ["authorization", basic("tester:made-up-password")],
      // A key as the name and nothing, or a letter, as the password.
      ["authorization", basic("mk9f2a77c1d3e58b40:")],
      ["authorization", basic("mk9f2a77c1d3e58b40:X")],
      ["cookie", "sid=made-up-1; theme=dark; remember=1; auth=true"],
      ["cookie", "u=alice.smith"],
    ] as const)
      expect(issue(header, value), value).toBeNull();
  });

  it("of a value, what signs in is told apart from what is ordinary", () => {
    expect(campaignSecrets("authorization", "Bearer made-up-token").secrets).toEqual(["made-up-token"]);
    expect(campaignSecrets("x-api-key", "made-up-token").secrets).toEqual(["made-up-token"]);
    expect(campaignSecrets("authorization", `Basic ${Buffer.from("a:made-up-pw").toString("base64")}`).secrets).toEqual(
      [Buffer.from("a:made-up-pw").toString("base64"), "made-up-pw"],
    );
    // `customer` is a word of the application's own addresses.
    expect(campaignSecrets("cookie", "role=customer; sid=x91ab7c02f; lang=indonesian; uid=10023456").secrets).toEqual([
      "x91ab7c02f",
    ]);
    expect(campaignSecrets("cookie", "auth_provider=password; app=k3J9x0Lq2Zt7").secrets).toEqual(["k3J9x0Lq2Zt7"]);
    expect(campaignSecrets("cookie", "u=alice.smith").secrets).toEqual(["alice.smith"]);
  });

  it("an error never repeats a value", () => {
    for (const accounts of [
      [{ header: "host", value: "Bearer very-secret-thing" }],
      [{ header: "cookie", value: "very-secret-thing" }],
      [{ header: "authorization", value: "very-secret-thing\n" }],
      [
        { header: "authorization", value: "very-secret-thing" },
        { header: "authorization", value: "very-secret-thing" },
      ],
      { header: "authorization", value: "very-secret-thing" },
      ["very-secret-thing"],
    ]) {
      const read = launch(accounts);
      expect(read.success).toBe(false);
      if (!read.success) expect(JSON.stringify(toProblemErrors(read.error))).not.toContain("very-secret");
    }
  });

  it("are shown by name and header, without the value", () => {
    expect(campaignAccountsShown([A, { header: "X-API-Key", value: "made-up-key-of-b" }])).toEqual([
      { name: "A", header: "authorization" },
      { name: "B", header: "x-api-key" },
    ]);
  });
});

describe("the signed Rules", () => {
  const { id, signed_by, signed_at, content_sha256, ...content } = EXAMPLE_RULES_OF_ENGAGEMENT;
  void [id, signed_by, signed_at];

  it("say whether test accounts may be used; without the field they may not", () => {
    for (const accounts of ["none", "allowed"])
      expect(RulesOfEngagementContentSchema.safeParse({ ...content, accounts }).success).toBe(true);
    for (const accounts of ["all", "", true, null, 1])
      expect(RulesOfEngagementContentSchema.safeParse({ ...content, accounts }).success).toBe(false);
    expect(roeAccounts(content)).toBe("none");
    expect(roeAccounts(null)).toBe("none");
    expect(roeAccounts({ accounts: "ALLOWED" })).toBe("none");
    expect(roeAccounts({ accounts: "allowed" })).toBe("allowed");
  });

  it("are signed with it: Rules signed before keep their hash, and each permission has its own", () => {
    const hash = (over: Partial<RulesOfEngagementContent>) => rulesOfEngagementSha256({ ...content, ...over });
    expect(hash({})).toBe(content_sha256);
    expect(hash({ accounts: "none" })).toBe(content_sha256);
    const hashes = [
      hash({}),
      hash({ accounts: "allowed" }),
      hash({ queries: "allowed" }),
      hash({ accounts: "allowed", queries: "allowed" }),
    ];
    expect(new Set(hashes).size).toBe(4);
  });
});

describe("the limits with test accounts (D-392, D-454)", () => {
  it("are fixed and those of every scanner Campaign, beside two of their own", () => {
    expect(Object.isFrozen(CAMPAIGN_SCAN_ACCOUNT_LIMITS)).toBe(true);
    expect(CAMPAIGN_SCAN_ACCOUNT_LIMITS).toEqual({
      ...CAMPAIGN_SCAN_LIMITS,
      changedMax: 3,
      cacheableMax: 10,
    });
    expect(CAMPAIGN_SCAN_ACCOUNT_LIMITS.requestsMax + CAMPAIGN_SCAN_ACCOUNT_LIMITS.refusalsMax).toBeLessThan(
      CAMPAIGN_LIMITS.storedRequestsMax,
    );
    expect(CAMPAIGN_SCAN_ACCOUNT_LIMITS.requestsMax * (CAMPAIGN_LIMITS.minSpacingMs / 1000)).toBeLessThan(
      CAMPAIGN_SCAN_ACCOUNT_LIMITS.wallTimeS,
    );
  });
});

describe("the classes with test accounts (D-393)", () => {
  it("are six, verified by host code, and part of the scanner's list", () => {
    expect(SCAN_ACCOUNT_CLASSES).toEqual([
      "object_access_crossed",
      "credential_not_checked",
      "secret_field_signed_in",
      "personal_answer_cacheable",
      "unsigned_token_accepted",
      "known_secret_accepted",
    ]);
    expect(
      SCAN_ACCOUNT_CLASSES.map((name) => [CAMPAIGN_FINDING_TABLE[name].id, CAMPAIGN_FINDING_TABLE[name].severity]),
    ).toEqual([
      ["SC-11", "high"],
      ["SC-12", "high"],
      ["SC-13", "medium"],
      ["SC-17", "medium"],
      ["SC-23", "high"],
      ["SC-24", "high"],
    ]);
    for (const name of SCAN_ACCOUNT_CLASSES) {
      expect(SCAN_FINDING_CLASSES).toContain(name);
      expect(CAMPAIGN_FINDING_TABLE[name].kind).toBe("host-verified");
    }
  });
});

describe("what is shown of a Campaign with test accounts", () => {
  it("its notice says so; without accounts it is the one before", () => {
    expect(campaignNotice(SCANNER_ENGINE)).toBe(CAMPAIGN_SCANNER_NOTICE);
    expect(campaignNotice(SCANNER_ENGINE, true)).toBe(CAMPAIGN_SCANNER_ACCOUNTS_NOTICE);
    expect(CAMPAIGN_SCANNER_ACCOUNTS_NOTICE).toContain("test accounts");
    expect(CAMPAIGN_SCANNER_ACCOUNTS_NOTICE).toContain("not a full penetration test");
    expect(campaignNotice(STAND_IN_ENGINE, true)).toBe(campaignNotice(STAND_IN_ENGINE));
  });

  it("a request and the evidence say as whom, or with what made-up token, in one of seven words", () => {
    const row = {
      seq: 1,
      at: "2026-12-24T00:00:00.000Z",
      method: "GET",
      target: "/v1/orders",
      asked_chars: null,
      outcome: "sent",
      reason: null,
      status: 200,
      failure: null,
      bytes: 1,
      ms: 1,
    };
    const evidence = {
      method: "GET",
      target: "/v1/orders",
      status: 200,
      headers: {},
      excerpt: "",
      truncated: false,
      location: null,
    };
    expect(CAMPAIGN_ACCOUNT_USES).toEqual([
      "A",
      "B",
      "changed",
      "unsigned",
      "unsigned_mixed",
      "signature_removed",
      "known_secret",
    ]);
    for (const account of CAMPAIGN_ACCOUNT_USES) {
      expect(CampaignRequestSchema.safeParse({ ...row, account }).success).toBe(true);
      expect(CampaignEvidenceSchema.safeParse({ ...evidence, account }).success).toBe(true);
    }
    expect(CampaignRequestSchema.safeParse(row).success).toBe(true);
    expect(CampaignRequestSchema.safeParse({ ...row, seq: 840, account: null }).success).toBe(true);
    expect(CampaignRequestSchema.safeParse({ ...row, seq: 841 }).success).toBe(false);
    expect(CampaignRequestSchema.safeParse({ ...row, account: "Bearer x" }).success).toBe(false);
    expect(CampaignEvidenceSchema.safeParse({ ...evidence, account: "C" }).success).toBe(false);
  });

  it("credentials that a restart lost end the Campaign as refused", () => {
    expect(statusOfEndReason("credentials_lost", false)).toBe("refused");
  });

  const coverage = (accounts?: Partial<NonNullable<CampaignCoverage["accounts"]>>, sign_in = 12): CampaignCoverage =>
    CampaignCoverageSchema.parse({
      found: { listed: 0, description: 20, link: 0, script: 0, seed: 0 },
      tested: 20,
      sign_in,
      missing: 0,
      unreadable: 0,
      untested: { budget: 0, excluded: 0, guarded: 0, no_answer: 0, unknown_id: 0 },
      writes: 0,
      ...(accounts === undefined
        ? {}
        : {
            accounts: {
              given: 2,
              asked: 12,
              opened: 0,
              refused: 0,
              failed: 0,
              compared: 0,
              uncompared: 0,
              unproven: 0,
              unnamed: 0,
              not_accepted: [],
              expired: [],
              ...accounts,
            },
          }),
    });

  it("the coverage says what account A opened and what was compared with B", () => {
    expect(scanCoverageSentence(coverage())).toContain(
      "12 refused access or asked for a sign-in: what is behind it was not tested.",
    );
    expect(scanCoverageSentence(coverage({ opened: 10, refused: 2, compared: 8, unproven: 3 }))).toContain(
      "12 refused access or asked for a sign-in: 10 answered account A, 2 refused account A too. 8 records of account A were requested as account B. 3 more could not be compared: nothing showed that they are A's alone.",
    );
    expect(scanCoverageSentence(coverage({ opened: 4, refused: 1, compared: 1 }))).toContain(
      "4 answered account A, 1 refused account A too, 7 were not tested as account A because the Campaign reached its limits or ended first. 1 record of account A was requested as account B.",
    );
    expect(scanCoverageSentence(coverage({ given: 1, opened: 12 }))).not.toContain("account B");
    // What was left out is said, whatever the reason (independent review).
    expect(scanCoverageSentence(coverage({ opened: 9, failed: 3, compared: 45, uncompared: 6, unnamed: 1 }))).toContain(
      "9 answered account A, 3 answered account A with an error or a redirect. 45 records of account A were requested as account B. 6 more were not, because the Campaign reached its limits or ended first. 1 list shows records without an identifier that Airverse knows: those were not compared.",
    );
    // Slice 62: what is for administrators says nothing where A is one.
    expect(scanCoverageSentence(coverage({ opened: 12, administrator: true }))).toContain(
      "Account A is an administrator by its own profile: whether ordinary accounts reach what is for administrators was not tested.",
    );
    expect(scanCoverageSentence(coverage({ opened: 12 }))).not.toContain("administrator");
    // As a passive Campaign says it too, which tests nothing.
    expect(scanCoverageSentence(coverage({ opened: 12 }))).not.toMatch(/tested as it/);
  });

  it("the coverage says when a credential was not accepted, or no longer", () => {
    const refused = scanCoverageSentence(coverage({ refused: 5, not_accepted: ["A"] }));
    expect(refused).toContain(
      "The target gave account A nothing that it does not give everyone: its credential may not be valid. Nothing behind a sign-in was tested.",
    );
    expect(refused).not.toContain("refused account A too");
    expect(scanCoverageSentence(coverage({ opened: 12, not_accepted: ["B"] }))).toContain(
      "The target gave account B nothing that it does not give everyone: its credential may not be valid. No record of account A was compared with what B gets.",
    );
    expect(scanCoverageSentence(coverage({ opened: 6, refused: 6, expired: ["A"] }))).toContain(
      "The target stopped accepting the credential of account A before the Campaign ended: not everything behind the sign-in was tested.",
    );
    // That is the reason then.
    const expired = scanCoverageSentence(coverage({ opened: 6, expired: ["A"] }));
    expect(expired).toContain("6 answered account A, 6 were not tested as account A. The target stopped accepting");
  });

  it("the coverage says when the accounts were not needed", () => {
    const text = scanCoverageSentence(coverage({ asked: 0 }, 0));
    expect(text).toContain("No endpoint asked for a sign-in: the test accounts were not used.");
    expect(text).not.toContain("refused access");
    const used = scanCoverageSentence(coverage({ asked: 2, compared: 1 }, 0));
    expect(used).toContain("No endpoint asked for a sign-in. 2 were requested as account A too. 1 record of account A");
    expect(used).not.toContain("not used");
  });

  it("the report's limits speak of the accounts that were used", () => {
    expect(scanReportLimits(0)).toEqual([...CAMPAIGN_SCAN_REPORT_LIMITS]);
    for (const given of [1, 2]) {
      const text = scanReportLimits(given).join(" ");
      expect(text).not.toContain("Nothing behind a sign-in was tested");
      expect(text).toContain("test account");
      expect(text).toContain("are not stored");
      expect(text).toContain("no operation that writes");
      expect(text).toContain("That the target is a staging system");
      // True of a passive Campaign, and of one whose accounts were never accepted, as well.
      expect(text).toContain("What is behind a sign-in was requested as the test account");
      expect(text).not.toContain("were tested as");
    }
    expect(scanReportLimits(1).join(" ")).toContain(
      "Whether one account can read the records of another was not tested",
    );
    expect(scanReportLimits(2).join(" ")).not.toContain("can read the records of another was not tested");
  });
});
