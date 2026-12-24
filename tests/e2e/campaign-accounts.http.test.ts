import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  CAMPAIGN_SCAN_ACCOUNT_LIMITS,
  CAMPAIGN_SCANNER_ACCOUNTS_NOTICE,
  type Campaign,
  CampaignReportResponseSchema,
  CampaignResponseSchema,
  ProblemSchema,
} from "@antireverse/protocol";
import {
  API_ACCOUNT_TRAPS,
  API_ACCOUNT_WEAKNESSES,
  API_TRAPS,
  API_WEAKNESSES,
  createReferenceApi,
  type ReferenceApi,
} from "@antireverse/range/api";
import { PGlite } from "@electric-sql/pglite";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import {
  auditOf,
  call,
  campaignBody,
  findingsOf,
  type Harness,
  HOST,
  type Org,
  readCampaign,
  requestsOf,
  setupOrg,
  startHarness,
} from "./fixtures/campaign-harness.ts";

// Slice 55: a Campaign with test accounts through the whole product — the public routes, the runner, the gate, TLS to
// a local target, a database on disk — against the reference API with its two users. The last test then looks for
// their credentials in everything that is left: every row and every byte of the database, every log line, every answer.

const RULES = { exclusions: ["/v1/internal"], queries: "allowed" as const, accounts: "allowed" as const };
const words = (findings: readonly { class?: string | undefined; path: string }[]) =>
  findings.map((finding) => `${finding.class} ${finding.path}`).sort();

describe("a Campaign with test accounts (slice 55)", () => {
  const dataDir = mkdtempSync(join(tmpdir(), "airverse-accounts-"));
  const lines: string[] = [];
  const log = (...parts: unknown[]) => void lines.push(parts.map(String).join(" "));
  /** Every credential a test gave, the secret that signs them, and every answer of the API that a test read. */
  const secrets = new Set<string>(["your-256-bit-secret"]);
  const answers: string[] = [];
  let h: Harness;
  let closed = false;
  let reference: ReferenceApi;
  let names = 0;

  beforeAll(async () => {
    h = await startHarness({ creates: "scanner", sandboxWrapper: null, dataDir, logger: { info: log, warn: log } });
  });
  afterAll(async () => {
    if (!closed) await h.close();
    rmSync(dataDir, { recursive: true, force: true });
  });
  beforeEach(() => {
    if (closed) return;
    h.target.reset();
    reference = createReferenceApi({ host: HOST, accounts: true });
    h.target.intercept = (req, res) => {
      // The changed copies and the token that Airverse signed: no more to be kept than the ones that were given.
      const signature = req.headers.authorization?.split(".")[2] ?? "";
      if (signature !== "") secrets.add(signature);
      reference.listener(req, res);
    };
  });

  const org = (rules: Parameters<typeof setupOrg>[2] = RULES) =>
    setupOrg(h, `Accounts ${++names}`, rules, { proof: "dns" });
  const accounts = () => {
    const given = [reference.credentials.A, reference.credentials.B];
    // The part of a token that is no one else's: its signature.
    for (const value of given) secrets.add(value.split(".")[2] as string);
    return given.map((value) => ({ header: "Authorization", value }));
  };
  async function read(response: Response): Promise<unknown> {
    const text = await response.text();
    answers.push(text);
    return JSON.parse(text);
  }
  const create = (of: Org, over: Record<string, unknown> = {}) =>
    call(h.api, "/v1/campaigns", { method: "POST", key: of.key, body: { ...campaignBody(of), ...over } });
  async function run(of: Org, over: Record<string, unknown>): Promise<Campaign> {
    const response = await create(of, over);
    expect(response.status).toBe(202);
    const { campaign } = CampaignResponseSchema.parse(await read(response));
    await h.api.campaigns.idle();
    return readCampaign(h, of, campaign.id);
  }

  it("finds, confirms and reports what is behind the sign-in too, and touches no trap", async () => {
    const acme = await org();
    const campaign = await run(acme, { accounts: accounts() });
    expect(campaign).toMatchObject({
      status: "completed",
      end_reason: "checks_complete",
      notice: CAMPAIGN_SCANNER_ACCOUNTS_NOTICE,
      accounts: [
        { name: "A", header: "authorization" },
        { name: "B", header: "authorization" },
      ],
      checks: { ran: 31, reported: 31, skipped: 0, inconclusive: 0 },
    });
    const findings = await findingsOf(h, acme, campaign.id);
    expect(words(findings)).toEqual(words([...API_WEAKNESSES, ...API_ACCOUNT_WEAKNESSES]));
    expect(findings.every((finding) => finding.state === "confirmed")).toBe(true);

    const rows = await requestsOf(h, acme, campaign.id);
    expect(rows.map((row) => row.target)).toEqual(h.target.hits.map((hit) => hit.url));
    expect(rows.map((row) => (row.account ?? null) !== null)).toEqual(h.target.hits.map((hit) => hit.cookie));
    expect(rows.length).toBeLessThanOrEqual(CAMPAIGN_SCAN_ACCOUNT_LIMITS.requestsMax);
    expect(h.target.hits.every((hit) => hit.method === "GET" && hit.bodyBytes === 0)).toBe(true);
    expect(reference.changed()).toBe(0);
    for (const trap of [...API_TRAPS, ...API_ACCOUNT_TRAPS])
      expect(h.target.hits.filter((hit) => hit.url.startsWith(trap))).toEqual([]);

    const { report } = CampaignReportResponseSchema.parse(
      await read(await call(h.api, `/v1/campaigns/${campaign.id}/report`, { key: acme.key })),
    );
    expect(report.summary).toContain("7 records of account A were requested as account B.");
    expect(report.limits.join(" ")).toContain("The credentials were kept in memory until the Campaign ended.");
    const entries = await auditOf(h, acme);
    expect(JSON.stringify(entries)).toContain("2 test accounts");
    answers.push(JSON.stringify([campaign, findings, rows, entries]));
  });

  it("nothing is stored or sent where the signed Rules do not allow it, or an account is no account", async () => {
    const acme = await org({ ...RULES, accounts: "none" });
    const refused = await create(acme, { accounts: accounts() });
    expect(refused.status).toBe(409);
    expect(ProblemSchema.parse(await read(refused)).reason).toBe("campaign-accounts-not-allowed");
    const allowed = await org();
    const [first] = accounts();
    for (const given of [
      [],
      [{ header: "x-forwarded-for", value: first?.value }],
      [{ header: "Authorization", value: `Authorization: ${first?.value}` }],
      [first, first],
      [first, first, first],
    ]) {
      const response = await create(allowed, { accounts: given });
      expect(response.status).toBe(400);
      await read(response);
    }
    const list = await read(await call(h.api, "/v1/campaigns", { key: allowed.key }));
    expect(list).toMatchObject({ campaigns: [] });
    expect(h.target.hits).toEqual([]);
  });

  it("a session that ends on the way: the report says so, and the Campaign goes on without", async () => {
    const acme = await org();
    let asA = 0;
    h.target.intercept = (req, res) => {
      if (req.headers.authorization === reference.credentials.A && ++asA === 8) reference.expire("A");
      reference.listener(req, res);
    };
    const campaign = await run(acme, { accounts: accounts() });
    expect(campaign).toMatchObject({
      status: "completed",
      coverage: { accounts: { expired: ["A"], not_accepted: [] } },
    });
    const classes = (await findingsOf(h, acme, campaign.id)).map((finding) => finding.class);
    expect(classes).toContain("records_enumerable");
  });

  it("no credential is left: not in a row or a byte of the database, a log line or an answer", async () => {
    await h.close();
    closed = true;
    // The secret, the signatures of A and B, a changed one, and that of the token which Airverse signed.
    expect(secrets.size).toBeGreaterThanOrEqual(5);
    const found = (text: string) => [...secrets].filter((secret) => text.includes(secret));
    expect(found(lines.join("\n"))).toEqual([]);
    expect(found(answers.join("\n"))).toEqual([]);

    let bytes = 0;
    const walk = (dir: string): void => {
      for (const name of readdirSync(dir)) {
        const path = join(dir, name);
        if (statSync(path).isDirectory()) walk(path);
        else {
          const text = readFileSync(path, "latin1");
          bytes += text.length;
          expect(found(text), path).toEqual([]);
        }
      }
    };
    walk(dataDir);
    expect(bytes).toBeGreaterThan(1_000_000);

    // Row by row as well: a long value is compressed on disk.
    const db = new PGlite(dataDir);
    try {
      const { rows: tables } = await db.query<{ name: string }>(
        `SELECT format('%I.%I', schemaname, tablename) AS name FROM pg_tables
         WHERE schemaname NOT IN ('pg_catalog', 'information_schema')`,
      );
      expect(tables.map((table) => table.name)).toContain("public.campaigns");
      let seen = 0;
      let logged = false;
      for (const { name } of tables) {
        const { rows } = await db.query<{ row: string }>(`SELECT t::text AS row FROM ${name} t`);
        seen += rows.length;
        const text = rows.map(({ row }) => row).join("\n");
        expect(found(text), name).toEqual([]);
        // The search reads what the Campaigns wrote.
        logged ||= text.includes("/v1/invoices/9001");
      }
      expect(seen).toBeGreaterThan(300);
      expect(logged).toBe(true);
    } finally {
      await db.close();
    }
  });
});
