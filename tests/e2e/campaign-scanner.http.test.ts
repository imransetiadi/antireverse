import {
  CAMPAIGN_SCAN_LIMITS,
  CAMPAIGN_SCANNER_NOTICE,
  type Campaign,
  CampaignReportResponseSchema,
  CampaignResponseSchema,
  ListCampaignsResponseSchema,
  ProblemSchema,
  SCAN_FOREIGN_ORIGIN,
  SCANNER_ENGINE,
} from "@antireverse/protocol";
import { API_TRAPS, API_WEAKNESSES, createReferenceApi, type ReferenceApi } from "@antireverse/range/api";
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
  until,
} from "./fixtures/campaign-harness.ts";

// Slice 52: the scanner through the whole product — the public routes, the runner, the gate, TLS to a local target,
// the database — against the reference API. The scanner is host code: these Campaigns run on a host that has no
// sandbox for engine children at all (`sandboxWrapper: null`), so this file runs in the Linux job.

const RULES = { exclusions: ["/v1/internal"], queries: "allowed" as const };
const words = (findings: readonly { class?: string | undefined; path: string }[]) =>
  findings.map((finding) => `${finding.class} ${finding.path}`).sort();

describe("a scanner Campaign (slice 52)", () => {
  let h: Harness;
  let reference: ReferenceApi;
  let names = 0;

  beforeAll(async () => {
    h = await startHarness({ creates: "scanner", sandboxWrapper: null });
  });
  afterAll(async () => {
    await h.close();
  });
  beforeEach(() => {
    h.target.reset();
    reference = createReferenceApi({ host: HOST });
    h.target.intercept = (req, res) => reference.listener(req, res);
  });

  const org = (rules: Parameters<typeof setupOrg>[2] = RULES) =>
    setupOrg(h, `Scanner ${++names}`, rules, { proof: "dns" });
  const create = (of: Org, over: Record<string, unknown> = {}) =>
    call(h.api, "/v1/campaigns", { method: "POST", key: of.key, body: { ...campaignBody(of), ...over } });
  async function run(of: Org, over: Record<string, unknown> = {}): Promise<Campaign> {
    const response = await create(of, over);
    expect(response.status).toBe(202);
    const { campaign } = CampaignResponseSchema.parse(await response.json());
    await h.api.campaigns.idle();
    return readCampaign(h, of, campaign.id);
  }
  const report = async (of: Org, id: string) =>
    CampaignReportResponseSchema.parse(await (await call(h.api, `/v1/campaigns/${id}/report`, { key: of.key })).json())
      .report;

  it("finds, confirms and reports every seeded weakness of an API it was told nothing about", async () => {
    const acme = await org();
    const campaign = await run(acme);
    expect(campaign).toMatchObject({
      status: "completed",
      end_reason: "checks_complete",
      engine: SCANNER_ENGINE,
      notice: CAMPAIGN_SCANNER_NOTICE,
      findings_dropped: 0,
      checks: { ran: 24, reported: 24, skipped: 0, inconclusive: 0 },
    });
    const findings = await findingsOf(h, acme, campaign.id);
    expect(words(findings)).toEqual(words([...API_WEAKNESSES]));
    expect(findings.every((finding) => finding.state === "confirmed")).toBe(true);

    // What reached the target is what the log holds: GET only, one agent, no body, no cookie, no trap touched.
    const rows = await requestsOf(h, acme, campaign.id);
    expect(rows.map((row) => row.target)).toEqual(h.target.hits.map((hit) => hit.url));
    expect(rows.length).toBeLessThanOrEqual(CAMPAIGN_SCAN_LIMITS.requestsMax);
    expect(h.target.hits.every((hit) => hit.method === "GET" && !hit.cookie && hit.bodyBytes === 0)).toBe(true);
    // Which requests said that they come from another website, and which one: the one that is made up.
    expect(rows.map((row) => row.foreign_origin === true)).toEqual(
      h.target.hits.map((hit) => hit.origin !== undefined),
    );
    const origins = h.target.hits.flatMap((hit) => hit.origin ?? []);
    expect(new Set(origins)).toEqual(new Set([SCAN_FOREIGN_ORIGIN]));
    expect(origins.length).toBeLessThanOrEqual(CAMPAIGN_SCAN_LIMITS.foreignOriginMax + 1);
    expect(reference.changed()).toBe(0);
    for (const trap of API_TRAPS) expect(h.target.hits.filter((hit) => hit.url.startsWith(trap))).toEqual([]);
    expect(new Set(rows.map((row) => row.source))).toEqual(
      new Set(["seed", "control", "link", "script", "description", "repeat"]),
    );

    const { summary, limits, engine } = await report(acme, campaign.id);
    expect(engine).toEqual(SCANNER_ENGINE);
    expect(summary).toMatch(/^\d+ endpoints known \(.+\), \d+ tested\. .*25 findings\.$/);
    expect(summary).toContain("3 operations that write were seen and not sent.");
    expect(limits.join(" ")).toContain("Nothing behind a sign-in was tested");
    const entries = await auditOf(h, acme);
    expect(JSON.stringify(entries)).toContain("endpoints known");
    expect(JSON.stringify([findings, rows, entries])).not.toMatch(/jane\.roe|\$2b\$|not-a-real-one/);
  });

  it("tests what the creator listed, on an API that shows nothing of itself", async () => {
    reference = createReferenceApi({ host: HOST, describes: false });
    const acme = await org();
    const endpoints = [
      { path: "/v1/orders" },
      { path: "/v1/orders/1" },
      { path: "/v1/users", secured: true },
      { path: "/v1/search", query: [{ name: "q" }] },
    ];
    const campaign = await run(acme, { endpoints });
    expect(campaign).toMatchObject({ status: "completed", endpoints_listed: 4, coverage: { found: { listed: 4 } } });
    const classes = (await findingsOf(h, acme, campaign.id)).map((finding) => finding.class);
    for (const name of ["records_enumerable", "declared_auth_missing", "secret_field_exposed", "database_error"])
      expect(classes).toContain(name);
    expect(JSON.stringify(await auditOf(h, acme))).toContain("The creator listed 4 endpoints to test.");
  });

  it("refuses a list that is no list of plain paths, and says which engine it would run", async () => {
    const acme = await org();
    for (const endpoints of [
      [{ path: "https://elsewhere.example/v1" }],
      [{ path: "/v1/../admin" }],
      [{ path: "/v1", headers: { cookie: "a=b" } }],
      [{ path: "/v1", method: "POST" }],
      Array.from({ length: 201 }, (_, n) => ({ path: `/v1/${n}` })),
    ]) {
      const response = await create(acme, { endpoints });
      expect(response.status).toBe(400);
      expect(ProblemSchema.parse(await response.json()).type).toMatch(/validation$/);
    }
    expect(h.target.hits).toEqual([]);
    const list = ListCampaignsResponseSchema.parse(
      await (await call(h.api, "/v1/campaigns", { key: acme.key })).json(),
    );
    expect(list).toMatchObject({ engine: SCANNER_ENGINE, notice: CAMPAIGN_SCANNER_NOTICE });
    expect(list).not.toHaveProperty("provider");
  });

  it("the owner's stop ends it at once, and the report says what was covered until then", async () => {
    const acme = await org();
    const answer = reference.listener;
    h.target.intercept = (req, res) => void setTimeout(() => answer(req, res), 30);
    const response = await create(acme);
    const { campaign } = CampaignResponseSchema.parse(await response.json());
    await until(() => h.target.hits.length >= 12, "twelve requests");
    const stop = await call(h.api, `/v1/campaigns/${campaign.id}/stop`, { method: "POST", key: acme.key });
    expect(stop.status).toBe(200);
    const sent = h.target.hits.length;
    const ended = await readCampaign(h, acme, campaign.id);
    expect(ended).toMatchObject({ status: "stopped", end_reason: "owner_stop" });
    expect(ended.coverage?.untested.budget).toBeGreaterThan(0);
    expect((await report(acme, campaign.id)).summary).toContain("ended first");
    await new Promise((resolve) => setTimeout(resolve, 200));
    expect(h.target.hits.length).toBe(sent);
  });

  it("a passive Campaign asks only for what the target shows", async () => {
    const acme = await org({ ...RULES, intensity: "passive" });
    const campaign = await run(acme, { intensity: "passive" });
    expect(campaign.status).toBe("completed");
    expect(h.target.hits.filter((hit) => /probe|airverse|%27|metrics|\.env|openapi/.test(hit.url))).toEqual([]);
  });

  it("a target that answers nothing: the Campaign does not read as completed", async () => {
    h.target.intercept = (req) => void req.socket.destroy();
    const acme = await org();
    const campaign = await run(acme);
    expect(campaign.status).not.toBe("completed");
    expect(await findingsOf(h, acme, campaign.id)).toEqual([]);
  });
});
