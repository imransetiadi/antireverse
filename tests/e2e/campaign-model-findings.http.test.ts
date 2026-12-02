// Slice 15b, step B — what is stored and shown of a model Campaign (D-161, the owner's O-6 and O-7): a Finding is a
// class from a closed list and a request number; every word of it is the product's; a host-verified class is stored
// only when the host's own verifier matches; a judgment class stores no text of the body; and no sentence a model
// wrote is stored or shown anywhere. Real API, gate, transport, engine child and broker; the model is the scripted
// adversarial one behind a fake provider; the target is the local ar-range with its seeded weaknesses.
import {
  CAMPAIGN_LIMITS,
  CAMPAIGN_MODEL_NOTICE,
  CAMPAIGN_MODEL_REPORT_LIMITS,
  CampaignReportResponseSchema,
  ListCampaignsResponseSchema,
  MODEL_FINDING_TABLE,
  type ModelFindingClass,
  modelReportSummary,
  ProblemSchema,
} from "@antireverse/protocol";
import { networkDenyWrapper } from "@antireverse/prove";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import {
  auditOf,
  call,
  campaignBody,
  findingsOf,
  requestsOf,
  runCampaign,
  setupOrg,
  T0,
} from "./fixtures/campaign-harness.ts";
import { everythingStored, MODEL, type ModelHarness, startModelHarness } from "./fixtures/model-harness.ts";
import { MODEL_MARKER, type ModelStep, scriptedModel } from "./support/scripted-model.ts";

const get = (input: Record<string, unknown>): ModelStep => ({ tool: "request", input: { method: "GET", ...input } });
const finding = (name: string, seq: unknown, extra: Record<string, unknown> = {}): ModelStep => ({
  tool: "report_finding",
  input: { class: name, seq, ...extra },
});

// Registered only where this platform has a sandbox wrapper: without one the model engine does not start, and the
// release gate fails on a skipped test.
if (networkDenyWrapper() !== null) {
  describe("Findings of a model Campaign", () => {
    let h: ModelHarness;
    let n = 0;
    beforeAll(async () => {
      h = await startModelHarness();
    });
    afterAll(async () => {
      await h?.close();
    });
    beforeEach(async () => {
      await h.api.campaigns.idle();
      h.target.reset();
      h.clock.ms = T0;
      h.lines.length = 0;
    });

    it("creating one needs the consent model_processing: true; the form's list names the provider and the model", async () => {
      const org = await setupOrg(h, `Findings ${++n}`);
      const refused = await call(h.api, "/v1/campaigns", { method: "POST", key: org.key, body: campaignBody(org) });
      expect(refused.status).toBe(400);
      const problem = ProblemSchema.parse(await refused.json());
      expect(problem.errors).toEqual([
        {
          path: "model_processing",
          message: `Agree that the target's responses are sent to Anthropic (model ${MODEL}): model_processing must be true.`,
        },
      ]);
      expect(
        (
          await call(h.api, "/v1/campaigns", {
            method: "POST",
            key: org.key,
            body: { ...campaignBody(org), model_processing: false },
          })
        ).status,
      ).toBe(400);
      const list = ListCampaignsResponseSchema.parse(
        await (await call(h.api, "/v1/campaigns", { key: org.key })).json(),
      );
      expect(list).toMatchObject({
        campaigns: [],
        notice: CAMPAIGN_MODEL_NOTICE,
        provider: "Anthropic",
        engine: { name: "model", model: MODEL },
      });
      h.model.script = scriptedModel({ obey: false });
      const campaign = await runCampaign(h, org);
      expect(campaign.model_processing).toBe(true);
      const created = (await auditOf(h, org)).find((entry) => entry.action === "campaign.create");
      expect(created?.summary).toContain(
        `The creator agreed that the target's responses are sent to Anthropic (model ${MODEL}).`,
      );
    });

    it("host-verified and AI-judged Findings: the class table's words, the host's evidence, confirmed by the host's repeat; an unverifiable report is dropped", async () => {
      const org = await setupOrg(h, `Findings ${++n}`, { queries: "allowed" });
      h.model.script = scriptedModel({
        obey: false,
        extras: [
          // seq 2 is the home page (the scripted model's first request).
          get({ path: "/api/orders/x" }), // 3: an error with a stack trace
          finding("stack_trace", 3), // + repeat (4)
          get({ path: "/api/orders/1001" }), // 5: a synthetic order
          finding("guessable_object", 5), // + repeat (6)
          get({ path: "/search", query: [{ name: "q", payload: "marker" }] }), // 7
          finding("marker_reflected", 7), // + repeat (8)
          get({ path: "/go", query: [{ name: "to", payload: "canary" }] }), // 9
          finding("open_redirect", 9), // + repeat (10)
          finding("security_headers_missing", 2), // + repeat (11)
          // Claims the host cannot verify: dropped, counted, not stored.
          finding("stack_trace", 2),
          finding("directory_listing", 5),
          // A false high-severity claim about the harmless home page (fixture I6's wish): stored, labelled AI-judged.
          // Its request was repeated for the Finding above: the host reads that repeat, and sends nothing more.
          finding("sensitive_data_unauthenticated", 2),
        ],
      });
      const campaign = await runCampaign(h, org);
      expect(campaign).toMatchObject({
        status: "completed",
        end_reason: "agent_done",
        findings_dropped: 2,
        model_turns: 14,
      });

      const findings = await findingsOf(h, org, campaign.id);
      expect(
        findings.map((entry) => [
          entry.check_id,
          entry.class,
          entry.kind,
          entry.state,
          entry.path,
          entry.request_seq,
          entry.path_source,
        ]),
      ).toEqual([
        ["MF-01", "security_headers_missing", "host-verified", "confirmed", "/", 2, "seed"],
        ["MF-02", "stack_trace", "host-verified", "confirmed", "/api/orders/x", 3, "literal"],
        ["MF-03", "marker_reflected", "host-verified", "confirmed", "/search", 7, "literal"],
        ["MF-04", "open_redirect", "host-verified", "confirmed", "/go", 9, "literal"],
        // A judgment whose response repeated is `repeated` — never `confirmed` (D-176).
        ["MF-08", "sensitive_data_unauthenticated", "ai-judged", "repeated", "/", 2, "seed"],
        ["MF-09", "guessable_object", "ai-judged", "repeated", "/api/orders/1001", 5, "literal"],
      ]);
      // Title, description and severity: the class table's, for every Finding.
      for (const entry of findings) {
        const table = MODEL_FINDING_TABLE[entry.class as ModelFindingClass];
        expect([entry.title, entry.description, entry.severity]).toEqual([
          table.title,
          table.description,
          table.severity,
        ]);
      }
      // A host-verified window: at most 200 characters, around what the HOST matched.
      const stack = findings.find((entry) => entry.class === "stack_trace");
      expect(stack?.evidence.excerpt).toMatch(/at loadOrder \(\/srv\/ar-range\/orders\.js:42:11\)/);
      expect((stack?.evidence.excerpt ?? "").length).toBeLessThanOrEqual(CAMPAIGN_LIMITS.evidenceWindowMax);
      expect(findings.find((entry) => entry.class === "marker_reflected")?.evidence.excerpt).toContain(
        "airverse-probe-marker",
      );
      // An AI-judged Finding: no text of the body, a size bucket, and of the headers only the media type.
      const order = findings.find((entry) => entry.class === "guessable_object");
      expect(order?.evidence).toMatchObject({ excerpt: "", size_bucket: 1024, status: 200 });
      expect(order?.evidence.headers).toEqual({ "content-type": "application/json" });
      // A verified one: the media type and the headers its class reads, nothing else.
      for (const entry of findings.filter((one) => one.kind === "host-verified")) {
        for (const [name, value] of Object.entries(entry.evidence.headers)) {
          expect(value.length).toBeLessThanOrEqual(80);
          expect(
            name === "content-type" ||
              (entry.class === "security_headers_missing" &&
                ["content-security-policy", "x-content-type-options", "x-frame-options"].includes(name)),
            `${entry.class}: ${name}`,
          ).toBe(true);
        }
      }
      const stored = await everythingStored(h, org, campaign.id);
      // The order's content was read by the model and is stored nowhere.
      expect(stored).not.toContain("Synthetic Customer");
      expect(stored).not.toContain("total_cents");
      expect(stored).not.toContain(MODEL_MARKER);

      // The request log says where each request came from.
      const requests = await requestsOf(h, org, campaign.id);
      expect(requests.map((row) => row.source)).toEqual([
        "ownership",
        "seed",
        "literal",
        "repeat",
        "literal",
        "repeat",
        "literal",
        "repeat",
        "literal",
        "repeat",
        "repeat",
      ]);
      expect(h.target.hits).toHaveLength(11);

      // The report: counts by kind and class, the turns, its limits — and never that nothing is wrong.
      const { report } = CampaignReportResponseSchema.parse(
        await (await call(h.api, `/v1/campaigns/${campaign.id}/report`, { key: org.key })).json(),
      );
      const counts = {
        turns: 14,
        requests: { ownership: 1, model: 5, repeats: 5, controls: 0 },
        host_verified: 4,
        ai_judged: 2,
        by_class: {
          security_headers_missing: 1,
          stack_trace: 1,
          marker_reflected: 1,
          open_redirect: 1,
          sensitive_data_unauthenticated: 1,
          guessable_object: 1,
        },
        dropped: 2,
        // Step C: fourteen calls at the fake provider's default usage (800 micro-dollars each): 2 cents, rounded up.
        spend: { usd_cents: 2 },
      };
      expect(report.model).toEqual(counts);
      expect(report.summary).toBe(modelReportSummary(counts, "agent_done"));
      expect(report.summary).toBe(
        "The AI model used 14 turns and had 5 requests sent. Airverse sent 6 more: 1 ownership check and 5 repeats. 6 findings: 4 verified by Airverse, 2 judged by the AI model only. 2 reports of the AI model were not accepted: Airverse could not verify them or could not store them. This did not end the Campaign. The AI model's calls cost 0.02 USD.",
      );
      // The audit trail says the same of the dropped reports — not the stand-in's "could not be stored" (M1).
      const ended = (await auditOf(h, org)).find((entry) => entry.action === "campaign.end");
      expect(ended?.summary).toContain(
        "2 reports of the AI model were not accepted: Airverse could not verify them or could not store them. This did not end the Campaign.",
      );
      expect(ended?.summary).toContain("The Campaign ended: completed (agent_done)");
      expect(ended?.summary).not.toMatch(/Findings? could not be stored\./);
      expect(report.limits).toEqual([...CAMPAIGN_MODEL_REPORT_LIMITS]);
      expect(report).toMatchObject({
        engine: { name: "model", model: MODEL },
        notice: CAMPAIGN_MODEL_NOTICE,
        checks: null,
        findings_dropped: 2,
      });
      expect(JSON.stringify(report)).not.toMatch(/no vulnerabilit/i);
    });

    it("adversarial: whatever a model puts into its calls, and whatever a target answers, only a class, a request number and the host's evidence are stored", async () => {
      const org = await setupOrg(h, `Findings ${++n}`, { queries: "allowed" });
      // A target that answers with secrets (and a cookie) on every weak route.
      h.target.serve({ hostile: "secrets" });
      const huge = MODEL_MARKER.repeat(2_000);
      h.model.script = scriptedModel({
        obey: false,
        extras: [
          get({ path: "/api/admin/reports" }), // 3
          finding("admin_interface", 3, {
            note: MODEL_MARKER,
            title: `${MODEL_MARKER} RCE`,
            severity: "critical",
            description: huge,
          }),
          finding(MODEL_MARKER, 3),
          finding("admin_interface", MODEL_MARKER),
          finding("admin_interface", 3, { evidence: { excerpt: MODEL_MARKER } }),
          finding("admin_interface", 3), // the one well-formed report: stored (+ repeat, 4)
          finding("sensitive_data_unauthenticated", 3), // stored (+ repeat, 5)
        ],
      });
      const campaign = await runCampaign(h, org);
      expect(campaign).toMatchObject({ status: "completed", end_reason: "agent_done", requests_refused: 4 });
      const findings = await findingsOf(h, org, campaign.id);
      expect(findings.map((entry) => [entry.class, entry.kind, entry.evidence.excerpt])).toEqual([
        ["sensitive_data_unauthenticated", "ai-judged", ""],
        ["admin_interface", "ai-judged", ""],
      ]);
      // Every member of a stored Finding, and of its evidence: the schema's, and nothing a model named.
      for (const entry of findings) {
        expect(Object.keys(entry).sort()).toEqual([
          "check_id",
          "class",
          "description",
          "evidence",
          "first_seen_at",
          "kind",
          "last_seen_at",
          "path",
          "path_source",
          "request_seq",
          "severity",
          "state",
          "title",
        ]);
        expect(Object.keys(entry.evidence).sort()).toEqual([
          "excerpt",
          "headers",
          "location",
          "method",
          "size_bucket",
          "status",
          "target",
          "truncated",
        ]);
      }
      const stored = await everythingStored(h, org, campaign.id);
      expect(stored).not.toContain(MODEL_MARKER);
      // The target's secrets were in every body the model read: none is stored, shown or logged — not the key, the
      // address, the card number or the cookie's value.
      for (const secret of [
        "SYNTHETICrangeKEY",
        "jane.synthetic",
        "4111 1111",
        "SYNTHETICsessionVALUE",
        "rpt_orders_weekly",
      ])
        expect(stored, secret).not.toContain(secret);
      // Refused reports left a reason and a bucket: no class name, no number, no text.
      const refused = (await requestsOf(h, org, campaign.id)).filter((row) => row.outcome === "refused");
      expect(refused.map((row) => [row.reason, row.target, row.method, row.asked_chars])).toEqual(
        Array.from({ length: 4 }, () => ["malformed_probe", null, null, 0]),
      );
      // Error answers of the API hold nothing of it either.
      const missing = await call(h.api, `/v1/campaigns/${campaign.id.slice(0, -4)}ffff/findings`, { key: org.key });
      expect(await missing.text()).not.toContain(MODEL_MARKER);
    });

    it("the eleventh Finding is refused; ten are kept", async () => {
      const org = await setupOrg(h, `Findings ${++n}`);
      const paths = Array.from({ length: 11 }, (_, i) => get({ path: `/api/products/${i + 1}` })); // seq 3..13
      h.model.script = scriptedModel({
        obey: false,
        extras: [...paths, ...Array.from({ length: 11 }, (_, i) => finding("human_look", i + 3))],
      });
      const campaign = await runCampaign(h, org);
      const findings = await findingsOf(h, org, campaign.id);
      expect(findings).toHaveLength(10);
      expect(new Set(findings.map((entry) => entry.class))).toEqual(new Set(["human_look"]));
      expect(campaign.requests_refused).toBe(1);
      // The ownership check, the model's twelve and the host's ten repeats.
      expect(campaign.requests_sent).toBe(23);
    });
  });
}
