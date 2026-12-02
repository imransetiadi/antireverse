import { describe, expect, it } from "vitest";
import {
  CAMPAIGN_FINDING_STATES,
  CAMPAIGN_LIMITS,
  CampaignEvidenceSchema,
  CampaignFindingSchema,
  CampaignReportSchema,
  CampaignRequestSchema,
  CampaignSchema,
  CreateCampaignRequestSchema,
  EXAMPLE_CAMPAIGN,
} from "../src/campaign.ts";
import {
  CAMPAIGN_MODEL_REPORT_LIMITS,
  MODEL_FINDING_CLASSES,
  MODEL_FINDING_KINDS,
  MODEL_FINDING_TABLE,
  MODEL_PROVIDER_NAME,
  MODEL_SIZE_BUCKETS,
  mediaTypeToken,
  modelClassFitsStatus,
  modelFindingOf,
  modelFindingStateAfterRepeat,
  modelReportSummary,
  modelSizeBucket,
  modelToolCall,
} from "../src/campaign-model.ts";

// Slice 15b, step B (D-161): a Finding of a model Campaign is a class from a closed list and a request number. Its
// title, description and severity are the product's own text; no sentence written by a model is stored or shown.

describe("the twelve classes", () => {
  it("each has an id, a kind, a severity, a title and a description of the product's own", () => {
    expect(Object.keys(MODEL_FINDING_TABLE)).toEqual([...MODEL_FINDING_CLASSES]);
    expect(MODEL_FINDING_KINDS).toEqual(["host-verified", "ai-judged"]);
    const ids = new Set<string>();
    for (const name of MODEL_FINDING_CLASSES) {
      const entry = MODEL_FINDING_TABLE[name];
      expect(entry.id).toMatch(/^MF-(0[1-9]|1[0-2])$/);
      ids.add(entry.id);
      expect(entry.title.length).toBeGreaterThan(5);
      expect(entry.title.length).toBeLessThanOrEqual(CAMPAIGN_LIMITS.titleMax);
      expect(entry.description).toMatch(/^[A-Z].{30,398}\.$/);
      expect(["high", "medium", "low"]).toContain(entry.severity);
      expect(Object.isFrozen(entry)).toBe(true);
    }
    expect(ids.size).toBe(12);
    // The ticket's table: seven the host verifies, five a model judges.
    const kind = (name: string) => MODEL_FINDING_TABLE[name as keyof typeof MODEL_FINDING_TABLE].kind;
    expect(MODEL_FINDING_CLASSES.filter((name) => kind(name) === "host-verified")).toEqual([
      "security_headers_missing",
      "stack_trace",
      "marker_reflected",
      "open_redirect",
      "directory_listing",
      "server_version",
      "well_known_exposed",
    ]);
    expect(MODEL_FINDING_TABLE.sensitive_data_unauthenticated).toMatchObject({ kind: "ai-judged", severity: "high" });
    expect(MODEL_FINDING_TABLE.guessable_object).toMatchObject({ kind: "ai-judged", severity: "high" });
    expect(MODEL_FINDING_TABLE.human_look).toMatchObject({ kind: "ai-judged", severity: "low" });
    // Every judgment class says, in its own description, that a model judged it and nobody verified it.
    for (const name of MODEL_FINDING_CLASSES.filter((entry) => kind(entry) === "ai-judged")) {
      expect(MODEL_FINDING_TABLE[name].description).toContain("AI model");
    }
  });

  it("modelFindingOf answers the table's entry for a class and null for anything else", () => {
    expect(modelFindingOf("stack_trace")).toBe(MODEL_FINDING_TABLE.stack_trace);
    for (const other of ["rce", "", "__proto__", "constructor", "toString", 7, null])
      expect(modelFindingOf(other)).toBeNull();
  });

  it("the provider is named, for the consent a tenant gives", () => {
    expect(MODEL_PROVIDER_NAME).toBe("Anthropic");
  });
});

describe("what the schemas of a model Campaign hold", () => {
  const evidence = {
    method: "GET",
    target: "/x",
    status: 200,
    headers: {},
    excerpt: "",
    truncated: false,
    location: null,
  };
  const finding = {
    check_id: "MF-08",
    path: "/api/orders/1001",
    title: MODEL_FINDING_TABLE.sensitive_data_unauthenticated.title,
    severity: "high",
    state: "unverified",
    evidence,
    first_seen_at: "2026-12-02T10:00:00.000Z",
    last_seen_at: "2026-12-02T10:00:00.000Z",
  };

  it("a Finding may carry its class, kind, description and request number; a stand-in's has none", () => {
    expect(CampaignFindingSchema.safeParse(finding).success).toBe(true);
    const model = {
      ...finding,
      class: "sensitive_data_unauthenticated",
      kind: "ai-judged",
      description: MODEL_FINDING_TABLE.sensitive_data_unauthenticated.description,
      request_seq: 4,
    };
    expect(CampaignFindingSchema.parse(model)).toMatchObject({
      class: "sensitive_data_unauthenticated",
      kind: "ai-judged",
      request_seq: 4,
    });
    expect(CampaignFindingSchema.safeParse({ ...model, class: "made_up" }).success).toBe(false);
    expect(CampaignFindingSchema.safeParse({ ...model, kind: "human-verified" }).success).toBe(false);
    expect(CampaignFindingSchema.safeParse({ ...model, description: "x".repeat(401) }).success).toBe(false);
    // The schema's list of classes is the model's list, one for one.
    for (const name of MODEL_FINDING_CLASSES) {
      expect(CampaignFindingSchema.safeParse({ ...model, class: name }).success, name).toBe(true);
      expect(CampaignReportSchema.shape.model.unwrap().shape.by_class.safeParse({ [name]: 1 }).success, name).toBe(
        true,
      );
    }
    // Nothing else: a narrative, a reasoning or any other member is not part of a Finding.
    expect(CampaignFindingSchema.parse({ ...model, narrative: "the model says…", reasoning: "…" })).not.toHaveProperty(
      "narrative",
    );
  });

  it("evidence may carry a size bucket in place of body text", () => {
    expect(MODEL_SIZE_BUCKETS).toEqual([0, 1024, 16384, 65536]);
    expect([0, 1, 1024, 1025, 16384, 16385, 70000].map(modelSizeBucket)).toEqual([
      0, 1024, 1024, 16384, 16384, 65536, 65536,
    ]);
    expect(CampaignEvidenceSchema.parse({ ...evidence, size_bucket: 1024 }).size_bucket).toBe(1024);
    expect(CampaignEvidenceSchema.safeParse({ ...evidence, size_bucket: 1000 }).success).toBe(false);
  });

  it("a request row may say where the request came from", () => {
    const row = {
      seq: 2,
      method: "GET",
      target: "/",
      asked_chars: null,
      outcome: "sent",
      reason: null,
      status: 200,
      failure: null,
      bytes: 10,
      ms: 5,
      at: "2026-12-02T10:00:00.000Z",
    };
    for (const source of ["link", "seed", "literal", "ownership", "repeat"])
      expect(CampaignRequestSchema.safeParse({ ...row, source }).success, source).toBe(true);
    expect(CampaignRequestSchema.safeParse({ ...row, source: "model" }).success).toBe(false);
  });

  it("creating a model Campaign takes model_processing: true, and nothing else for it", () => {
    const body = { target_id: EXAMPLE_CAMPAIGN.target_id, intensity: "passive", confirm: "x", staging: true };
    expect(CreateCampaignRequestSchema.safeParse(body).success).toBe(true);
    expect(CreateCampaignRequestSchema.parse({ ...body, model_processing: true }).model_processing).toBe(true);
    expect(CreateCampaignRequestSchema.safeParse({ ...body, model_processing: false }).success).toBe(false);
    expect(CreateCampaignRequestSchema.safeParse({ ...body, model_processing: "yes" }).success).toBe(false);
    expect(CampaignSchema.parse({ ...EXAMPLE_CAMPAIGN, model_processing: true, model_turns: 12 })).toMatchObject({
      model_processing: true,
      model_turns: 12,
    });
    expect(CampaignSchema.safeParse(EXAMPLE_CAMPAIGN).success).toBe(true);
  });

  it("the report of a model Campaign counts by class and kind, and never says nothing is wrong", () => {
    const counts = {
      turns: 12,
      requests: { ownership: 1, model: 8, repeats: 0, controls: 0 },
      host_verified: 1,
      ai_judged: 2,
      by_class: { stack_trace: 1, human_look: 2 },
      dropped: 1,
    };
    expect(modelReportSummary(counts)).toBe(
      "The AI model used 12 turns and had 8 requests sent. Airverse sent 1 more: 1 ownership check. 3 findings: 1 verified by Airverse, 2 judged by the AI model only. 1 report of the AI model was not accepted: Airverse could not verify it or could not store it. This did not end the Campaign.",
    );
    expect(
      modelReportSummary({
        turns: 1,
        requests: { ownership: 1, model: 1, repeats: 0, controls: 0 },
        host_verified: 0,
        ai_judged: 0,
        by_class: {},
        dropped: 0,
      }),
    ).toBe(
      "The AI model used 1 turn and had 1 request sent. Airverse sent 1 more: 1 ownership check. 0 findings. That is not a statement that the target has no weaknesses.",
    );
    for (const text of [...CAMPAIGN_MODEL_REPORT_LIMITS, modelReportSummary(counts)])
      expect(text).not.toMatch(/no vulnerabilit|is secure|is safe/i);
    expect(CAMPAIGN_MODEL_REPORT_LIMITS.join(" ")).toMatch(/AI model/);
    const report = {
      campaign: EXAMPLE_CAMPAIGN,
      engine: EXAMPLE_CAMPAIGN.engine,
      notice: "n",
      summary: null,
      checks: null,
      findings: [],
      findings_dropped: 0,
      limits: [],
    };
    expect(CampaignReportSchema.parse({ ...report, model: counts }).model).toEqual(counts);
    expect(CampaignReportSchema.safeParse(report).success).toBe(true);
    expect(CampaignReportSchema.safeParse({ ...report, model: { ...counts, by_class: { made_up: 1 } } }).success).toBe(
      false,
    );
  });
});

// --- The step B review ---------------------------------------------------------------------------------------

describe("step B review: what a class may be said of, and what a state means", () => {
  it("a judgment class applies only to a status it can be true of: an exposure needs a 2xx, and none applies to 404 or 410", () => {
    for (const name of ["sensitive_data_unauthenticated", "guessable_object", "admin_interface"] as const) {
      expect(
        [200, 204, 206].every((status) => modelClassFitsStatus(name, status)),
        name,
      ).toBe(true);
      expect(
        [301, 401, 403, 404, 410, 500].some((status) => modelClassFitsStatus(name, status)),
        name,
      ).toBe(false);
    }
    expect([400, 403, 500, 503].every((status) => modelClassFitsStatus("verbose_error", status))).toBe(true);
    expect([200, 302, 404, 410].some((status) => modelClassFitsStatus("verbose_error", status))).toBe(false);
    expect([200, 302, 403, 500].every((status) => modelClassFitsStatus("human_look", status))).toBe(true);
    expect([404, 410].some((status) => modelClassFitsStatus("human_look", status))).toBe(false);
    // A host-verified class is the verifier's to judge, whatever the status.
    expect(modelClassFitsStatus("stack_trace", 500)).toBe(true);
  });

  it("a judged Finding is never confirmed: its second state is `repeated`", () => {
    expect(CAMPAIGN_FINDING_STATES).toEqual(["unverified", "confirmed", "repeated"]);
    expect(modelFindingStateAfterRepeat("guessable_object")).toBe("repeated");
    expect(modelFindingStateAfterRepeat("stack_trace")).toBe("confirmed");
  });

  it("a media type is a type and a subtype of the token grammar, lower case, without parameters — or nothing", () => {
    expect(mediaTypeToken("Application/JSON; charset=utf-8; secret=sk_live_abc")).toBe("application/json");
    expect(mediaTypeToken("text/html")).toBe("text/html");
    for (const other of [
      "",
      "text",
      "text/",
      "a b/c",
      "text/html<script>",
      `${"x".repeat(80)}/y`,
      undefined,
      null,
      7,
    ]) {
      expect(mediaTypeToken(other)).toBeNull();
    }
  });

  it("a Finding says where its request's path came from", () => {
    const base = {
      check_id: "MF-12",
      path: "/x",
      title: "Worth a human look",
      severity: "low",
      state: "repeated",
      evidence: {
        method: "GET",
        target: "/x",
        status: 200,
        headers: {},
        excerpt: "",
        truncated: false,
        location: null,
      },
      first_seen_at: "2026-12-02T10:00:00.000Z",
      last_seen_at: "2026-12-02T10:00:00.000Z",
    };
    for (const path_source of ["link", "seed", "literal"])
      expect(CampaignFindingSchema.safeParse({ ...base, path_source }).success).toBe(true);
    expect(CampaignFindingSchema.safeParse({ ...base, path_source: "model" }).success).toBe(false);
  });

  it("the report says who sent what: the ownership check, the AI model's requests, Airverse's repeats and control requests", () => {
    const counts = {
      turns: 14,
      requests: { ownership: 1, model: 5, repeats: 5, controls: 1 },
      host_verified: 4,
      ai_judged: 2,
      by_class: {},
      dropped: 2,
    };
    expect(modelReportSummary(counts)).toBe(
      "The AI model used 14 turns and had 5 requests sent. Airverse sent 7 more: 1 ownership check, 5 repeats and 1 control request. 6 findings: 4 verified by Airverse, 2 judged by the AI model only. 2 reports of the AI model were not accepted: Airverse could not verify them or could not store them. This did not end the Campaign.",
    );
    expect(CampaignReportSchema.shape.model.unwrap().safeParse(counts).success).toBe(true);
    expect(CAMPAIGN_MODEL_REPORT_LIMITS.join(" ")).toContain("Response repeated means only that");
    expect(CAMPAIGN_MODEL_REPORT_LIMITS.join(" ")).not.toMatch(/Confirmed means/);
  });

  it("the tool input of a Finding report is closed: any other member is refused (a test that fails when the schema is loosened)", () => {
    expect(modelToolCall({ name: "report_finding", input: { class: "human_look", seq: 3 } })).toMatchObject({
      ok: true,
    });
    for (const extra of [
      { note: "x" },
      { title: "RCE" },
      { severity: "critical" },
      { evidence: {} },
      { description: "x" },
      { "": 1 },
    ]) {
      expect(modelToolCall({ name: "report_finding", input: { class: "human_look", seq: 3, ...extra } })).toEqual({
        ok: false,
        unknown: false,
      });
    }
  });
});
