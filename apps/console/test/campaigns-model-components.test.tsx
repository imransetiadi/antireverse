import {
  CAMPAIGN_MODEL_NOTICE,
  CAMPAIGN_MODEL_REPORT_LIMITS,
  type CampaignFinding,
  EXAMPLE_RULES_OF_ENGAGEMENT,
  EXAMPLE_TARGET,
  MODEL_FINDING_TABLE,
  modelEngineTag,
  modelReportSummary,
} from "@antireverse/protocol";
import { render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { completed, highFinding, reportOf, sentRequest } from "./helpers/campaigns.ts";

// Slice 15b, step B: what the Console shows of a model Campaign — the engine and its model wherever a result is
// shown, which Findings are a model's judgment only, the product's own words for each class, the report's counts,
// and the consent the form asks for. No text of a model's is in any of it: there is none in the data.
vi.mock("@/app/actions.ts", () => ({
  createCampaignAction: vi.fn(),
  stopCampaignAction: vi.fn(),
  signOutAction: vi.fn(),
}));
vi.mock("next/navigation", async (original) => ({
  ...(await original<typeof import("next/navigation")>()),
  useRouter: () => ({ refresh: vi.fn() }),
}));

import { CampaignView } from "@/features/campaigns/campaign-detail.tsx";
import { CampaignList } from "@/features/campaigns/campaign-list.tsx";
import { NewCampaignForm } from "@/features/campaigns/new-campaign-form.tsx";

const engine = modelEngineTag("claude-opus-5-5");
const model = {
  ...completed,
  engine,
  notice: CAMPAIGN_MODEL_NOTICE,
  end_reason: "agent_done" as const,
  checks: null,
  model_processing: true as const,
  model_turns: 14,
};
const judged: CampaignFinding = {
  ...highFinding,
  check_id: "MF-09",
  class: "guessable_object",
  kind: "ai-judged",
  title: MODEL_FINDING_TABLE.guessable_object.title,
  description: MODEL_FINDING_TABLE.guessable_object.description,
  request_seq: 5,
  state: "repeated",
  path_source: "link",
  evidence: {
    ...highFinding.evidence,
    headers: { "content-type": "application/json" },
    excerpt: "",
    size_bucket: 1024,
  },
};
const verified: CampaignFinding = {
  ...highFinding,
  check_id: "MF-02",
  path: "/api/orders/x",
  severity: "medium",
  class: "stack_trace",
  kind: "host-verified",
  title: MODEL_FINDING_TABLE.stack_trace.title,
  description: MODEL_FINDING_TABLE.stack_trace.description,
  request_seq: 3,
  path_source: "seed",
};
const counts = {
  turns: 14,
  requests: { ownership: 1, model: 9, repeats: 2, controls: 0 },
  host_verified: 1,
  ai_judged: 1,
  by_class: { stack_trace: 1, guessable_object: 1 },
  dropped: 2,
};
const report = {
  ...reportOf(model, [verified, judged]),
  engine,
  notice: CAMPAIGN_MODEL_NOTICE,
  limits: [...CAMPAIGN_MODEL_REPORT_LIMITS],
  summary: modelReportSummary(counts),
  model: counts,
};

describe("a model Campaign on the list, the detail page and the report", () => {
  it("names the engine and its model wherever a result is shown", () => {
    const { unmount } = render(<CampaignList campaigns={[model, completed]} />);
    const rows = screen.getAllByTestId("campaign-row");
    expect(within(rows[0] as HTMLElement).getByTestId("campaign-engine").textContent).toBe("model");
    expect(within(rows[0] as HTMLElement).getByTestId("campaign-engine-model").textContent).toBe("claude-opus-5-5");
    // A stand-in has no model to name.
    expect(within(rows[1] as HTMLElement).queryByTestId("campaign-engine-model")).toBeNull();
    unmount();
    render(<CampaignView report={report} requests={[]} confirmStop={false} />);
    // At the top and in the report section.
    const models = screen.getAllByTestId("campaign-engine-model").map((node) => node.textContent);
    expect(models.length).toBeGreaterThanOrEqual(2);
    expect(new Set(models)).toEqual(new Set(["claude-opus-5-5"]));
    expect(within(screen.getByTestId("campaign-report")).getByTestId("campaign-engine-model").textContent).toBe(
      "claude-opus-5-5",
    );
    expect(screen.getAllByTestId("campaign-notice-text").map((node) => node.textContent)).toEqual([
      CAMPAIGN_MODEL_NOTICE,
      CAMPAIGN_MODEL_NOTICE,
    ]);
  });

  it("marks a judgment Finding as judged by AI, a verified one as verified by Airverse, and shows the product's description of the class", () => {
    render(<CampaignView report={report} requests={[]} confirmStop={false} />);
    const findings = screen.getAllByTestId("campaign-finding");
    const kinds = findings.map((node) => within(node).getByTestId("finding-kind"));
    expect(kinds.map((node) => [node.getAttribute("data-kind"), node.textContent])).toEqual([
      ["host-verified", "Verified by Airverse"],
      ["ai-judged", "Judged by AI"],
    ]);
    expect(kinds[1]?.getAttribute("title")).toBe("The AI model's opinion. Airverse did not verify it.");
    expect(within(findings[1] as HTMLElement).getByTestId("finding-description").textContent).toBe(
      MODEL_FINDING_TABLE.guessable_object.description,
    );
    expect(within(findings[0] as HTMLElement).getByTestId("finding-description").textContent).toBe(
      MODEL_FINDING_TABLE.stack_trace.description,
    );
    // A judgment Finding shows no text of the response, and says how large the response was.
    expect(within(findings[1] as HTMLElement).queryByTestId("finding-excerpt")).toBeNull();
    expect(within(findings[1] as HTMLElement).getByTestId("finding-size").textContent).toBe("At most 1,024 bytes");
    // A stand-in's Finding has neither label nor description.
  });

  it("a stand-in's Finding is shown as before: no kind, no description", () => {
    render(<CampaignView report={reportOf(completed, [highFinding])} requests={[]} confirmStop={false} />);
    expect(screen.queryByTestId("finding-kind")).toBeNull();
    expect(screen.queryByTestId("finding-description")).toBeNull();
    expect(screen.queryByTestId("campaign-report-summary")).toBeNull();
  });

  it("the report says what the model did in the product's own sentence, with its limits, and never that nothing is wrong", () => {
    render(<CampaignView report={report} requests={[]} confirmStop={false} />);
    const section = screen.getByTestId("campaign-report");
    expect(within(section).getByTestId("campaign-report-summary").textContent).toBe(
      "The AI model used 14 turns and had 9 requests sent. Airverse sent 3 more: 1 ownership check and 2 repeats. 2 findings: 1 verified by Airverse, 1 judged by the AI model only. 2 reports of the AI model were not accepted: Airverse could not verify them or could not store them. This did not end the Campaign.",
    );
    expect(
      within(section)
        .getAllByTestId("campaign-report-limit")
        .map((node) => node.textContent),
    ).toEqual([...CAMPAIGN_MODEL_REPORT_LIMITS]);
    expect(section.textContent).not.toMatch(/no vulnerabilit/i);
  });
});

describe("step B review: what the Console says of a model Campaign is true of a model Campaign", () => {
  const DROPPED = "could not be stored, so this Campaign ended as failed";

  it("M1: a completed model Campaign with reports that were not accepted is not said to have failed", () => {
    const { unmount } = render(
      <CampaignView report={{ ...report, findings_dropped: 2 }} requests={[]} confirmStop={false} />,
    );
    const note = screen.getByTestId("campaign-findings-dropped");
    expect(note.textContent).toBe(
      "2 reports of the AI model were not accepted: Airverse could not verify them or could not store them. This did not end the Campaign.",
    );
    expect(note.getAttribute("role")).toBe("status");
    expect(document.body.textContent).not.toContain(DROPPED);
    expect(document.body.textContent).not.toContain("The list below is incomplete");
    unmount();
    // The stand-in's sentence stays the stand-in's: there a Finding that is lost does end the Campaign as failed.
    render(
      <CampaignView
        report={{
          ...reportOf({ ...completed, status: "failed", end_reason: "engine_error" }, [highFinding]),
          findings_dropped: 2,
        }}
        requests={[]}
        confirmStop={false}
      />,
    );
    const lost = screen.getByTestId("campaign-findings-dropped");
    expect(lost.textContent).toContain(DROPPED);
    expect(lost.getAttribute("role")).toBe("alert");
  });

  it("M5: a judgment whose response repeated is labelled Response repeated, never Confirmed", () => {
    render(<CampaignView report={report} requests={[]} confirmStop={false} />);
    const [first, second] = screen.getAllByTestId("campaign-finding") as [HTMLElement, HTMLElement];
    const state = within(second).getByTestId("finding-state");
    expect([state.getAttribute("data-state"), state.textContent]).toEqual(["repeated", "Response repeated"]);
    expect(state.getAttribute("title")).toBe(
      "The same request gave a response of the same status, type and size again. Nobody checked the judgment.",
    );
    expect(second.textContent).not.toMatch(/Confirmed/);
    expect(within(first).getByTestId("finding-state").textContent).toBe("Confirmed");
  });

  it("L11: a judgment's card says what is kept of a judgment, and a model Campaign is not said to have run no check", () => {
    render(<CampaignView report={report} requests={[]} confirmStop={false} />);
    const [first, second] = screen.getAllByTestId("campaign-finding") as [HTMLElement, HTMLElement];
    expect(within(second).getByTestId("finding-evidence-note").textContent).toBe(
      "Nothing of the response's text is kept for a finding judged by AI: only its status, its media type and how large it was.",
    );
    expect(second.textContent).not.toContain("what the check matched");
    expect(second.textContent).not.toContain("Matched text");
    expect(second.textContent).toContain("Class MF-09");
    expect(second.textContent).not.toContain("Check MF-09");
    expect(within(first).getByTestId("finding-evidence-note").textContent).toContain(
      "Only the text around what Airverse's check matched is kept",
    );
    expect(screen.getByTestId("campaign-checks").textContent).toBe(
      "A Campaign run by an AI model has no fixed list of checks: the AI model chose what to request.",
    );
    expect(document.body.textContent).not.toContain("No check ran.");
  });

  it("D-177: a path the AI wrote is shown as text, cut to 80 characters and marked — in a Finding and in the request log — and never as a link", () => {
    const long = `/${"a".repeat(30)}/${"b".repeat(30)}/${"c".repeat(30)}/visit-https-evil.example`;
    const literal: CampaignFinding = {
      ...judged,
      path: long,
      path_source: "literal",
      evidence: { ...judged.evidence, target: `${long}?q=1` },
    };
    render(
      <CampaignView
        report={{ ...report, findings: [verified, literal] }}
        requests={[
          { ...sentRequest, seq: 1, source: "ownership" },
          { ...sentRequest, seq: 2, target: "/", source: "seed" },
          { ...sentRequest, seq: 3, target: `${long}?q=1`, source: "literal" },
          { ...sentRequest, seq: 4, target: "/.0123456789abcdef", source: "control" },
          { ...sentRequest, seq: 5, target: "/", source: "repeat" },
        ]}
        confirmStop={false}
      />,
    );
    const [first, second] = screen.getAllByTestId("campaign-finding") as [HTMLElement, HTMLElement];
    const path = within(second).getByTestId("finding-path");
    expect(path.textContent).toBe(`${long.slice(0, 80)}…`);
    expect(within(second).getByTestId("finding-path-source").textContent).toBe("Path chosen by the AI");
    expect(within(second).getByTestId("finding-request").textContent).toBe(`GET ${long.slice(0, 80)}…`);
    expect(second.textContent).not.toContain("evil.example");
    expect(second.querySelector("a")).toBeNull();
    // A path the host extracted or seeded carries no such mark.
    expect(within(first).queryByTestId("finding-path-source")).toBeNull();
    expect(within(first).getByTestId("finding-path").textContent).toBe("/api/orders/x");

    const rows = screen.getAllByTestId("request-row");
    expect(rows.map((row) => within(row).queryByTestId("request-source")?.textContent ?? null)).toEqual([
      "Ownership check by Airverse",
      "Seed path",
      "Path chosen by the AI",
      "Control request by Airverse",
      "Repeat by Airverse",
    ]);
    expect(within(rows[2] as HTMLElement).getByTestId("request-target").textContent).toContain(
      `GET ${long.slice(0, 80)}…`,
    );
    expect((rows[2] as HTMLElement).textContent).not.toContain("evil.example");
    for (const row of rows) expect(row.querySelector("a")).toBeNull();
  });
});

describe("step C: what a model Campaign cost", () => {
  it("the detail page shows dollars to the cent — and no cap, which is the operator's; a Campaign without the figure shows nothing", () => {
    const withSpend = { ...counts, spend: { usd_cents: 109 } };
    const { unmount } = render(
      <CampaignView report={{ ...report, model: withSpend }} requests={[]} confirmStop={false} />,
    );
    expect(screen.getByTestId("campaign-spend").textContent).toBe("1.09 USD");
    unmount();
    render(<CampaignView report={report} requests={[]} confirmStop={false} />);
    expect(screen.queryByTestId("campaign-spend")).toBeNull();
  });
});

describe("launching a model Campaign", () => {
  it("asks for the consent, naming the provider and the model, and says what is sent", () => {
    render(
      <NewCampaignForm
        targets={[EXAMPLE_TARGET]}
        rules={EXAMPLE_RULES_OF_ENGAGEMENT}
        engine={engine}
        provider="Anthropic"
      />,
    );
    const box = screen.getByRole("checkbox", { name: "Send this target's responses to Anthropic" }) as HTMLInputElement;
    expect(box.name).toBe("model_processing");
    expect(box.dataset.askAgain).toBe("");
    expect(box.required).toBe(true);
    expect(box.checked).toBe(false);
    expect(screen.getByTestId("campaign-model-processing-help").textContent).toBe(
      "An AI model (claude-opus-5-5, run by Anthropic) chooses the requests of this Campaign. To do that it is sent each response of the target, cut to 3,000 bytes. Your agreement is stored with the Campaign and its audit entry.",
    );
    expect(screen.getByTestId("campaign-notice-text").textContent).toBe(CAMPAIGN_MODEL_NOTICE);
    expect(screen.getByTestId("campaign-engine-model").textContent).toBe("claude-opus-5-5");
    expect(screen.getByTestId("campaign-effect").textContent).toBe(
      "At most 40 requests, 1 per second, within 15 minutes. The AI model uses at most 40 turns. Only GET and HEAD are sent, without a body, cookies or credentials.",
    );
  });

  it("a stand-in service's form has no such box", () => {
    render(<NewCampaignForm targets={[EXAMPLE_TARGET]} rules={EXAMPLE_RULES_OF_ENGAGEMENT} />);
    expect(screen.queryByRole("checkbox", { name: /responses/ })).toBeNull();
    expect(screen.queryByTestId("campaign-engine-model")).toBeNull();
  });
});
