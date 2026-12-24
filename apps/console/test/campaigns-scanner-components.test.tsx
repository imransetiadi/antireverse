import {
  CAMPAIGN_FINDING_TABLE,
  CAMPAIGN_SCAN_REPORT_LIMITS,
  CAMPAIGN_SCANNER_NOTICE,
  type Campaign,
  type CampaignCoverage,
  type CampaignFinding,
  type CampaignReport,
  EXAMPLE_RULES_OF_ENGAGEMENT,
  EXAMPLE_TARGET,
  SCANNER_ENGINE,
  scanReportSummary,
} from "@antireverse/protocol";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { completed, highFinding, reportOf, sentRequest } from "./helpers/campaigns.ts";

// Slice 52: what the Console shows of a scanner Campaign — what was covered and what was not, where each address came
// from, the product's words for each class — and the list of endpoints in the form.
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

const coverage: CampaignCoverage = {
  found: { listed: 2, description: 9, link: 3, script: 1, seed: 1 },
  tested: 13,
  sign_in: 4,
  missing: 1,
  unreadable: 0,
  untested: { budget: 0, excluded: 2, guarded: 1, no_answer: 0, unknown_id: 0 },
  writes: 5,
};
const scanned: Campaign = {
  ...completed,
  engine: SCANNER_ENGINE,
  notice: CAMPAIGN_SCANNER_NOTICE,
  checks: { ran: 15, reported: 1, inconclusive: 0, skipped: 2 },
  endpoints_listed: 2,
  coverage,
};
const finding: CampaignFinding = {
  ...highFinding,
  check_id: "SC-01",
  class: "declared_auth_missing",
  kind: "host-verified",
  title: CAMPAIGN_FINDING_TABLE.declared_auth_missing.title,
  description: CAMPAIGN_FINDING_TABLE.declared_auth_missing.description,
  request_seq: 7,
  path_source: "description",
};
const report: CampaignReport = {
  ...reportOf(scanned, [finding]),
  engine: SCANNER_ENGINE,
  notice: CAMPAIGN_SCANNER_NOTICE,
  summary: scanReportSummary({ coverage, findings: 1, sent: 60 }),
  limits: [...CAMPAIGN_SCAN_REPORT_LIMITS],
};
const show = (over: Partial<CampaignReport> = {}, requests = [sentRequest]) =>
  render(<CampaignView report={{ ...report, ...over }} requests={requests} confirmStop={false} />);

describe("a scanner Campaign on the list, the detail page and the report", () => {
  it("names the engine and no AI model, and shows the scanner's own notice", () => {
    const { unmount } = render(<CampaignList campaigns={[scanned]} />);
    expect(screen.getByTestId("campaign-engine").textContent).toBe("scanner");
    expect(screen.queryByTestId("campaign-engine-model")).toBeNull();
    unmount();
    show();
    expect(screen.queryByTestId("campaign-engine-model")).toBeNull();
    expect(screen.getAllByTestId("campaign-notice-text").map((node) => node.textContent)).toEqual([
      CAMPAIGN_SCANNER_NOTICE,
      CAMPAIGN_SCANNER_NOTICE,
    ]);
  });

  it("says what was covered and what was not, beside the checks and in the report", () => {
    show();
    expect(screen.getByTestId("campaign-checks").textContent).toBe(
      "15 checks ran, 1 reported a finding, 2 were skipped.",
    );
    const covered = screen.getByTestId("campaign-coverage").textContent ?? "";
    expect(covered).toContain("16 endpoints known");
    expect(covered).toContain("4 refused access or asked for a sign-in: what is behind it was not tested.");
    expect(covered).toContain("Not tested: 2 excluded by the Rules of Engagement and 1 with a name that suggests");
    expect(covered).toContain("5 operations that write were seen and not sent.");
    expect(screen.getByTestId("campaign-endpoints-listed").textContent).toBe("The creator listed 2 endpoints to test.");
    const section = within(screen.getByTestId("campaign-report"));
    expect(section.getByTestId("campaign-report-summary").textContent).toBe(report.summary);
    expect(section.getAllByTestId("campaign-report-limit").map((node) => node.textContent)).toEqual([
      ...CAMPAIGN_SCAN_REPORT_LIMITS,
    ]);
  });

  it("shows a Finding in the product's words, as verified by Airverse, and never as the AI's", () => {
    show();
    const card = within(screen.getByTestId("campaign-finding"));
    expect(card.getByTestId("finding-kind").textContent).toBe("Verified by Airverse");
    expect(card.getByTestId("finding-description").textContent).toBe(finding.description);
    expect(card.queryByTestId("finding-path-source")).toBeNull();
  });

  it("says where each address came from", () => {
    const sources = ["description", "script", "listed", "link"] as const;
    show(
      {},
      sources.map((source, index) => ({ ...sentRequest, seq: index + 1, source })),
    );
    expect(screen.getAllByTestId("request-source").map((node) => node.textContent)).toEqual([
      "From the API description",
      "From a script of the target",
      "Listed by the creator",
      "Link from a response",
    ]);
  });

  it("Findings beyond what a Campaign keeps are counted, not told as a failure", () => {
    show({ findings_dropped: 3 });
    const dropped = screen.getByTestId("campaign-findings-dropped");
    expect(dropped.getAttribute("role")).toBe("status");
    expect(dropped.textContent).toContain("3 findings were not kept: a Campaign keeps at most 50");
  });

  it("counts checks that could not be read as checks, not as responses", () => {
    show({ campaign: { ...scanned, checks: { ran: 12, reported: 1, inconclusive: 3, skipped: 2 } } });
    expect(screen.getByTestId("campaign-checks").textContent).toBe(
      "12 checks ran, 1 reported a finding, 3 were inconclusive because answers were missing, could not be read or compared, or the Campaign reached its limits, 2 were skipped.",
    );
  });

  it("before it ends there is no coverage, and nothing listed is not mentioned", () => {
    const { coverage: _none, ...active } = { ...scanned, status: "running" as const, end_reason: null, checks: null };
    show({ campaign: { ...active, endpoints_listed: 0 }, summary: null });
    expect(screen.queryByTestId("campaign-coverage")).toBeNull();
    expect(screen.queryByTestId("campaign-endpoints-listed")).toBeNull();
    expect(screen.queryByTestId("campaign-report-summary")).toBeNull();
    expect(screen.getByTestId("campaign-checks").textContent).toBe("The checks are counted when the Campaign ends.");
  });
});

describe("the form of a service that runs the scanner", () => {
  const rules = { ...EXAMPLE_RULES_OF_ENGAGEMENT, scope: [EXAMPLE_TARGET.id] };
  const form = (props: Partial<Parameters<typeof NewCampaignForm>[0]> = {}) =>
    render(<NewCampaignForm targets={[EXAMPLE_TARGET]} rules={rules} engine={SCANNER_ENGINE} {...props} />);

  it("asks for endpoints to test, says what the engine does, and asks for no model consent", () => {
    form();
    const field = screen.getByLabelText("Endpoints to test (optional)") as HTMLTextAreaElement;
    expect(field.name).toBe("endpoints");
    expect(field.required).toBe(false);
    expect(document.getElementById(field.getAttribute("aria-describedby") ?? "")?.textContent).toContain(
      "paste an OpenAPI document (JSON or YAML)",
    );
    expect(screen.getByTestId("campaign-effect").textContent).toContain("At most 800 GET or HEAD requests");
    expect(screen.getByTestId("campaign-notice-text").textContent).toBe(CAMPAIGN_SCANNER_NOTICE);
    expect(screen.queryByRole("checkbox")).toBeNull();
  });

  it("says when the signed Rules keep parameters out", () => {
    const { unmount } = form({ rules: { ...rules, queries: "none" } });
    expect(screen.getByTestId("campaign-endpoints-queries").textContent).toContain("do not allow query strings");
    unmount();
    form({ rules: { ...rules, queries: "allowed" } });
    expect(screen.queryByTestId("campaign-endpoints-queries")).toBeNull();
  });

  it("says what it read from the text and what is left out, before anything is launched (independent review)", () => {
    form();
    expect(screen.queryByTestId("campaign-endpoints-read")).toBeNull();
    const field = screen.getByLabelText("Endpoints to test (optional)");
    const say = (value: string) => {
      fireEvent.change(field, { target: { value } });
      return screen.queryByTestId("campaign-endpoints-read")?.textContent;
    };
    expect(say("/v1/orders\n/v1/orders/1")).toBe("Endpoints read from this text: 2.");
    expect(say("GET /v1/orders\nPOST /v1/orders\nhttps://elsewhere.example/x")).toBe(
      `Endpoints read from this text: 1. Left out: 1 that write, which a Campaign never does; 1 that are no path of ${EXAMPLE_TARGET.host}.`,
    );
    const paths = Object.fromEntries(Array.from({ length: 260 }, (_, n) => [`/p${n}`, { get: {}, post: {} }]));
    expect(say(JSON.stringify({ openapi: "3.0.0", paths }))).toBe(
      "Endpoints read from this text: 200. Left out: 60 beyond the first 200; 260 that write, which a Campaign never does.",
    );
    expect(say("  ")).toBeUndefined();
  });

  it("another engine's form has no such field", () => {
    form({ engine: undefined });
    expect(screen.queryByLabelText("Endpoints to test (optional)")).toBeNull();
  });
});
