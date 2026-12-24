import {
  CAMPAIGN_ACCOUNT_USES,
  CAMPAIGN_FINDING_TABLE,
  CAMPAIGN_SCANNER_ACCOUNTS_NOTICE,
  CAMPAIGN_SCANNER_NOTICE,
  type Campaign,
  type CampaignFinding,
  EXAMPLE_RULES_OF_ENGAGEMENT,
  EXAMPLE_TARGET,
  SCANNER_ENGINE,
  scanReportLimits,
} from "@antireverse/protocol";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { completed, highFinding, refusedRequest, reportOf, sentRequest } from "./helpers/campaigns.ts";

// Slice 55: test accounts in the Console — the box of the Rules of Engagement, the fields of the launch, and what a
// Campaign shows of them: as whom each request went out, never a value.
const { create, sign } = vi.hoisted(() => ({ create: vi.fn(), sign: vi.fn() }));
vi.mock("@/app/actions.ts", () => ({
  createCampaignAction: create,
  signRulesOfEngagementAction: sign,
  stopCampaignAction: vi.fn(),
  signOutAction: vi.fn(),
}));
vi.mock("next/navigation", async (original) => ({
  ...(await original<typeof import("next/navigation")>()),
  useRouter: () => ({ refresh: vi.fn() }),
}));

import { CampaignView } from "@/features/campaigns/campaign-detail.tsx";
import { NewCampaignForm } from "@/features/campaigns/new-campaign-form.tsx";
import { RoeForm } from "@/features/prove/roe-form.tsx";
import { RoeVersionCard } from "@/features/prove/roe-version.tsx";

describe("test accounts in the Rules of Engagement", () => {
  it("the form has an unticked box with a label and a help text that says what it authorises", () => {
    render(<RoeForm targets={[EXAMPLE_TARGET]} />);
    const box = screen.getByRole("checkbox", { name: "Allow test accounts" }) as HTMLInputElement;
    expect(box.name).toBe("accounts");
    expect(box.checked).toBe(false);
    expect(box.getAttribute("aria-describedby")).toBe("roe-accounts-help");
    expect(screen.getByTestId("roe-accounts-help").textContent).toBe(
      "A Campaign may then sign in to the target with one or two test accounts that its creator gives, and test what needs an account, with GET and HEAD requests only. Left unticked, a Campaign tests only what answers without one.",
    );
  });

  it("a version says whether test accounts are allowed; one signed without the field does not allow them", () => {
    const { unmount } = render(<RoeVersionCard version={EXAMPLE_RULES_OF_ENGAGEMENT} targets={[EXAMPLE_TARGET]} />);
    expect(screen.getByTestId("roe-accounts").textContent).toBe("Not allowed");
    unmount();
    render(
      <RoeVersionCard version={{ ...EXAMPLE_RULES_OF_ENGAGEMENT, accounts: "allowed" }} targets={[EXAMPLE_TARGET]} />,
    );
    expect(screen.getByTestId("roe-accounts").textContent).toBe("Allowed");
  });
});

describe("test accounts in the launch form", () => {
  const rules = { ...EXAMPLE_RULES_OF_ENGAGEMENT, scope: [EXAMPLE_TARGET.id], accounts: "allowed" as const };
  const form = (props: Partial<Parameters<typeof NewCampaignForm>[0]> = {}) =>
    render(<NewCampaignForm targets={[EXAMPLE_TARGET]} rules={rules} engine={SCANNER_ENGINE} {...props} />);
  const field = (label: string) => screen.getByLabelText(label) as HTMLInputElement;

  beforeEach(() => create.mockReset());

  it("asks for up to two accounts: the header's name, and its value in a field that hides it", () => {
    form();
    const group = within(screen.getByRole("group", { name: "Test accounts (optional)" }));
    expect(group.getAllByRole("group")).toHaveLength(2);
    for (const name of ["A", "B"]) {
      const header = field(`Header of account ${name}`);
      expect(header.name).toBe(`account_${name.toLowerCase()}_header`);
      expect([header.type, header.value, header.required]).toEqual(["text", "", false]);
      const suggested = document.getElementById(header.getAttribute("list") ?? "")?.querySelectorAll("option");
      expect([...(suggested ?? [])].map((option) => option.value)).toEqual(["Authorization", "Cookie", "X-API-Key"]);
      const value = field(`Value of account ${name}`);
      expect(value.name).toBe(`account_${name.toLowerCase()}_value`);
      expect([value.type, value.value, value.required, value.autocomplete]).toEqual(["password", "", false, "off"]);
    }
    expect(screen.getByTestId("campaign-accounts-help").textContent).toBe(
      "With account A, the endpoints that need an account are tested too. With B as well, Airverse tests whether B can read the records of A. Use ordinary accounts of one role that were made for testing, not an administrator's: Airverse tests whether they reach what is for administrators. Their values are sent to the target only, stay in memory until the Campaign ends and are never stored.",
    );
    expect(screen.queryByTestId("campaign-accounts-again")).toBeNull();
  });

  it("says what a Campaign with an account does more, and the notice follows the first header", () => {
    form();
    expect(screen.getByTestId("campaign-effect-accounts").textContent).toBe(
      "With a test account: its value is sent with the requests that test what needs an account. At up to 3 endpoints Airverse also tries a changed copy of a token or cookie, to see whether the target checks it. At one of them it tries up to 4 tokens of its own as well: they say what the token of account A says, without a signature or signed with a publicly known secret. The session or token of an account has to last as long as the Campaign, up to 40 minutes.",
    );
    expect(screen.getByTestId("campaign-notice-text").textContent).toBe(CAMPAIGN_SCANNER_NOTICE);
    fireEvent.change(field("Header of account A"), { target: { value: "Authorization" } });
    expect(screen.getByTestId("campaign-notice-text").textContent).toBe(CAMPAIGN_SCANNER_ACCOUNTS_NOTICE);
  });

  it("hints at a token without its scheme, before a Campaign is spent on it", () => {
    form();
    const hint = () => screen.queryByTestId("campaign-account-a-value-hint")?.textContent ?? null;
    const type = (header: string, value: string) => {
      fireEvent.change(field("Header of account A"), { target: { value: header } });
      fireEvent.change(field("Value of account A"), { target: { value } });
      return hint();
    };
    const text = "There is no scheme before this value. Most targets expect Bearer, a space and the token.";
    expect(hint()).toBeNull();
    expect(type("Authorization", "made-up-token")).toBe(text);
    expect(type("authorization", "Bearer made-up-token")).toBeNull();
    expect(type("X-API-Key", "made-up-token")).toBeNull();
    expect(type("Authorization", "")).toBeNull();
  });

  it("without the permission of the signed Rules there are no fields, and the form says why", () => {
    const { unmount } = form({ rules: { ...rules, accounts: "none" } });
    expect(screen.getByTestId("campaign-accounts-not-allowed").textContent).toBe(
      "The signed Rules of Engagement do not allow test accounts, so what needs an account is not tested. To test it, sign a version with the box Allow test accounts ticked.",
    );
    expect(screen.queryByLabelText("Header of account A")).toBeNull();
    expect(screen.queryByTestId("campaign-effect-accounts")).toBeNull();
    unmount();
    // Another engine signs in nowhere: it has nothing to say of accounts.
    form({ engine: undefined });
    expect(screen.queryByTestId("campaign-accounts-not-allowed")).toBeNull();
    expect(screen.queryByLabelText("Header of account A")).toBeNull();
  });

  it("after a refusal the headers are back, the values are not, and the form says so", async () => {
    create.mockResolvedValue({
      ok: false,
      errors: [{ path: "account_a_value", message: "Nothing was launched. Enter the value of this header." }],
      values: {
        target: EXAMPLE_TARGET.id,
        intensity: "passive",
        endpoints: "",
        accounts: { headers: ["Authorization", "X-API-Key"], again: true },
      },
    });
    form();
    fireEvent.change(field("Header of account A"), { target: { value: "Authorization" } });
    fireEvent.change(field("Value of account A"), { target: { value: "Bearer made-up" } });
    fireEvent.submit(document.querySelector("form") as HTMLFormElement);
    expect((await screen.findByTestId("campaign-accounts-again")).textContent).toBe(
      "The values of the test accounts are not kept. Enter them again, or empty the headers to launch without them.",
    );
    expect(field("Header of account A").value).toBe("Authorization");
    expect(field("Header of account B").value).toBe("X-API-Key");
    expect(field("Value of account A").value).toBe("");
    expect(document.body.innerHTML).not.toContain("made-up");
    expect(screen.getByTestId("campaign-notice-text").textContent).toBe(CAMPAIGN_SCANNER_ACCOUNTS_NOTICE);
    expect(screen.getByTestId("campaign-account-a-value-error").textContent).toContain("Enter the value");
    // The summary leads to the field.
    expect(screen.getByRole("link", { name: /Value of account A/ }).getAttribute("href")).toBe(
      "#campaign-account-a-value",
    );
  });
});

describe("an account that was given and is not kept", () => {
  it("is named, and goes with the next attempt so that a launch without it is no accident", async () => {
    create.mockResolvedValue({
      ok: false,
      errors: [{ path: "account_a_header", message: "Nothing was launched. Name the header that signs in." }],
      values: {
        target: EXAMPLE_TARGET.id,
        intensity: "passive",
        endpoints: "",
        accounts: { headers: ["", ""], again: true, missing: ["A"] },
      },
    });
    const rules = { ...EXAMPLE_RULES_OF_ENGAGEMENT, scope: [EXAMPLE_TARGET.id], accounts: "allowed" as const };
    render(<NewCampaignForm targets={[EXAMPLE_TARGET]} rules={rules} engine={SCANNER_ENGINE} />);
    expect(document.querySelector("input[type=hidden][name^=account_]")).toBeNull();
    fireEvent.submit(document.querySelector("form") as HTMLFormElement);
    expect((await screen.findByTestId("campaign-accounts-again")).textContent).toBe(
      "What was given for account A is not kept. Enter its header and value again, or open this page again to launch without it.",
    );
    const hidden = [...document.querySelectorAll<HTMLInputElement>("input[type=hidden][name^=account_]")];
    expect(hidden.map((input) => [input.name, input.value])).toEqual([["account_a_missing", "1"]]);
  });
});

describe("test accounts on the page of a Campaign", () => {
  const accounts = [
    { name: "A" as const, header: "authorization" },
    { name: "B" as const, header: "x-api-key" },
  ];
  const scanned: Campaign = {
    ...completed,
    engine: SCANNER_ENGINE,
    notice: CAMPAIGN_SCANNER_ACCOUNTS_NOTICE,
    accounts,
  };
  const finding: CampaignFinding = {
    ...highFinding,
    check_id: "SC-11",
    class: "object_access_crossed",
    kind: "host-verified",
    title: CAMPAIGN_FINDING_TABLE.object_access_crossed.title,
    description: CAMPAIGN_FINDING_TABLE.object_access_crossed.description,
    evidence: { ...highFinding.evidence, account: "B" },
  };
  const show = (campaign: Campaign, requests = [sentRequest], findings: CampaignFinding[] = []) =>
    render(
      <CampaignView
        report={{
          ...reportOf(campaign, findings),
          engine: SCANNER_ENGINE,
          notice: campaign.notice,
          limits: scanReportLimits(campaign.accounts?.length ?? 0),
        }}
        requests={requests}
        confirmStop={false}
      />,
    );

  it("names the accounts by their headers, and says that nothing else is stored", () => {
    show(scanned);
    expect(screen.getByTestId("campaign-accounts").textContent).toBe(
      "A in the header authorization, B in the header x-api-key. Their values are not stored.",
    );
  });

  it("a Campaign without accounts has no such line, and its requests say nothing of accounts", () => {
    const { accounts: _none, ...without } = scanned;
    show(without, [sentRequest, { ...sentRequest, seq: 2, account: null }]);
    expect(screen.queryByTestId("campaign-accounts")).toBeNull();
    expect(screen.queryByTestId("request-account")).toBeNull();
  });

  it("the request log says as whom each request went out", () => {
    const uses = CAMPAIGN_ACCOUNT_USES;
    show(scanned, [
      sentRequest,
      ...uses.map((account, index) => ({ ...sentRequest, seq: index + 2, account })),
      { ...refusedRequest, seq: 12, account: null },
    ]);
    const rows = screen.getAllByTestId("request-row");
    expect(rows.map((row) => within(row).queryByTestId("request-account")?.textContent ?? null)).toEqual([
      null,
      "Signed in as test account A",
      "Signed in as test account B",
      "With a changed credential that is not valid",
      "With a token that says it is not signed",
      "With a token that says it is not signed, in mixed letters",
      "With the token of account A without its signature",
      "With a token that Airverse signed with a publicly known secret",
      null,
    ]);
  });

  it("a Finding says as whom the request of its evidence went out", () => {
    show(scanned, [sentRequest], [finding, { ...highFinding, path: "/other" }]);
    const [crossed, open] = screen.getAllByTestId("campaign-finding");
    expect(within(crossed as HTMLElement).getByTestId("finding-account").textContent).toBe(
      "Signed in as test account B",
    );
    expect(within(open as HTMLElement).queryByTestId("finding-account")).toBeNull();
  });

  it("a request that came as if from another website says so, in the log and at its Finding (slice 57)", () => {
    const text = "As if by a script of another website, https://airverse-canary.example";
    const evidence = { ...finding.evidence, account: undefined, foreign_origin: true as const };
    show(
      scanned,
      [sentRequest, { ...sentRequest, seq: 2, account: "A", foreign_origin: true }],
      [
        { ...finding, evidence },
        { ...highFinding, path: "/other" },
      ],
    );
    const rows = screen.getAllByTestId("request-row");
    expect(rows.map((row) => within(row).queryByTestId("request-foreign-origin")?.textContent ?? null)).toEqual([
      null,
      text,
    ]);
    expect(within(rows[1] as HTMLElement).getByTestId("request-account").textContent).toBe(
      "Signed in as test account A",
    );
    const [foreign, other] = screen.getAllByTestId("campaign-finding");
    expect(within(foreign as HTMLElement).getByTestId("finding-foreign-origin").textContent).toBe(text);
    expect(within(other as HTMLElement).queryByTestId("finding-foreign-origin")).toBeNull();
  });

  it("the reason of its end names no budget, which another version of Airverse may have had (D-456)", () => {
    const end = (end_reason: Campaign["end_reason"], campaign: Campaign = scanned) => {
      const { unmount } = show({ ...campaign, status: "stopped", end_reason });
      const text = screen.getByTestId("campaign-why").textContent;
      unmount();
      return text;
    };
    expect(end("request_budget")).toBe("All the requests that a Campaign may send were used up.");
    expect(end("time_budget")).toBe("All the time that a Campaign may take was used up.");
    const { accounts: _none, ...without } = scanned;
    expect(end("request_budget", without)).toBe("All the requests that a Campaign may send were used up.");
    expect(end("credentials_lost")).toBe(
      "The API restarted before this Campaign began, and the values of its test accounts were in memory only. Launch a new Campaign and enter them again.",
    );
  });
});
