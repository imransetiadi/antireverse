// @vitest-environment node
import {
  CAMPAIGN_END_REASONS,
  CAMPAIGN_FINDING_STATES,
  CAMPAIGN_REFUSAL_REASONS,
  CAMPAIGN_SEND_FAILURES,
  CAMPAIGN_STATUSES,
  EXAMPLE_RULES_OF_ENGAGEMENT,
  EXAMPLE_TARGET,
  modelEngineTag,
  type RulesOfEngagementVersion,
  SCANNER_ENGINE,
  STAND_IN_ENGINE,
  type Target,
} from "@antireverse/protocol";
import { describe, expect, it } from "vitest";
import {
  campaignEffect,
  END_REASON_LABEL,
  eligibility,
  endReasonText,
  FINDING_STATE_LABEL,
  isActive,
  offeredIntensities,
  REFUSAL_LABEL,
  REQUEST_SOURCE_LABEL,
  SEND_FAILURE_LABEL,
  STATUS_LABEL,
} from "@/features/campaigns/labels.ts";
import { ROUTES } from "@/lib/routes.ts";
import { t } from "@/lib/t.ts";

// Slice 15a: the words of Campaigns, the addresses, and which targets and intensities the form offers.

const NOW = Date.parse("2026-11-12T12:00:00.000Z");
const shop: Target = EXAMPLE_TARGET;
const api: Target = { ...EXAMPLE_TARGET, id: "tgt_aaaaaaaaaaaaaaaaaaaaaaaa", host: "api.acme-shop.io" };
const pending: Target = {
  ...EXAMPLE_TARGET,
  id: "tgt_cccccccccccccccccccccccc",
  host: "staging.acme-shop.io",
  status: "pending",
  verified_at: null,
};
const rules: RulesOfEngagementVersion = {
  ...EXAMPLE_RULES_OF_ENGAGEMENT,
  scope: [shop.id, pending.id],
  signed_at: "2026-11-10T08:00:00.000Z",
};

describe("Campaign words", () => {
  it("has plain words for every status, end reason, refusal reason, send failure and Finding state", () => {
    for (const status of CAMPAIGN_STATUSES) expect(t(STATUS_LABEL[status])).toMatch(/^[A-Z][a-z]+$/);
    for (const reason of CAMPAIGN_END_REASONS) {
      for (const engine of [STAND_IN_ENGINE, SCANNER_ENGINE, modelEngineTag("claude-opus-5-5")]) {
        const text = endReasonText(reason, engine);
        expect(text.length).toBeGreaterThan(10);
        expect(text).not.toContain("_");
        expect(text).not.toContain("{");
      }
      expect(END_REASON_LABEL[reason]).toBe(`campaign.end.${reason}`);
    }
    for (const reason of CAMPAIGN_REFUSAL_REASONS) expect(t(REFUSAL_LABEL[reason])).not.toContain("_");
    for (const label of Object.values(REQUEST_SOURCE_LABEL)) expect(t(label)).toMatch(/^[A-Z]/);
    for (const failure of CAMPAIGN_SEND_FAILURES) expect(t(SEND_FAILURE_LABEL[failure])).not.toContain("_");
    for (const state of CAMPAIGN_FINDING_STATES) expect(t(FINDING_STATE_LABEL[state])).toMatch(/^[A-Z]/);
    expect(t(FINDING_STATE_LABEL.unverified)).toBe("Unverified");
    expect(t(FINDING_STATE_LABEL.confirmed)).toBe("Confirmed");
    expect(endReasonText("request_budget", STAND_IN_ENGINE)).toBe("The budget of 60 requests was used up.");
    // Each engine has its own budgets. Those of the scanner have changed: a Campaign of before had others (D-456).
    expect(endReasonText("request_budget", SCANNER_ENGINE)).toBe(
      "All the requests that a Campaign may send were used up.",
    );
    // It stops by itself before its limits: the report says what was left (D-459).
    expect(endReasonText("checks_complete", SCANNER_ENGINE)).toBe(
      "The scanner came to its end. The report says what was tested and what was left.",
    );
    expect(endReasonText("checks_complete", STAND_IN_ENGINE)).toBe("The engine ran every check it had.");
    expect(endReasonText("time_budget", SCANNER_ENGINE)).toBe("All the time that a Campaign may take was used up.");
    expect(endReasonText("request_budget", modelEngineTag("claude-opus-5-5"))).toBe(
      "The budget of 40 requests was used up.",
    );
    expect(endReasonText("refusal_limit", STAND_IN_ENGINE)).toBe("20 probes were refused, so the Campaign was ended.");
    expect(endReasonText("verification_path_excluded", STAND_IN_ENGINE)).toBe(
      "The DNS record did not prove ownership at the start, and the Rules of Engagement exclude the path of the ownership file, the other way to prove it. No request was sent. Publish the DNS record, or sign Rules that do not exclude the path.",
    );
    expect(endReasonText("target_not_verified", STAND_IN_ENGINE)).toBe(
      "Ownership of the target could not be confirmed: its last check is too old, or at the start the DNS record did not hold the token and the verification file was not served from the address the Campaign would use.",
    );
    expect(endReasonText("nothing_sent", STAND_IN_ENGINE)).toBe(
      "No request was sent, so nothing was tested: every probe was refused (the Rules of Engagement may exclude the paths), or the engine asked for none.",
    );
    expect(endReasonText("nothing_answered", STAND_IN_ENGINE)).toBe(
      "No request got a response: the target did not accept the connection, or its certificate is not valid for the host. Nothing was tested.",
    );
    expect(t(SEND_FAILURE_LABEL.invalid_response)).toBe("Invalid response");
    expect(t(SEND_FAILURE_LABEL.read_limit)).toBe("Read limit passed");
  });

  it("states the effect in the numbers of the protocol's limits", () => {
    expect(campaignEffect(SCANNER_ENGINE)).toBe(
      "Airverse learns the endpoints of the target from its pages, scripts and API description, adds those you list, and tests each one. At most 800 GET or HEAD requests, 1 per second, for at most 40 minutes; it ends when nothing is left to test. No request bodies, cookies or credentials. Redirects are never followed.",
    );
    expect(campaignEffect(STAND_IN_ENGINE)).toBe(
      "At most 60 GET or HEAD requests, 1 per second, for at most 5 minutes. No request bodies, cookies or credentials. Redirects are never followed.",
    );
  });

  it("knows which statuses are still active", () => {
    expect(CAMPAIGN_STATUSES.filter(isActive)).toEqual(["queued", "running"]);
  });
});

describe("what the new Campaign form offers", () => {
  it("offers only verified targets in the scope of the current Rules of Engagement", () => {
    expect(eligibility([shop, api, pending], rules, NOW)).toEqual({ kind: "ok", targets: [shop] });
  });

  it("says why nothing qualifies", () => {
    expect(eligibility([], null, NOW)).toEqual({ kind: "none", why: "no-targets" });
    expect(eligibility([pending], null, NOW)).toEqual({ kind: "none", why: "no-verified" });
    expect(eligibility([shop], null, NOW)).toEqual({ kind: "none", why: "no-rules" });
    expect(eligibility([api, pending], rules, NOW)).toEqual({ kind: "none", why: "none-in-scope" });
    const old = { ...rules, signed_at: "2026-08-01T08:00:00.000Z" };
    expect(eligibility([shop], old, NOW)).toEqual({ kind: "none", why: "rules-too-old" });
    // Exactly 90 days is still covered.
    const edge = { ...rules, signed_at: new Date(NOW - 90 * 86_400_000).toISOString() };
    expect(eligibility([shop], edge, NOW).kind).toBe("ok");
  });

  it("slice 50: Rules that exclude the ownership file stand in the way of a target verified through the file, and of no other", () => {
    const byFile: Target = { ...shop, method: "file" };
    const second: Target = { ...shop, id: "tgt_dddddddddddddddddddddddd", host: "www.acme-shop.io", method: "file" };
    for (const exclusions of [["/.well-known"], ["/.well-known/airverse-verification.txt"], ["/"]]) {
      const excluding = { ...rules, scope: [shop.id, second.id], exclusions };
      // Its Campaign would start by reading the file.
      expect(eligibility([byFile], excluding, NOW)).toEqual({ kind: "none", why: "verification-path-excluded" });
      // Proven by its DNS record, the same target needs no file.
      expect(shop.method).toBe("dns");
      expect(eligibility([shop], excluding, NOW)).toEqual({ kind: "ok", targets: [shop] });
      // Of two in scope, the one the record proves is offered.
      expect(eligibility([second, shop], excluding, NOW)).toEqual({ kind: "ok", targets: [shop] });
    }
    // Another exclusion stands in nobody's way.
    const other = { ...rules, exclusions: ["/admin", "/.well-known-other"] };
    expect(eligibility([byFile], other, NOW)).toEqual({ kind: "ok", targets: [byFile] });
    expect(eligibility([shop], other, NOW).kind).toBe("ok");
  });

  it("offers passive and safe-active, never full, and never more than was signed", () => {
    expect(offeredIntensities("passive")).toEqual(["passive"]);
    expect(offeredIntensities("safe-active")).toEqual(["passive", "safe-active"]);
    expect(offeredIntensities("full")).toEqual(["passive", "safe-active"]);
  });
});

describe("Campaign addresses", () => {
  it("never carries a key, and opens the stop step and the notices through the address", () => {
    const id = "cmp_0123456789abcdef01234567";
    expect(ROUTES.campaigns).toBe("/prove/campaigns");
    expect(ROUTES.newCampaign).toBe("/prove/campaigns/new");
    expect(ROUTES.campaign(id)).toBe(`/prove/campaigns/${id}`);
    expect(ROUTES.campaign(id, { confirm: "stop" })).toBe(`/prove/campaigns/${id}?confirm=stop`);
    expect(ROUTES.campaign(id, { notice: "ended" })).toBe(`/prove/campaigns/${id}?notice=ended`);
    expect(ROUTES.campaign(id, { notice: "report-failed" })).toBe(`/prove/campaigns/${id}?notice=report-failed`);
    expect(ROUTES.campaignReport(id)).toBe(`/api/campaigns/${id}/report`);
    expect(ROUTES.opsProve({ done: "kill", stopped: 2 })).toBe("/ops?prove=kill&stopped=2");
    expect(ROUTES.opsProve({ done: "resume" })).toBe("/ops?prove=resume");
  });
});
