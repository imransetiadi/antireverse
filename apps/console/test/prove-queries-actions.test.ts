// @vitest-environment node
import { EXAMPLE_RULES_OF_ENGAGEMENT, EXAMPLE_TARGET } from "@antireverse/protocol";
import { generateKey } from "@antireverse/protocol/server";
import { beforeEach, describe, expect, it, vi } from "vitest";

// Slice 15b (the owner's O-2): signing Rules of Engagement that allow query strings. The action sends the signed
// `queries` field only when the box is ticked: Rules without it mean none.
vi.mock("@/lib/api.ts", async (original) => ({
  ...(await original<typeof import("@/lib/api.ts")>()),
  signRulesOfEngagement: vi.fn(),
}));
vi.mock("@/lib/session.ts", () => ({
  SESSION_COOKIE: "ar_admin",
  readSession: vi.fn(),
  writeSession: vi.fn(),
  clearSession: vi.fn(),
}));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn() }));
vi.mock("next/navigation", () => ({
  redirect: vi.fn((url: string) => {
    throw new Error(`REDIRECT ${url}`);
  }),
}));

import { signRulesOfEngagementAction } from "@/app/actions.ts";
import * as api from "@/lib/api.ts";
import * as session from "@/lib/session.ts";

const admin = generateKey("admin");
const fields: Record<string, string | string[]> = {
  scope: [EXAMPLE_TARGET.id],
  exclusions: "/admin",
  intensity: "safe-active",
  days: ["mon"],
  from: "09:00",
  to: "17:00",
  contacts: "security@acme-shop.io",
  confirm: "I authorise safe-active testing",
  reason: "Scope review",
};
function form(values: Record<string, string | string[]>): FormData {
  const data = new FormData();
  for (const [name, value] of Object.entries(values)) {
    for (const one of Array.isArray(value) ? value : [value]) data.append(name, one);
  }
  return data;
}

beforeEach(() => {
  vi.mocked(api.signRulesOfEngagement).mockReset();
  vi.mocked(api.signRulesOfEngagement).mockResolvedValue({ version: EXAMPLE_RULES_OF_ENGAGEMENT });
  vi.mocked(session.readSession).mockReset();
  vi.mocked(session.readSession).mockResolvedValue(admin.key);
});

describe("signRulesOfEngagementAction and query strings", () => {
  it("sends queries: allowed when the box is ticked", async () => {
    await expect(signRulesOfEngagementAction(null, form({ ...fields, queries: "on" }))).rejects.toThrow(/^REDIRECT /);
    expect(vi.mocked(api.signRulesOfEngagement).mock.calls[0]?.[1]).toMatchObject({
      queries: "allowed",
      intensity: "safe-active",
    });
  });

  it("sends no queries field when it is not: Rules without it mean none", async () => {
    await expect(signRulesOfEngagementAction(null, form(fields))).rejects.toThrow(/^REDIRECT /);
    expect(vi.mocked(api.signRulesOfEngagement).mock.calls[0]?.[1]).not.toHaveProperty("queries");
  });

  it("keeps the tick when the form comes back after a refusal", async () => {
    const state = await signRulesOfEngagementAction(null, form({ ...fields, queries: "on", confirm: "wrong" }));
    expect(state).toMatchObject({ ok: false, values: { queries: true } });
    const unticked = await signRulesOfEngagementAction(null, form({ ...fields, confirm: "wrong" }));
    expect(unticked?.values).not.toHaveProperty("queries");
    expect(api.signRulesOfEngagement).not.toHaveBeenCalled();
  });
});

// Slice 55 (D-390): the same for test accounts.
describe("signRulesOfEngagementAction and test accounts", () => {
  it("sends accounts: allowed only when the box is ticked, and keeps the tick after a refusal", async () => {
    await expect(signRulesOfEngagementAction(null, form({ ...fields, accounts: "on" }))).rejects.toThrow(/^REDIRECT /);
    await expect(signRulesOfEngagementAction(null, form(fields))).rejects.toThrow(/^REDIRECT /);
    const [ticked, unticked] = vi.mocked(api.signRulesOfEngagement).mock.calls.map((call) => call[1]);
    expect(ticked).toMatchObject({ accounts: "allowed" });
    expect(ticked).not.toHaveProperty("queries");
    expect(unticked).not.toHaveProperty("accounts");
    const state = await signRulesOfEngagementAction(null, form({ ...fields, accounts: "on", confirm: "wrong" }));
    expect(state).toMatchObject({ ok: false, values: { accounts: true } });
  });
});
