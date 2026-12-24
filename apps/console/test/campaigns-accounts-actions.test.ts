// @vitest-environment node
import { CAMPAIGN_ACCOUNT_LIMITS } from "@antireverse/protocol";
import { generateKey } from "@antireverse/protocol/server";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { completed, queued } from "./helpers/campaigns.ts";

// Slice 55: a launch with test accounts. The values go to the API and nowhere else: whatever is refused, no answer of
// the action holds one, and a header that is still named without its value never becomes a launch without the account.
vi.mock("@/lib/api.ts", async (original) => ({
  ...(await original<typeof import("@/lib/api.ts")>()),
  createCampaign: vi.fn(),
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

import { createCampaignAction } from "@/app/actions.ts";
import * as api from "@/lib/api.ts";
import * as session from "@/lib/session.ts";

const admin = generateKey("admin");
const A = "Bearer made-up-value-of-a";
const B = "Bearer made-up-value-of-b";
const good = {
  target: completed.target_id,
  intensity: "safe-active",
  endpoints: "",
  confirm: `I authorise a test of ${completed.host}`,
  declaration: "staging",
  reason: "Test behind the sign-in",
};
const both = {
  account_a_header: "Authorization",
  account_a_value: A,
  account_b_header: "Authorization",
  account_b_value: B,
};
function launch(fields: Record<string, string>) {
  const data = new FormData();
  for (const [name, value] of Object.entries({ ...good, ...fields })) data.set(name, value);
  return createCampaignAction(null, data);
}
const sent = () => vi.mocked(api.createCampaign).mock.calls[0]?.[1];

beforeEach(() => {
  vi.mocked(api.createCampaign).mockReset();
  vi.mocked(api.createCampaign).mockResolvedValue({ campaign: queued });
  vi.mocked(session.readSession).mockReset();
  vi.mocked(session.readSession).mockResolvedValue(admin.key);
});

describe("createCampaignAction with test accounts", () => {
  it("sends one or two accounts, A first, with the header as the API takes it", async () => {
    await expect(launch(both)).rejects.toThrow(/^REDIRECT /);
    expect(sent()?.accounts).toEqual([
      { header: "authorization", value: A },
      { header: "authorization", value: B },
    ]);
    vi.mocked(api.createCampaign).mockClear();
    await expect(launch({ account_a_header: " X-Api-Key ", account_a_value: `  ${A}\n` })).rejects.toThrow(
      /^REDIRECT /,
    );
    expect(sent()?.accounts).toEqual([{ header: "x-api-key", value: A }]);
  });

  it("empty fields are no account, and none is sent", async () => {
    const empty = { account_a_header: "", account_a_value: "", account_b_header: " ", account_b_value: "" };
    await expect(launch(empty)).rejects.toThrow(/^REDIRECT /);
    expect(sent()).not.toHaveProperty("accounts");
  });

  it.each<[string, Record<string, string>, string, string]>([
    [
      "a header without its value: it is asked for again, not left out",
      { ...both, account_b_value: "" },
      "account_b_value",
      "Nothing was launched. Enter the value of this header, or empty the header to launch without the account.",
    ],
    [
      "a value without its header",
      { ...both, account_a_header: "" },
      "account_a_header",
      "Nothing was launched. Name the header that signs in: Authorization, Cookie or the one that carries an API key.",
    ],
    [
      "a header that does not sign in",
      { ...both, account_a_header: "Content-Type" },
      "account_a_header",
      "Nothing was launched. Name the header that signs in: Authorization, Cookie or the one that carries an API key.",
    ],
    [
      "a value that is too short to be masked",
      { ...both, account_a_value: "short" },
      "account_a_value",
      `Nothing was launched. Enter the whole value of the header on one line: ${CAMPAIGN_ACCOUNT_LIMITS.valueMin} to ${CAMPAIGN_ACCOUNT_LIMITS.valueMax} plain characters, without the header's name; for a cookie name=value. The token, the password or the session in it needs at least ${CAMPAIGN_ACCOUNT_LIMITS.valueMin} characters.`,
    ],
    [
      "a password that is too short to be masked",
      { ...both, account_a_value: `Basic ${Buffer.from("tester@acme.example:admin").toString("base64")}` },
      "account_a_value",
      `Nothing was launched. Enter the whole value of the header on one line: ${CAMPAIGN_ACCOUNT_LIMITS.valueMin} to ${CAMPAIGN_ACCOUNT_LIMITS.valueMax} plain characters, without the header's name; for a cookie name=value. The token, the password or the session in it needs at least ${CAMPAIGN_ACCOUNT_LIMITS.valueMin} characters.`,
    ],
    [
      "a cookie without its name",
      { account_a_header: "cookie", account_a_value: "made-up-value" },
      "account_a_value",
      `Nothing was launched. Enter the whole value of the header on one line: ${CAMPAIGN_ACCOUNT_LIMITS.valueMin} to ${CAMPAIGN_ACCOUNT_LIMITS.valueMax} plain characters, without the header's name; for a cookie name=value. The token, the password or the session in it needs at least ${CAMPAIGN_ACCOUNT_LIMITS.valueMin} characters.`,
    ],
    [
      "the same account twice",
      { ...both, account_b_value: A },
      "account_b_value",
      "Nothing was launched. Give two different accounts: these are the same.",
    ],
    [
      "B without A",
      { account_b_header: "Authorization", account_b_value: B },
      "account_a_header",
      "Nothing was launched. Give account A first: B is what it is compared with.",
    ],
  ])("refuses %s, at its field", async (_name, fields, path, message) => {
    const state = await launch(fields);
    expect(state?.errors).toEqual([{ path, message }]);
    expect(api.createCampaign).not.toHaveBeenCalled();
  });

  it("whatever is refused, no answer holds a value, and it says that they were not kept", async () => {
    const refusals: [Record<string, string>, Error | null][] = [
      [{ confirm: "" }, null],
      [{ account_b_header: "Accept" }, null],
      [{}, new api.ValidationError("refused", [{ path: "confirm", message: "x" }])],
      [{}, new api.ConflictError("refused", "campaign-active")],
      [{}, new api.ApiError(`refused: ${A}`, 500)],
    ];
    for (const [fields, error] of refusals) {
      if (error) vi.mocked(api.createCampaign).mockRejectedValueOnce(error);
      const state = await launch({ ...both, ...fields });
      expect(state?.ok).toBe(false);
      expect(JSON.stringify(state)).not.toMatch(/made-up-value/);
      expect(state?.values.accounts).toEqual({
        headers: ["Authorization", fields.account_b_header === undefined ? "Authorization" : ""],
        again: true,
        ...(fields.account_b_header === undefined ? {} : { missing: ["B"] }),
      });
    }
    // Nothing had been given: nothing to give again.
    expect((await launch({ confirm: "" }))?.values).not.toHaveProperty("accounts");
  });

  it("a credential typed where the header belongs is not in the answer, and the account is still asked for", async () => {
    // Seen by the independent review: with the fields swapped, the value came back to the page as the header.
    const swapped = { account_a_header: A, account_a_value: "Authorization" };
    const state = await launch({ ...both, ...swapped });
    expect(state?.errors.map((error) => error.path)).toEqual(["account_a_header"]);
    expect(JSON.stringify(state)).not.toMatch(/made-up-value/);
    expect(state?.values.accounts).toEqual({ headers: ["", "Authorization"], again: true, missing: ["A"] });
    const key = "key-00aa11bb22cc33dd";
    expect(
      JSON.stringify(await launch({ account_a_header: key, account_a_value: "X-API-Key", confirm: "" })),
    ).not.toContain("00aa11bb");

    // The form says so with the next attempt: both fields empty are no launch without the account.
    const next = await launch({ account_a_missing: "1" });
    expect(next?.errors).toEqual([
      {
        path: "account_a_header",
        message:
          "Nothing was launched. This account was given before and not kept. Enter its header and value again, or open this page again to launch without it.",
      },
    ]);
    expect(next?.values.accounts).toEqual({ headers: ["", ""], again: false, missing: ["A"] });
    expect(api.createCampaign).not.toHaveBeenCalled();
    await expect(launch({ ...both, account_a_missing: "1" })).rejects.toThrow(/^REDIRECT /);
  });

  it("a value without its header is asked for again too", async () => {
    const state = await launch({ account_a_value: A });
    expect(state?.values.accounts).toEqual({ headers: ["", ""], again: true, missing: ["A"] });
  });

  it("the API's refusals are told at the accounts", async () => {
    vi.mocked(api.createCampaign).mockRejectedValueOnce(
      new api.ConflictError("refused", "campaign-accounts-not-allowed"),
    );
    expect((await launch(both))?.errors).toEqual([
      {
        path: "account_a_header",
        message:
          "Nothing was launched. The signed Rules of Engagement do not allow test accounts. Sign a version that allows them, or empty the headers.",
      },
    ]);
    for (const [path, field] of [
      ["accounts.1.value", "account_b_value"],
      ["accounts.0.header", "account_a_header"],
      ["accounts", "account_a_header"],
    ]) {
      vi.mocked(api.createCampaign).mockRejectedValueOnce(
        new api.ValidationError("refused", [{ path: path as string, message: "x" }]),
      );
      const errors = (await launch(both))?.errors;
      expect(
        errors?.map((error) => error.path),
        path,
      ).toEqual([field]);
      expect(errors?.[0]?.message).toMatch(/^Nothing was launched\. /);
    }
  });
});
