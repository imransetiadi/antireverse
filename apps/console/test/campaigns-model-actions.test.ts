// @vitest-environment node
import { generateKey } from "@antireverse/protocol/server";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { completed, queued } from "./helpers/campaigns.ts";

// Slice 15a: launching and stopping a Campaign, exercised through the actions' interface with the API client, the
// session, the cache and the navigation replaced by fakes. Every problem of the API has a field or a clear message.
vi.mock("@/lib/api.ts", async (original) => ({
  ...(await original<typeof import("@/lib/api.ts")>()),
  createCampaign: vi.fn(),
  stopCampaign: vi.fn(),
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

// Slice 15b, step B: the consent of a model Campaign travels from the form's box to the API, and a refusal of it
// comes back on that box.
const admin = generateKey("admin");
const good = {
  target: completed.target_id,
  intensity: "safe-active",
  confirm: `I authorise a test of ${completed.host}`,
  declaration: "staging",
  reason: "Quarterly test",
};
function form(fields: Record<string, string>): FormData {
  const data = new FormData();
  for (const [name, value] of Object.entries(fields)) data.set(name, value);
  return data;
}

beforeEach(() => {
  vi.mocked(api.createCampaign).mockReset();
  vi.mocked(session.readSession).mockReset();
  vi.mocked(session.readSession).mockResolvedValue(admin.key);
});

describe("createCampaignAction and the consent of a model Campaign", () => {
  it("sends model_processing: true when the box is ticked, and nothing when the form has no such box", async () => {
    vi.mocked(api.createCampaign).mockResolvedValue({ campaign: queued });
    await expect(createCampaignAction(null, form({ ...good, model_processing: "on" }))).rejects.toThrow(/^REDIRECT /);
    expect(vi.mocked(api.createCampaign).mock.calls[0]?.[1]).toMatchObject({ model_processing: true, staging: true });
    await expect(createCampaignAction(null, form(good))).rejects.toThrow(/^REDIRECT /);
    expect(vi.mocked(api.createCampaign).mock.calls[1]?.[1]).not.toHaveProperty("model_processing");
  });

  it("the API's refusal for a missing consent is shown on the box", async () => {
    vi.mocked(api.createCampaign).mockRejectedValueOnce(
      new api.ValidationError("400", [{ path: "model_processing", message: "x" }]),
    );
    expect(await createCampaignAction(null, form(good))).toMatchObject({
      ok: false,
      errors: [
        {
          path: "model_processing",
          message: "Nothing was launched. Agree that the target's responses are sent to the model provider.",
        },
      ],
    });
  });
});
