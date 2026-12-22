// Slice 27b: since people sign in (slice 24a), what the Console writes beside the id of whoever acted fits a person as
// well as an admin key.
import { describe, expect, it } from "vitest";
import { REFUSAL_LABEL } from "@/features/campaigns/labels.ts";
import { type MessageKey, t } from "@/lib/t.ts";

describe("the words for who acted", () => {
  it.each<[MessageKey, string]>([
    ["roe.signedBy", "Signed by"],
    ["finding.ignored.by", "Ignored by"],
    ["campaign.end.owner_stop", "Stopped by this Organization."],
    [REFUSAL_LABEL.owner_stop, "Stopped by this Organization"],
    [
      "reason.help",
      "Recorded in the audit log with this change and who made it. 1 to 500 characters, one line; no keys, secrets or email addresses.",
    ],
  ])("%s", (key, words) => {
    expect(t(key)).toBe(words);
  });
});
