import { describe, expect, it } from "vitest";
import {
  EXAMPLE_RULES_OF_ENGAGEMENT,
  type RulesOfEngagementContent,
  RulesOfEngagementContentSchema,
  RulesOfEngagementVersionSchema,
  roeQueries,
  SignRulesOfEngagementRequestSchema,
} from "../src/prove.ts";
import { rulesOfEngagementSha256 } from "../src/server.ts";

// Slice 15b, the owner's O-2: query strings are authorised by a new signed field of the Rules of Engagement,
// `queries: "none" | "allowed"`. Rules without it mean `none`, so nothing signed before authorises a query.

const { id, signed_by, signed_at, content_sha256, ...content } = EXAMPLE_RULES_OF_ENGAGEMENT;
void [id, signed_by, signed_at];

describe("the signed queries field", () => {
  it("is optional, and one of none and allowed", () => {
    expect(RulesOfEngagementContentSchema.safeParse(content).success).toBe(true);
    expect(RulesOfEngagementContentSchema.safeParse({ ...content, queries: "none" }).success).toBe(true);
    expect(RulesOfEngagementContentSchema.safeParse({ ...content, queries: "allowed" }).success).toBe(true);
    for (const queries of ["all", "", true, null, 1]) {
      expect(RulesOfEngagementContentSchema.safeParse({ ...content, queries }).success).toBe(false);
    }
    expect(
      SignRulesOfEngagementRequestSchema.safeParse({
        ...content,
        queries: "allowed",
        confirm: "I authorise safe-active testing",
      }).success,
    ).toBe(true);
    expect(
      RulesOfEngagementVersionSchema.safeParse({ ...EXAMPLE_RULES_OF_ENGAGEMENT, queries: "allowed" }).success,
    ).toBe(true);
  });

  it("Rules without it mean none", () => {
    expect(roeQueries(content)).toBe("none");
    expect(roeQueries({ ...content, queries: "none" })).toBe("none");
    expect(roeQueries({ ...content, queries: "allowed" })).toBe("allowed");
    expect(roeQueries(null)).toBe("none");
    expect(roeQueries({ queries: "ALLOWED" } as never)).toBe("none");
  });

  it("is signed: allowing queries changes the content hash", () => {
    const allowed = rulesOfEngagementSha256({ ...content, queries: "allowed" } as RulesOfEngagementContent);
    expect(allowed).toMatch(/^[0-9a-f]{64}$/);
    expect(allowed).not.toBe(content_sha256);
  });

  it("Rules signed before the field keep their hash: none hashes as the five fields alone", () => {
    expect(rulesOfEngagementSha256(content)).toBe(content_sha256);
    expect(rulesOfEngagementSha256({ ...content, queries: "none" })).toBe(content_sha256);
  });
});
