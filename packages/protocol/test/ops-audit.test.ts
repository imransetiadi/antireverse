import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  AUDIT_ACTIONS,
  AUDIT_GENESIS_HASH,
  canonicalJson,
  EXAMPLE_OPS_AUDIT_ENTRY,
  ListOpsAuditResponseSchema,
  OPS_AUDIT_ACTIONS,
  OPS_AUDIT_TARGET_KINDS,
  OpsAuditEntrySchema,
  OpsAuditQuerySchema,
  OpsAuditVerifyResponseSchema,
} from "../src/index.ts";
import { opsAuditHash } from "../src/server.ts";

// Slice 18i, step A (D-205): the operator chain's entries, list, verification and hash.

const sha256 = (value: string): string => createHash("sha256").update(value, "utf8").digest("hex");

describe("the operator chain", () => {
  it("names every operator switch, both ways, and reserves the actions of the later steps", () => {
    expect([...OPS_AUDIT_ACTIONS]).toEqual([
      "prove.kill",
      "prove.enable",
      "prove.organization.suspend",
      "prove.organization.resume",
      "prove.model.disable",
      "prove.model.enable",
      "prove.model.clear_anomaly",
      "app.safe_mode.enable",
      "app.safe_mode.disable",
      "platform.safe_mode.enable",
      "platform.safe_mode.disable",
      "guard.switch.update",
      "platform.guard.update",
    ]);
    expect([...OPS_AUDIT_TARGET_KINDS]).toEqual(["platform", "organization", "app"]);
    // The Organizations' list is not changed by step A.
    expect(AUDIT_ACTIONS).not.toContain("prove.kill");
  });

  it("hashes an entry as sha256(prev_hash ‖ canonical JSON without hash), as the Organizations' chain does", () => {
    const { hash, ...rest } = EXAMPLE_OPS_AUDIT_ENTRY;
    expect(rest.prev_hash).toBe(AUDIT_GENESIS_HASH);
    expect(opsAuditHash(rest)).toBe(sha256(rest.prev_hash + canonicalJson(rest)));
    expect(opsAuditHash(rest)).toBe(hash);
    expect(OpsAuditEntrySchema.parse(EXAMPLE_OPS_AUDIT_ENTRY)).toEqual(EXAMPLE_OPS_AUDIT_ENTRY);
    expect(() => opsAuditHash({ ...rest, action: "campaign.create" } as never)).toThrow(TypeError);
  });

  it("requires a reason on every entry and an opa_ id", () => {
    const { reason: _reason, ...without } = EXAMPLE_OPS_AUDIT_ENTRY;
    expect(OpsAuditEntrySchema.safeParse(without).success).toBe(false);
    expect(
      OpsAuditEntrySchema.safeParse({ ...EXAMPLE_OPS_AUDIT_ENTRY, id: "aud_0123456789abcdef01234567" }).success,
    ).toBe(false);
  });

  it("parses the list query, the list and the verification", () => {
    expect(OpsAuditQuerySchema.parse({})).toEqual({ limit: 50 });
    expect(OpsAuditQuerySchema.parse({ cursor: "12", limit: "200" })).toEqual({ cursor: 12, limit: 200 });
    expect(OpsAuditQuerySchema.safeParse({ limit: "201" }).success).toBe(false);
    expect(
      ListOpsAuditResponseSchema.parse({ entries: [EXAMPLE_OPS_AUDIT_ENTRY], next_cursor: null }).entries,
    ).toHaveLength(1);
    const verify = {
      verify: { valid: true, entries: 1, last_seq: 1, first_broken_seq: null },
      head: { seq: 1, hash: EXAMPLE_OPS_AUDIT_ENTRY.hash, at: "2026-12-09T10:00:00.000Z" },
    };
    expect(OpsAuditVerifyResponseSchema.parse(verify)).toEqual(verify);
    expect(
      OpsAuditVerifyResponseSchema.safeParse({ ...verify, verify: { ...verify.verify, first_broken_seq: 1 } }).success,
    ).toBe(false);
  });
});
