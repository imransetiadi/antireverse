import { generateKey, generateSessionToken } from "@antireverse/protocol/server";
import { describe, expect, it } from "vitest";
import { redact } from "../src/log.ts";

// The redactor is the second line of defence for text the API does not control, such as an unexpected error's message.
describe("redact", () => {
  it("hides the secret part of an admin key, a Shield key and a session token, and keeps the line whole", () => {
    const admin = generateKey("admin").key;
    const shield = generateKey("shield", "production").key;
    const session = generateSessionToken();
    const line = redact(`failed: ${admin} ${shield}\n${session}`);
    expect(line).not.toContain(admin);
    expect(line).not.toContain(shield);
    expect(line).not.toContain(session);
    expect(line).toContain("ars_[redacted]");
    expect(line).not.toMatch(/[\r\n]/);
  });
});
