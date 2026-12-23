// What the journeys set up through the API before a person comes to the Console.
import { randomBytes } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { AUDIT_REASON_HEADER, TargetResponseSchema, VerifyTargetResponseSchema } from "@antireverse/protocol";
import { expect } from "@playwright/test";
import { API_URL, FAKE_DNS_FILE } from "../playwright.config.ts";

/** Publishes one TXT record in the stand-in DNS, keeping the records other journeys may have published. */
export function publishTxt(name: string, value: string): void {
  let records: Record<string, string[][]> = {};
  try {
    records = JSON.parse(readFileSync(FAKE_DNS_FILE as string, "utf8")) as Record<string, string[][]>;
  } catch {
    records = {};
  }
  records[name] = [[value]];
  writeFileSync(FAKE_DNS_FILE as string, JSON.stringify(records));
}

/** Posts to the API with an admin key, as the CLI and CI do; the audit log needs a reason. */
export async function post(key: string, path: string, body: unknown): Promise<unknown> {
  const response = await fetch(`${API_URL}${path}`, {
    method: "POST",
    headers: {
      authorization: `Bearer ${key}`,
      "content-type": "application/json",
      [AUDIT_REASON_HEADER]: encodeURIComponent("Browser journey"),
    },
    body: JSON.stringify(body),
  });
  expect(response.ok, `${path}: ${response.status}`).toBe(true);
  return response.json();
}

/** Adds a host and proves that it is the Organization's. Returns the id of the target. */
export async function verifiedTarget(key: string, host: string, appId: string): Promise<string> {
  const { target, verification } = TargetResponseSchema.parse(await post(key, "/v1/targets", { host, app_id: appId }));
  publishTxt(verification.dns_name, verification.dns_value);
  const { result } = VerifyTargetResponseSchema.parse(await post(key, `/v1/targets/${target.id}/verify`, {}));
  expect(result.verified).toBe(true);
  return target.id;
}

/** A UUID version 7 (RFC 9562) for `ms`, as Shield stamps its Events. */
export function uuidv7(ms: number): string {
  const hex = ms.toString(16).padStart(12, "0") + randomBytes(10).toString("hex");
  const variant = ((Number.parseInt(hex.slice(16, 17), 16) & 0x3) | 0x8).toString(16);
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-7${hex.slice(13, 16)}-${variant}${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}
