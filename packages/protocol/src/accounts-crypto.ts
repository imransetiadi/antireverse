import { randomBytes, randomInt } from "node:crypto";

/** A new session token: `ars_` and 32 random bytes as 43 base64url characters (`SESSION_TOKEN_PATTERN`). */
export function generateSessionToken(): string {
  return `ars_${randomBytes(32).toString("base64url")}`;
}

/** A new one-time sign-in code: six decimal digits, uniform (`EMAIL_CODE_PATTERN`). */
export function generateEmailCode(): string {
  return randomInt(0, 1_000_000).toString().padStart(6, "0");
}
