import { networkInterfaces } from "node:os";
import { type ParsedCidr, parseTrustedProxies, withoutTrailingSlashes } from "@antireverse/protocol";
import { apiBaseUrl } from "./api-url.ts";

// Slice 61: what the operator of a hosted Console sets. `checkSettings` reads both before the first request
// (instrumentation.ts), so that a value that cannot be read stops the start and not a customer.

/** Characters that mean something in the shell or in a string of the set-up code; no address of an API needs them. */
const UNSAFE = /['"`$\\\s<>]/;

/**
 * The API's address as customers reach it, for the code they copy: `AR_PUBLIC_API_URL`, or the Console's own way to
 * the API, which is right on one machine and wrong in containers. No trailing slash.
 */
export function publicApiUrl(): string {
  const configured = process.env.AR_PUBLIC_API_URL?.trim();
  if (!configured) return apiBaseUrl();
  const url = URL.parse(configured);
  const usable =
    url !== null &&
    (url.protocol === "https:" || url.protocol === "http:") &&
    url.username === "" &&
    url.password === "" &&
    !/[?#]/.test(configured) &&
    !UNSAFE.test(configured);
  // The value is not repeated: it may hold a password.
  if (!usable) {
    throw new Error(
      "AR_PUBLIC_API_URL must be the API's address as customers reach it, such as https://api.example.org: http or https, without a user, a query or a fragment.",
    );
  }
  return withoutTrailingSlashes(url.href);
}

/** The proxies whose word about a visitor's address is believed: `AR_TRUSTED_PROXIES`. */
export function trustedProxies(): readonly ParsedCidr[] {
  return parseTrustedProxies(process.env.AR_TRUSTED_PROXIES, networkInterfaces());
}

/** Throws an error that names the first setting that cannot be read. */
export function checkSettings(): void {
  publicApiUrl();
  trustedProxies();
}
