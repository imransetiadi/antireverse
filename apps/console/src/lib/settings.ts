import { type ParsedCidr, parseTrustedProxies, withoutTrailingSlashes } from "@antireverse/protocol";
import { apiBaseUrl } from "./api-url.ts";

// Slice 61: what the operator of a hosted Console sets. `checkSettings` reads both before the first request
// (instrumentation.ts), so that a value that cannot be read stops the start and not a customer.

/** Characters that mean something in the shell or in a string of the set-up code; no address of an API needs them. */
const UNSAFE = /['"`$!\\\s<>]/;
/** A host name, or an IPv6 address in its brackets. Not `*`, and not two addresses in one. */
const HOST = /^(?:[a-z0-9_.-]+|\[[0-9a-f:.]+\])$/;
/** No machine has these: "any address", and a scheme written twice. */
const NO_HOST: readonly string[] = ["0.0.0.0", "[::]", "http", "https"];

/** A name without a dot, such as `api`: only the network of the installation knows it. */
const isShortName = (host: string): boolean => /^[a-z0-9_-]+$/.test(host) && host !== "localhost";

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
    /^https?:\/\//i.test(configured) &&
    url.username === "" &&
    url.password === "" &&
    !/[?#]/.test(configured) &&
    !UNSAFE.test(configured) &&
    HOST.test(url.hostname) &&
    !NO_HOST.includes(url.hostname);
  // The value is not repeated: it may hold a password.
  if (!usable) {
    throw new Error(
      "AR_PUBLIC_API_URL must be the API's address as customers reach it, such as https://api.example.org: http or https, without a user, a query or a fragment.",
    );
  }
  if (isShortName(url.hostname) && url.hostname === URL.parse(apiBaseUrl())?.hostname) {
    throw new Error(
      `AR_PUBLIC_API_URL names "${url.hostname}", the Console's own way to the API (AR_API_URL). Customers cannot reach that name: set the API's public address, such as https://api.example.org.`,
    );
  }
  return withoutTrailingSlashes(url.href);
}

/**
 * The proxies between the visitor and the Console that `AR_TRUSTED_PROXIES` names. The machine that hands the request
 * to the Console is not known here (Next.js does not say): it is always believed, and `attached` adds nothing.
 */
export function trustedProxies(): readonly ParsedCidr[] {
  return parseTrustedProxies(process.env.AR_TRUSTED_PROXIES, {}).hops;
}

/** Throws an error that names the first setting that cannot be read. */
export function checkSettings(): void {
  publicApiUrl();
  trustedProxies();
}
