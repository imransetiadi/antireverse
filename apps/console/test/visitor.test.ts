// @vitest-environment node

import { parseTrustedProxies } from "@antireverse/protocol";
import { describe, expect, it } from "vitest";
import { visitorAddressFrom } from "@/lib/visitor.ts";

// The visitor's address the Console forwards with a sign-in code request (CLIENT_ADDRESS_HEADER): the last entry of
// X-Forwarded-For, which the proxy in front of the Console (or Next.js itself, when nothing is in front) wrote.

describe("visitorAddressFrom", () => {
  it("takes the last entry, the one the nearest proxy wrote", () => {
    expect(visitorAddressFrom("198.51.100.7")).toBe("198.51.100.7");
    expect(visitorAddressFrom("10.0.0.1, 198.51.100.7")).toBe("198.51.100.7");
    expect(visitorAddressFrom(" 2001:db8::1 ")).toBe("2001:db8::1");
  });

  it("drops a port and the brackets of an IPv6 address, which some proxies write", () => {
    expect(visitorAddressFrom("203.0.113.5:4711")).toBe("203.0.113.5");
    expect(visitorAddressFrom("198.51.100.1, [2001:db8::1]")).toBe("2001:db8::1");
    expect(visitorAddressFrom("[2001:db8::1]:443")).toBe("2001:db8::1");
  });

  it("is undefined without a header, or when the last entry is not one address", () => {
    expect(visitorAddressFrom(null)).toBeUndefined();
    expect(visitorAddressFrom("")).toBeUndefined();
    expect(visitorAddressFrom("198.51.100.7, unknown")).toBeUndefined();
    expect(visitorAddressFrom("198.51.100.0/24")).toBeUndefined();
    expect(visitorAddressFrom("[2001:db8::1")).toBeUndefined();
    expect(visitorAddressFrom("203.0.113.5:http")).toBeUndefined();
  });

  it("passes over the proxies of AR_TRUSTED_PROXIES, such as a CDN before the proxy (slice 61)", () => {
    const trusted = parseTrustedProxies("172.18.0.0/16, 203.0.113.0/24", {}).hops;
    expect(visitorAddressFrom("1.2.3.4, 198.51.100.7, 203.0.113.80", trusted)).toBe("198.51.100.7");
    expect(visitorAddressFrom("1.2.3.4, 198.51.100.7", trusted)).toBe("198.51.100.7");
    expect(visitorAddressFrom("198.51.100.7, 203.0.113.80")).toBe("203.0.113.80");
  });
});
