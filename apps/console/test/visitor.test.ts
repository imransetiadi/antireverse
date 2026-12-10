// @vitest-environment node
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

  it("is undefined without a header, or when the last entry is not one address", () => {
    expect(visitorAddressFrom(null)).toBeUndefined();
    expect(visitorAddressFrom("")).toBeUndefined();
    expect(visitorAddressFrom("198.51.100.7, unknown")).toBeUndefined();
    expect(visitorAddressFrom("198.51.100.0/24")).toBeUndefined();
  });
});
