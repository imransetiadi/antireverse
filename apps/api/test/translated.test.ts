import { canonicalOrigin } from "@antireverse/protocol";
import { describe, expect, it } from "vitest";
import { translatedOrigin } from "../src/detect/translated.ts";

// Slice 35, D-289: the origin under which Google Translate serves a page.

const LONG = "lanfairpwllgwyngyllgogerychwyrndrobwllllantysiliogogogoch-co-uk";
const HEARTS = "g5h3969ntadg44juhyah3c9aza87iiar4i410avdl8d3f1fuq3nz05dg5b";

describe("the name of a page in Google Translate", () => {
  it.each([
    // The table of https://developers.google.com/search/docs/appearance/ad-network-and-translation, read backwards.
    ["example.com", "example-com"],
    ["foo.example.com", "foo-example-com"],
    ["foo-example.com", "foo--example-com"],
    ["xn--57hw060o.com", "0-57hw060o-com"],
    ["en-us.example.com", "1-en--us-example-com"],
    ["xn--en--w45as309w.com", "0-en----w45as309w-com"],
    ["xn----16pw588q.com", "1-0-----16pw588q-com"],
    ["llanfairpwllgwyngyllgogerychwyrndrobwllllantysiliogogogoch.co.uk", LONG],
    ["www.llanfairpwllgwyngyllgogerychwyrndrobwllllantysiliogogogoch.co.uk", LONG],
    [`a-xn-xn-xn-xn-xn${"-".repeat(13)}aa-${"a".repeat(31)}.com`, `a--${"a".repeat(31)}-com`],
    [`xn--${HEARTS}.com`, `${HEARTS}-com`],
  ])("%s", (host, label) => {
    expect(translatedOrigin(`https://${host}`)).toBe(`https://${label}.translate.goog`);
    // Google shows a page without TLS under https as well.
    expect(translatedOrigin(`http://${host}`)).toBe(`https://${label}.translate.goog`);
  });

  it("is an origin as a browser writes it, whatever the host name", () => {
    for (const host of [
      "a.b",
      "a-b.c-d.example",
      `${"a".repeat(63)}.example`,
      `${"a-".repeat(31)}a.example`,
      "xn--p1ai",
    ]) {
      const origin = translatedOrigin(`https://${host}`);
      expect(canonicalOrigin(origin), host).toBe(origin);
      expect(origin?.slice("https://".length).split(".")[0]?.length, host).toBeLessThanOrEqual(63);
    }
  });

  it("does not exist for an address, or for an origin with a port", () => {
    for (const origin of ["https://203.0.113.9", "https://[2001:db8::1]", "https://shop.example:8443"]) {
      expect(translatedOrigin(origin), origin).toBeNull();
    }
  });
});
