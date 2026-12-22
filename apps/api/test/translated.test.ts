import { canonicalOrigin } from "@antireverse/protocol";
import { describe, expect, it } from "vitest";
import { isTranslationOf } from "../src/detect/translated.ts";

// Slice 35, D-289: the address under which Google Translate serves a page, and whose page it is.

/** The origin and the part of the query that the beacon reports from a page at `url`. */
function reported(url: string): [origin: string, google: string] {
  const { origin, searchParams } = new URL(url);
  return [origin, [searchParams.get("_x_tr_hp"), searchParams.get("_x_tr_enc")].join()];
}
const isPageOf = (host: string, url: string) => isTranslationOf(`https://${host}`, ...reported(url));

const LONG = "https://lanfairpwllgwyngyllgogerychwyrndrobwllllantysiliogogogoch-co-uk.translate.goog/";
const HEARTS = "g5h3969ntadg44juhyah3c9aza87iiar4i410avdl8d3f1fuq3nz05dg5b";
const [A, B] = ["a".repeat(30), "b".repeat(30)];

/** The table of https://developers.google.com/search/docs/appearance/ad-network-and-translation. */
const GOOGLES: [url: string, host: string][] = [
  ["https://example-com.translate.goog", "example.com"],
  ["https://foo-example-com.translate.goog", "foo.example.com"],
  ["https://foo--example-com.translate.goog", "foo-example.com"],
  ["https://0-57hw060o-com.translate.goog/?_x_tr_enc=0", "xn--57hw060o.com"],
  ["https://1-en--us-example-com.translate.goog/?_x_tr_enc=1", "en-us.example.com"],
  ["https://0-en----w45as309w-com.translate.goog/?_x_tr_enc=0", "xn--en--w45as309w.com"],
  ["https://1-0-----16pw588q-com.translate.goog/?_x_tr_enc=0,1", "xn----16pw588q.com"],
  [`${LONG}?_x_tr_hp=l`, "llanfairpwllgwyngyllgogerychwyrndrobwllllantysiliogogogoch.co.uk"],
  [`${LONG}?_x_tr_hp=www-l`, "www.llanfairpwllgwyngyllgogerychwyrndrobwllllantysiliogogogoch.co.uk"],
  [
    `https://a--${"a".repeat(31)}-com.translate.goog/?_x_tr_hp=a--xn--xn--xn--xn--xn${"-".repeat(26)}a`,
    `a-xn-xn-xn-xn-xn${"-".repeat(13)}aa-${"a".repeat(31)}.com`,
  ],
  [`https://${HEARTS}-com.translate.goog/?_x_tr_enc=0&_x_tr_hp=0-`, `xn--${HEARTS}.com`],
];
/** Where translate.google.com sent a browser for these addresses on 2026-12-22. */
const SEEN: [url: string, host: string][] = [
  ["https://example-com.translate.goog/a?b=c&_x_tr_sl=auto&_x_tr_tl=fr&_x_tr_hl=en", "example.com"],
  ["https://www-xn----bcher--kva-de.translate.goog/?_x_tr_sl=auto&_x_tr_tl=fr&_x_tr_hl=en", "www.xn--bcher-kva.de"],
  [
    `https://${"a".repeat(28)}-${B}-com.translate.goog/?_x_tr_enc=1&_x_tr_hp=1-en--us-aa&_x_tr_sl=auto`,
    `en-us.${A}.${B}.com`,
  ],
  [
    `https://${"a".repeat(29)}-${B}-de.translate.goog/?_x_tr_enc=0&_x_tr_hp=0-bcher--kva-a&_x_tr_sl=auto`,
    `xn--bcher-kva.${A}.${B}.de`,
  ],
];

describe("a page in Google Translate", () => {
  it.each([...GOOGLES, ...SEEN])("%s", (url, host) => {
    expect(isPageOf(host, url)).toBe(true);
    // Google shows a page without TLS under the same origin.
    expect(isTranslationOf(`http://${host}`, ...reported(url))).toBe(true);
    // Of all the hosts here it is the page of this one only.
    for (const [, other] of [...GOOGLES, ...SEEN]) if (other !== host) expect(isPageOf(other, url), other).toBe(false);
  });

  it("is the page of another host with another front part, which Google also takes from a link written by hand", () => {
    expect(isPageOf("brand.com", "https://brand-com.translate.goog/?_x_tr_hp=evil")).toBe(false);
    expect(isPageOf("evilbrand.com", "https://brand-com.translate.goog/?_x_tr_hp=evil")).toBe(true);
    expect(isPageOf("brand.com", "https://brand-com.translate.goog/?%5Fx_tr_hp=evil")).toBe(false);
    // An empty one is none, and of two Google reads the first.
    expect(isPageOf("brand.com", "https://brand-com.translate.goog/?_x_tr_hp=&_x_tr_hp=evil")).toBe(true);
    expect(isPageOf("brand.com", "https://brand-com.translate.goog/?_x_tr_hp=evil&_x_tr_hp=")).toBe(false);
    expect(isPageOf("brand.com", "https://brand-com.translate.goog/?_x_tr_hp=,")).toBe(false);
    expect(isPageOf("llanfairpwllgwyngyllgogerychwyrndrobwllllantysiliogogogoch.co.uk", LONG)).toBe(false);
  });

  it("is the page of another host without the encoding that Google announces", () => {
    expect(isPageOf("xn--bcher-kva.de", "https://0-bcher--kva-de.translate.goog/?_x_tr_enc=0")).toBe(true);
    expect(isPageOf("xn--bcher-kva.de", "https://0-bcher--kva-de.translate.goog/")).toBe(false);
    expect(isPageOf("0.bcher-kva.de", "https://0-bcher--kva-de.translate.goog/")).toBe(true);
    expect(isPageOf("bcher-kva.de", "https://bcher--kva-de.translate.goog/?_x_tr_enc=0")).toBe(true);
    expect(isPageOf("xn--bcher-kva.de", "https://bcher--kva-de.translate.goog/?_x_tr_enc=0")).toBe(false);
    // xn--brand.com, and a name that is as long.
    expect(isPageOf("shopbrand.com", "https://0-brand-com.translate.goog/?_x_tr_enc=0")).toBe(false);
    expect(isPageOf("en-us.example.com", "https://1-en--us-example-com.translate.goog/")).toBe(false);
    expect(isPageOf("1.en-us.example.com", "https://1-en--us-example-com.translate.goog/")).toBe(true);
    expect(isPageOf("123.example.com", "https://123-example-com.translate.goog/?_x_tr_enc=0,1")).toBe(true);
  });

  it("is nobody's when the report does not say what Google cut off: a bundle hardened before slice 35", () => {
    expect(isTranslationOf("https://example.com", "https://example-com.translate.goog", undefined)).toBe(false);
  });

  it("has exactly this origin, and an allowed origin with a port has none", () => {
    for (const origin of [
      "http://example-com.translate.goog",
      "https://example-com.translate.goog:8443",
      "https://www.example-com.translate.goog",
      "https://example-com.translate.goog.example.net",
      "https://example-com.translate-goog.example",
      "https://translate.goog",
    ]) {
      expect(canonicalOrigin(origin)).toBe(origin);
      expect(isTranslationOf("https://example.com", origin, ","), origin).toBe(false);
    }
    expect(isTranslationOf("https://example.com:8443", "https://example-com.translate.goog", ",")).toBe(false);
    expect(isTranslationOf("https://[2001:db8::1]", "https://2001-db8-1.translate.goog", ",")).toBe(false);
  });
});
