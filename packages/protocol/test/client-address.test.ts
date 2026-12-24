import { describe, expect, it } from "vitest";
import { forwardedAddress, isTrustedProxy, parseTrustedProxies } from "../src/client-address.ts";

// Slice 61: whose word about a client's address is believed (`AR_TRUSTED_PROXIES`), and the walk over X-Forwarded-For.

/** The interfaces of a container on a Compose network, as `os.networkInterfaces()` gives them. */
const CONTAINER = {
  lo: [{ cidr: "127.0.0.1/8" }, { cidr: "::1/128" }],
  eth0: [{ cidr: "172.18.0.3/16" }, { cidr: "fd00:1:2:3::5/64" }, { cidr: "fe80::42:acff:fe12:3/64" }],
};
const cidrs = (text: string | undefined, interfaces = {}) =>
  parseTrustedProxies(text, interfaces).peers.map((range) => range.cidr);

describe("parseTrustedProxies", () => {
  it("trusts nobody when it is not set, empty or `none`", () => {
    for (const text of [undefined, "", "  ", "none", " none "]) expect(cidrs(text, CONTAINER)).toEqual([]);
  });

  it("reads addresses and networks, with commas or spaces between them", () => {
    expect(cidrs("192.0.2.7, 198.51.100.0/24 2001:DB8::/32,2001:db8:1::9")).toEqual([
      "192.0.2.7/32",
      "198.51.100.0/24",
      "2001:db8::/32",
      "2001:db8:1::9/128",
    ]);
  });

  it("takes `attached` for the private networks of the machine and loopback, and nothing else", () => {
    expect(cidrs("attached", CONTAINER)).toEqual(["127.0.0.0/8", "::1/128", "172.18.0.0/16", "fd00:1:2:3::/64"]);
    const cloud = {
      lo: [{ cidr: "127.0.0.1/8" }],
      eth0: [{ cidr: "203.0.113.20/20" }, { cidr: "2001:db8:5::20/64" }],
      eth1: [{ cidr: "10.104.0.9/20" }],
      wan: [{ cidr: "100.72.1.4/10" }, { cidr: "169.254.7.7/16" }],
      odd: [{ cidr: "172.18.0.3/8" }, { cidr: null }, { cidr: "10.0.0.1/0" }],
    };
    expect(cidrs("attached", cloud)).toEqual(["127.0.0.0/8", "10.104.0.0/20"]);
  });

  it("knows every private range, up to its edges", () => {
    const only = (cidr: string) => cidrs("attached", { eth0: [{ cidr }] });
    expect(only("10.255.255.254/8")).toEqual(["10.0.0.0/8"]);
    expect(only("172.16.0.1/12")).toEqual(["172.16.0.0/12"]);
    expect(only("172.31.255.1/24")).toEqual(["172.31.255.0/24"]);
    expect(only("192.168.4.2/22")).toEqual(["192.168.4.0/22"]);
    expect(only("fdff::1/64")).toEqual(["fdff::/64"]);
    for (const cidr of ["9.255.255.1/24", "11.0.0.1/24", "172.15.0.1/24", "172.32.0.1/24", "192.167.0.1/24"])
      expect(only(cidr), cidr).toEqual([]);
    for (const cidr of ["192.169.0.1/24", "192.168.3.1/15", "fe00::1/64", "fbff::1/64"])
      expect(only(cidr), cidr).toEqual([]);
  });

  it("adds networks to the word, and counts one named twice once", () => {
    expect(cidrs("attached, 203.0.113.0/24, 172.18.0.0/16", CONTAINER)).toEqual([
      "127.0.0.0/8",
      "::1/128",
      "172.18.0.0/16",
      "fd00:1:2:3::/64",
      "203.0.113.0/24",
    ]);
  });

  it("steps over the networks that are named, not over those of the word", () => {
    const hops = (text: string) => parseTrustedProxies(text, CONTAINER).hops.map((range) => range.cidr);
    expect(hops("attached")).toEqual([]);
    expect(hops("attached, 203.0.113.0/24, 172.18.0.0/16")).toEqual(["203.0.113.0/24", "172.18.0.0/16"]);
    expect(hops("203.0.113.0/24, 203.0.113.0/24")).toEqual(["203.0.113.0/24"]);
    expect(hops("none")).toEqual([]);
  });

  it("refuses anything else and says what it could not read", () => {
    for (const bad of ["10.0.0.5/8", "0.0.0.0/0", "::/0", "proxy.example.org", "Attached", "10.0.0.0/33", "1.2.3"]) {
      expect(() => parseTrustedProxies(`192.0.2.1,${bad}`, {}), bad).toThrow(`AR_TRUSTED_PROXIES`);
      expect(() => parseTrustedProxies(`192.0.2.1,${bad}`, {}), bad).toThrow(JSON.stringify(bad));
    }
    expect(() => parseTrustedProxies("none, 10.0.0.0/8", {})).toThrow("none");
  });

  it("cuts a long value in its message", () => {
    let message = "";
    try {
      parseTrustedProxies("x".repeat(5_000), {});
    } catch (error) {
      message = (error as Error).message;
    }
    expect(message.length).toBeGreaterThan(20);
    expect(message.length).toBeLessThan(400);
  });
});

describe("isTrustedProxy", () => {
  const trusted = parseTrustedProxies("172.18.0.0/16, 2001:db8::/32", {}).peers;

  it("compares by network; an IPv4 address in IPv6 form is the IPv4 address", () => {
    expect(isTrustedProxy(trusted, "172.18.200.1")).toBe(true);
    expect(isTrustedProxy(trusted, "::ffff:172.18.0.5")).toBe(true);
    expect(isTrustedProxy(trusted, "2001:db8:ffff::1")).toBe(true);
    expect(isTrustedProxy(trusted, "172.19.0.1")).toBe(false);
    expect(isTrustedProxy(trusted, "2001:db9::1")).toBe(false);
  });

  it("is false for what is no address, and without a list", () => {
    expect(isTrustedProxy(trusted, undefined)).toBe(false);
    expect(isTrustedProxy(trusted, "unknown")).toBe(false);
    expect(isTrustedProxy([], "127.0.0.1")).toBe(false);
  });
});

describe("forwardedAddress", () => {
  const trusted = parseTrustedProxies("172.18.0.0/16, 203.0.113.0/24, 2001:db8::/32", {}).hops;
  const walk = (header: string, list = trusted) => forwardedAddress(header, list);

  it("is the last entry when that is no trusted proxy, whatever stands before it", () => {
    expect(walk("198.51.100.7")).toBe("198.51.100.7");
    expect(walk("1.2.3.4, 198.51.100.7")).toBe("198.51.100.7");
    expect(walk("172.18.0.9, 198.51.100.7")).toBe("198.51.100.7");
    expect(walk("1.2.3.4, 172.18.0.9", [])).toBe("172.18.0.9");
  });

  it("walks over trusted proxies from the end", () => {
    expect(walk("1.2.3.4, 198.51.100.7, 203.0.113.80")).toBe("198.51.100.7");
    expect(walk("1.2.3.4, 198.51.100.7, 203.0.113.80, 172.18.0.1, 2001:db8::5")).toBe("198.51.100.7");
  });

  it("is the first entry when all of them are trusted", () => {
    expect(walk("172.18.0.4, 203.0.113.80")).toBe("172.18.0.4");
  });

  it("stops at an entry that is no address, at the last one it believed", () => {
    expect(walk("198.51.100.7, unknown, 203.0.113.80")).toBe("203.0.113.80");
    expect(walk("198.51.100.7,, 203.0.113.80")).toBe("203.0.113.80");
    expect(walk("198.51.100.7, unknown")).toBeUndefined();
    expect(walk("198.51.100.0/24")).toBeUndefined();
  });

  it("is undefined for an empty header", () => {
    for (const header of ["", " ", ","]) expect(walk(header)).toBeUndefined();
  });

  it("reads an entry with a port, or in brackets, as some proxies write it", () => {
    expect(walk("198.51.100.7:4711, 203.0.113.80:9")).toBe("198.51.100.7");
    expect(walk("[2001:db9::1]:443, [2001:db8::5]")).toBe("2001:db9::1");
    expect(walk("[2001:db9::1")).toBeUndefined();
    expect(walk("203.0.113.5:http")).toBeUndefined();
  });

  it("takes time in proportion to a header of a hundred thousand trusted entries", () => {
    const many = `198.51.100.7,${"172.18.0.1,".repeat(100_000)}172.18.0.1`;
    expect(walk(many)).toBe("198.51.100.7");
  });
});
