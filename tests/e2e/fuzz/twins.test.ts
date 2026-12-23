// Slice 43: Shield has no runtime dependency, so what it shares with the API is written twice, once in Shield and once
// in the protocol package. Both must read every text the same way, or the API promises what Shield does not do.
import { generateKeyPairSync } from "node:crypto";
import type { IncomingMessage } from "node:http";
import { BlockList, isIP } from "node:net";
import * as protocol from "@antireverse/protocol";
import {
  attestationKid,
  signRequestForTest,
  verifyAttestationToken,
  verifyRequestSignature,
} from "@antireverse/protocol/server";
import express from "express";
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import * as theirPath from "../../../packages/protocol/src/object-path.ts";
import * as address from "../../../packages/shield-node/src/address.ts";
import { verifyAttestation } from "../../../packages/shield-node/src/attestation.ts";
import * as ourPath from "../../../packages/shield-node/src/object-path.ts";
import * as patches from "../../../packages/shield-node/src/patches.ts";
import { audienceOf, importPublicKey, verifyBundle } from "../../../packages/shield-node/src/policy/verify.ts";
import * as signature from "../../../packages/shield-node/src/signature.ts";
import {
  APP_ID,
  claims,
  craft,
  createAttestationKey,
  header,
} from "../../../packages/shield-node/test/attestation-helpers.ts";
import { createSigner, payload, signed } from "../../../packages/shield-node/test/policy-helpers.ts";
import { anything, bent, changed, escaped, json, madeOf, oddValue, word } from "./parts.ts";
import { meaningful } from "./requests.ts";
import { MANY, options, TIME_LIMIT_MS } from "./run.ts";
import { everything } from "./shield.ts";

const property = <T extends [unknown, ...unknown[]]>(
  name: string,
  runs: number,
  arbitraries: { [K in keyof T]: fc.Arbitrary<T[K]> },
  holds: (...values: T) => void,
): void => {
  it(
    name,
    () =>
      fc.assert(
        fc.property(...arbitraries, (...values: T) => holds(...values)),
        options(runs),
      ),
    TIME_LIMIT_MS,
  );
};

const addressText = fc.oneof(
  madeOf("203.0.113.7", "2001:db8::7", "::ffff:", "0:0:0:0:0:ffff:", "%eth0", ":", ".", "::", "0", "255", "fFfF"),
  fc.ipV4(),
  fc.ipV4Extended(),
  fc.ipV6(),
  fc.ipV6().chain(bent),
);
const cidrText = fc.oneof(
  fc.tuple(addressText, fc.oneof(fc.integer({ min: -1, max: 130 }).map(String), word)).map((parts) => parts.join("/")),
  // A range as it should be written: the address without the bits behind the length.
  fc.tuple(fc.ipV4(), fc.integer({ min: 8, max: 32 })).map(([text, prefix]) => {
    const all = text.split(".").reduce((value, octet) => value * 256 + Number(octet), 0);
    const kept = Math.floor(all / 2 ** (32 - prefix)) * 2 ** (32 - prefix);
    return `${[24, 16, 8, 0].map((shift) => Math.floor(kept / 2 ** shift) % 256).join(".")}/${prefix}`;
  }),
  fc
    .tuple(fc.array(fc.integer({ min: 0, max: 0xffff }), { minLength: 1, maxLength: 7 }), fc.constantFrom(0, 1, 5))
    .map(([words, more]) => {
      const even = words.map((each) => (each & 0xffe0).toString(16));
      return `${even.join(":")}::/${Math.min(128, Math.max(16, 16 * words.length + more))}`;
    }),
);

describe("addresses and ranges", () => {
  property("are read alike by Shield, the API and Node", 20_000, [addressText], (text) => {
    const ours = address.parseAddress(text);
    expect(ours).toEqual(protocol.parseAddress(text));
    // Node also reads a zone, by rules of its own.
    if (!text.includes("%")) expect(ours !== null).toBe(isIP(text) !== 0);
  });

  property(
    "a range holds the same addresses for Shield, the API and Node",
    20_000,
    [cidrText, addressText],
    (range, text) => {
      const ours = address.parseCidr(range);
      expect(ours).toEqual(protocol.parseCidr(range));
      if (ours === null) return;
      // The address itself is in its range, whatever the other one is.
      for (const each of [text, ours.cidr.split("/")[0] as string]) {
        const parsed = address.parseAddress(each);
        if (parsed === null || each.includes("%")) continue;
        const list = new BlockList();
        list.addSubnet(ours.cidr.split("/")[0] as string, ours.prefix, ours.version === 4 ? "ipv4" : "ipv6");
        const inside = address.inCidr(ours, parsed);
        expect(inside).toBe(protocol.cidrContains(range, each));
        // Node also finds every IPv4 address in the IPv6 ranges around ::ffff:0:0/96; for us it is never in one.
        if (parsed.version === ours.version) expect(inside).toBe(list.check(each, isIP(each) === 4 ? "ipv4" : "ipv6"));
      }
    },
  );
});

const names = fc.constantFrom(["__proto__"], ["constructor", "prototype"], ["a"], ["a", "constructor"]);
const pathText = madeOf("__proto__", "constructor", "prototype", ".", "[", "]", "'", '"', "\\", "a", "[0]", '["', '"]');
const field = fc.record({ rawKey: pathText, key: pathText, rawValue: pathText, value: pathText });

describe("paths through the names of an object", () => {
  property("are found alike in a text", 20_000, [pathText, names], (text, through) => {
    expect(ourPath.textThrough(text, through)).toBe(theirPath.textThrough(text, through));
  });
  property("are found alike in JSON", 20_000, [fc.oneof(json, fc.array(pathText)), names], (value, through) => {
    expect(ourPath.jsonThrough(value, through)).toBe(theirPath.jsonThrough(value, through));
  });
  property("are found alike in fields", 20_000, [fc.array(field, { maxLength: 4 }), names], (fields, through) => {
    expect(ourPath.fieldsThrough(fields, through)).toBe(theirPath.fieldsThrough(fields, through));
  });
});

const NOW_S = 1_798_000_000;

describe("what a client proves with", () => {
  const key = createAttestationKey();
  const imported = importPublicKey(key.publicKey);
  if (imported === null) throw new Error("no key");
  const context = {
    appId: APP_ID,
    attestationKeys: new Map([[key.kid, { kid: key.kid, publicKey: key.publicKey, key: imported }]]),
  };
  const given = claims(NOW_S - 10);
  const token = fc.oneof(
    { weight: 6, arbitrary: changed(given, oddValue).map((payload) => craft(key, header(key), payload)) },
    { weight: 2, arbitrary: changed(header(key), oddValue).map((head) => craft(key, head as object, given)) },
    { weight: 2, arbitrary: fc.constant(craft(key, header(key), given)).chain(bent) },
    { weight: 1, arbitrary: madeOf(".", craft(key, header(key), given), "eyJ") },
  );
  const clock = fc.oneof(
    fc.integer({ min: -400, max: 400 }).map((by) => NOW_S + by),
    fc.constantFrom(Number.NaN, Number.POSITIVE_INFINITY, 0),
  );
  property("an Attestation Token is judged alike", 6_000, [token, clock], (text, nowS) => {
    const ours = verifyAttestation(text, context, nowS);
    expect(ours).toEqual(verifyAttestationToken(text, [key.entry], { appId: APP_ID, nowS }));
  });

  const request = fc.record({
    method: fc.oneof(fc.constantFrom("GET", "post"), madeOf("GET", "\n")),
    target: madeOf("/api", "?", "a=b", "\n", "/"),
    contentType: fc.oneof(fc.constantFrom("", "application/json"), anything),
    contentSha256: fc.oneof(fc.constant(protocol.EMPTY_CONTENT_SHA256), madeOf("A", "-", "_")),
    jti: fc.oneof(fc.constant("0".repeat(32)), anything),
  });
  property("a signed value is written alike, or refused by both", 10_000, [request, clock, word], (input, t, n) => {
    const written = (write: typeof protocol.canonicalSigningString): string => {
      try {
        return write({ ...input, t, n });
      } catch (error) {
        return `refused: ${(error as Error).name}`;
      }
    };
    expect(written(signature.canonicalSigningString)).toBe(written(protocol.canonicalSigningString));
  });

  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const { kty, crv, x, y } = publicKey.export({ format: "jwk" });
  const signedRequest = {
    method: "POST",
    target: "/api/products/7?a=b",
    contentType: "application/json",
    contentSha256: protocol.EMPTY_CONTENT_SHA256,
    jti: "0".repeat(32),
  };
  const good = {
    ...signedRequest,
    header: signRequestForTest({ ...signedRequest, privateKey, t: NOW_S }),
    jwk: { kty, crv, x, y },
    nowS: NOW_S,
  };
  property(
    "a request signature is judged alike",
    6_000,
    [fc.oneof(changed(good, oddValue), fc.constant(good))],
    (input) => {
      const ours = signature.verifySignature(input as typeof good);
      expect(ours).toBe(verifyRequestSignature(input as typeof good));
      expect(signature.parseSignatureHeader((input as typeof good).header)).toEqual(
        protocol.parseSignatureHeader((input as typeof good).header),
      );
    },
  );
});

const value = fc.oneof(
  fc.constantFrom("__proto__", "constructor", "x", "a", "..;", "/", "token", ".", '"', "%5f", "=", "]", " "),
  madeOf("__proto__", "a", "x", "[", "]").map((text) => text.replace(/[^ -~]/g, "").slice(0, 256) || "a"),
);
const named = fc.constantFrom("a", "[a]", "a[b]", "a[]", "token", "A", "__proto__");
const compared = fc.constantFrom("equals", "contains", "starts_with", "ends_with");
const length = fc.integer({ min: 1, max: 40 }).map(String);
const condition = fc.oneof(
  fc.record({
    target: fc.constantFrom("method", "path", "query_key", "query_value", "header_name", "body"),
    op: compared,
    value,
  }),
  fc.record({ target: fc.constant("query_value"), name: named, op: compared, value }),
  fc.record({ target: fc.constant("query_value"), name: named, op: fc.constant("present") }),
  fc.record({
    target: fc.constant("header"),
    name: fc.constantFrom("x-a", "content-type", "host"),
    op: compared,
    value,
  }),
  fc.record({
    target: fc.constantFrom("path", "query_key", "query_value", "body"),
    op: fc.constant("length_over"),
    value: length,
  }),
  fc.record({ target: fc.constant("body"), op: fc.constantFrom("json_key", "form_key"), value }),
  fc.record({
    target: fc.constantFrom("body", "query"),
    op: fc.constant("object_path"),
    value: fc.constantFrom("__proto__", "constructor.prototype", "a", "a.constructor"),
  }),
);

describe("virtual patches", () => {
  const judged = fc.array(condition, { minLength: 1, maxLength: 2 });
  property("match the same requests", 8_000, [meaningful, judged], (raw, conditions) => {
    const patch = protocol.BundlePatchSchema.parse({
      id: "vp_fuzz",
      mode: "enforce",
      conditions,
      advisory: "CVE-2026-10001",
    });
    const read = patches.readPatch(patch);
    if (typeof read === "string") throw new Error(`Shield cannot read the patch: ${read}`);
    // Headers as Node gives them to both; the body as the bytes on the wire.
    const headers: Record<string, string> = {};
    for (const [name, value] of raw.headers) headers[name.toLowerCase()] = value;
    const incoming = { method: raw.method, url: raw.target, originalUrl: raw.target, headers } as unknown;
    const ours = patches.patchRequestOf(incoming as IncomingMessage, raw.method);
    const theirs = protocol.patchRequestOf({ method: raw.method as "GET", target: raw.target, headers });
    const body = new Uint8Array(raw.body);
    const judge = protocol.matchPatch(patch, { ...theirs, body });
    expect(patches.matchPatch(patches.preparePatch(read), new patches.RequestView(ours), body)).toEqual(judge);
  });
});

/** A query as Express hands it over: with the simple parser (`querystring`) and with the extended one (`qs`). */
const parsers = ["simple", "extended"].map(
  (name) => express().set("query parser", name).get("query parser fn") as (query: string) => Record<string, unknown>,
);
const PLACES = { a: ["a"], "a[b]": ["a", "b"], "a[b][constructor]": ["a", "b", "constructor"] };
const keyText = fc
  .array(
    fc.oneof(
      { weight: 8, arbitrary: fc.constantFrom("a", "a", "[a]", "[b]", "b", "[]", "[0]", "[constructor]") },
      { weight: 4, arbitrary: fc.constantFrom("=", "[", "]", "%5B", "%5b", "%5D", "%5d", "+", "%61", "A") },
      { weight: 1, arbitrary: word },
      { weight: 1, arbitrary: escaped },
    ),
    { minLength: 1, maxLength: 6 },
  )
  .map((pieces) => pieces.join(""));
const queryText = fc
  .array(
    fc
      .tuple(
        keyText,
        fc.constantFrom("=", "=", "]=", "%5D=", "%5d=", ""),
        fc
          .array(fc.constantFrom("x", "x", "y", "=", "]=", "%5D=", "+", "%78", "[a]"), { minLength: 1, maxLength: 3 })
          .map((pieces) => pieces.join("")),
      )
      .map((pieces) => pieces.join("")),
    { minLength: 1, maxLength: 3 },
  )
  .map((pairs) => pairs.join("&"));

/** What stands in `value` under `path`; undefined when there is nothing. */
const under = (value: unknown, path: readonly string[]): unknown =>
  path.reduce<unknown>(
    (at, name) => (typeof at === "object" && at !== null && Object.hasOwn(at, name) ? (at as never)[name] : undefined),
    value,
  );
/** The names and the texts in it, however deep. */
function partsOf(value: unknown): { names: string[]; texts: string[] } {
  if (typeof value !== "object" || value === null) return { names: [], texts: value === undefined ? [] : [`${value}`] };
  const within = Object.values(value).map(partsOf);
  return {
    names: [...(Array.isArray(value) ? [] : Object.keys(value)), ...within.flatMap(({ names }) => names)],
    texts: within.flatMap(({ texts }) => texts),
  };
}

describe("a condition about the query", () => {
  const holds = (query: string, condition: protocol.Condition): boolean =>
    protocol.matchPatch(
      { conditions: [condition] },
      { method: "GET", path: "/", rawPath: "/", query, headers: {}, body: null },
    ).matched;
  // A text that qs could not decode is left as it was written: no patch names one.
  const isNamable = (text: string): boolean => /^[ -$&-~]{1,256}$/.test(text);
  let found = 0;
  property("holds for whatever an application reads in the field, or as a name", 20_000, [queryText], (query) => {
    for (const parse of parsers) {
      const read = parse(query);
      for (const [name, path] of Object.entries(PLACES)) {
        const inIt = [under(read, path), Object.hasOwn(read, name) ? read[name] : undefined];
        for (const value of inIt.flatMap((each) => partsOf(each).texts).filter(isNamable)) {
          found += 1;
          expect(holds(query, { target: "query_value", name, op: "equals", value }), `${name} is ${value}`).toBe(true);
        }
      }
      // qs numbers what stands in `[]`: that is no name of the client's.
      for (const value of partsOf(read).names.filter((each) => isNamable(each) && !/^\d+$/.test(each))) {
        expect(holds(query, { target: "query_key", op: "contains", value }), value).toBe(true);
      }
    }
  });
  it.runIf(MANY)("was asked about many", () => expect(found).toBeGreaterThan(10_000));
});

describe("the Policy bundle", () => {
  const KEY = `ark_dev_${"A".repeat(43)}`;
  const NOW = Date.parse("2026-12-23T00:00:00.000Z");
  const signer = createSigner();
  const publicKey = importPublicKey(signer.publicKey);
  if (publicKey === null) throw new Error("no key");
  const whole = payload(KEY, { issued_at: new Date(NOW - 1_000).toISOString(), ...everything("enforce"), version: 3 });
  const context = {
    publicKey,
    audience: audienceOf(KEY),
    appliedVersion: 0,
    appliedEpoch: null,
    appliedIssuedAt: 0,
    now: NOW,
  };
  const other = fc.oneof(
    oddValue,
    cidrText,
    value,
    fc.constantFrom(
      ...["2026-12-30T00:00Z", "2026-12-30T00:00:00.123456789Z", "2027-02-30T00:00:00Z", "2026-12-30T24:00:00Z"],
      ...["2026-12-30T00:00:00+07:00", "2026-12-30T00:00:00z", "2028-02-29T23:59:59Z", "9999-12-31T23:59:59.999Z"],
      ...["/", "/**", "/a/", "/a/**/b", "/A/*", "/a*", "/~a.b-_", `/${"a".repeat(255)}`, `/${"a".repeat(256)}`],
      ...["GET", "get", "M-SEARCH", "198.51.100.0/24", "2001:db8:0::/48", "0:0:0::/48", "monitor", "present"],
      ...[0, 1, 256, 1_000_000, 86_400, [], {}, null, true],
    ),
  );
  property("that the API's schema allows is applied by Shield, whole", 8_000, [changed(whole, other)], (bundle) => {
    expect(() => verifyBundle(signed(signer, bundle), context)).not.toThrow();
    // As it is on the wire: JSON knows no undefined and no -0. What the schema does not know, it leaves out.
    const allowed = protocol.readWith(protocol.BundlePayloadSchema, JSON.parse(JSON.stringify(bundle)));
    if (!allowed.success) return;
    // The API refuses a Policy that lists an id twice (apps/api/src/policy.ts); the schema of the bundle does not.
    const limits = (allowed.data.limit_rules ?? []).map((rule) => rule.id);
    if (new Set(limits).size < limits.length) return;
    // It also makes the id of an attestation key out of the key itself, and Shield holds it to that.
    const keys = allowed.data.attestation_keys ?? [];
    if (keys.some((key) => key.kid !== attestationKid(Buffer.from(key.public_key, "base64url")))) return;
    const verified = verifyBundle(signed(signer, allowed.data), context);
    if (!verified.ok) return expect(["audience", "expired"], verified.detail).toContain(verified.reason);
    expect([verified.policy.patchesSkipped, verified.policy.limitRulesSkipped]).toEqual([0, 0]);
  });
});
