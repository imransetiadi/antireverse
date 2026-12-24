import { CampaignAccountSchema, campaignSecrets, readApiDescription } from "@antireverse/protocol";
import { describe, expect, it } from "vitest";
import { bodyFacts } from "../src/campaign/body-facts.ts";
import { compare } from "../src/campaign/conditions.ts";
import { openCookies } from "../src/campaign/cookies.ts";
import { createCredentials } from "../src/campaign/credentials.ts";
import { discoverEndpoints } from "../src/campaign/discover.ts";
import { isKeptForAll, judgeScanFinding } from "../src/campaign/findings-scan.ts";
import type { GateHeld } from "../src/campaign/gate.ts";
import { HOST } from "./campaign-scan-helpers.ts";

// The scanner reads what a target answers in the process of the API (slice 52, D-381): while it reads, nothing else of
// that process runs — no other tenant's request, no stop, no kill switch. The independent review found four texts of
// at most 64 KB that held it for 2 seconds to 2 minutes. Each here at the most one read brings (512 KB), against a
// bound far above what linear work needs and far below what they took.

const BYTES = 512 * 1024;
const BOUND_MS = 1500;
const fill = (part: (n: number) => string, bytes = BYTES): string => {
  let text = "";
  for (let n = 0; text.length < bytes; n++) text += part(n);
  return text;
};
const took = (work: () => unknown): number => {
  const from = performance.now();
  work();
  return performance.now() - from;
};
const held = (body: string, type = "text/html"): GateHeld => ({
  method: "GET",
  target: "/a",
  status: 200,
  headers: { "content-type": type },
  body,
  withheld: false,
  truncated: false,
  location: null,
  bodyBytes: body.length,
  locationHost: null,
  facts: null,
  account: null,
  cookies: [],
  foreignOrigin: false,
});

describe("the longest time one answer may hold the process", () => {
  it("an API description whose paths share one item with fifty shared parameters and many examples", () => {
    const refs = Array.from({ length: 50 }, () => '{"$ref":"#/p"}').join(",");
    const paths = fill((n) => `${n === 0 ? "" : ","}"/a${n}/{x}":{"$ref":"#/i"}`, BYTES / 4);
    const examples = fill((n) => `${n === 0 ? "" : ","}"k${n}":0`, BYTES / 2);
    const text =
      `{"openapi":"3.0.0","i":{"parameters":[${refs}],"get":{"parameters":[${refs}]}},"paths":{${paths}},` +
      `"p":{"name":"x","in":"path","examples":{${examples}}}}`;
    expect(took(() => expect(readApiDescription(text, HOST)?.endpoints.length).toBe(200))).toBeLessThan(BOUND_MS);
  });

  it("an API description whose paths share a long list of ways to sign in", () => {
    const paths = fill((n) => `${n === 0 ? "" : ","}"/a${n}":{"$ref":"#/i"}`, BYTES / 4);
    const security = fill((n) => `${n === 0 ? "" : ","}{"k":[]}`, BYTES / 2);
    const text = `{"openapi":"3.0.0","i":{"get":{"security":[${security}]}},"paths":{${paths}}}`;
    expect(took(() => expect(readApiDescription(text, HOST)?.endpoints[0]?.secured).toBe(true))).toBeLessThan(BOUND_MS);
  });

  it("an API description whose paths share one operation with many tags and scopes (slice 62)", () => {
    const paths = fill((n) => `${n === 0 ? "" : ","}"/a${n}":{"get":{"$ref":"#/g"}}`, BYTES / 4);
    const words = (many: number) => Array.from({ length: many }, () => `"${"a-".repeat(50)}"`).join(",");
    const scopes = `{${Array.from({ length: 4 }, (_, n) => `"k${n}":[${words(40)}]`).join(",")}}`;
    const security = Array.from({ length: 12 }, () => scopes).join(",");
    const text = `{"openapi":"3.0.0","g":{"tags":[${words(20)}],"security":[${security}]},"paths":{${paths}}}`;
    expect(text.length).toBeLessThan(BYTES);
    expect(took(() => expect(readApiDescription(text, HOST)?.endpoints.length).toBe(200))).toBeLessThan(BOUND_MS);
  });

  it("an API description in YAML whose operations share their tags or parts of their scopes by an alias (slice 62)", () => {
    const words = (last: string) => `[${[...Array(49).fill("a-".repeat(49)), last].join(", ")}]`;
    const scopes = Array.from({ length: 20 }, (_, n) => `k${n}: ${n === 19 ? "*m" : "*l"}`).join(", ");
    const head = `openapi: 3.0.0\nx-l: &l ${words("b")}\nx-m: &m ${words("admin")}\nx-e: &e {${scopes}}`;
    const every = `[${Array(20).fill("*e").join(", ")}]`;
    for (const get of ["{security: *s, tags: *l}", `{security: ${every}}`]) {
      const paths = fill((n) => `\n  /a${n}: {get: ${get}}`, BYTES / 4);
      const text = `${head}\nx-s: &s ${every}\npaths:${paths}\n`;
      expect(took(() => expect(readApiDescription(text, HOST)?.endpoints.length).toBe(200))).toBeLessThan(BOUND_MS);
    }
  });

  it("a profile with thousands of roles, and roles as long as a body may be (slice 62)", () => {
    for (const text of [
      `{"id":1,"roles":[${fill((n) => `${n === 0 ? "" : ","}{"name":"a${n}"}`)}]}`,
      `{"id":1,"role":"${"aB".repeat(BYTES / 2)}"}`,
      `{"data":{${fill((n) => `${n === 0 ? "" : ","}"role${"_".repeat(n % 9)}${"-".repeat(n >> 4)}":[${`{"name":"${"a-".repeat(40)}"},`.repeat(9)}1]`, BYTES / 2)}}}`,
      `{"user":{${fill((n) => `${n === 0 ? "" : ","}"role${"_".repeat(n % 9)}":"${"a-".repeat(60)}${n}"`)}}}`,
    ])
      expect(took(() => expect(bodyFacts(text, HOST).administrator).toBe(false))).toBeLessThan(BOUND_MS);
  });

  it("an object with thousands of fields called password", () => {
    const spelled = (n: number) =>
      [..."password"].map((c, i) => ((n >> i) & 1 ? `${c}-` : c)).join("") + "_".repeat(n >> 8);
    const text = `{${fill((n) => `${n === 0 ? "" : ","}"${spelled(n)}":"abcd"`)}}`;
    expect(took(() => expect(bodyFacts(text, HOST).json).toBe("object"))).toBeLessThan(BOUND_MS);
  });

  it("cookies and what an answer says of caches, as long as headers may be and far longer (slice 57)", () => {
    for (const cookie of [
      `sid=${"a".repeat(BYTES)}`,
      `sid=a${"; ".repeat(BYTES / 2)}`,
      `sid=${"a".repeat(20)}; expires=${" 1:1:1 Jan".repeat(BYTES / 10)}`,
      `${"sess".repeat(BYTES / 4)}=${"a".repeat(20)}`,
      `${"aA".repeat(64)}=${"a".repeat(20)}`,
      `sid=${'"'.repeat(BYTES)}`,
    ])
      expect(took(() => openCookies({ "set-cookie": Array.from({ length: 4 }, () => cookie) }))).toBeLessThan(BOUND_MS);
    const names = Array.from({ length: 50 }, (_, n) => `${"a1_".repeat(40)}session${n}=${"a".repeat(20)}`);
    expect(took(() => openCookies({ "set-cookie": names }))).toBeLessThan(BOUND_MS);
    const headers = { "cache-control": "public,".repeat(BYTES / 7), vary: " ,".repeat(BYTES / 2) };
    expect(took(() => isKeptForAll({ ...held(""), headers }, "authorization"))).toBeLessThan(BOUND_MS);
  });

  it("answers to six conditions, pages and records (slice 58)", () => {
    const pages = [
      fill((n) => `<li>row ${n}\n`),
      fill((n) => `row ${n}\n`),
      fill((n) => `>${n}`),
      fill(() => "a-------------------"),
      `a${" ".repeat(BYTES)}`,
      "<".repeat(BYTES),
      ">\n".repeat(BYTES / 2),
    ];
    const lists = [
      `[${fill((n) => `${n === 0 ? "" : ","}{"id":${n}}`)}]`,
      `{${fill((n) => `${n === 0 ? "" : ","}"k${n}":"${n}"`)}}`,
      `[{"id":1},${"[".repeat(BYTES)}`,
    ];
    const answers = [
      ...pages.map((body) => held(body)),
      ...lists.map((body) => ({ ...held(body, "application/json"), facts: bodyFacts(body, HOST) })),
    ];
    for (const plain of answers)
      for (const other of answers)
        expect(
          took(() => {
            const compared = compare(plain);
            for (let round = 0; round < 3; round++) {
              compared?.yes(plain);
              compared?.no(other);
              compared?.ignored(other);
            }
          }),
          `${plain.body.slice(0, 12)} | ${other.body.slice(0, 12)}`,
        ).toBeLessThan(BOUND_MS);
  });

  it("what looks like the description of a system, again and again (slice 60)", () => {
    const names = ["NAME=A", "PRETTY_NAME=A", 'NAME="A', "ID=a"];
    const texts = names.flatMap((name) => [
      fill(() => `\n${name}`),
      fill(() => `\n${name}${"a".repeat(99)}&`),
      `\n${name}${"a".repeat(BYTES)}`,
    ]);
    // Both fields are there and neither line ends as it should.
    texts.push(`\nNAME=A\n${fill(() => `\nID=${"a".repeat(41)}`)}`, "\n".repeat(BYTES));
    for (const text of texts)
      expect(
        took(() => judgeScanFinding("file_outside_folder", held(text))),
        text.slice(0, 20),
      ).toBeLessThan(BOUND_MS);
  });

  it("lists of records, one long one and many in each other (slice 55)", () => {
    const flat = `[${fill((n) => `${n === 0 ? "" : ","}{"id":${n}}`)}]`;
    expect(took(() => expect(bodyFacts(flat, HOST).records?.whole).toBe(false))).toBeLessThan(BOUND_MS);
    const beside = `{${fill((n) => `${n === 0 ? "" : ","}"k${n}":{"next":[],"total":[{"id":1}]}`)}}`;
    expect(took(() => bodyFacts(beside, HOST))).toBeLessThan(BOUND_MS);
    const deep = fill(() => '{"data":[{"id":1,"data":');
    expect(took(() => bodyFacts(deep, HOST))).toBeLessThan(BOUND_MS);
  });

  it("a body that says a long credential almost, again and again (slice 55)", () => {
    for (const value of [
      `Bearer ${"a".repeat(4000)}`,
      `Bearer ${"ab+/".repeat(1000)}`,
      `Bearer ${"a.b=".repeat(1000)}`,
    ]) {
      const credentials = createCredentials([
        { header: "authorization", value },
        { header: "cookie", value: Array.from({ length: 300 }, (_, n) => `c${n}=${"v".repeat(8)}${n}`).join("; ") },
      ]);
      for (const part of [value.slice(0, -1), value.slice(8, 1000), "a", "ab+/", "vvvvvvvv"])
        expect(
          took(() => credentials.mask(Buffer.from(fill(() => part)))),
          part.slice(0, 12),
        ).toBeLessThan(BOUND_MS);
    }
  });

  it("a body of one letter, for credentials that are nearly all that letter (slice 55, independent review)", () => {
    for (const between of ["/", "/+'", "|", "="]) {
      const value = `Bearer ${"a".repeat(300)}${between}${"a".repeat(3770)}`;
      const credentials = createCredentials([
        { header: "authorization", value },
        { header: "authorization", value: `${value}b` },
      ]);
      for (const part of ["a", "%61", "\\", "&", "\\u0061", "%25", "&#x61;"])
        expect(
          took(() => credentials.mask(Buffer.from(fill(() => part)))),
          `${between} ${part}`,
        ).toBeLessThan(BOUND_MS);
    }
  });

  it("a credential given at the launch, of any length (slice 55, found by the static analysis)", () => {
    for (const part of ["=!", "=", 'a="b" ', '="', "a=b;", "a=b,"])
      for (const [header, before] of [
        ["authorization", 'Token token="x" '],
        ["cookie", "a="],
      ] as const) {
        const value = `${before}${fill(() => part, 128 * 1024)}"x`;
        const given = `${header} ${part}`;
        expect(
          took(() => campaignSecrets(header, value)),
          given,
        ).toBeLessThan(BOUND_MS);
        let read: { success: boolean } | undefined;
        expect(
          took(() => (read = CampaignAccountSchema.safeParse({ header, value }))),
          given,
        ).toBeLessThan(BOUND_MS);
        expect(read?.success, given).toBe(false);
      }
  });

  it("a page of forms that never end", () => {
    for (const part of ["<form><input name=a>", '<form action="/a"><input name=a value=b><input name=c>', "<form "])
      expect(
        took(() => discoverEndpoints(held(fill(() => part)), HOST)),
        part,
      ).toBeLessThan(BOUND_MS);
  });

  it("YAML in flow style that nests, repeats and never closes", () => {
    const head = "openapi: 3.0.0\npaths:\n";
    for (const part of ["[", "{", "{a: [", '"', "- [a, ", "x: {b: *c, "])
      expect(
        took(() => readApiDescription(`${head}  /a: ${fill(() => part)}`, HOST)),
        part,
      ).toBeLessThan(BOUND_MS);
    const lines = fill((n) => `  /a${n}: {get: {security: [{b: []}]}}\n`);
    expect(took(() => readApiDescription(head + lines, HOST))).toBeLessThan(BOUND_MS);
    const open = fill((n) => `  /a${n}: {get: {\n`);
    expect(took(() => readApiDescription(head + open, HOST))).toBeLessThan(BOUND_MS);
  });
});
