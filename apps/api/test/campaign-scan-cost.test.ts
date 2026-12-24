import { readApiDescription } from "@antireverse/protocol";
import { describe, expect, it } from "vitest";
import { bodyFacts } from "../src/campaign/body-facts.ts";
import { discoverEndpoints } from "../src/campaign/discover.ts";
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

  it("an object with thousands of fields called password", () => {
    const spelled = (n: number) =>
      [..."password"].map((c, i) => ((n >> i) & 1 ? `${c}-` : c)).join("") + "_".repeat(n >> 8);
    const text = `{${fill((n) => `${n === 0 ? "" : ","}"${spelled(n)}":"abcd"`)}}`;
    expect(took(() => expect(bodyFacts(text, HOST).json).toBe("object"))).toBeLessThan(BOUND_MS);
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
