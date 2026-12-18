import { describe, expect, it } from "vitest";
import { verifyAssertion, verifyRegistration } from "../src/auth/webauthn.ts";
import { softwareAuthenticator } from "./webauthn-fixtures.ts";

// Slice 24b: WebAuthn verification, in-house on node:crypto. Each rule has a test that breaks only that rule.

const RP = "console.example.com";
const ORIGIN = "https://console.example.com";
const CHALLENGE = Buffer.from("0123456789abcdef0123456789abcdef").toString("base64url");
const expectation = { challenge: CHALLENGE, origin: ORIGIN, rpId: RP };

describe("registration", () => {
  it("accepts an ES256 credential with attestation none and returns its id, key and counter", () => {
    const device = softwareAuthenticator(RP, ORIGIN);
    const result = verifyRegistration(device.register(CHALLENGE), expectation);
    expect(result).toMatchObject({ ok: true, credentialId: device.id, signCount: 0 });
    expect((result as { publicKey: string }).publicKey.length).toBeGreaterThan(60);
  });

  it.each([
    ["a wrong challenge", { challenge: "AAAA" }, "challenge"],
    ["another origin", { origin: "https://evil.example.com" }, "origin"],
    ["another relying party", { rpId: "evil.example.com" }, "rp-id"],
    ["a wrong ceremony type", { type: "webauthn.get" }, "type"],
    ["no user presence", { flags: 0x40 }, "user-presence"],
    ["no attested credential data", { flags: 0x01 }, "credential-data"],
    ["an attestation format other than none", { fmt: "packed" }, "format"],
    ["an algorithm other than ES256", { alg: -257 }, "algorithm"],
  ])("refuses %s", (_name, options, reason) => {
    const device = softwareAuthenticator(RP, ORIGIN);
    const expected = "challenge" in options ? { ...expectation, challenge: CHALLENGE } : expectation;
    const given =
      "challenge" in options ? device.register(options.challenge as string) : device.register(CHALLENGE, options);
    expect(verifyRegistration(given, expected)).toEqual({ ok: false, reason });
  });

  it("refuses input that is not base64url CBOR without throwing", () => {
    expect(verifyRegistration({ clientDataJSON: "!!", attestationObject: "!!" }, expectation)).toMatchObject({
      ok: false,
    });
    expect(verifyRegistration({ clientDataJSON: "e30", attestationObject: "oA" }, expectation)).toMatchObject({
      ok: false,
    });
  });
});

describe("assertion", () => {
  function enrolled() {
    const device = softwareAuthenticator(RP, ORIGIN);
    const registered = verifyRegistration(device.register(CHALLENGE), expectation);
    if (!registered.ok) throw new Error("registration failed");
    return { device, publicKey: registered.publicKey };
  }

  it("accepts a signed assertion and returns the new counter", () => {
    const { device, publicKey } = enrolled();
    const result = verifyAssertion(device.assert(CHALLENGE), { ...expectation, publicKey, signCount: 0 });
    expect(result).toEqual({ ok: true, signCount: 1 });
  });

  it.each([
    ["a signature of another key", { forge: true }, "signature"],
    ["another origin", { origin: "https://evil.example.com" }, "origin"],
    ["another relying party", { rpId: "evil.example.com" }, "rp-id"],
    ["a wrong ceremony type", { type: "webauthn.create" }, "type"],
    ["no user presence", { flags: 0x00 }, "user-presence"],
  ])("refuses %s", (_name, options, reason) => {
    const { device, publicKey } = enrolled();
    expect(verifyAssertion(device.assert(CHALLENGE, options), { ...expectation, publicKey, signCount: 0 })).toEqual({
      ok: false,
      reason,
    });
  });

  it("refuses another challenge", () => {
    const { device, publicKey } = enrolled();
    expect(verifyAssertion(device.assert("AAAA"), { ...expectation, publicKey, signCount: 0 })).toEqual({
      ok: false,
      reason: "challenge",
    });
  });

  it("refuses a counter that did not go forward, unless both are zero", () => {
    const { device, publicKey } = enrolled();
    expect(
      verifyAssertion(device.assert(CHALLENGE, { counter: 5 }), { ...expectation, publicKey, signCount: 5 }),
    ).toEqual({ ok: false, reason: "counter" });
    expect(
      verifyAssertion(device.assert(CHALLENGE, { counter: 0 }), { ...expectation, publicKey, signCount: 0 }),
    ).toEqual({ ok: true, signCount: 0 });
  });

  it("refuses a malformed assertion without throwing", () => {
    const { publicKey } = enrolled();
    expect(
      verifyAssertion(
        { clientDataJSON: "x", authenticatorData: "y", signature: "z" },
        { ...expectation, publicKey, signCount: 0 },
      ),
    ).toMatchObject({ ok: false });
  });
});
