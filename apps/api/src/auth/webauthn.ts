import { createHash, createPublicKey, verify } from "node:crypto";

// Slice 24b: WebAuthn verification, in-house on node:crypto (D-214). It does what a relying party must do for this
// slice and nothing more: ES256 (P-256) credentials, attestation format `none`, user presence, origin and
// relying-party id, a challenge the caller issued, and a signature counter that does not go back. It never throws on
// input from a client: every failure is `{ ok: false, reason }`.

const MAX_INPUT_BYTES = 8_192;
const MAX_DEPTH = 8;
const FLAG_USER_PRESENT = 0x01;
const FLAG_USER_VERIFIED = 0x04;
const FLAG_ATTESTED = 0x40;
const COSE_ES256 = -7;

export type Failure = { ok: false; reason: string };
const fail = (reason: string): Failure => ({ ok: false, reason });

// --- CBOR (RFC 8949), the part WebAuthn uses: definite lengths only ---------------------------------------------

type CborValue = number | string | Buffer | CborValue[] | Map<CborValue, CborValue>;

class CborError extends Error {}

function readCbor(bytes: Buffer, at: number, depth = 0): [CborValue, number] {
  if (depth > MAX_DEPTH) throw new CborError("too deep");
  const first = bytes[at];
  if (first === undefined) throw new CborError("short");
  const major = first >> 5;
  const info = first & 0x1f;
  let offset = at + 1;
  let length: number;
  if (info < 24) length = info;
  else if (info === 24 || info === 25 || info === 26) {
    const size = info === 24 ? 1 : info === 25 ? 2 : 4;
    if (offset + size > bytes.length) throw new CborError("short");
    length = bytes.readUIntBE(offset, size);
    offset += size;
  } else throw new CborError("unsupported length");

  switch (major) {
    case 0:
      return [length, offset];
    case 1:
      return [-1 - length, offset];
    case 2:
    case 3: {
      if (offset + length > bytes.length) throw new CborError("short");
      const body = bytes.subarray(offset, offset + length);
      return [major === 2 ? Buffer.from(body) : body.toString("utf8"), offset + length];
    }
    case 4: {
      if (length > 64) throw new CborError("long");
      const items: CborValue[] = [];
      for (let i = 0; i < length; i++) {
        const [item, next] = readCbor(bytes, offset, depth + 1);
        items.push(item);
        offset = next;
      }
      return [items, offset];
    }
    case 5: {
      if (length > 64) throw new CborError("long");
      const map = new Map<CborValue, CborValue>();
      for (let i = 0; i < length; i++) {
        const [key, afterKey] = readCbor(bytes, offset, depth + 1);
        const [value, next] = readCbor(bytes, afterKey, depth + 1);
        map.set(key, value);
        offset = next;
      }
      return [map, offset];
    }
    default:
      throw new CborError("unsupported type");
  }
}

function decodeBase64Url(text: string): Buffer | null {
  if (!/^[A-Za-z0-9_-]*$/.test(text) || text.length > MAX_INPUT_BYTES * 2) return null;
  return Buffer.from(text, "base64url");
}

// --- The client data both ceremonies carry -----------------------------------------------------------------------

export interface Expectation {
  /** The challenge the API issued, base64url. */
  challenge: string;
  /** The origin the browser is on, exactly, such as `https://console.example.com`. */
  origin: string;
  /** The relying-party id: the domain the credential is bound to. */
  rpId: string;
  /** Slice 24g: the authenticator must also have verified the person (a PIN, a biometric): sign-in by passkey alone. */
  userVerification?: boolean;
}

function checkClientData(clientDataJSON: string, type: string, expected: Expectation): Failure | Buffer {
  const raw = decodeBase64Url(clientDataJSON);
  if (raw === null || raw.length === 0) return fail("client-data");
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw.toString("utf8"));
  } catch {
    return fail("client-data");
  }
  if (typeof parsed !== "object" || parsed === null) return fail("client-data");
  const data = parsed as Record<string, unknown>;
  if (data.type !== type) return fail("type");
  if (data.challenge !== expected.challenge) return fail("challenge");
  if (data.origin !== expected.origin) return fail("origin");
  if (data.crossOrigin === true) return fail("origin");
  return raw;
}

const rpIdHash = (rpId: string): Buffer => createHash("sha256").update(rpId, "utf8").digest();

/** The 37-byte head of authenticator data: relying-party hash, flags, counter. */
function checkAuthData(authData: Buffer, expected: Expectation): Failure | { flags: number; counter: number } {
  if (authData.length < 37) return fail("authenticator-data");
  if (!authData.subarray(0, 32).equals(rpIdHash(expected.rpId))) return fail("rp-id");
  const flags = authData[32] as number;
  if ((flags & FLAG_USER_PRESENT) === 0) return fail("user-presence");
  if (expected.userVerification === true && (flags & FLAG_USER_VERIFIED) === 0) return fail("user-verification");
  return { flags, counter: authData.readUInt32BE(33) };
}

// --- Registration ------------------------------------------------------------------------------------------------

export interface RegistrationInput {
  clientDataJSON: string;
  attestationObject: string;
}

export type RegistrationResult =
  | {
      ok: true;
      credentialId: string /** The public key as SPKI DER, base64url. */;
      publicKey: string;
      signCount: number;
    }
  | Failure;

export function verifyRegistration(input: RegistrationInput, expected: Expectation): RegistrationResult {
  try {
    const clientData = checkClientData(input.clientDataJSON, "webauthn.create", expected);
    if ("ok" in clientData) return clientData;
    const object = decodeBase64Url(input.attestationObject);
    if (object === null || object.length === 0) return fail("attestation");
    const [attestation] = readCbor(object, 0);
    if (!(attestation instanceof Map)) return fail("attestation");
    if (attestation.get("fmt") !== "none") return fail("format");
    const statement = attestation.get("attStmt");
    if (!(statement instanceof Map) || statement.size !== 0) return fail("format");
    const authData = attestation.get("authData");
    if (!Buffer.isBuffer(authData)) return fail("attestation");
    const head = checkAuthData(authData, expected);
    if ("ok" in head) return head;
    // Attested credential data: 16 bytes of authenticator id, a 2-byte id length, the id, the COSE key.
    if ((head.flags & FLAG_ATTESTED) === 0 || authData.length < 55) return fail("credential-data");
    const idLength = authData.readUInt16BE(53);
    if (idLength < 16 || idLength > 1_023 || 55 + idLength > authData.length) return fail("credential-data");
    const credentialId = authData.subarray(55, 55 + idLength);
    const [cose] = readCbor(authData, 55 + idLength);
    if (!(cose instanceof Map)) return fail("credential-data");
    if (cose.get(3) !== COSE_ES256) return fail("algorithm");
    const x = cose.get(-2);
    const y = cose.get(-3);
    if (cose.get(1) !== 2 || cose.get(-1) !== 1 || !Buffer.isBuffer(x) || !Buffer.isBuffer(y)) return fail("algorithm");
    if (x.length !== 32 || y.length !== 32) return fail("algorithm");
    const key = createPublicKey({
      key: { kty: "EC", crv: "P-256", x: x.toString("base64url"), y: y.toString("base64url") },
      format: "jwk",
    });
    return {
      ok: true,
      credentialId: credentialId.toString("base64url"),
      publicKey: key.export({ type: "spki", format: "der" }).toString("base64url"),
      signCount: head.counter,
    };
  } catch {
    return fail("malformed");
  }
}

// --- Assertion ---------------------------------------------------------------------------------------------------

export interface AssertionInput {
  clientDataJSON: string;
  authenticatorData: string;
  signature: string;
}

export interface AssertionExpectation extends Expectation {
  /** The credential's public key as SPKI DER, base64url, as registration returned it. */
  publicKey: string;
  /** The counter stored from the last use. */
  signCount: number;
}

export type AssertionResult = { ok: true; signCount: number } | Failure;

export function verifyAssertion(input: AssertionInput, expected: AssertionExpectation): AssertionResult {
  try {
    const clientData = checkClientData(input.clientDataJSON, "webauthn.get", expected);
    if ("ok" in clientData) return clientData;
    const authData = decodeBase64Url(input.authenticatorData);
    const signature = decodeBase64Url(input.signature);
    if (authData === null || signature === null || signature.length === 0) return fail("malformed");
    const head = checkAuthData(authData, expected);
    if ("ok" in head) return head;
    const key = createPublicKey({ key: Buffer.from(expected.publicKey, "base64url"), format: "der", type: "spki" });
    const signed = Buffer.concat([authData, createHash("sha256").update(clientData).digest()]);
    if (!verify("sha256", signed, { key, dsaEncoding: "der" }, signature)) return fail("signature");
    // A counter that stays at zero is an authenticator that keeps none; any other must go forward (a clone shows).
    if ((head.counter !== 0 || expected.signCount !== 0) && head.counter <= expected.signCount) return fail("counter");
    return { ok: true, signCount: head.counter };
  } catch {
    return fail("malformed");
  }
}

/** The challenge a client data JSON carries, or null: the caller spends it before verifying. */
export function clientChallenge(clientDataJSON: string): string | null {
  const raw = decodeBase64Url(clientDataJSON);
  if (raw === null) return null;
  try {
    const parsed: unknown = JSON.parse(raw.toString("utf8"));
    const challenge = (parsed as { challenge?: unknown } | null)?.challenge;
    return typeof challenge === "string" ? challenge : null;
  } catch {
    return null;
  }
}
