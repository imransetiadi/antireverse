import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";

// Slice 24b: a software authenticator for tests. It builds what a browser hands the API: a registration (attestation
// object with format `none`) and assertions, signed with ES256. Options let a test break one rule at a time.

const b64 = (bytes: Uint8Array): string => Buffer.from(bytes).toString("base64url");

function cborHead(major: number, length: number): Buffer {
  if (length < 24) return Buffer.from([(major << 5) | length]);
  if (length < 256) return Buffer.from([(major << 5) | 24, length]);
  return Buffer.from([(major << 5) | 25, length >> 8, length & 0xff]);
}

type Cbor = number | string | Uint8Array | Map<Cbor, Cbor> | Cbor[];

/** A small CBOR encoder: integers, text, bytes, arrays, maps. */
export function cbor(value: Cbor): Buffer {
  if (typeof value === "number") {
    return value >= 0 ? cborHead(0, value) : cborHead(1, -1 - value);
  }
  if (typeof value === "string") {
    const text = Buffer.from(value, "utf8");
    return Buffer.concat([cborHead(3, text.length), text]);
  }
  if (value instanceof Uint8Array) return Buffer.concat([cborHead(2, value.length), value]);
  if (value instanceof Map) {
    const parts: Buffer[] = [cborHead(5, value.size)];
    for (const [k, v] of value) parts.push(cbor(k), cbor(v));
    return Buffer.concat(parts);
  }
  return Buffer.concat([cborHead(4, value.length), ...value.map(cbor)]);
}

export interface SoftwareAuthenticator {
  /** The credential id, base64url. */
  id: string;
  rpId: string;
  origin: string;
  counter: number;
  register(
    challenge: string,
    options?: RegisterOptions,
  ): { id: string; clientDataJSON: string; attestationObject: string };
  assert(
    challenge: string,
    options?: AssertOptions,
  ): { id: string; clientDataJSON: string; authenticatorData: string; signature: string };
}

export interface RegisterOptions {
  type?: string;
  origin?: string;
  rpId?: string;
  flags?: number;
  fmt?: string;
  alg?: number;
}

export interface AssertOptions {
  type?: string;
  origin?: string;
  rpId?: string;
  flags?: number;
  counter?: number;
  /** Sign with another key: a forged assertion. */
  forge?: boolean;
}

export function softwareAuthenticator(rpId: string, origin: string): SoftwareAuthenticator {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const other = generateKeyPairSync("ec", { namedCurve: "prime256v1" }).privateKey;
  const jwk = publicKey.export({ format: "jwk" });
  const credentialId = randomBytes(32);
  const clientData = (type: string, challenge: string, at: string) =>
    Buffer.from(JSON.stringify({ type, challenge, origin: at, crossOrigin: false }), "utf8");
  const self: SoftwareAuthenticator = {
    id: b64(credentialId),
    rpId,
    origin,
    counter: 0,
    register(challenge, options = {}) {
      const rpHash = createHash("sha256")
        .update(options.rpId ?? rpId)
        .digest();
      const counter = Buffer.alloc(4);
      const coseKey = cbor(
        new Map<Cbor, Cbor>([
          [1, 2],
          [3, options.alg ?? -7],
          [-1, 1],
          [-2, Buffer.from(jwk.x as string, "base64url")],
          [-3, Buffer.from(jwk.y as string, "base64url")],
        ]),
      );
      const idLength = Buffer.from([credentialId.length >> 8, credentialId.length & 0xff]);
      const authData = Buffer.concat([
        rpHash,
        Buffer.from([options.flags ?? 0x41]),
        counter,
        Buffer.alloc(16),
        idLength,
        credentialId,
        coseKey,
      ]);
      const attestation = cbor(
        new Map<Cbor, Cbor>([
          ["fmt", options.fmt ?? "none"],
          ["attStmt", new Map()],
          ["authData", authData],
        ]),
      );
      return {
        id: self.id,
        clientDataJSON: b64(clientData(options.type ?? "webauthn.create", challenge, options.origin ?? origin)),
        attestationObject: b64(attestation),
      };
    },
    assert(challenge, options = {}) {
      self.counter = options.counter ?? self.counter + 1;
      const counter = Buffer.alloc(4);
      counter.writeUInt32BE(self.counter);
      const authData = Buffer.concat([
        createHash("sha256")
          .update(options.rpId ?? rpId)
          .digest(),
        Buffer.from([options.flags ?? 0x01]),
        counter,
      ]);
      const data = clientData(options.type ?? "webauthn.get", challenge, options.origin ?? origin);
      const signature = sign("sha256", Buffer.concat([authData, createHash("sha256").update(data).digest()]), {
        key: options.forge === true ? other : privateKey,
        dsaEncoding: "der",
      });
      return { id: self.id, clientDataJSON: b64(data), authenticatorData: b64(authData), signature: b64(signature) };
    },
  };
  return self;
}
