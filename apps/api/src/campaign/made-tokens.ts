// Tokens that the scanner writes itself (slice 63), to see whether a target accepts one that nobody signed, or one
// signed with a secret that everyone can look up. They say what the token of test account A says, byte for byte: only
// the header and the signature are other ones, so whoever accepts one signs in the test account and nobody else.
import { createHmac } from "node:crypto";
import type { MadeTokenUse } from "@antireverse/protocol";
import { KNOWN_SECRETS } from "./known-secrets.ts";

/** A signed JSON Web Token: its header and what it says, then the signature. */
export const JWT = /^(([\w-]{8,})\.([\w-]{2,}))\.([\w-]{16,})$/;
/** The same without a signature. */
const NO_SIGNATURE = /^(([\w-]{8,})\.([\w-]{2,}))\.$/;
/** The ways to sign with a secret that both sides know. */
const SHARED: Readonly<Record<string, string>> = { HS256: "sha256", HS384: "sha384", HS512: "sha512" };

const encoded = (text: string): string => Buffer.from(text).toString("base64url");

interface Token {
  readonly head: string;
  readonly header: Readonly<Record<string, unknown>> & { readonly alg: string };
  readonly claims: string;
  /** What is signed. */
  readonly said: string;
  readonly signature: string;
}

/** A token with a header that says how it is signed, or that it is not, or null. */
function tokenOf(text: string): Token | null {
  const [, said = "", first = "", claims = "", signature = ""] = JWT.exec(text) ?? NO_SIGNATURE.exec(text) ?? [];
  if (said === "") return null;
  try {
    const head = Buffer.from(first, "base64url").toString();
    const header: unknown = JSON.parse(head);
    if (typeof header !== "object" || header === null || Array.isArray(header)) return null;
    if (!("alg" in header) || typeof header.alg !== "string") return null;
    if (signature === "" && !/^none$/i.test(header.alg)) return null;
    return { head, header: { ...header, alg: header.alg }, claims, said, signature };
  } catch {
    return null;
  }
}

/** A secret as programs read it: the text itself, or what it means in Base64, also as an old Java library cuts it. */
function* keysOf(secret: string): Generator<Buffer> {
  yield Buffer.from(secret);
  yield Buffer.from(secret, "base64");
  const signs = secret.replace(/[^A-Za-z0-9+/]/g, "");
  yield Buffer.from(signs.slice(0, signs.length - (signs.length % 4)), "base64");
}
const KNOWN_KEYS: readonly { word: string; key: Buffer }[] = [
  ...new Map(
    KNOWN_SECRETS.flatMap((word) => [...keysOf(word)].map((key) => [key.toString("hex"), { word, key }] as const)),
  ).values(),
];

const signed = (said: string, key: Buffer, hash: string): string =>
  createHmac(hash, key).update(said).digest("base64url");

/** The same header to whoever reads it, and other bytes: a token with it is none that the target gave out. */
const respaced = (head: string): string => head.replace(/\}\s*$/, " }");

/** What the scanner makes of one token of A's. No request tells it. */
export interface TokenMaker {
  /** The well-known secret that signs the token, or null. */
  readonly word: string | null;
  /** It is signed with another secret that two sides share. */
  readonly ownSecret: boolean;
  /** A token that says the same, or null: there is none of this kind that is not A's own. */
  make(use: MadeTokenUse): string | null;
}

/** Null: it is no JSON Web Token. */
export function tokenMaker(text: string): TokenMaker | null {
  const token = tokenOf(text);
  if (token === null) return null;
  const { head, header, claims, said, signature } = token;
  const hash = Object.hasOwn(SHARED, header.alg) ? (SHARED[header.alg] as string) : null;
  const known = hash === null ? undefined : KNOWN_KEYS.find(({ key }) => signed(said, key, hash) === signature);
  const says = (alg: string): string =>
    `${encoded(alg === header.alg ? respaced(head) : JSON.stringify({ ...header, alg }))}.${claims}.`;
  return {
    word: known?.word ?? null,
    ownSecret: hash !== null && known === undefined,
    make(use) {
      if (use === "unsigned") return says("none");
      if (use === "unsigned_mixed") return says("nOnE");
      if (use === "signature_removed") return signature === "" ? null : `${said}.`;
      if (hash === null || known === undefined) return null;
      const mine = `${encoded(respaced(head))}.${claims}`;
      return `${mine}.${signed(mine, known.key, hash)}`;
    },
  };
}
