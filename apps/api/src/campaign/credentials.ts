// The credentials of a Campaign's test accounts (slice 55), as its request gate holds them. They come from the launch
// through the runner's memory and leave this module in one way only: as the header of a request that the gate sends
// to the pinned address of the Target. What the target answers goes through `mask` before anything reads it, so that
// a credential it repeats gets into no Finding, no log row and no path that is asked for next.
import { randomInt } from "node:crypto";
import {
  CAMPAIGN_ACCOUNT_LIMITS,
  CAMPAIGN_ACCOUNT_NAMES,
  type CampaignAccount,
  type CampaignAccountName,
  type CampaignAccountUse,
  CREDENTIAL_SCHEME,
  campaignSecrets,
  cookiesOf,
  MADE_TOKEN_USES,
  type MadeTokenUse,
} from "@antireverse/protocol";
import { JWT, tokenMaker } from "./made-tokens.ts";

export const CREDENTIAL_MASK = "[credential]";

/** What the scanner knows of the accounts when it starts: nothing that signs in. */
export interface AccountsGiven {
  /** How many were given. */
  readonly given: number;
  /** The credential of A has a copy that is not valid and is no password. */
  readonly changed: boolean;
  /** The name of the header that signs A in. */
  readonly header: string;
  /** The tokens that Airverse wrote and that say what A's says (slice 63). None: A has no JSON Web Token. */
  readonly tokens: readonly MadeTokenUse[];
  /** No other value was changed with one of them, so that a refusal is one of the token. */
  readonly alone: boolean;
  /** A's token is signed with a secret that two sides share, and that is no well-known one. */
  readonly ownSecret: boolean;
}

export interface CampaignCredentials {
  readonly names: readonly CampaignAccountName[];
  given(): AccountsGiven;
  /** The header that signs in as `use`, or null: no such account, no copy or token of this kind, or dropped. */
  header(use: CampaignAccountUse): readonly [name: string, value: string] | null;
  /** The bytes of an answer without the credentials: everything else stays as it is. */
  mask(body: Buffer): Buffer;
  maskHeaders<T extends Record<string, string | string[] | undefined>>(headers: T): T;
  /** The Campaign ended: nothing is given any more. */
  drop(): void;
}

/** Schemes whose value holds a password, or is made of one. */
const PASSWORD_SCHEME = /^(?:basic|digest|negotiate|ntlm|hawk|aws4-hmac-sha256)$/i;
/** Letters and digits a value needs before a random one in its place cannot be right by chance. */
const RANDOM_MIN = 8;

const oneOf = (characters: string): string => characters[randomInt(characters.length)] as string;
/** Another text of the same shape: a letter for a letter, a digit for a digit. */
const scrambled = (text: string): string =>
  text.replace(/[a-z]|[A-Z]|\d/g, (c) =>
    oneOf(/\d/.test(c) ? "0123456789" : c < "a" ? "ABCDEFGHIJKLMNOPQRSTUVWXYZ" : "abcdefghijklmnopqrstuvwxyz"),
  );

/** A token that is not valid, of the shape of this one: a JWT keeps what it says and loses its signature. */
function changedToken(token: string): string | null {
  const jwt = JWT.exec(token);
  const keep = jwt === null ? "" : `${jwt[1]}.`;
  const rest = jwt === null ? token : (jwt[4] as string);
  if (rest.replace(/[^A-Za-z0-9]/g, "").length < RANDOM_MIN) return null;
  for (;;) {
    const other = scrambled(rest);
    if (other !== rest) return keep + other;
  }
}

/** Values that say how a page is shown and nobody's session: `dark`, `en-US`, `1`. */
const ORDINARY = /^(?:[a-z]{0,14}|[a-z]{2}[-_][a-z]{2}|\d{1,3})$/i;

/**
 * The value with every token in it replaced, or null where a copy would be a wrong password (D-394): by what `made`
 * gives for it, else by a changed one. Null too where `made` gives nothing for any.
 */
function copyOf({ header, value }: CampaignAccount, made?: (token: string) => string | null): string | null {
  let any = false;
  const other = (token: string): string | null => {
    const mine = made?.(token) ?? null;
    any ||= mine !== null;
    return mine ?? changedToken(token);
  };
  const done = (copy: string | null): string | null => (made === undefined || any ? copy : null);
  if (header === "cookie") {
    let changed = false;
    const pairs: string[] = [];
    for (const cookie of cookiesOf(value)) {
      const copy = other(cookie.value);
      // It may be the session: a copy with it is a valid one.
      if (copy === null && !ORDINARY.test(cookie.value)) return null;
      changed ||= copy !== null;
      pairs.push(`${cookie.name}=${copy ?? cookie.value}`);
    }
    return done(changed ? pairs.join("; ") : null);
  }
  const scheme = CREDENTIAL_SCHEME.exec(value);
  if (scheme === null) return done(other(value));
  if (PASSWORD_SCHEME.test(scheme[1] as string)) return null;
  const token = other(scheme[2] as string);
  return done(token === null ? null : `${scheme[1]} ${token}`);
}

/** The tokens in a value: the only one, or those of its cookies. */
const tokensOf = ({ header, value }: CampaignAccount): string[] =>
  header === "cookie" ? cookiesOf(value).map((cookie) => cookie.value) : [CREDENTIAL_SCHEME.exec(value)?.[2] ?? value];

const HEX = /^[0-9a-f]+$/;
const hexAt = (text: string, from: number, digits: number): number => {
  const said = text.slice(from, from + digits).toLowerCase();
  return said.length === digits && HEX.test(said) ? Number.parseInt(said, 16) : -1;
};
const ENTITY = /&(?:#(?:0{0,6}(\d{1,5})|x0{0,6}([0-9a-f]{1,4}))|(amp|lt|gt|quot|apos));/iy;
const NAMED: Readonly<Record<string, string>> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" };

/** The character written at `at` and where what follows it begins, or null: it is there as it is. */
function writtenAt(text: string, at: number): readonly [code: number, next: number] | null {
  const first = text[at];
  if (first === "%") {
    // Also when it was written twice: `%252B`.
    let from = at + 1;
    while (text.startsWith("25", from) && hexAt(text, from + 2, 2) !== -1) from += 2;
    const code = hexAt(text, from, 2);
    return code === -1 ? null : [code, from + 2];
  }
  if (first === "\\") {
    let from = at + 1;
    while (text[from] === "\\") from += 1;
    const next = text[from];
    const digits = next === "u" ? 4 : next === "x" ? 2 : 0;
    const code = digits === 0 ? -1 : hexAt(text, from + 1, digits);
    if (code !== -1) return [code, from + 1 + digits];
    // `\/` and `\"` are their second character; of any other one, however long the row, one is left.
    return next !== undefined && /[^\w\\]/.test(next) ? [next.charCodeAt(0), from + 1] : [0x5c, from];
  }
  if (first !== "&") return null;
  ENTITY.lastIndex = at;
  const entity = ENTITY.exec(text);
  if (entity === null) return null;
  const named = entity[3] === undefined ? undefined : NAMED[entity[3].toLowerCase()];
  const code = named?.charCodeAt(0) ?? Number.parseInt(entity[1] ?? (entity[2] as string), entity[1] ? 10 : 16);
  return [code, ENTITY.lastIndex];
}

/**
 * A text as it reads once the ways in which JSON, addresses and pages write a character are undone, in small letters,
 * one character for a byte. `from` and `to`: where each character of it stands in the text. One pass.
 */
function plainOf(text: string): { text: string; from: Uint32Array; to: Uint32Array } {
  const out = Buffer.allocUnsafe(text.length);
  const from = new Uint32Array(text.length);
  const to = new Uint32Array(text.length);
  let size = 0;
  for (let at = 0; at < text.length; ) {
    const code = text.charCodeAt(at);
    // `%`, `\`, `&`
    const written = code === 0x25 || code === 0x5c || code === 0x26 ? writtenAt(text, at) : null;
    const next = written?.[1] ?? at + 1;
    const char = written?.[0] ?? code;
    // A character that was written out is more than one byte of the answer; a byte of the answer is one.
    const bytes =
      written === null || char < 0x80 || text[at] === "%" ? [char & 0xff] : Buffer.from(String.fromCharCode(char));
    for (const byte of bytes) {
      out[size] = byte >= 0x41 && byte <= 0x5a ? byte + 32 : byte;
      from[size] = at;
      to[size] = next;
      size += 1;
    }
    at = next;
  }
  return { text: out.toString("latin1", 0, size), from, to };
}

/** So many characters in a row of a credential are the credential, wherever they stand. */
const PIECE = 12;
const MIN = CAMPAIGN_ACCOUNT_LIMITS.valueMin;

/** The texts that must not be seen of an account, and the ways a target may have made another text of them. */
function secretsOf({ header, value }: CampaignAccount): string[] {
  return campaignSecrets(header, value).secrets.flatMap((secret) => {
    // The first part of a JWT says how it is signed: many have the same.
    const own = secret.startsWith("eyJ") && secret.includes(".") ? secret.slice(secret.indexOf(".") + 1) : secret;
    const bytes = Buffer.from(secret, "latin1");
    const out = [own, bytes.toString("base64").replace(/=+$/, ""), bytes.toString("base64url")];
    if (/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(secret)) out.push(secret.replaceAll("-", ""));
    // A password in the character set of old browsers comes back in that of today's.
    if (/[\x80-\xff]/.test(secret)) out.push(Buffer.from(secret, "utf8").toString("latin1"));
    // Short ones inside it, between signs: `17|…`, `token="…"`. Longer ones are found as a piece of it.
    out.push(
      ...secret.split(/[^\w+/-]+/).filter((part) => part.length < PIECE && /[a-z]/i.test(part) && /\d/.test(part)),
    );
    return out;
  });
}

export function createCredentials(accounts: readonly CampaignAccount[]): CampaignCredentials {
  const headers = new Map<CampaignAccountUse, readonly [string, string]>();
  /** What is masked, by its length: every piece of a credential, and shorter ones as they are. */
  const pieces = new Map<number, Set<string>>();
  /** The beginnings of credentials, by their length: an answer may have been cut in the middle of one. */
  const beginnings = new Map<number, Set<string>>();
  const add = (to: Map<number, Set<string>>, piece: string): void => {
    const same = to.get(piece.length);
    if (same === undefined) to.set(piece.length, new Set([piece]));
    else same.add(piece);
  };
  const hide = (secret: string): void => {
    const { text } = plainOf(secret);
    if (text.length < MIN) return;
    const size = Math.min(PIECE, text.length);
    for (let at = 0; at + size <= text.length; at++) add(pieces, text.slice(at, at + size));
    for (let length = MIN; length < size; length++) add(beginnings, text.slice(0, length));
  };
  CAMPAIGN_ACCOUNT_NAMES.forEach((name, index) => {
    const account = accounts[index];
    if (account === undefined) return;
    headers.set(name, [account.header, account.value]);
    secretsOf(account).forEach(hide);
  });
  const first = accounts[0];
  const makers = new Map((first === undefined ? [] : tokensOf(first)).map((token) => [token, tokenMaker(token)]));
  if (first !== undefined)
    for (const use of ["changed", ...MADE_TOKEN_USES] as const) {
      const value = copyOf(first, use === "changed" ? undefined : (token) => makers.get(token)?.make(use) ?? null);
      if (value === null) continue;
      headers.set(use, [first.header, value]);
      secretsOf({ ...first, value }).forEach(hide);
    }
  // A shorter one is a word that stands in many answers: `password`.
  for (const maker of makers.values()) if ((maker?.word?.length ?? 0) >= PIECE) hide(maker?.word as string);
  const tokens = MADE_TOKEN_USES.filter((use) => headers.has(use));
  const known: AccountsGiven = {
    given: Math.min(accounts.length, CAMPAIGN_ACCOUNT_NAMES.length),
    changed: headers.has("changed"),
    header: first?.header ?? "",
    tokens,
    alone: [...makers].every(([token, maker]) =>
      maker === null ? changedToken(token) === null : tokens.every((use) => maker.make(use) !== null),
    ),
    ownSecret: tokens.length > 0 && !tokens.includes("known_secret") && [...makers.values()].some((m) => m?.ownSecret),
  };
  /** `text` without them. The work is the length of the text, whatever is in it and in the credentials. */
  function clean(text: string): string {
    const plain = plainOf(text);
    const length = plain.text.length;
    const found: [start: number, end: number][] = [];
    const mark = (start: number, end: number): void => {
      const last = found.at(-1);
      if (last === undefined || start > last[1]) found.push([start, end]);
      else if (end > last[1]) last[1] = end;
    };
    const sizes = [...pieces].sort(([a], [b]) => b - a);
    for (let at = 0; at + MIN <= length; at++)
      for (const [size, some] of sizes)
        if (at + size <= length && some.has(plain.text.slice(at, at + size))) {
          mark(at, at + size);
          break;
        }
    for (const [size, some] of [...beginnings].sort(([a], [b]) => b - a))
      if (size <= length && some.has(plain.text.slice(length - size))) {
        mark(length - size, length);
        break;
      }
    if (found.length === 0) return text;
    let out = "";
    let at = 0;
    for (const [start, end] of found) {
      out += text.slice(at, plain.from[start]) + CREDENTIAL_MASK;
      at = plain.to[end - 1] as number;
    }
    return out + text.slice(at);
  }

  return {
    names: CAMPAIGN_ACCOUNT_NAMES.filter((name) => headers.has(name)),
    given: () => known,
    header: (use) => headers.get(use) ?? null,
    mask(body) {
      // One character for one byte: what is not a credential comes out as it went in, whatever it is.
      const text = body.toString("latin1");
      const out = clean(text);
      return out === text ? body : Buffer.from(out, "latin1");
    },
    maskHeaders(given) {
      const out: Record<string, string | string[] | undefined> = {};
      for (const [name, value] of Object.entries(given))
        out[name] = Array.isArray(value) ? value.map(clean) : value === undefined ? undefined : clean(value);
      return out as typeof given;
    },
    drop: () => headers.clear(),
  };
}
