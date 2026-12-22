// Canaries in use (slices 07 and 36, observe only). A request that uses a decoy key or asks for a decoy route adds the
// signal `canary.touched:<cny id>` to its Event. The decoy value is compared inside the process and never leaves
// it: only the Canary id goes into the signal. Nothing here changes the request or the response, and nothing logs.
//
// A key is used when it is the whole value of a header, a cookie, a query parameter or a field of the body, whatever its
// name, or the credential of an `Authorization` header (Jev whole_value_any_name). A longer text that contains it does
// not count: the key stands in the source of a public bundle, and honest requests quote source.
//
// Every comparison is an exact lookup in a Map built once per applied bundle: the cost does not grow with the
// number of Canaries.
import { types } from "node:util";
import { canonicalPaths, normalisePath } from "./policy/match.ts";
import type { AppliedPolicy } from "./policy/store.ts";

/** Equal to `CANARY_SIGNAL_PREFIX` of the protocol (pinned by a test). */
export const CANARY_SIGNAL_PREFIX = "canary.touched:";
/** Signals of an Event at most. Equal to the bound of `ShieldEventSchema.signals` of the protocol. */
export const SIGNALS_MAX = 32;
/** The length of every decoy key (`CANARY_VALUE_PATTERNS.key` of the protocol, pinned by a test). */
export const KEY_LENGTH = 40;
/** How every decoy key begins. */
const KEY_START = "ak_live_";
/** Values of a parsed body that are looked at. */
const BODY_VALUES_MAX = 1_000;
/** The most bytes a body may declare to be looked at: 100 KB, which is what Express' parsers take unless told otherwise. */
export const BODY_BYTES_MAX = 102_400;
/** Characters of a `Basic` credential that is decoded: a key, a colon and a long name or password, in base64. */
const BASIC_MAX = 1_024;

export interface Signal {
  id: string;
  confidence: number;
}

/**
 * The parts of a request Canaries are read from: headers (names in lower case, as node:http gives them), URL, and what
 * the application's parser made of the body.
 */
export interface CanaryRequest {
  headers?: Record<string, string | string[] | undefined>;
  url?: unknown;
  originalUrl?: unknown;
  body?: unknown;
}

type Keys = AppliedPolicy["canaryKeys"];
/** Adds the signal of a Canary once, up to `SIGNALS_MAX`. */
type Add = (id: string | undefined) => void;

function adder(signals: Signal[]): Add {
  return (id) => {
    if (id === undefined || signals.length >= SIGNALS_MAX) return;
    const signal = CANARY_SIGNAL_PREFIX + id;
    for (let i = 0; i < signals.length; i++) if ((signals[i] as Signal).id === signal) return;
    signals.push({ id: signal, confidence: 1 });
  };
}

/** The Canary whose key `value` is, whole and exactly. */
const canaryOf = (keys: Keys, value: string): string | undefined =>
  value.length === KEY_LENGTH ? keys.get(value) : undefined;

const isSpace = (code: number): boolean => code === 32 || code === 9;

/**
 * An `Authorization` header: a scheme, one or more spaces or tabs, and the credential up to trailing ones. The
 * credential is the key, or for `Basic` (in any case, RFC 9110) the user name or the password is.
 */
function readAuthorization(keys: Keys, value: string, add: Add): void {
  let end = value.length;
  while (end > 0 && isSpace(value.charCodeAt(end - 1))) end -= 1;
  let at = 0;
  while (at < end && !isSpace(value.charCodeAt(at))) at += 1;
  const scheme = at;
  while (at < end && isSpace(value.charCodeAt(at))) at += 1;
  if (scheme === 0 || at >= end) return;
  const credential = value.slice(at, end);
  add(canaryOf(keys, credential));
  if (scheme !== 5 || credential.length > BASIC_MAX || value.slice(0, scheme).toLowerCase() !== "basic") return;
  const pair = Buffer.from(credential, "base64").toString("latin1");
  const colon = pair.indexOf(":");
  add(canaryOf(keys, colon === -1 ? pair : pair.slice(0, colon)));
  if (colon !== -1) add(canaryOf(keys, pair.slice(colon + 1)));
}

/** A `Cookie` header: the value of each cookie, without the quotes it may stand in. */
function readCookies(keys: Keys, header: string, add: Add): void {
  if (!header.includes(KEY_START)) return;
  for (const cookie of header.split(";")) {
    const equals = cookie.indexOf("=");
    if (equals === -1) continue;
    const value = cookie.slice(equals + 1).trim();
    add(canaryOf(keys, value.length > 1 && value.startsWith('"') && value.endsWith('"') ? value.slice(1, -1) : value));
  }
}

/**
 * `text` with A-Z in lower case and every other character as it is; `text` itself when it has no upper-case
 * letter. ASCII only, as Rules compare: `toLowerCase` would also fold characters such as the Kelvin sign into `k`.
 */
function asciiLower(text: string): string {
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code >= 65 && code <= 90) return text.replace(/[A-Z]+/g, (run) => run.toLowerCase());
  }
  return text;
}

/** The query string of the request target, without `?`, or undefined. */
function queryOf(request: CanaryRequest): string | undefined {
  const url = typeof request.originalUrl === "string" ? request.originalUrl : request.url;
  if (typeof url !== "string") return undefined;
  const at = url.indexOf("?");
  if (at === -1) return undefined;
  const hash = url.indexOf("#", at);
  return hash === -1 ? url.slice(at + 1) : url.slice(at + 1, hash);
}

/**
 * The Canary signals of one request under `policy` when it arrives, deduplicated, at most `SIGNALS_MAX`: keys in the
 * order of the headers, then of the query, then the route. `path` is the path Rules are matched against (without the
 * query string under Express; the request URL without Express). Empty, without allocating a lookup, when the
 * Policy has no Canaries. Never throws on input it cannot read: that part matches nothing.
 */
export function canarySignals(
  policy: Pick<AppliedPolicy, "canaryKeys" | "canaryRoutes">,
  request: CanaryRequest,
  path: string,
): Signal[] {
  const signals: Signal[] = [];
  const keys = policy.canaryKeys;
  const routes = policy.canaryRoutes;
  if (keys.size === 0 && routes.size === 0) return signals;
  const add = adder(signals);

  if (keys.size > 0) {
    const headers = request.headers;
    if (headers !== undefined && headers !== null) {
      for (const name in headers) {
        const value = headers[name];
        if (typeof value !== "string" || value.length < KEY_LENGTH) continue;
        add(canaryOf(keys, value));
        if (name === "authorization") readAuthorization(keys, value, add);
        else if (name === "cookie") readCookies(keys, value, add);
      }
    }
    const query = queryOf(request);
    if (query !== undefined && query.length > KEY_LENGTH) {
      for (const value of new URLSearchParams(query).values()) add(canaryOf(keys, value));
    }
  }

  // Routes match without regard to ASCII case, as Rules do and as Express routes by default (Jev: case_insensitive,
  // 1.0): decoy routes are lower case, so each form is lower-cased before the lookup. Keys stay exact.
  if (routes.size > 0 && typeof path === "string") {
    const normalised = normalisePath(path);
    const id = routes.get(asciiLower(normalised));
    if (id !== undefined) {
      add(id);
    } else {
      // Decoded and dot-resolved forms: the slice-02 path forms Rules are matched against. Only a path that is not
      // canonical has any.
      const forms = canonicalPaths(normalised);
      for (let i = 0; i < forms.length; i++) {
        const found = routes.get(asciiLower(forms[i] as string));
        if (found !== undefined) add(found);
      }
    }
  }
  return signals;
}

/**
 * `signals` and those of the decoy keys that are values of the body, as the application's parser left it on
 * `request.body` (Jev parsed_body_at_close). Read when the response closes. No code of the application runs: only own
 * data properties of plain objects and arrays are read, never a getter, a Proxy or an object of a class. At most
 * `BODY_VALUES_MAX` values are looked at, level by level, so that a long list does not hide the fields beside it.
 *
 * JavaScript lists all names of an object before it gives the first, so that the bound in values does not bound the
 * time: a million numeric names take longer to list than to parse. Hence only a body of known, small size is looked at
 * (Jev declared_small_only). What the application itself puts on `request.body` has no such bound.
 */
export function bodyCanarySignals(
  policy: Pick<AppliedPolicy, "canaryKeys">,
  request: Pick<CanaryRequest, "headers" | "body">,
  signals: Signal[],
): Signal[] {
  const keys = policy.canaryKeys;
  if (keys.size === 0 || !isSmall(request.headers)) return signals;
  const all = [...signals];
  const add = adder(all);
  const containers: object[] = [];
  const look = (value: unknown): void => {
    if (typeof value === "string") add(canaryOf(keys, value));
    else if (isPlain(value)) containers.push(value);
  };
  look(Object.getOwnPropertyDescriptor(request, "body")?.value);
  let left = BODY_VALUES_MAX;
  for (let i = 0; i < containers.length && left > 0; i++) {
    const container = containers[i] as object;
    if (Array.isArray(container)) {
      for (let n = 0; n < container.length && left-- > 0; n++)
        look(Object.getOwnPropertyDescriptor(container, n)?.value);
      continue;
    }
    for (const name in container) {
      if (left-- <= 0) break;
      look(Object.getOwnPropertyDescriptor(container, name)?.value);
    }
  }
  return all;
}

/** Whether the body declares its size, at most `BODY_BYTES_MAX`, and is not compressed: then that size is not its own. */
function isSmall(headers: CanaryRequest["headers"]): boolean {
  const encoding = headers?.["content-encoding"];
  if (encoding && String(encoding).toLowerCase() !== "identity") return false;
  return Number(headers?.["content-length"]) <= BODY_BYTES_MAX;
}

/** An object as a parser makes it: no Proxy, no class. */
function isPlain(value: unknown): value is object {
  if (typeof value !== "object" || value === null || types.isProxy(value)) return false;
  const prototype: unknown = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === Array.prototype || prototype === null;
}
