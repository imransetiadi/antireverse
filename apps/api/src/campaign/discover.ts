// Where the scanner (slice 52) learns endpoints from an answer of the target: links and forms of a page, paths in JSON,
// calls in a script, robots.txt and the sitemap. (An API description is read before the redaction: body-facts.ts.)
//
// Everything else is read from REDACTED text — the body, the paths the facts kept of a JSON body, a redirect's address:
// a path with a token in it is masked there, is then no canonical path and is not requested, so that it does not reach
// the request log either, and an invitation or a sign-in link is not used up. Only this host, only canonical paths,
// only bounded patterns, each part of a page read once: a page of 512 KB of open forms costs what it is long. What
// comes out are proposals: the scanner's rules and the request gate judge each one.
import { CAMPAIGN_SCAN_LIMITS, canonicalCampaignPath, mediaTypeToken, scanGuards } from "@antireverse/protocol";
import { PREFIXED_ID } from "./body-facts.ts";
import type { GateHeld } from "./gate.ts";
import { linkCandidates, sameHostLink } from "./links.ts";
import { redactText } from "./redact.ts";

export interface FoundEndpoint {
  path: string;
  query?: { name: string; value?: string }[];
  source: "link" | "script";
  /** A part of the path is the scanner's: the script has a variable there. */
  filled?: true;
}

export interface Discovered {
  endpoints: FoundEndpoint[];
  /** Scripts of this host, to be read for more. */
  scripts: string[];
  /** Paths that are named like an API description. */
  descriptions: string[];
}

const FOUND_MAX = CAMPAIGN_SCAN_LIMITS.endpointsMax;
const SCRIPT = /\.m?js$/i;
const DESCRIPTION =
  /(?:^|\/)(?:openapi|swagger|api-docs|docs-json|api-json)(?:[-_.][a-z0-9]{1,10})?(?:\.(?:json|ya?ml))?$/i;
/** Files that are not endpoints. */
const ASSET =
  /\.(?:css|map|png|jpe?g|gif|svg|ico|webp|avif|bmp|woff2?|ttf|otf|eot|mp[34]|webm|ogg|wav|pdf|zip|gz|tgz|rar|7z|exe|dmg|apk|wasm|webmanifest)$/i;
/** A segment that says that a path in a script is an API's and not a page's of the same application. */
const API_SEGMENT = /^(?:api|apis|rest|graphql|gql|v\d{1,2}|rpc|internal|backend)$/i;

const CALL =
  /(?:\.(get|post|put|patch|delete|head|request)|(fetch))?(\([ \t\r\n]{0,8})?(["'`])((?:https:\/\/[A-Za-z0-9.-]{1,253})?\/[^"'`\s<>\\]{0,300})\4/gi;
/** Texts of a script that look like a path: how many of one answer are looked at. */
const CALLS_MAX = 5000;
const BASE_URL = /base_?url["']?[ \t]{0,4}[:=][ \t]{0,4}["'`]([^"'`\s<>\\]{1,300})["'`]/i;
const FORM = /<form\b([^<>]{0,1000})>/gi;
/** Where a form ends: at its end, or at the next one. */
const FORM_END = /<\/?form\b/i;
const FORM_LENGTH_MAX = 20_000;
const FORMS_MAX = 50;
const FIELD = /<(?:input|select|textarea)\b([^<>]{0,1000})>/gi;
const FIELDS_MAX = 100;
const LOC = /<loc>[ \t\r\n]{0,8}([^<>\s]{1,300})[ \t\r\n]{0,8}<\/loc>/gi;
const VALUE = /^[A-Za-z0-9\-._~]{1,64}$/;
/** The values of a link's own query: words, numbers and paths. What redaction masked, and markup, is not sent. */
const LINK_VALUE = /^[A-Za-z0-9\-._~/,:+ ]{1,100}$/;
const NAME = /^[A-Za-z0-9_.-]{1,64}$/;
const RESERVED = new Set(["__proto__", "constructor", "prototype"]);

const attributePattern = (name: string): RegExp =>
  new RegExp(`(?:^|\\s)${name}\\s{0,4}=\\s{0,4}(?:"([^"]{0,300})"|'([^']{0,300})'|([^\\s"']{1,300}))`, "i");
const ATTRIBUTES = {
  action: attributePattern("action"),
  method: attributePattern("method"),
  name: attributePattern("name"),
  value: attributePattern("value"),
};
const attribute = (text: string, name: keyof typeof ATTRIBUTES): string | undefined => {
  const found = ATTRIBUTES[name].exec(text);
  return found === null ? undefined : (found[1] ?? found[2] ?? found[3] ?? "");
};

/** The parts of a path in a script's words: `${id}`, `:id`, `{id}` and a trailing `+` become the number 1. */
const filled = (path: string): string =>
  path
    .replace(/\$\{[^{}]{0,100}\}/g, "1")
    .replace(/\{[A-Za-z0-9_]{1,64}\}/g, "1")
    .replace(/\/:[A-Za-z0-9_]{1,64}/g, "/1");

/** The parameters of an address: every usable name, with its value where that is plain. */
function namesOf(raw: string, at: { host: string; path: string }): { name: string; value?: string }[] {
  const names: { name: string; value?: string }[] = [];
  for (const [name, value] of new URL(raw, `https://${at.host}${at.path}`).searchParams) {
    if (names.length >= 8) break;
    if (!NAME.test(name) || RESERVED.has(name) || names.some((entry) => entry.name === name)) continue;
    names.push(LINK_VALUE.test(value) ? { name, value } : { name });
  }
  return names;
}

/** `redirect`: where a redirect of this answer to the same host leads. */
export function discoverEndpoints(held: GateHeld, host: string, redirect: string | null = null): Discovered {
  const at = { host, path: held.target.split("?")[0] as string };
  const out: Discovered = { endpoints: [], scripts: [], descriptions: [] };
  const seen = new Set<string>();

  function add(
    raw: string,
    source: FoundEndpoint["source"],
    parameters?: { name: string; value?: string }[],
    made = false,
  ): void {
    if (out.endpoints.length >= FOUND_MAX) return;
    const link = sameHostLink(raw, at);
    if (link === null || ASSET.test(link.path)) return;
    const query = parameters ?? namesOf(raw, at);
    const names = query.map((entry) => entry.name);
    // Links that differ in a value only are one, but one that changes something does not stand for one that does not.
    const guarded = scanGuards(link.path, [...names, ...query.map((entry) => entry.value ?? "")]);
    const key = `${link.path}?${names.join("&")}${guarded ? " guarded" : ""}`;
    if (seen.has(key)) return;
    seen.add(key);
    if (SCRIPT.test(link.path)) return void out.scripts.push(link.path);
    if (DESCRIPTION.test(link.path)) return void out.descriptions.push(link.path);
    out.endpoints.push({
      path: link.path,
      ...(query.length === 0 ? {} : { query }),
      source,
      ...(made ? { filled: true as const } : {}),
    });
  }

  if (redirect !== null) add(redactText(redirect), "link");
  if (held.withheld) return out;
  const { body } = held;
  const media = mediaTypeToken(held.headers["content-type"]);

  if (at.path === "/robots.txt") {
    if (media === "text/html") return out;
    for (const line of body.split("\n").slice(0, 1000)) {
      const rule = /^[ \t]{0,8}(?:dis)?allow[ \t]{0,8}:[ \t]{0,8}(\/[^\s#]{0,300})/i.exec(line);
      // A pattern is no address; the part before it often is one.
      const path = rule?.[1]?.split(/[*$?]/)[0];
      if (path !== undefined && path !== "/") add(path, "link");
    }
    return out;
  }
  for (const match of body.matchAll(LOC)) add((match[1] as string).replaceAll("&amp;", "&"), "link");
  for (const path of held.facts?.paths ?? []) add(redactText(path), "link");

  const script = SCRIPT.test(at.path) || (media !== null && /(?:java|ecma)script$/.test(media));
  const page = !script && (media === "text/html" || media === "application/xhtml+xml");
  if (page) {
    for (const raw of linkCandidates(body)) add(raw.replaceAll("&amp;", "&"), "link");
    // A form that asks with GET names its parameters.
    let forms = 0;
    for (const match of body.matchAll(FORM)) {
      if (++forms > FORMS_MAX) break;
      const tag = match[1] as string;
      if ((attribute(tag, "method") ?? "get").toLowerCase() !== "get") continue;
      const start = match.index + match[0].length;
      const rest = body.slice(start, start + FORM_LENGTH_MAX);
      const end = rest.search(FORM_END);
      const names: { name: string; value?: string }[] = [];
      let fields = 0;
      for (const field of (end === -1 ? rest : rest.slice(0, end)).matchAll(FIELD)) {
        if (++fields > FIELDS_MAX) break;
        const name = attribute(field[1] as string, "name");
        const value = attribute(field[1] as string, "value");
        if (name === undefined || !NAME.test(name) || RESERVED.has(name) || names.some((entry) => entry.name === name))
          continue;
        if (names.length < 8) names.push(value !== undefined && VALUE.test(value) ? { name, value } : { name });
      }
      if (names.length > 0) add((attribute(tag, "action") || at.path).split("?")[0] as string, "link", names);
    }
  }
  if (script || page) {
    const base = BASE_URL.exec(body)?.[1];
    const basePath = base === undefined ? null : sameHostLink(base, { host, path: "/" })?.path.replace(/\/$/, "");
    let calls = 0;
    for (const match of body.matchAll(CALL)) {
      if (++calls > CALLS_MAX) break;
      const [, method, fetches, opens, , raw] = match;
      const called = opens !== undefined && (method !== undefined || fetches !== undefined);
      // A call that writes: its address is no address for a GET.
      if (called && method !== undefined && !/^(?:get|head|request)$/i.test(method)) continue;
      const text = filled(raw as string);
      const made = text !== raw;
      const path = text.replace(/^https:\/\/[^/]*/i, "").split(/[?#]/)[0] as string;
      const own = !text.startsWith("/") || canonicalCampaignPath(path) !== null;
      if (!own) continue;
      if (DESCRIPTION.test(path) || path.split("/").some((segment) => API_SEGMENT.test(segment)))
        add(text, "script", undefined, made);
      else if (called && method !== undefined)
        add(`${basePath ?? ""}${text.startsWith("/") ? text : path}`, "script", undefined, made);
      else if (called) add(text, "script", undefined, made);
    }
  }
  return out;
}

const NUMBER = /^\d{1,18}$/;
const LONG_ID =
  /^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,64}|[0-9A-HJKMNP-TV-Z]{26})$/i;

/** Whether a segment of a path is an identifier of a record. */
export const isRecordId = (segment: string): boolean =>
  NUMBER.test(segment) || LONG_ID.test(segment) || PREFIXED_ID.test(segment);

/** The shape of an address: `/orders/17` and `/orders/18` are one endpoint, as are two values of one parameter. */
export function endpointShape(path: string, names: readonly string[] = []): string {
  const shape = path
    .split("/")
    .map((segment) => (isRecordId(segment) ? "{}" : segment))
    .join("/");
  return names.length === 0 ? shape : `${shape}?${[...names].sort().join("&")}`;
}
