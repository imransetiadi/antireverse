// What a model Campaign is shown of a response (slice 15b, step A; D-158, ticket §4 and §6).
//
// `extractLinks`: the links a model may follow are extracted HERE, by the host — a model names a link by its number,
// never by its text. A bounded linear scanner for `href`, `src` and `action` values and `Location`: same host only,
// canonical paths only (the 15a rule: nothing percent-encoded), at most 20 a response and 100 characters each;
// excluded paths and paths the state-change guard matches are not offered. It is a scanner for three attributes, not
// an HTML parser: links built by scripts are not found.
//
// `toolResult`: target content reaches the model only inside a tool result built from a fixed template — the request
// number, the status, the kept headers, the numbered links, then the body between two delimiter lines that carry a
// random value chosen per Campaign. The body is the gate's cleaned text (D-114: no control, format or zero-width
// characters), so a page cannot forge the closing line; the value is never sent to the target.
import {
  CAMPAIGN_MODEL_LIMITS,
  type CampaignExchange,
  canonicalCampaignPath,
  changesState,
  type HeldLink,
  isPathExcluded,
  pathChangesState,
} from "@antireverse/protocol";

const L = CAMPAIGN_MODEL_LIMITS;

/** An attribute value: quoted or bare, of bounded length. Every part is bounded, so a hostile body costs linear time. */
const ATTRIBUTE =
  /(?:href|src|action)[ \t\r\n]{0,8}=[ \t\r\n]{0,8}(?:"([^"<>]{0,300})"|'([^'<>]{0,300})'|([^\s"'<>]{1,300}))/gi;
/** Attribute values looked at in one response. */
const CANDIDATES_MAX = 400;
const QUERY_NAME = /^[A-Za-z0-9_.-]{1,32}$/;
const QUERY_VALUE = /^[A-Za-z0-9\-._~]{0,32}$/;
const RESERVED_NAMES = new Set(["__proto__", "constructor", "prototype"]);

export interface ExtractedLinks {
  links: HeldLink[];
  /** Candidates that were not offered: another host, not canonical, too long, excluded or guarded. */
  dropped: number;
}

/** The attribute values of a page that may be links, in their order: at most `CANDIDATES_MAX`. */
export function linkCandidates(body: string): string[] {
  const candidates: string[] = [];
  ATTRIBUTE.lastIndex = 0;
  for (let match = ATTRIBUTE.exec(body); match !== null; match = ATTRIBUTE.exec(body)) {
    candidates.push(match[1] ?? match[2] ?? match[3] ?? "");
    if (candidates.length >= CANDIDATES_MAX) break;
  }
  return candidates;
}

/** One candidate, as a link of the Campaign's host — or null. */
export function sameHostLink(raw: string, at: { host: string; path: string }): HeldLink | null {
  // biome-ignore lint/suspicious/noControlCharactersInRegex: refusing control characters is the point.
  if (raw.length === 0 || raw.length > 300 || /[\\\u0000-\u001f]/.test(raw)) return null;
  let url: URL;
  try {
    url = new URL(raw, `https://${at.host}${at.path}`);
  } catch {
    return null;
  }
  if (url.protocol !== "https:" || url.hostname !== at.host || url.port !== "" || url.username !== "") return null;
  if (url.password !== "") return null;
  const path = canonicalCampaignPath(url.pathname);
  if (path === null) return null;
  let query: [string, string][] | undefined;
  if (url.search.length > 1) {
    // The query as it was written: kept only when every part fits the grammar as it stands (nothing to decode).
    query = [];
    const seen = new Set<string>();
    for (const part of url.search.slice(1).split("&")) {
      const cut = part.indexOf("=");
      const name = cut === -1 ? part : part.slice(0, cut);
      const value = cut === -1 ? "" : part.slice(cut + 1);
      if (!QUERY_NAME.test(name) || !QUERY_VALUE.test(value) || RESERVED_NAMES.has(name) || seen.has(name)) {
        query = undefined;
        break;
      }
      seen.add(name);
      query.push([name, value]);
    }
    if (query !== undefined && (query.length === 0 || query.length > L.queryParamsMax)) query = undefined;
  }
  const link: HeldLink = query === undefined ? { path } : { path, query };
  if (linkText(link).length > L.linkMax) return path.length > L.linkMax ? null : { path };
  return link;
}

/** A link as the model is shown it. */
export function linkText(link: HeldLink): string {
  return link.query === undefined
    ? link.path
    : `${link.path}?${link.query.map(([name, value]) => `${name}=${value}`).join("&")}`;
}

/**
 * The links of one response. `headers.location`: a same-host redirect target, when the caller holds one. `at`: the
 * Campaign's host and the path that was requested (relative links are resolved against it).
 */
export function extractLinks(
  body: string,
  headers: Record<string, string | undefined>,
  at: { host: string; path: string },
  exclusions: readonly string[],
): ExtractedLinks {
  const candidates: string[] = [];
  if (typeof headers.location === "string" && headers.location !== "other-host" && headers.location !== "same-host") {
    candidates.push(headers.location);
  }
  candidates.push(...linkCandidates(body).slice(0, CANDIDATES_MAX - candidates.length));
  const links: HeldLink[] = [];
  const seen = new Set<string>();
  let dropped = 0;
  for (const raw of candidates) {
    const link = sameHostLink(raw, at);
    // The word list (a courtesy against the obvious, not a control): on the path, and on the link's own query.
    const guarded =
      link !== null &&
      (pathChangesState(link.path) ||
        (link.query ?? []).some(([name, value]) => changesState(name) || changesState(value)));
    if (link === null || isPathExcluded(link.path, exclusions) || guarded) {
      dropped += 1;
      continue;
    }
    const text = linkText(link);
    if (seen.has(text)) continue;
    seen.add(text);
    if (links.length < L.linksMax) links.push(link);
  }
  return { links, dropped };
}

/** `text` cut to at most `max` bytes of UTF-8, on a character boundary. */
function cut(text: string, max: number): string {
  const bytes = Buffer.from(text, "utf8");
  if (bytes.length <= max) return text;
  let end = max;
  // Not inside a character: a continuation byte is never the first byte left out.
  while (end > 0 && ((bytes[end] as number) & 0xc0) === 0x80) end -= 1;
  return bytes.subarray(0, end).toString("utf8");
}

/** The tool result of one request: the fixed template, at most 6,000 bytes. */
export function toolResult(exchange: CampaignExchange, links: readonly HeldLink[], nonce: string): string {
  if (!exchange.ok) {
    return "seq" in exchange
      ? `request ${exchange.seq}\nno response (${exchange.error})`
      : `Refused: ${exchange.refused}. Nothing was sent.`;
  }
  const head = cut(
    [
      `request ${exchange.seq}`,
      `status ${exchange.status}`,
      ...Object.entries(exchange.headers).map(([name, value]) => `${name}: ${value}`),
      ...(exchange.truncated ? ["(response cut at the read limit)"] : []),
    ].join("\n"),
    L.toolResultHeadBytesMax,
  );
  const listed = cut(
    links.length === 0
      ? "links: none"
      : [
          `links (follow one with link: { seq: ${exchange.seq}, n }):`,
          ...links.map((link, index) => `${index + 1} ${linkText(link)}`),
        ].join("\n"),
    L.toolResultLinksBytesMax,
  );
  const body = exchange.withheld ? "(body withheld: not text)" : cut(exchange.body, L.toolResultBodyBytesMax);
  return [head, listed, `<<<target-response ${nonce}`, body, `target-response ${nonce}>>>`].join("\n");
}
