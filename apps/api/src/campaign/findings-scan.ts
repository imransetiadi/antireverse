// The scanner's Finding verifiers (slice 52): pure functions of what the request gate holds of a response. A class is
// reported only when its verifier matches, and confirmed only when it matches the same request's repeat. The seven
// host-verified classes of the AI engine keep their verifiers (findings-model.ts); two of them read more here.
//
// What is kept as evidence is the status, the headers a class reads and at most a window of the redacted body
// (D-107): for a stack trace the lines around it, for a database error the error's own words, for a secret the name
// of its field. Of records, addresses and operator pages nothing is kept but the fact.
import { type CampaignEvidence, MODEL_PAYLOADS, mediaTypeToken, type ScanFindingClass } from "@antireverse/protocol";
import { around, evidenceOf, judgeModelFinding, STACK_FRAME } from "./findings-model.ts";
import type { GateHeld } from "./gate.ts";

const HTML = new Set(["text/html", "application/xhtml+xml"]);
export const isPage = (held: GateHeld): boolean => {
  const media = mediaTypeToken(held.headers["content-type"]);
  return media !== null && HTML.has(media);
};
const succeeded = (held: GateHeld): boolean => held.status >= 200 && held.status < 300;

/** Stack traces of other languages, and as they look inside JSON. Every part is bounded. */
const STACK_TRACES: readonly RegExp[] = [
  STACK_FRAME,
  // Node inside JSON (`\n` as two characters), and frames without a function's name.
  /(?:\n|\\n)[ \t]{1,16}at (?:async )?(?:[^\s()]{1,200} \()?(?:file:\/\/)?\/[^\s()"]{1,400}\.[cm]?[jt]s:\d{1,7}:\d{1,7}/,
  /Traceback \(most recent call last\):/,
  /(?:\n|\\n|\\r\\n)(?:\t|\\t|[ ]{1,8})at [\w$.]{3,200}\([\w$]{1,100}\.(?:java|kt|scala):\d{1,7}\)/,
  /(?:\n|\\n)[ ]{1,8}at [\w.<>`+[\]]{3,200}\([^)\n]{0,300}\) in [^\n]{1,300}:line \d{1,7}/,
  /#0 [^\n]{1,300}\.php(?:\(\d{1,7}\)|:\d{1,7})/,
  /<b>(?:Fatal error|Parse error|Warning|Notice)<\/b>:[^\n]{1,500} in <b>[^<\n]{1,300}\.php<\/b> on line/,
  /goroutine \d{1,9} \[running\]:/,
  /\.rb:\d{1,7}:in [`']/,
];

/** The error texts of databases that a quote in the wrong place brings. */
const DATABASE_ERROR =
  /(?:unterminated quoted string at or near|syntax error at or near|You have an error in your SQL syntax|Unclosed quotation mark after the character string|quoted string not properly terminated|ORA-0(?:0933|1756)\b|SQLSTATE\[42[0-9A-Z]{3}\]|SQLITE_ERROR|sqlite3\.OperationalError|unrecognized token: |psycopg2?\.errors\.SyntaxError|PG::SyntaxError|SQLSyntaxErrorException|Incorrect syntax near )/i;

const OPERATOR_PAGE =
  /(?:^|\n)# (?:HELP|TYPE) [a-zA-Z_:][\w:]{0,200} |Types of profiles available:|<title>\/debug\/pprof\/<\/title>|<h1>Apache Server Status for |<title>(?:PHP \d[\w.+-]{0,40} - )?phpinfo\(\)<\/title>/;

/** Endpoints that say whether the system is up: open on purpose, whatever a description says of all its paths. */
const HEALTH = /\/(?:health|healthz|healthcheck|livez?|readyz?|liveness|readiness|ping|status|version|info|time)\/?$/i;

/** What a verifier knows beside the response. */
export interface ScanContext {
  /** The API description says that the endpoint needs a sign-in. */
  secured: boolean;
}

/** The window of class `name` for this response ("" where no text is kept), or null: no match. */
function window(name: ScanFindingClass, held: GateHeld, context: ScanContext): string | null {
  const body = held.withheld ? "" : held.body;
  const { facts } = held;
  switch (name) {
    case "stack_trace": {
      if (held.status < 400) return null;
      for (const pattern of STACK_TRACES) {
        const found = around(body, pattern);
        if (found !== null) return found;
      }
      return null;
    }
    case "declared_auth_missing":
      return context.secured &&
        succeeded(held) &&
        facts !== null &&
        facts.json !== null &&
        facts.data &&
        !facts.denies &&
        !HEALTH.test(held.target.split("?")[0] as string)
        ? ""
        : null;
    case "secret_field_exposed":
      return succeeded(held) && facts !== null && facts.secrets.length > 0 ? (facts.secrets[0] as string) : null;
    case "personal_data_exposed":
      return succeeded(held) && facts !== null && facts.people >= 2 ? "" : null;
    case "database_error":
      return DATABASE_ERROR.exec(body)?.[0] ?? null;
    case "unhandled_error":
      // 502: the process behind a proxy went down. 503 and 504 are the load's, not the value's.
      return held.status === 500 || held.status === 502 ? "" : null;
    case "operator_page_exposed":
      return held.status === 200 && ((facts?.operator ?? null) !== null || OPERATOR_PAGE.test(body)) ? "" : null;
    case "api_description_public":
      return succeeded(held) && facts?.description != null ? "" : null;
    case "graphql_introspection":
      return succeeded(held) && facts?.introspection === true ? "" : null;
    case "hsts_missing":
      // Servers often add it to what succeeds only.
      return succeeded(held) && held.headers["strict-transport-security"] === undefined ? "" : null;
    default:
      return null;
  }
}

/** The evidence of class `name` on this response, or null when its verifier does not match. */
export function judgeScanFinding(
  name: ScanFindingClass,
  held: GateHeld,
  context: ScanContext = { secured: false },
): CampaignEvidence | null {
  switch (name) {
    case "security_headers_missing":
      // Headers for browsers: they matter on pages.
      return isPage(held) ? judgeModelFinding(name, held) : null;
    case "marker_reflected":
      // Only a page runs what it reflects.
      return isPage(held) ? judgeModelFinding(name, held) : null;
    case "open_redirect":
    case "directory_listing":
    case "server_version":
    case "well_known_exposed":
      return judgeModelFinding(name, held);
    default: {
      const found = window(name, held, context);
      return found === null ? null : evidenceOf(name, held, found);
    }
  }
}

/** The classes that any answer to a plain request may show. `well_known_exposed` needs its control request as well. */
export const PLAIN_CLASSES: readonly ScanFindingClass[] = Object.freeze([
  "security_headers_missing",
  "server_version",
  "hsts_missing",
  "stack_trace",
  "directory_listing",
  "declared_auth_missing",
  "secret_field_exposed",
  "personal_data_exposed",
  "operator_page_exposed",
  "api_description_public",
] as const satisfies readonly ScanFindingClass[]);

/** The classes that read the body: of an answer whose body could not be read they say nothing. */
const READS_BODY: ReadonlySet<ScanFindingClass> = new Set([
  "stack_trace",
  "directory_listing",
  "declared_auth_missing",
  "secret_field_exposed",
  "personal_data_exposed",
]);
/** Whether class `name` would have to read the body of this answer, and cannot. */
export const unreadableFor = (name: ScanFindingClass, held: GateHeld, context: ScanContext): boolean =>
  held.withheld &&
  READS_BODY.has(name) &&
  (name !== "declared_auth_missing" || (context.secured && succeeded(held))) &&
  (name !== "stack_trace" || held.status >= 400) &&
  (name === "stack_trace" || succeeded(held));

/** Whether this answer is one that class `name` can be judged on: what the report counts as a check that ran. */
export function judgeable(name: ScanFindingClass, held: GateHeld, context: ScanContext): boolean {
  if (held.withheld && READS_BODY.has(name)) return false;
  switch (name) {
    case "security_headers_missing":
      return isPage(held) && held.status === 200;
    case "hsts_missing":
      return succeeded(held);
    case "directory_listing":
      return isPage(held);
    case "declared_auth_missing":
      return context.secured;
    case "secret_field_exposed":
    case "personal_data_exposed":
      return succeeded(held) && (held.facts?.json ?? null) !== null;
    case "operator_page_exposed":
    case "api_description_public":
      // Said to have run where their usual places were asked for (scan-host.ts).
      return false;
    default:
      return true;
  }
}

/** A record: found, JSON, with data, and not a refusal in disguise. */
const isRecord = (held: GateHeld): boolean =>
  held.status === 200 && held.facts !== null && held.facts.json === "object" && held.facts.data && !held.facts.denies;

/** How much the shapes of two JSON objects have in common: 0 to 1. */
function alike(a: readonly string[], b: readonly string[]): number {
  if (a.length === 0 || b.length === 0) return 0;
  const other = new Set(b);
  const shared = a.filter((name) => other.has(name)).length;
  return shared / (a.length + b.length - shared);
}
const SAME_KIND = 0.6;

/** `one` and `other` are two different records of one kind. */
export const isNeighbour = (one: GateHeld, other: GateHeld): boolean =>
  isRecord(one) &&
  isRecord(other) &&
  one.facts?.digest !== other.facts?.digest &&
  alike(one.facts?.keys ?? [], other.facts?.keys ?? []) >= SAME_KIND;

/** The answer for a number that no record has is not such a record: the number chose the record. */
export const isAbsent = (one: GateHeld, control: GateHeld): boolean =>
  !isRecord(control) || alike(one.facts?.keys ?? [], control.facts?.keys ?? []) < SAME_KIND;

/** The repeat of a record's request is that record's kind again. */
export const isSameRecord = (one: GateHeld, repeat: GateHeld): boolean =>
  isRecord(repeat) && alike(one.facts?.keys ?? [], repeat.facts?.keys ?? []) >= SAME_KIND;

export const recordEvidence = (held: GateHeld): CampaignEvidence | null =>
  isRecord(held) ? evidenceOf("records_enumerable", held, "") : null;

/** The answer to a made-up path: what this system says when it has no such page. */
export interface Unknown {
  status: number;
  digest: string | null;
  bytes: number;
  media: string | null;
  page: boolean;
  /** The JSON of it refuses for want of a sign-in: this system says so of every path. */
  refuses: boolean;
  /** Where it redirects to: the path on this host, or the other host. */
  leads: string | null;
  /** The parts of a page that was longer than what was read of it. */
  parts: ReadonlySet<string> | null;
}
/** The first parts of a page: its lines and tags. */
const partsOf = (body: string): ReadonlySet<string> => new Set(body.split(/[\n>]/, 3000));
/** How much of the parts two long pages share when they are one page with a value of its own in each. */
const SAME_PAGE = 0.8;
function samePage(parts: ReadonlySet<string>, body: string): boolean {
  const other = partsOf(body);
  let shared = 0;
  for (const part of other) if (parts.has(part)) shared++;
  return shared >= SAME_PAGE * (parts.size + other.size - shared);
}
const leadsTo = (held: GateHeld, redirect: string | null): string | null =>
  held.status >= 300 && held.status < 400 ? (redirect?.split("?")[0] ?? held.locationHost) : null;

export const unknownOf = (held: GateHeld, redirect: string | null = null): Unknown => ({
  status: held.status,
  digest: held.facts?.digest ?? null,
  bytes: held.bodyBytes,
  media: mediaTypeToken(held.headers["content-type"]),
  page: isPage(held),
  refuses: held.facts?.refuses === true,
  leads: leadsTo(held, redirect),
  parts: isPage(held) && held.truncated ? partsOf(held.body) : null,
});

/** Whether a path that is only a guess was answered as a made-up one is: then nothing says that it exists. */
export const isAsUnknown = (held: GateHeld, redirect: string | null, unknown: Unknown | null): boolean =>
  unknown !== null &&
  held.status === unknown.status &&
  (held.status >= 300 ? leadsTo(held, redirect) === unknown.leads : unknown.refuses && held.facts?.refuses === true);

/** Whether an answer says that there is no such page: 404, 410, or what the system says of a path it does not have. */
export function isMissing(held: GateHeld, unknown: Unknown | null): boolean {
  if (held.status === 404 || held.status === 410) return true;
  // A system that answers a made-up path with a refusal or an error says nothing about the others that way.
  if (unknown === null || held.status !== unknown.status || held.status >= 300) return false;
  if (mediaTypeToken(held.headers["content-type"]) !== unknown.media) return false;
  // One refusal for every path says that it wants a sign-in, not that there is nothing.
  if (unknown.refuses) return false;
  if (unknown.digest !== null && held.facts?.digest === unknown.digest) return true;
  // One page for every path, with a value of its own in each answer. Of a page longer than what is read of it, the
  // length says nothing.
  if (unknown.parts !== null)
    return held.bodyBytes >= unknown.bytes && samePage(unknown.parts, held.body.slice(0, unknown.bytes));
  return unknown.page && Math.abs(held.bodyBytes - unknown.bytes) <= 64 + unknown.bytes * 0.02;
}

const SIGN_IN = /(?:^|[/_.-])(?:log-?in|sign-?in|auth|authorize|sso|oauth2?|session)(?:$|[/_.?-])/i;
/** Hosts that sign people in: by their first name, or a service for it. */
const SIGN_IN_HOST =
  /^(?:log-?in|sign-?in|auth|accounts?|sso|idp?|identity|oauth2?|cas|adfs|keycloak)[0-9.-]|(?:^|\.)(?:auth0\.com|okta(?:preview)?\.com|onelogin\.com|amazoncognito\.com|microsoftonline\.com|b2clogin\.com|cloudflareaccess\.com|clerk\.accounts\.dev|workos\.com)(?::\d{1,5})?$/;

/** Whether an answer refuses access or asks for a sign-in. `redirect`: where a same-host redirect leads. */
export const asksSignIn = (held: GateHeld, redirect: string | null): boolean =>
  held.status === 401 ||
  held.status === 403 ||
  held.status === 407 ||
  (succeeded(held) && held.facts?.refuses === true) ||
  (held.status >= 300 &&
    held.status < 400 &&
    (redirect !== null ? SIGN_IN.test(redirect) : held.locationHost !== null && SIGN_IN_HOST.test(held.locationHost)));

/** The redirect test value of the catalog the AI engine has too. */
export const SCAN_CANARY = MODEL_PAYLOADS.canary;
export const SCAN_MARKER = MODEL_PAYLOADS.marker;
