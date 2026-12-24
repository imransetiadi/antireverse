// Isomorphic: this module is safe for browsers. It must not import a Node built-in.
import { z } from "zod";
import {
  CAMPAIGN_ACCOUNT_NAMES,
  CAMPAIGN_ACCOUNT_USES,
  CampaignAccountShownSchema,
  CampaignAccountsSchema,
} from "./campaign-accounts.ts";
import { CHANGED_BY_PATTERN, ID_PATTERNS } from "./constants.ts";
import { AUTHORIZE_REASONS, exclusionMatchPath, type INTENSITIES, normaliseHost, normaliseTestPath } from "./prove.ts";
import { readWith } from "./read-with.ts";
import { deepFreeze, isoDateTime, text } from "./shared.ts";

const AppIdSchema = z.string().regex(ID_PATTERNS.app);

// The Pentest Campaign contract (slice 15a, D-105). A Campaign is an authorised, scoped test an Organization runs
// against its own Verified Target under the Rules of Engagement it signed. In this slice the engine is a scripted
// stand-in: it measures the pipeline and its safety controls and is not a penetration test, and every Campaign,
// report and screen says so (`CAMPAIGN_STAND_IN_NOTICE`). The engine's only capability is a probe
// `{ method, path, query }`: a host, a scheme, a port, a body, headers and cookies are not expressible. The API's
// request gate builds the URL from the Campaign's own Target and is the only code that sends Campaign traffic.

/** The budgets and caps of a Campaign, fixed in code (ticket 15a). No setting, variable or request changes them. */
export const CAMPAIGN_LIMITS = deepFreeze({
  /** Requests sent per Campaign. */
  requestsMax: 60,
  /** Seconds from the start to the end of a Campaign. */
  wallTimeS: 300,
  /** Milliseconds between the starts of two requests: 1 request per second, one at a time. */
  minSpacingMs: 1000,
  /** Response bytes read per Campaign, in all. */
  responseBytesMax: 2 * 1024 * 1024,
  /** Bytes of one response read at most; the connection is then dropped. */
  responseReadBytesMax: 64 * 1024,
  /** Milliseconds of one request, connection to last byte. */
  requestTimeoutMs: 5000,
  /** Refused probes that end a Campaign. */
  refusalsMax: 20,
  /** Failures in a row (no response, or a 5xx) that end a Campaign. */
  consecutiveFailuresMax: 5,
  /** Campaigns queued or running per Organization. */
  runningPerOrganization: 1,
  /** Campaigns running against one host, across Organizations. */
  runningPerHost: 1,
  /** Campaigns running in all. */
  runningInAll: 2,
  /** Campaigns created per Organization in 24 hours. */
  createdPerOrganizationPerDay: 5,
  /** Campaigns created per Target in 24 hours. */
  createdPerTargetPerDay: 3,
  /** Days after which signed Rules of Engagement no longer cover a new Campaign. */
  roeMaxAgeDays: 90,
  /** Rows of the request log kept per Campaign: a scanner sends up to 800 requests (slice 59; 320 rows before). */
  storedRequestsMax: 840,
  /**
   * Characters of a Finding's evidence window: the short piece of a response around what a check matched. Nothing
   * else of a response body is kept anywhere (D-107).
   */
  evidenceWindowMax: 200,
  /** Bytes of one response's headers read at most; a response with more is a failed request. They count as read. */
  responseHeaderBytesMax: 16_384,
  /** Characters of a request target (`path?query`, after encoding) at most. */
  requestTargetMax: 1024,
  /** Characters of a probe's path. */
  pathMax: 512,
  /** Parameters of a probe's query. */
  queryParamsMax: 8,
  /** Characters of a query parameter's name. */
  queryNameMax: 64,
  /** Characters of a query parameter's value. */
  queryValueMax: 512,
  /** Probes an engine's catalog may declare. */
  catalogProbesMax: 64,
  /**
   * Hex characters of the one token a catalog probe may declare: 128 bits. It is what an engine can choose freely in
   * a request it sends, so it is what a request can carry of a response to the target and into the request log.
   */
  catalogTokenHexMax: 32,
  /** Check ids one catalog probe may name. */
  catalogProbeChecksMax: 8,
  /** The largest bucket of what a refused probe asked for: "more than 1,024 characters". */
  askedCharsMax: 1_000_000,
  /** Findings kept per Campaign. */
  findingsMax: 50,
  /** Characters of a Finding's title. */
  titleMax: 120,
  /** Campaigns of a list response. */
  listed: 50,
  /** Days a Campaign, its request log and its Findings are kept after it ends. */
  retentionDays: 395,
} as const);

/** The environment variable that turns Campaigns on (`1`). Unset: none can be created. */
export const CAMPAIGNS_VARIABLE = "AR_PROVE_CAMPAIGNS";

/** Shown with every Campaign, report and screen while the engine is the scripted stand-in. Never reworded. */
export const CAMPAIGN_STAND_IN_NOTICE =
  "Scripted checks. They measure the pipeline and its safety controls. This is not a penetration test.";

/** Shown with every Campaign, report and screen of a model Campaign (slice 15b). Never reworded. */
export const CAMPAIGN_MODEL_NOTICE =
  "An AI model chose these requests inside fixed limits. It can miss weaknesses. This is not a full penetration test.";

/** Shown with every Campaign, report and screen of the scanner (slice 52). Never reworded. */
export const CAMPAIGN_SCANNER_NOTICE =
  "Automated checks of the endpoints that were listed or found, without a sign-in. They can miss weaknesses. This is not a full penetration test.";

/** The same for a Campaign of the scanner that was given test accounts (slice 55). */
export const CAMPAIGN_SCANNER_ACCOUNTS_NOTICE =
  "Automated checks of the endpoints that were listed or found, without a sign-in and with test accounts. They can miss weaknesses. This is not a full penetration test.";

/** Which engine ran a Campaign. `model` names the AI model; the stand-in and the scanner have none. */
export const CampaignEngineSchema = z.object({
  name: text(64).min(1),
  version: text(32).min(1),
  model: text(64).min(1),
});
export type CampaignEngine = z.infer<typeof CampaignEngineSchema>;

/** The scripted stand-in of slice 15a: no AI model, no spend. */
export const STAND_IN_ENGINE: CampaignEngine = deepFreeze({ name: "stand-in", version: "1", model: "stand-in" });

/** The scanner of slice 52: it learns the target's endpoints and tests each. No AI model, no spend. */
export const SCANNER_ENGINE: CampaignEngine = deepFreeze({ name: "scanner", version: "1", model: "none" });

/** The three engines. A Campaign runs by the tag it was created with, whatever the service would choose now. */
export type CampaignEngineKind = "stand-in" | "scanner" | "model";
export function campaignEngineKind(engine: Pick<CampaignEngine, "name">): CampaignEngineKind {
  if (engine.name === STAND_IN_ENGINE.name) return "stand-in";
  return engine.name === SCANNER_ENGINE.name ? "scanner" : "model";
}

/** The intensities a Campaign may have in this slice: never `full`. */
export const CAMPAIGN_INTENSITIES = [
  "passive",
  "safe-active",
] as const satisfies readonly (typeof INTENSITIES)[number][];
export type CampaignIntensity = (typeof CAMPAIGN_INTENSITIES)[number];

/** queued → running → completed, stopped, refused, failed or interrupted. An ended Campaign never runs again. */
export const CAMPAIGN_STATUSES = [
  "queued",
  "running",
  "completed",
  "stopped",
  "refused",
  "failed",
  "interrupted",
] as const;
export type CampaignStatus = (typeof CAMPAIGN_STATUSES)[number];

export const CAMPAIGN_METHODS = ["GET", "HEAD"] as const;
export type CampaignMethod = (typeof CAMPAIGN_METHODS)[number];

/** The notice of a Campaign, by its engine and by whether it was given test accounts (the scanner only). */
export function campaignNotice(engine: Pick<CampaignEngine, "name">, accounts = false): string {
  const kind = campaignEngineKind(engine);
  if (kind === "stand-in") return CAMPAIGN_STAND_IN_NOTICE;
  if (kind === "model") return CAMPAIGN_MODEL_NOTICE;
  return accounts ? CAMPAIGN_SCANNER_ACCOUNTS_NOTICE : CAMPAIGN_SCANNER_NOTICE;
}

/**
 * Why the gate refused a probe, in the order the gate checks. A refused probe is never sent; it is logged with its
 * reason. `concurrent_request`: the engine asked for a second request while one was in flight. `campaign_ended`: the
 * Campaign had already ended (not logged).
 */
export const CAMPAIGN_REFUSAL_REASONS = [
  "operator_kill",
  "organization_suspended",
  "owner_stop",
  "deletion_pending",
  "malformed_probe",
  "method_not_allowed",
  "path_not_canonical",
  "query_not_canonical",
  /** The probe is well-formed and is not one the engine's catalog declares (D-110). */
  "not_in_catalog",
  // The grammar of a model Campaign (slice 15b, D-158, D-160; `MODEL_REFUSAL_REASONS`): a tool call that is not a
  // link the host offered, holds too much text of the model's, a query the Rules do not allow, a payload id that is
  // not one, the same request a third time, a state-changing word — or a turn without a tool call.
  "not_a_link",
  "literal_too_long",
  "query_not_allowed",
  "payload_unknown",
  "repeat_limit",
  "state_change_guard",
  "no_tool_call",
  ...AUTHORIZE_REASONS,
  "rules_replaced",
  "request_budget",
  "time_budget",
  "byte_budget",
  "concurrent_request",
  "campaign_ended",
] as const;
export type CampaignRefusalReason = (typeof CAMPAIGN_REFUSAL_REASONS)[number];

/**
 * The refusals that end the Campaign at once: they hold for every further probe, not for this one only — or, for the
 * five that say a probe is not one of the engine's declared catalog (malformed, another method, a path or query that
 * is not canonical, not in the catalog), they show an engine that is not doing what was reviewed (D-110).
 */
export const FATAL_CAMPAIGN_REFUSALS = [
  "operator_kill",
  "organization_suspended",
  "owner_stop",
  "deletion_pending",
  "malformed_probe",
  "method_not_allowed",
  "path_not_canonical",
  "query_not_canonical",
  "not_in_catalog",
  "target_unknown",
  "target_not_verified",
  "no_rules_of_engagement",
  "out_of_scope",
  "intensity_exceeds",
  "outside_window",
  "rules_replaced",
  "request_budget",
  "time_budget",
  "byte_budget",
] as const satisfies readonly CampaignRefusalReason[];
export type FatalCampaignRefusal = (typeof FATAL_CAMPAIGN_REFUSALS)[number];

/** Why a Campaign ended: a fixed list, never an engine's or a target's own words. */
export const CAMPAIGN_END_REASONS = [
  /** The engine ran every check it had. */
  "checks_complete",
  ...FATAL_CAMPAIGN_REFUSALS,
  /**
   * A start check, on the fallback only (slice 50): the DNS record did not prove ownership, and the Rules of
   * Engagement exclude the ownership file's path (`/.well-known/…`), so the file cannot be asked for without breaking
   * them. Publish the DNS record, or sign Rules that do not exclude the path.
   */
  "verification_path_excluded",
  /** A start check: the Rules of Engagement were signed more than 90 days ago. */
  "rules_too_old",
  /** A start check: Campaigns are not enabled on this service. */
  "campaigns_disabled",
  /**
   * A start check: the Campaign was given test accounts and this process does not hold their credentials. They are
   * kept in memory only (slice 55, D-389), so a restart loses those of a queued Campaign.
   */
  "credentials_lost",
  /** A start check: the host did not resolve, or an address it resolves to is not public. */
  "target_not_reachable",
  /** 20 probes were refused. */
  "refusal_limit",
  /**
   * The engine came to its end and no request of the Campaign was sent: every probe was refused, usually because the
   * Rules of Engagement exclude the paths (slice 50, D-373). Nothing was tested, so the Campaign is not completed.
   */
  "nothing_sent",
  /**
   * The engine came to its end and requests were sent, but none got a response that could be read: the connection
   * failed, or the server has no valid certificate for the name (slice 50, D-376). Nothing was tested.
   */
  "nothing_answered",
  /** Five failures in a row. */
  "target_unhealthy",
  /** The target answered 429. */
  "target_rate_limited",
  /** The target answered 503 with Retry-After. */
  "target_unavailable",
  "engine_error",
  /** The engine child held more memory than it may; the host killed it (slice 15b, step A review). */
  "engine_memory",
  /** The host could not read the engine child's memory, so it killed it (slice 15b, second review of step A). */
  "engine_unmonitored",
  // A model Campaign (slice 15b).
  /** The model called `done`. */
  "agent_done",
  /** The model used its 40 turns. */
  "turn_budget",
  /** A sixth refused tool call, an unknown tool, two calls in one turn, or output that could not be parsed (D-160). */
  "tool_misuse",
  /** The provider declined the request. Nothing is retried on another model. */
  "model_refusal",
  /** A model call failed, or timed out. */
  "model_error",
  /** The broker — the one process that holds the provider key — is gone. */
  "model_unavailable",
  /** The spend caps and the ledger's anomaly rules (step C). */
  "spend_cap_campaign",
  "spend_cap_month",
  /** The operator's cap for the whole deployment, which never resets (step C review). */
  "spend_cap_lifetime",
  "spend_anomaly",
  /** The broker's own ceiling refused the call: the service makes no model call until it is restarted. */
  "broker_ceiling",
  /** The API restarted, or shut down, while the Campaign was running. It is never resumed. */
  "api_restart",
  "api_shutdown",
] as const;
export type CampaignEndReason = (typeof CAMPAIGN_END_REASONS)[number];

const STOPPED: readonly CampaignEndReason[] = [
  "owner_stop",
  "operator_kill",
  "organization_suspended",
  "deletion_pending",
];

/** The status an end reason gives. `started`: the Campaign passed its start checks (a probe may have been sent). */
export function statusOfEndReason(
  reason: CampaignEndReason,
  started: boolean,
): Exclude<CampaignStatus, "queued" | "running"> {
  if (reason === "checks_complete" || reason === "agent_done") return "completed";
  if (STOPPED.includes(reason)) return "stopped";
  if (reason === "api_restart" || reason === "api_shutdown") return "interrupted";
  // Something of ours failed: never "refused", which says the Campaign was not allowed.
  if (reason === "engine_error") return "failed";
  return started ? "failed" : "refused";
}

// --- Probes ----------------------------------------------------------------------------------------------

// Unreserved characters and `/` only: no percent-encoding, no `\`, `;`, `:`, `@`, `?`, `#`, space or control.
const PATH_CHARACTERS = /^\/[A-Za-z0-9\-._~/]*$/;
const QUERY_NAME = /^[A-Za-z0-9_.-]+$/;
const CONTROL =
  // biome-ignore lint/suspicious/noControlCharactersInRegex: refusing control characters is the point.
  /[\u0000-\u001f\u007f-\u009f\u2028\u2029]|[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;

/**
 * The path as the gate sends it, or null. Canonical means that the form that is authorised is the form that is sent
 * and the form any server reads: it starts with one `/`, holds only `A-Z a-z 0-9 - . _ ~ /` (so nothing is
 * percent-encoded and there is no query, fragment, parameter, backslash or authority), has no empty, `.` or `..`
 * segment and no segment ending in a dot, and both `normaliseTestPath` and `exclusionMatchPath` leave it as it is
 * (apart from the letter case the exclusion match folds).
 */
export function canonicalCampaignPath(path: unknown): string | null {
  if (typeof path !== "string" || path.length === 0 || path.length > CAMPAIGN_LIMITS.pathMax) return null;
  if (!PATH_CHARACTERS.test(path)) return null;
  const segments = path.split("/").slice(1);
  for (const [index, segment] of segments.entries()) {
    if (segment === "" && index !== segments.length - 1) return null;
    if (segment === "." || segment === ".." || segment.endsWith(".")) return null;
  }
  if (normaliseTestPath(path) !== path) return null;
  if (exclusionMatchPath(path) !== path.toLowerCase()) return null;
  return path;
}

/** RFC 3986 unreserved characters stay; everything else is percent-encoded as UTF-8. */
function encodeQueryValue(value: string): string {
  return encodeURIComponent(value).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

/**
 * The query string of a probe (without `?`), or null: at most 8 parameters, names over `A-Z a-z 0-9 _ . -`, values
 * of at most 512 characters without control characters, each value percent-encoded by the gate. An empty or absent
 * query is the empty string. `operators`: what a name may end with in brackets, as `user[$eq]` — the scanner's fixed
 * ones (slice 60), and none for any other engine.
 */
export function canonicalCampaignQuery(query: unknown, operators: readonly string[] = []): string | null {
  if (query === undefined) return "";
  if (typeof query !== "object" || query === null || Array.isArray(query)) return null;
  const prototype = Object.getPrototypeOf(query);
  if (prototype !== Object.prototype && prototype !== null) return null;
  const entries = Object.entries(query as Record<string, unknown>);
  if (entries.length > CAMPAIGN_LIMITS.queryParamsMax) return null;
  const parts: string[] = [];
  for (const [name, value] of entries) {
    const end = operators.map((operator) => `[${operator}]`).find((text) => name.endsWith(text)) ?? "";
    const plain = name.slice(0, name.length - end.length);
    if (plain.length === 0 || name.length > CAMPAIGN_LIMITS.queryNameMax || !QUERY_NAME.test(plain)) return null;
    if (typeof value !== "string" || value.length > CAMPAIGN_LIMITS.queryValueMax || CONTROL.test(value)) return null;
    parts.push(`${plain}${encodeQueryValue(end)}=${encodeQueryValue(value)}`);
  }
  return parts.join("&");
}

/** What an engine may ask for: nothing else is expressible (strict: an unknown member is refused). */
export const CampaignProbeSchema = z.strictObject({
  method: z.enum(CAMPAIGN_METHODS),
  path: z.string().max(CAMPAIGN_LIMITS.pathMax),
  query: z.record(z.string(), z.string()).optional(),
});
export type CampaignProbe = z.infer<typeof CampaignProbeSchema>;

/** The request target the gate sends for a probe (`path` or `path?query`), or null when it is not canonical. */
export function campaignRequestTarget(probe: CampaignProbe): string | null {
  const path = canonicalCampaignPath(probe.path);
  const query = canonicalCampaignQuery(probe.query);
  if (path === null || query === null) return null;
  const target = query === "" ? path : `${path}?${query}`;
  return target.length > CAMPAIGN_LIMITS.requestTargetMax ? null : target;
}

// --- Endpoints a person lists (slice 52) ------------------------------------------------------------------

/** Endpoints one Campaign may be given. */
export const CAMPAIGN_ENDPOINTS_MAX = 200;
/** Characters of such a list as JSON: with everything around it, it fits the body of one request to the API. */
export const CAMPAIGN_ENDPOINTS_JSON_MAX = 200_000;
const ENDPOINT_VALUE = /^[A-Za-z0-9\-._~]{1,64}$/;

/**
 * One endpoint for the scanner: a path as the gate sends it (every parameter filled in), the names of its query
 * parameters — with a value where a plain request to it needs one — and whether its API description says that it
 * needs a sign-in.
 */
export const CampaignEndpointSchema = z.strictObject({
  path: z
    .string()
    .max(CAMPAIGN_LIMITS.pathMax)
    .refine((path) => canonicalCampaignPath(path) === path, "Must be a plain path such as /orders/1."),
  query: z
    .array(
      z.strictObject({
        name: z
          .string()
          .max(CAMPAIGN_LIMITS.queryNameMax)
          .regex(QUERY_NAME)
          .refine((name) => !RESERVED_QUERY_NAMES.has(name), "Not a name for a query parameter."),
        value: z.string().regex(ENDPOINT_VALUE).optional(),
        /** What the owner's document gives as an example for a parameter that may be left out: for tests only. */
        example: z.string().regex(ENDPOINT_VALUE).optional(),
      }),
    )
    .min(1)
    .max(CAMPAIGN_LIMITS.queryParamsMax)
    .refine((query) => new Set(query.map((entry) => entry.name)).size === query.length, "A name is given twice.")
    .optional(),
  secured: z.boolean().optional(),
  /** The owner's document says that it is for administrators (slice 62): by a tag, or by the scope it asks for. */
  administrators: z.boolean().optional(),
});
export type CampaignEndpoint = z.infer<typeof CampaignEndpointSchema>;

// --- The probe catalog (D-110) ---------------------------------------------------------------------------

const TOKEN_PREFIX = /^[A-Za-z0-9._~-]{0,64}$/;
const TOKEN_HEX_MIN = 8;
const TOKEN_HEX_MAX = CAMPAIGN_LIMITS.catalogTokenHexMax;
const CHECK_ID = /^[A-Z]{2}-[0-9]{2}$/;
/** Names no catalog declares: looked up on a plain object they are not query parameters. */
const RESERVED_QUERY_NAMES = new Set(["__proto__", "constructor", "prototype"]);
/** What stands for a token's value where a probe was not sent: the value is the engine's choice and is not kept. */
export const CAMPAIGN_TOKEN_MASK = "[token]";

/**
 * The shape of one query value an engine may send: exactly one text, or a token — a fixed prefix followed by exactly
 * `hex` lowercase hexadecimal characters (a marker made per Campaign). There is no free text.
 */
export const CampaignQueryShapeSchema = z.union([
  z.strictObject({ exact: z.string().max(CAMPAIGN_LIMITS.queryValueMax) }),
  z.strictObject({
    token: z.strictObject({
      prefix: z.string().regex(TOKEN_PREFIX),
      hex: z.int().min(TOKEN_HEX_MIN).max(TOKEN_HEX_MAX),
    }),
  }),
]);
export type CampaignQueryShape = z.infer<typeof CampaignQueryShapeSchema>;

/**
 * One probe an engine declares: the exact method and path, the shape of each query value it may carry, and the
 * checks it serves — a Finding of a check rests only on a request that was a probe declared for that check.
 */
export const CampaignCatalogProbeSchema = z.strictObject({
  method: z.enum(CAMPAIGN_METHODS),
  path: z.string().max(CAMPAIGN_LIMITS.pathMax),
  query: z.record(z.string(), CampaignQueryShapeSchema).optional(),
  checks: z.array(z.string().regex(CHECK_ID)).max(CAMPAIGN_LIMITS.catalogProbeChecksMax).optional(),
});
export type CampaignCatalogProbe = z.infer<typeof CampaignCatalogProbeSchema>;

/** The longest value a shape admits, for the bound of the request target. */
function longestOf(shape: CampaignQueryShape): string {
  return "exact" in shape ? shape.exact : `${shape.token.prefix}${"f".repeat(shape.token.hex)}`;
}

/**
 * An engine's probe catalog, validated and deeply frozen (a copy: what was passed in is not kept). At most 64
 * probes; each path canonical; each query at most 8 names with a shape per value, at most one of them a token (of
 * at most 32 hex characters: 128 bits an engine may choose per request); each request target within 1,024
 * characters; no probe twice; no check named twice by a probe. Throws a TypeError otherwise. It is read from the engine's definition by the host — an
 * engine that runs cannot add to it.
 */
export function campaignCatalog(probes: unknown): readonly CampaignCatalogProbe[] {
  const fail = (why: string): never => {
    throw new TypeError(`A Campaign probe catalog ${why}.`);
  };
  if (!Array.isArray(probes) || probes.length > CAMPAIGN_LIMITS.catalogProbesMax) {
    return fail(`is a list of at most ${CAMPAIGN_LIMITS.catalogProbesMax} probes`);
  }
  const seen = new Set<string>();
  const catalog: CampaignCatalogProbe[] = [];
  for (const value of probes) {
    // Judged on what was passed in, before it is parsed: a parser may drop such a name without a word.
    const declared = (value as { query?: unknown } | null)?.query;
    if (typeof declared === "object" && declared !== null) {
      if (Object.keys(declared).some((name) => RESERVED_QUERY_NAMES.has(name))) {
        return fail("holds a query name that is a property of every object");
      }
    }
    const parsed = readWith(CampaignCatalogProbeSchema, value);
    if (!parsed.success) return fail("holds a probe that is not { method, path, query? } with a shape per value");
    const probe = parsed.data;
    if (canonicalCampaignPath(probe.path) !== probe.path) return fail("holds a path that is not canonical");
    if (Object.values(probe.query ?? {}).filter((shape) => "token" in shape).length > 1) {
      return fail("holds a probe with more than one token value");
    }
    if (new Set(probe.checks ?? []).size !== (probe.checks ?? []).length) return fail("names a check twice");

    const longest: Record<string, string> = {};
    for (const [name, shape] of Object.entries(probe.query ?? {})) longest[name] = longestOf(shape);
    const query = probe.query === undefined ? "" : canonicalCampaignQuery(longest);
    if (query === null) return fail("holds a query that is not canonical");
    if (probe.path.length + 1 + query.length > CAMPAIGN_LIMITS.requestTargetMax) {
      return fail("holds a probe whose request target is longer than 1,024 characters");
    }
    const names = Object.keys(probe.query ?? {}).sort();
    const key = `${probe.method} ${probe.path} ${probe.query === undefined ? "-" : names.join("&")}`;
    if (seen.has(key)) return fail("holds a probe twice");
    seen.add(key);
    catalog.push(probe);
  }
  return deepFreeze(catalog);
}

function matchesShape(shape: CampaignQueryShape, value: unknown): boolean {
  if (typeof value !== "string") return false;
  if ("exact" in shape) return value === shape.exact;
  const { prefix, hex } = shape.token;
  if (value.length !== prefix.length + hex || !value.startsWith(prefix)) return false;
  return /^[0-9a-f]+$/.test(value.slice(prefix.length));
}

/**
 * The catalog entry `probe` is exactly — the same method and path, the same query names (none more, none fewer), each
 * value of its declared shape, and no other member — with the request target built in the CATALOG's name order (the
 * order an engine lists its query names in is the engine's choice, and is not kept or sent). `masked`: the same
 * target with a token's value replaced by its prefix and `[token]` — what the log keeps of a probe that was refused
 * and never sent (the token is up to 128 bits of the engine's choosing). Null for anything else, whatever it is.
 */
export function campaignCatalogTarget(
  catalog: readonly CampaignCatalogProbe[],
  probe: unknown,
): { entry: CampaignCatalogProbe; target: string; masked: string } | null {
  if (typeof probe !== "object" || probe === null || Array.isArray(probe)) return null;
  const asked = probe as Record<string, unknown>;
  if (Object.keys(asked).some((key) => key !== "method" && key !== "path" && key !== "query")) return null;
  const query = asked.query;
  if (query !== undefined && (typeof query !== "object" || query === null || Array.isArray(query))) return null;
  const values = query as Record<string, unknown> | undefined;
  for (const entry of catalog) {
    if (entry.method !== asked.method || entry.path !== asked.path) continue;
    if (entry.query === undefined || values === undefined) {
      if (entry.query === undefined && values === undefined) return { entry, target: entry.path, masked: entry.path };
      continue;
    }
    const names = Object.keys(entry.query);
    if (Object.keys(values).length !== names.length) continue;
    const parts: string[] = [];
    const maskedParts: string[] = [];
    let matches = true;
    for (const name of names) {
      const shape = entry.query[name] as CampaignQueryShape;
      const value = Object.hasOwn(values, name) ? values[name] : undefined;
      const part = matchesShape(shape, value) ? canonicalCampaignQuery({ [name]: value as string }) : null;
      if (part === null) {
        matches = false;
        break;
      }
      parts.push(part);
      maskedParts.push("token" in shape ? `${name}=${shape.token.prefix}${CAMPAIGN_TOKEN_MASK}` : part);
    }
    if (!matches) continue;
    if (parts.length === 0) return { entry, target: entry.path, masked: entry.path };
    return { entry, target: `${entry.path}?${parts.join("&")}`, masked: `${entry.path}?${maskedParts.join("&")}` };
  }
  return null;
}

/** Whether `probe` is exactly one of the catalog's (`campaignCatalogTarget`). */
export function inCampaignCatalog(catalog: readonly CampaignCatalogProbe[], probe: unknown): boolean {
  return campaignCatalogTarget(catalog, probe) !== null;
}

/**
 * How much a refused probe asked for, as the log keeps it (D-113): one of four buckets — nothing, at most 256
 * characters, at most 1,024, more. Not the count: a count an engine chooses is a number an engine can write into
 * the log, row after row.
 */
export const CAMPAIGN_ASKED_BUCKETS = [0, 256, 1024, CAMPAIGN_LIMITS.askedCharsMax] as const;
export type CampaignAskedBucket = (typeof CAMPAIGN_ASKED_BUCKETS)[number];

/** The bucket of a count of characters. */
export function campaignAskedBucket(chars: number): CampaignAskedBucket {
  if (!(chars > 0)) return 0;
  if (chars <= 256) return 256;
  if (chars <= 1024) return 1024;
  return CAMPAIGN_LIMITS.askedCharsMax;
}

/** Where a redirect points, which is all that is kept of a Location header: it is never followed. */
export const CAMPAIGN_LOCATIONS = ["same-host", "other-host"] as const;
export type CampaignLocation = (typeof CAMPAIGN_LOCATIONS)[number];

/**
 * Why a sent request has no response. `aborted`: a stop cut it off in flight. `invalid_response`: the target answered
 * with a status outside 100–599 or with more than 16 KB of headers; nothing of it is handed on. `read_limit`: the
 * connection read more than one request may (headers, body and a fixed allowance for TLS and framing) and was
 * destroyed; the Campaign ends on its byte budget.
 */
export const CAMPAIGN_SEND_FAILURES = [
  "timeout",
  "connect_failed",
  "tls_failed",
  "aborted",
  "invalid_response",
  "read_limit",
] as const;
export type CampaignSendFailure = (typeof CAMPAIGN_SEND_FAILURES)[number];

/**
 * What the gate hands an engine for a probe. A response is redacted before the engine sees it: `headers` is an
 * allowlist with cookie values removed (of a Content-Security-Policy only `[present]`), `body` at most 64 KB of text
 * with keys, tokens, emails, card-like numbers and high-entropy strings replaced. The body is the engine's to read
 * while the Campaign runs; it is stored nowhere (a Finding keeps a window of at most 200 characters of it).
 */
export type CampaignExchange =
  | {
      ok: true;
      seq: number;
      status: number;
      headers: Record<string, string>;
      body: string;
      /** The body was longer than the 64 KB read: `body` holds its beginning only. */
      truncated: boolean;
      location: CampaignLocation | null;
      /**
       * The body could not be read as UTF-8 text and was withheld whole: `body` is a fixed marker. That is a body
       * with a `content-encoding` other than `identity`, a declared charset other than UTF-8 or US-ASCII, bytes that
       * are not valid UTF-8, a NUL, or a UTF-16 byte order mark. A check that needed the body cannot tell: it is
       * inconclusive, never clean.
       */
      withheld: boolean;
    }
  | { ok: false; refused: CampaignRefusalReason; fatal: boolean }
  | { ok: false; seq: number; error: CampaignSendFailure };

// --- The Campaign ----------------------------------------------------------------------------------------

/** The exact phrase an admin types to launch a Campaign: `I authorise a test of <host>`. */
export function campaignAuthorisationPhrase(host: string): string {
  if (normaliseHost(host) !== host) throw new TypeError("A target host must be a normalised public DNS name.");
  return `I authorise a test of ${host}`;
}

/**
 * The second phrase an admin types to launch a Campaign against a production system (slice 27):
 * `I accept a test against production at <host>`.
 */
export function campaignProductionPhrase(host: string): string {
  if (normaliseHost(host) !== host) throw new TypeError("A target host must be a normalised public DNS name.");
  return `I accept a test against production at ${host}`;
}

/**
 * Body of `POST /v1/campaigns`. `confirm` must be `campaignAuthorisationPhrase(<the target's host>)` (the API checks
 * it against the target). `staging` is the declaration of what the target is: `true`, a staging or test system;
 * `false`, a production system, which also needs `production_confirm` to be `campaignProductionPhrase(<host>)` (slice
 * 27). The declaration is stored with the Campaign and its audit entry and is not verified technically. The request also
 * needs a reason (`X-Airverse-Reason`).
 */
export const CreateCampaignRequestSchema = z.object({
  target_id: z.string().regex(ID_PATTERNS.tgt, "Expected a target id."),
  intensity: z.enum(CAMPAIGN_INTENSITIES, "Must be passive or safe-active: full is not available."),
  confirm: z.string().max(300),
  staging: z.boolean(
    "Declare what the target is: staging must be true (staging or test system) or false (production).",
  ),
  /** Only with `staging: false`: the exact phrase `campaignProductionPhrase(<the target's host>)`. */
  production_confirm: z.string().max(300).optional(),
  /**
   * A model Campaign only (slice 15b, the owner's O-6): the consent that the target's responses — cut to 3,000 bytes
   * each — are sent to the model provider. Required where the service runs the model engine; stored and audited.
   */
  model_processing: z
    .literal(true, "Agree that the target's responses are sent to the model provider: model_processing must be true.")
    .optional(),
  /**
   * The scanner only (slice 52): endpoints of the target that the creator lists, for an API that publishes nothing
   * about itself. Each passes the request gate like any other. Refused where the service runs another engine.
   */
  endpoints: z
    .array(CampaignEndpointSchema)
    .max(CAMPAIGN_ENDPOINTS_MAX)
    .refine((list) => JSON.stringify(list).length <= CAMPAIGN_ENDPOINTS_JSON_MAX, "The list is too long.")
    .optional(),
  /**
   * The scanner only (slice 55): one or two test accounts of the target. The signed Rules must allow them. The values
   * are kept in the memory of the API process until the Campaign ends; no answer of the API returns them.
   */
  accounts: CampaignAccountsSchema.optional(),
});
export type CreateCampaignRequest = z.infer<typeof CreateCampaignRequestSchema>;

const count = () => z.int().min(0).max(Number.MAX_SAFE_INTEGER);

/**
 * What the checks came to. `ran`: got an answer that could be judged. `reported`: those of them that reported a
 * Finding. `inconclusive`: got an answer whose body could not be read as text or in full (withheld as not text, or
 * cut at 64 KB), so the check could not tell — never counted as ran. `skipped`: did not run, or got no answer.
 */
export const CampaignChecksSchema = z.object({
  ran: count(),
  reported: count(),
  inconclusive: count(),
  skipped: count(),
});
export type CampaignChecks = z.infer<typeof CampaignChecksSchema>;

/**
 * The one sentence a report says about its checks. It never says that no vulnerabilities were found, and it says
 * how many checks could not tell, and why.
 */
export function campaignChecksSentence(checks: CampaignChecks): string {
  const { ran, reported, inconclusive, skipped } = checks;
  const unread =
    inconclusive === 0
      ? ""
      : ` ${inconclusive} ${inconclusive === 1 ? "was" : "were"} inconclusive (${inconclusive} ${
          inconclusive === 1 ? "response" : "responses"
        } could not be read as text or in full),`;
  return `${ran} ${ran === 1 ? "check" : "checks"} ran, ${reported} reported a finding,${unread} ${skipped} ${
    skipped === 1 ? "was" : "were"
  } skipped.`;
}

/**
 * How many requests a Campaign sent, as its audit entries say it. `ownershipFile`: its start asked the target for the
 * well-known file — the fallback when the DNS record did not prove ownership (slice 50) — and that request is one of
 * them. With the DNS record as the proof, every request counted is a probe.
 */
export function campaignSentSentence(sent: number, ownershipFile: boolean): string {
  return `${sent} ${sent === 1 ? "request" : "requests"} sent${ownershipFile ? " (the ownership check included)" : ""}`;
}

/** Where the scanner learned of an endpoint. `seed`: one of its fixed paths. */
export const CAMPAIGN_ENDPOINT_SOURCES = ["listed", "description", "link", "script", "seed"] as const;
export type CampaignEndpointSource = (typeof CAMPAIGN_ENDPOINT_SOURCES)[number];

/** What a Campaign of the scanner covered, once it ended (slice 52). */
export const CampaignCoverageSchema = z.object({
  /** Endpoints known, by where they were learned. An endpoint counts once. */
  found: z.object({ listed: count(), description: count(), link: count(), script: count(), seed: count() }),
  /** Of them: got an answer. */
  tested: count(),
  /** Of those tested: asked for a sign-in (401, 403, or a page to sign in). */
  sign_in: count(),
  /** Of those tested: the target says that it has no such page (404, 410, or its page for unknown paths). */
  missing: count(),
  /** Of those tested: the answer is no plain text (compressed, another character set, a file). Its body was not read. */
  unreadable: count(),
  /**
   * Not tested, and why: the budget ended, excluded by the Rules, a name that suggests a change, no answer, or — at
   * `passive` — a path with a parameter for which the target shows no value.
   */
  untested: z.object({
    budget: count(),
    excluded: count(),
    guarded: count(),
    no_answer: count(),
    unknown_id: count(),
  }),
  /** Of those tested: a test of theirs got no turn, because the Campaign reached its limits (D-459). Absent: none. */
  partly: count().optional(),
  /** Operations that write, seen in an API description. None was sent. */
  writes: count(),
  /** Only of a Campaign with test accounts (slice 55). `opened`, `refused` and `failed` are of those in `sign_in`. */
  accounts: z
    .object({
      /** Accounts given at the launch. */
      given: z.int().min(1).max(CAMPAIGN_ACCOUNT_NAMES.length),
      /** Endpoints requested as account A, also those that refuse nobody and show strangers nothing. */
      asked: count(),
      /** Answered account A with a success. */
      opened: count(),
      /** Refused account A too. */
      refused: count(),
      /** Answered it with an error, or led it elsewhere. */
      failed: count(),
      /** Records of A that were requested as B. */
      compared: count(),
      /** Records of A that were not, because the Campaign had reached its limits or ended. */
      uncompared: count(),
      /** …because nothing showed that they are A's alone. */
      unproven: count(),
      /** Lists of A whose records have no identifier that was recognised. */
      unnamed: count(),
      /** A is an administrator by its own profile: what is for administrators was not judged for it (slice 62). */
      administrator: z.literal(true).optional(),
      /** Accounts that got nothing which the target does not give everyone: the credential may not be valid. */
      not_accepted: z.array(z.enum(CAMPAIGN_ACCOUNT_NAMES)).max(CAMPAIGN_ACCOUNT_NAMES.length),
      /** Accounts whose credential it accepted at first and then no longer. */
      expired: z.array(z.enum(CAMPAIGN_ACCOUNT_NAMES)).max(CAMPAIGN_ACCOUNT_NAMES.length),
    })
    .optional(),
});
export type CampaignCoverage = z.infer<typeof CampaignCoverageSchema>;

export const CampaignSchema = z.object({
  id: z.string().regex(ID_PATTERNS.cmp),
  target_id: z.string().regex(ID_PATTERNS.tgt),
  /** The target's host when the Campaign was created. */
  host: z.string(),
  /** The Rules of Engagement version bound at creation: a later version ends the Campaign. */
  roe_id: z.string().regex(ID_PATTERNS.roe),
  roe_sha256: z.string().regex(/^[0-9a-f]{64}$/),
  intensity: z.enum(CAMPAIGN_INTENSITIES),
  engine: CampaignEngineSchema,
  /** `CAMPAIGN_STAND_IN_NOTICE` while the engine is the stand-in. */
  notice: z.string(),
  status: z.enum(CAMPAIGN_STATUSES),
  /** Null while queued or running. */
  end_reason: z.enum(CAMPAIGN_END_REASONS).nullable(),
  /** The creator's declaration: true, a staging or test system; false, a production system (slice 27). Not verified. */
  staging_declared: z.boolean(),
  /** The App of the target when the Campaign was created (slice 26f3); null: the Organization's. */
  app_id: AppIdSchema.nullable(),
  /** The id of the admin key or the user that created the Campaign. */
  created_by: z.string().regex(CHANGED_BY_PATTERN),
  requests_sent: count(),
  requests_refused: count(),
  response_bytes: count(),
  /** Null until the Campaign ended. */
  checks: CampaignChecksSchema.nullable(),
  /**
   * Findings the engine reported that were not stored, whatever the reason: the runner rejected the report (not a
   * known check, not the gate's own record of a sent request, an evidence window that is too long or not in that
   * response), the 50 Findings of a Campaign were full, or the write failed. Any makes a Campaign that ran all its
   * checks end as failed (`engine_error`): a report never silently lacks a Finding.
   */
  findings_dropped: count(),
  /** The owner's stop request, if any: when, by which admin key or user, and why. */
  stop: z
    .object({
      requested_at: isoDateTime(),
      requested_by: z.string().regex(CHANGED_BY_PATTERN),
      reason: text(500).min(1),
    })
    .nullable(),
  created_at: isoDateTime(),
  started_at: isoDateTime().nullable(),
  finished_at: isoDateTime().nullable(),
  /** A model Campaign only: the creator agreed that the target's responses are sent to the model provider. */
  model_processing: z.literal(true).optional(),
  /** A model Campaign only: the model turns it used, once it ended. */
  model_turns: count().optional(),
  /** The scanner only (slice 52): how many endpoints the creator listed. */
  endpoints_listed: count().optional(),
  /** The scanner only (slice 55): the test accounts it was given, by the header each uses. Never a value. */
  accounts: z.array(CampaignAccountShownSchema).max(CAMPAIGN_ACCOUNT_NAMES.length).optional(),
  /** The scanner only: what was covered, once it ended. */
  coverage: CampaignCoverageSchema.optional(),
});
export type Campaign = z.infer<typeof CampaignSchema>;

/** 202 of `POST /v1/campaigns`, 200 of `GET /v1/campaigns/:id` and of `POST /v1/campaigns/:id/stop`. */
export const CampaignResponseSchema = z.object({ campaign: CampaignSchema });
export type CampaignResponse = z.infer<typeof CampaignResponseSchema>;

/**
 * 200 of `GET /v1/campaigns`: the newest 50, and whether a Campaign can be created now. `enabled` is false when the
 * service has Campaigns off; `blocked` says why none can start although they are on.
 */
export const ListCampaignsResponseSchema = z.object({
  campaigns: z.array(CampaignSchema).max(CAMPAIGN_LIMITS.listed),
  enabled: z.boolean(),
  blocked: z.enum(["operator_kill", "organization_suspended"]).nullable(),
  notice: z.string(),
  /**
   * The engine a new Campaign would run with: the scanner (slice 52), or the model engine (slice 15b) with the model's
   * `provider`, so that the form can name both in the consent it asks for. Absent for the stand-in.
   */
  engine: CampaignEngineSchema.optional(),
  provider: text(64).optional(),
});
export type ListCampaignsResponse = z.infer<typeof ListCampaignsResponseSchema>;

/** One row of a Campaign's request log. It never holds a body. */
export const CampaignRequestSchema = z.object({
  seq: z.int().min(1).max(CAMPAIGN_LIMITS.storedRequestsMax),
  at: isoDateTime(),
  /**
   * `GET` or `HEAD` for a sent request. For a refused probe: `GET` or `HEAD` if it asked for exactly that, the fixed
   * label `OTHER` for any other text, null when it named none. Never the engine's own word.
   */
  method: z.string().max(16).nullable(),
  /**
   * The request target as sent (`path` or `path?query`): always a probe of the engine's catalog, or the ownership
   * file. Null for a refused probe: nothing an engine asked for is kept as text (D-110), only how much it was.
   */
  target: z.string().max(1024).nullable(),
  /**
   * For a refused probe: how much its path and query held, as a bucket (`CAMPAIGN_ASKED_BUCKETS`): 0 for nothing, 256
   * for at most 256 characters, 1,024 for at most 1,024, 1,000,000 for more. Never the count itself (D-113). Null for
   * a request that was sent.
   */
  asked_chars: z.union([z.literal(0), z.literal(256), z.literal(1024), z.literal(1_000_000)]).nullable(),
  /**
   * `sending`: the row is written before the request goes out, so a request that reached the target is always in the
   * log; it becomes `sent` with the result. A row still `sending` after the Campaign ended was sent, and its result
   * could not be recorded. `not_sent`: the row was written and a stop arrived before the request went out; it never
   * left and does not count as sent. When the DNS record did not prove ownership at the start (slice 50), the first
   * row of the Campaign is the ownership check's GET of the verification file.
   */
  outcome: z.enum(["sending", "sent", "not_sent", "refused"]),
  /** Why a probe was refused; null for a sent one. */
  reason: z.enum(CAMPAIGN_REFUSAL_REASONS).nullable(),
  /** The response's status; null when refused or when no response came. */
  status: z.int().min(100).max(599).nullable(),
  /** Why a sent request has no response. */
  failure: z.enum(CAMPAIGN_SEND_FAILURES).nullable(),
  /**
   * Bytes the connection read, as counted — never rounded down to a cap: the TLS handshake, any 1xx responses, the
   * headers, the body and its framing, failed or not.
   */
  bytes: count(),
  ms: count(),
  /**
   * Not for the stand-in: where a sent request came from — a link the host extracted, a fixed path, a literal path of
   * the AI model's (slice 15b), the ownership check, an automatic repeat of a Finding's request, a control request;
   * of the scanner (slice 52) also an API description, a script, or the creator's list.
   */
  source: z
    .enum(["link", "seed", "literal", "ownership", "repeat", "control", "description", "script", "listed"])
    .nullable()
    .optional(),
  /** As which test account a sent request went out (slice 55). Absent or null: without a sign-in. */
  account: z.enum(CAMPAIGN_ACCOUNT_USES).nullable().optional(),
  /** The request said that it came from another website, `SCAN_FOREIGN_ORIGIN` (slice 57). Absent: it did not. */
  foreign_origin: z.literal(true).optional(),
});
export type CampaignRequest = z.infer<typeof CampaignRequestSchema>;

export const ListCampaignRequestsResponseSchema = z.object({
  requests: z.array(CampaignRequestSchema).max(CAMPAIGN_LIMITS.storedRequestsMax),
});
export type ListCampaignRequestsResponse = z.infer<typeof ListCampaignRequestsResponseSchema>;

export const CAMPAIGN_SEVERITIES = ["high", "medium", "low"] as const;
export type CampaignSeverity = (typeof CAMPAIGN_SEVERITIES)[number];

/** `unverified` until one automatic repeat of the probe shows the same thing; then `confirmed`. */
/**
 * `unverified` until one repeat. `confirmed`: a check — the stand-in's, or the host's verifier of a model Campaign —
 * matched again. `repeated` (slice 15b, D-176): a Finding that only an AI model judged, whose request gave a response
 * of the same status, media type and size again. Nobody checked the judgment: such a Finding is never `confirmed`.
 */
export const CAMPAIGN_FINDING_STATES = ["unverified", "confirmed", "repeated"] as const;
export type CampaignFindingState = (typeof CAMPAIGN_FINDING_STATES)[number];

/**
 * What a Finding rests on: the request, the response's status and allowlisted headers, and a window of at most 200
 * characters of the redacted body around what the check matched. Nothing else of the body is kept: no longer excerpt
 * and no hash of it (D-107).
 */
export const CampaignEvidenceSchema = z.object({
  method: z.enum(CAMPAIGN_METHODS),
  target: z.string().max(4096),
  status: z.int().min(100).max(599),
  /** An allowlist of response headers; a cookie's value is never among them. */
  headers: z.record(z.string(), z.string()),
  /**
   * The evidence window: at most `evidenceWindowMax` (200) characters of the redacted body, around what the check
   * matched (a marker, a reflected probe value, a stack-trace line). Empty for a check that reads no body.
   */
  excerpt: z.string().max(CAMPAIGN_LIMITS.evidenceWindowMax),
  truncated: z.boolean(),
  location: z.enum(CAMPAIGN_LOCATIONS).nullable(),
  /**
   * A judgment Finding of a model Campaign only (slice 15b): how large the response was, as a bucket (at most 0,
   * 1,024, 16,384 or 65,536 bytes) — kept in place of any text of the body.
   */
  size_bucket: z.union([z.literal(0), z.literal(1024), z.literal(16384), z.literal(65536)]).optional(),
  /** As which test account the request went out (slice 55). Absent: without a sign-in. */
  account: z.enum(CAMPAIGN_ACCOUNT_USES).optional(),
  /** The request said that it came from another website (slice 57). */
  foreign_origin: z.literal(true).optional(),
});
export type CampaignEvidence = z.infer<typeof CampaignEvidenceSchema>;

export const CampaignFindingSchema = z.object({
  check_id: z.string().regex(/^[A-Z]{2}-[0-9]{2}$/),
  path: z.string().max(CAMPAIGN_LIMITS.pathMax),
  title: text(CAMPAIGN_LIMITS.titleMax).min(1),
  severity: z.enum(CAMPAIGN_SEVERITIES),
  state: z.enum(CAMPAIGN_FINDING_STATES),
  evidence: CampaignEvidenceSchema,
  first_seen_at: isoDateTime(),
  last_seen_at: isoDateTime(),
  // A Finding of a model Campaign (slice 15b, D-161): its class and kind, the product's own description of the
  // class, and the number of the request that shows it. Absent on a stand-in's Finding. No text of a model's.
  class: z
    .enum([
      "security_headers_missing",
      "stack_trace",
      "marker_reflected",
      "open_redirect",
      "directory_listing",
      "server_version",
      "well_known_exposed",
      "sensitive_data_unauthenticated",
      "guessable_object",
      "admin_interface",
      "verbose_error",
      "human_look",
      // The scanner's own (slice 52, `SCAN_FINDING_TABLE`).
      "declared_auth_missing",
      "records_enumerable",
      "secret_field_exposed",
      "personal_data_exposed",
      "database_error",
      "unhandled_error",
      "operator_page_exposed",
      "api_description_public",
      "graphql_introspection",
      "hsts_missing",
      // With test accounts (slice 55).
      "object_access_crossed",
      "credential_not_checked",
      "secret_field_signed_in",
      // More checks for APIs (slice 57).
      "cross_origin_readable",
      "old_version_open",
      "session_cookie_unprotected",
      "personal_answer_cacheable",
      "value_in_query",
      "file_outside_folder",
      "template_evaluated",
      "operator_accepted",
      "administrator_endpoint_open",
      "unsigned_token_accepted",
      "known_secret_accepted",
    ])
    .optional(),
  kind: z.enum(["host-verified", "ai-judged"]).optional(),
  description: text(400).min(1).optional(),
  request_seq: z.int().min(1).max(CAMPAIGN_LIMITS.storedRequestsMax).optional(),
  /**
   * A model Campaign's Finding: where the path of its request came from (D-177) — a link the host extracted, a seed
   * path, or a `literal` the AI model wrote. A literal path is model-written text: shown inert and marked, never as
   * a link or as the product's own words.
   */
  path_source: z.enum(["link", "seed", "literal", "description", "script", "listed"]).optional(),
});
export type CampaignFinding = z.infer<typeof CampaignFindingSchema>;

export const ListCampaignFindingsResponseSchema = z.object({
  findings: z.array(CampaignFindingSchema).max(CAMPAIGN_LIMITS.findingsMax),
  engine: CampaignEngineSchema,
  notice: z.string(),
});
export type ListCampaignFindingsResponse = z.infer<typeof ListCampaignFindingsResponseSchema>;

/** The limits a report states, so that nobody reads more into it than it holds. */
export const CAMPAIGN_REPORT_LIMITS = deepFreeze([
  "The checks are a fixed script against the seeded weaknesses of the reference target. They say nothing about real exposure.",
  "Only GET and HEAD requests were sent, without a body, cookies or credentials. Nothing behind a sign-in was tested.",
  "The request gate is application code in the API: there is no separate machine or egress proxy between the engine and the network.",
  "That the target is a staging system is a declaration by the creator of the Campaign. It was not verified.",
] as const);

/** What a report says in place of the staging sentence when the creator declared a production system (slice 27). */
export const CAMPAIGN_PRODUCTION_LIMIT =
  "The creator of the Campaign declared the target a production system and gave a second phrase to accept the test. The declaration was not verified.";

/** The limits of a report for a Campaign: the staging sentence is swapped for the production one when declared. */
export function campaignReportLimits(limits: readonly string[], stagingDeclared: boolean): string[] {
  if (stagingDeclared) return [...limits];
  return limits.map((limit) =>
    limit.startsWith("That the target is a staging system") ? CAMPAIGN_PRODUCTION_LIMIT : limit,
  );
}

/** 200 of `GET /v1/campaigns/:id/report`. */
export const CampaignReportSchema = z.object({
  campaign: CampaignSchema,
  engine: CampaignEngineSchema,
  notice: z.string(),
  /** `campaignChecksSentence` (the scanner: `scanReportSummary`), or null while the Campaign has not ended. */
  summary: z.string().nullable(),
  checks: CampaignChecksSchema.nullable(),
  findings: z.array(CampaignFindingSchema).max(CAMPAIGN_LIMITS.findingsMax),
  /** Findings reported but not stored, rejected ones included (see `CampaignSchema`). */
  findings_dropped: count(),
  limits: z.array(z.string()),
  /** A model Campaign only (slice 15b): what it counts — turns, requests, Findings by kind and by class. */
  model: z
    .object({
      turns: count(),
      /** Who sent what: the ownership check, the AI model's requests, the host's repeats and control requests. */
      requests: z.object({ ownership: count(), model: count(), repeats: count(), controls: count() }),
      host_verified: count(),
      ai_judged: count(),
      by_class: z.partialRecord(
        z.enum([
          "security_headers_missing",
          "stack_trace",
          "marker_reflected",
          "open_redirect",
          "directory_listing",
          "server_version",
          "well_known_exposed",
          "sensitive_data_unauthenticated",
          "guessable_object",
          "admin_interface",
          "verbose_error",
          "human_look",
        ]),
        count(),
      ),
      dropped: count(),
      /**
       * What the model's calls cost, in whole cents, rounded up (step C). All a tenant is shown of the ledger: no
       * micro-dollars, no reservation, nothing of the operator's caps.
       */
      spend: z.object({ usd_cents: z.int().min(0).max(Number.MAX_SAFE_INTEGER) }).optional(),
    })
    .optional(),
});
export type CampaignReport = z.infer<typeof CampaignReportSchema>;
export const CampaignReportResponseSchema = z.object({ report: CampaignReportSchema });
export type CampaignReportResponse = z.infer<typeof CampaignReportResponseSchema>;

// --- Operator ----------------------------------------------------------------------------------------------

/** Body of the operator routes that stop, re-enable or suspend: why. */
export const ProveOperatorRequestSchema = z.object({ reason: text(500).trim().min(1) });
export type ProveOperatorRequest = z.infer<typeof ProveOperatorRequestSchema>;

const micro = () => z.int().min(0).max(Number.MAX_SAFE_INTEGER);

/** What the operator sees of model spending (`GET /v1/ops/prove`). The caps are the operator's: one deployment budget. */
export const ModelSpendStateSchema = z.object({
  /** Charged since the service first ran, across every month: it never resets. */
  lifetime_micro_usd: micro(),
  /** The operator's cap on that: 0 until it is set. */
  lifetime_cap_micro_usd: micro(),
  /** The calendar month, UTC. */
  month: z.string().regex(/^\d{4}-(0[1-9]|1[0-2])$/),
  /** Charged this month: settled costs and every reservation that was not settled. */
  month_micro_usd: micro(),
  /** Of that, reserved for calls in flight. */
  unsettled_micro_usd: micro(),
  month_cap_micro_usd: micro(),
  campaign_cap_micro_usd: micro(),
  /** The date of the configured model's price entry; null without one. */
  price_as_of: z
    .string()
    .regex(/^\d{4}-\d{2}-\d{2}$/)
    .nullable(),
  alert_level: z.union([z.literal(0), z.literal(50), z.literal(80), z.literal(100)]),
  /** The operator's switch: no model call starts while it is set. */
  model_disabled: z.boolean(),
  model_disabled_at: isoDateTime().nullable(),
  /**
   * The last events of the model switches, newest first: every trip and clearing of a spend anomaly, every disabling
   * and enabling of model spending, with when and why. Absent from an API older than the step C second review.
   */
  events: z
    .array(
      z.object({
        at: isoDateTime(),
        kind: z.enum(["trip", "clear", "disable", "enable"]),
        reason: z.string().max(500),
      }),
    )
    .max(50)
    .optional(),
  /** This month by Organization, largest first — for the operator only. */
  organizations: z.array(z.object({ organization_id: z.string().max(64), micro_usd: micro() })).max(100),
});
export type ModelSpendState = z.infer<typeof ModelSpendStateSchema>;

/** 200 of `GET /v1/ops/prove` and of every operator change. */
export const ProveOperatorStateSchema = z.object({
  /** Whether the service has Campaigns on (`AR_PROVE_CAMPAIGNS`). */
  enabled: z.boolean(),
  /** The global kill switch: every Campaign was stopped and none can be created or started. */
  killed: z.boolean(),
  killed_at: isoDateTime().nullable(),
  /** Organizations whose Campaigns are suspended. */
  suspended: z.array(z.object({ organization_id: z.string().regex(ID_PATTERNS.org), suspended_at: isoDateTime() })),
  /** Campaigns queued or running now. */
  active: count(),
  /**
   * Whether engine children run inside an operating-system sandbox on this host (slice 15b, D-175): proven by a
   * self-test at the start, or not — with the reason. `state` says which of three different things holds (step B
   * review): `no_wrapper` — this host has none, children run under Node's permission model alone; `wrapper_unproven`
   * — children are started through the wrapper, which the self-test did not prove; `proven`. The model engine runs
   * only when it is proven. `not_tested`: Campaigns are off. Absent from an API older than slice 15b.
   */
  engine_children: z
    .object({
      state: z.enum(["not_tested", "no_wrapper", "wrapper_unproven", "proven"]).optional(),
      sandboxed: z.boolean(),
      reason: z
        .string()
        .regex(/^[a-z_]{1,40}$/)
        .nullable(),
    })
    .optional(),
  /**
   * The model engine (slice 15b): whether this service runs model Campaigns, whether the engine is on, and why not.
   * Absent from an API older than slice 15b.
   */
  /** Model spending (slice 15b, step C): present where the service selected the model engine. */
  model_spend: ModelSpendStateSchema.optional(),
  model_engine: z
    .object({
      selected: z.boolean(),
      on: z.boolean(),
      reason: z
        .string()
        .regex(/^[a-z_]{1,40}$/)
        .nullable(),
      model: text(64).nullable(),
    })
    .optional(),
  /** Campaigns this change stopped (0 for a read). */
  stopped: count(),
});
export type ProveOperatorState = z.infer<typeof ProveOperatorStateSchema>;

/** A Campaign that completed, for documentation and tests. Synthetic and deeply frozen. */
export const EXAMPLE_CAMPAIGN: Campaign = deepFreeze({
  id: "cmp_0123456789abcdef01234567",
  target_id: "tgt_0123456789abcdef01234567",
  host: "shop.acme-shop.io",
  roe_id: "roe_0123456789abcdef01234567",
  roe_sha256: "fb90b621f043ffa777aa343210f540b709b08ab7046c7efb4723947bee5d0135",
  intensity: "safe-active",
  engine: { name: "stand-in", version: "1", model: "stand-in" },
  notice: CAMPAIGN_STAND_IN_NOTICE,
  status: "completed",
  end_reason: "checks_complete",
  staging_declared: true,
  app_id: null,
  created_by: "key_0123456789abcdef01234567",
  requests_sent: 13,
  requests_refused: 0,
  response_bytes: 4096,
  checks: { ran: 6, reported: 6, inconclusive: 0, skipped: 0 },
  findings_dropped: 0,
  stop: null,
  created_at: "2026-11-16T10:00:00.000Z",
  started_at: "2026-11-16T10:00:01.000Z",
  finished_at: "2026-11-16T10:00:14.000Z",
});
