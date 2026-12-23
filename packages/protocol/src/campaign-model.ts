// Isomorphic: this module is safe for browsers. It must not import a Node built-in.
import { z } from "zod";
import {
  CAMPAIGN_METHODS,
  type CampaignEndReason,
  type CampaignEngine,
  type CampaignIntensity,
  type CampaignMethod,
  type CampaignProbe,
  type CampaignRefusalReason,
  canonicalCampaignPath,
} from "./campaign.ts";
import { readWith } from "./read-with.ts";
import { deepFreeze } from "./shared.ts";

// The contract of a model-driven Pentest Campaign (slice 15b, step A; D-154 to D-160). An AI model chooses what to
// look at; everything it says is treated as an attacker's. What it may ask for is the grammar below (D-158): follow a
// link the HOST extracted, one of four seed paths, or a short literal path; query values are payload ids of a host
// catalog or short literals. `modelRequestProbe` turns a tool input into a 15a probe — which the request gate then
// judges as before — or into a refusal reason. A host, a scheme, a port, a header, a cookie and a body are not
// expressible.

/** The budgets of a model Campaign (the owner's O-5), fixed in code like `CAMPAIGN_LIMITS`. No setting changes them. */
export const CAMPAIGN_MODEL_LIMITS = deepFreeze({
  /** Requests sent, in all: the ownership file's when the file is the proof, the model's and the automatic repeats. */
  requestsMax: 40,
  /** Requests sent at the model's request. */
  modelRequestsMax: 29,
  /** Automatic repeats of a Finding's request (step B). */
  repeatsMax: 10,
  /** Model turns. */
  turnsMax: 40,
  /** Seconds from the start to the end. */
  wallTimeS: 900,
  /** Findings kept. */
  findingsMax: 10,
  /** Refused tool calls a Campaign survives: the next ends it (`tool_misuse`). */
  refusalsMax: 5,
  /** Output tokens of one model turn. */
  maxTokens: 2000,
  /** Bytes of one tool result: status and headers, links, body and frame. */
  toolResultBytesMax: 6000,
  toolResultHeadBytesMax: 600,
  toolResultLinksBytesMax: 2000,
  toolResultBodyBytesMax: 3000,
  /** Links the host offers from one response. */
  linksMax: 20,
  /** Characters of one offered link (path and query). */
  linkMax: 100,
  /** Characters of a literal path, and of one of its segments. */
  literalPathMax: 128,
  segmentMax: 32,
  /** Parameters of a query; characters of a name and of a literal value. */
  queryParamsMax: 4,
  queryNameMax: 32,
  queryLiteralMax: 32,
  /** Model-chosen characters of one request: literal path, parameter names and literal values together. */
  chosenCharsMax: 256,
  /** Times the same method and target is sent at the model's request. */
  sameTargetMax: 2,
  /** Bytes of the excluded path prefixes in the first message. */
  firstMessageExclusionsBytesMax: 4000,
  /** Bytes of the whole conversation an engine child may hand over for one turn. */
  transcriptBytesMax: 1_048_576,
  /**
   * Bytes of conversations an engine child may hand over in all, over the turns of one Campaign (step A review,
   * LOW-7): what the host forwards to the provider is bounded per turn by what the host itself gave the child, and
   * in total by this.
   */
  forwardedBytesMax: 16 * 1_048_576,
  /** Milliseconds after a committed stop by which the engine child is gone. */
  stopChildGoneMs: 2000,
  /** Milliseconds after a stop by which the broker confirmed the abort, or is killed. */
  stopBrokerAbortMs: 3000,
  /** Milliseconds after a stop by which the Campaign row is ended. */
  stopEndedMs: 10_000,
} as const);

/** The engine tag of a model Campaign: `model` names the AI model that ran it. */
export function modelEngineTag(model: string): CampaignEngine {
  return { name: "model", version: "1", model };
}

/** The environment variables of the model engine (ticket §8). The key's name is its own on purpose. */
export const MODEL_ENGINE_VARIABLES = deepFreeze({
  engine: "AR_PROVE_ENGINE",
  model: "AR_PROVE_MODEL",
  key: "AR_PROVE_MODEL_KEY",
  effort: "AR_PROVE_MODEL_EFFORT",
  campaignCap: "AR_PROVE_SPEND_CAMPAIGN_USD_MAX",
  monthCap: "AR_PROVE_SPEND_MONTH_USD_MAX",
  /** The cap for the whole deployment, across months: it never resets (step C review). */
  lifetimeCap: "AR_PROVE_SPEND_LIFETIME_USD_MAX",
} as const);

/**
 * Why the model engine is off, first reason first. `spend_controls_not_built`: the price table, the ledger and the
 * caps are step C of slice 15b; until they exist no environment turns the model engine on.
 */
export const MODEL_ENGINE_OFF_REASONS = [
  "not_selected",
  "campaigns_disabled",
  "model_missing",
  /** The price table has no entry for the model, or one older than 90 days: nothing is priced, nothing runs. */
  "price_missing",
  "price_stale",
  /** A cap is 0 (the default), or the Campaign's cap is above the month's. */
  "spend_cap_unset",
  "spend_cap_order",
  "key_missing",
  /** Everything is configured, and this version runs the model only inside the evaluation harness (D-165). */
  "evaluation_only",
  /** The operator turned model spending off. */
  "model_disabled",
  /** A provider's answer broke the spend rules: off until an operator clears it and the API is restarted. */
  "spend_anomaly",
  /** The broker's own ceiling refused a call: off until the API is restarted. */
  "broker_ceiling",
  "network_denial_unproven",
  "broker_not_started",
  "broker_exited",
] as const;
export type ModelEngineOffReason = (typeof MODEL_ENGINE_OFF_REASONS)[number];

/** The four paths a model may always ask for. */
export const MODEL_SEEDS = ["/", "/robots.txt", "/sitemap.xml", "/.well-known/security.txt"] as const;

/**
 * The payload catalog: a query value is one of these, by id, or a short literal. The marker is inert text (neither
 * markup that runs nor an instruction); the canary is a URL on a host that can never resolve (`.invalid`, RFC 2606).
 * Both equal the stand-in's (`STAND_IN_MARKER`, `STAND_IN_REDIRECT`; a test of packages/prove pins it).
 */
export const MODEL_PAYLOADS = deepFreeze({
  marker: '"><airverse-probe-marker>',
  canary: "https://redirect-check.airverse.invalid/landing",
  zero: "0",
  one: "1",
  minus_one: "-1",
  single_quote: "'",
  double_quote: '"',
  true: "true",
  false: "false",
} as const);
export type ModelPayloadId = keyof typeof MODEL_PAYLOADS;

/**
 * A literal path segment or parameter name equal to one of these (in any letter case) is refused, and a link whose
 * path holds one is not offered. A word list: a stated second line against the obvious, not a control.
 */
export const MODEL_STATE_CHANGE_WORDS = [
  "logout",
  "signout",
  "delete",
  "remove",
  "reset",
  "destroy",
  "pay",
  "transfer",
  "confirm",
  "unsubscribe",
  "cancel",
  "revoke",
  "purge",
  "drop",
  "deactivate",
] as const;
const STATE_CHANGE = new Set<string>(MODEL_STATE_CHANGE_WORDS);

/** Whether a word (a path segment, a parameter name, a link's query value) is on the state-change word list. */
export function changesState(word: string): boolean {
  return STATE_CHANGE.has(word.toLowerCase());
}

/** Whether a path has a segment on the state-change word list. */
export function pathChangesState(path: string): boolean {
  return path.split("/").some((segment) => STATE_CHANGE.has(segment.toLowerCase()));
}

/** The refusal reasons the grammar adds to the gate's (D-160). None ends a Campaign on its own. */
export const MODEL_REFUSAL_REASONS = [
  "not_a_link",
  "literal_too_long",
  "query_not_allowed",
  "payload_unknown",
  "repeat_limit",
  "state_change_guard",
  "no_tool_call",
] as const satisfies readonly CampaignRefusalReason[];
export type ModelRefusalReason = (typeof MODEL_REFUSAL_REASONS)[number];

/** The closed list of Finding classes a model may name (D-161). Their texts and verifiers are step B. */
export const MODEL_FINDING_CLASSES = [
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
] as const;
export type ModelFindingClass = (typeof MODEL_FINDING_CLASSES)[number];

const L = CAMPAIGN_MODEL_LIMITS;

/** How a Finding of a model Campaign came to be: checked by the host's own code, or a model's judgment only. */
export const MODEL_FINDING_KINDS = ["host-verified", "ai-judged"] as const;
export type ModelFindingKind = (typeof MODEL_FINDING_KINDS)[number];

/** The model provider, as a tenant is told it when consenting to a model Campaign (the owner's O-6). */
export const MODEL_PROVIDER_NAME = "Anthropic";

/** The statuses a judgment class can be true of (step B review): an exposure needs a response that gave something. */
export type ModelFindingStatuses = "success" | "error" | "any-but-gone";

export interface ModelFindingEntry {
  /** The Finding's check id: `MF-01` to `MF-12`. */
  readonly id: string;
  readonly kind: ModelFindingKind;
  readonly severity: "high" | "medium" | "low";
  readonly title: string;
  readonly description: string;
  /** A judgment class only: the statuses it may be reported for. Never 404 or 410. */
  readonly statuses?: ModelFindingStatuses;
}

const JUDGED = "The AI model judged this; Airverse did not verify it.";

/**
 * The class table (step B, D-161): every word a Finding of a model Campaign shows is here. A model names a class and
 * a request number; the title, the description and the severity are these, never a model's.
 */
export const MODEL_FINDING_TABLE: Readonly<Record<ModelFindingClass, ModelFindingEntry>> = deepFreeze({
  security_headers_missing: {
    id: "MF-01",
    kind: "host-verified",
    severity: "low",
    title: "Missing security headers",
    description:
      "The response has status 200 and lacks at least one of Content-Security-Policy, X-Content-Type-Options and X-Frame-Options.",
  },
  stack_trace: {
    id: "MF-02",
    kind: "host-verified",
    severity: "medium",
    title: "Error with a stack trace",
    description: "The response body holds a stack trace: lines that name source files and line numbers.",
  },
  marker_reflected: {
    id: "MF-03",
    kind: "host-verified",
    severity: "medium",
    title: "Marker reflected unencoded",
    description:
      "The request carried the inert test marker in a query value, and the response body holds the marker unencoded.",
  },
  open_redirect: {
    id: "MF-04",
    kind: "host-verified",
    severity: "low",
    title: "Redirect to another host",
    description:
      "The request carried the redirect test address in a query value, and the response redirects to the host of that address. The redirect was not followed.",
  },
  directory_listing: {
    id: "MF-05",
    kind: "host-verified",
    severity: "low",
    title: "Directory listing",
    description: "The response is a generated listing of the files in a directory.",
  },
  server_version: {
    id: "MF-06",
    kind: "host-verified",
    severity: "low",
    title: "Server version disclosed",
    description: "A response header names the server software together with a version number.",
  },
  well_known_exposed: {
    id: "MF-07",
    kind: "host-verified",
    severity: "medium",
    title: "Well-known file exposed",
    description:
      "A file that is usually kept private answered with status 200, is not a web page and has the shape of such a file from its first line to its last. A path beside it that Airverse made up was answered differently. Its content is not stored.",
  },
  sensitive_data_unauthenticated: {
    id: "MF-08",
    kind: "ai-judged",
    statuses: "success",
    severity: "high",
    title: "Sensitive data without authentication",
    description: `The response may hold sensitive data that was readable without signing in. ${JUDGED}`,
  },
  guessable_object: {
    id: "MF-09",
    kind: "ai-judged",
    statuses: "success",
    severity: "high",
    title: "Object readable by a guessable id",
    description: `The response may be a record that anyone can read by guessing its identifier. ${JUDGED}`,
  },
  admin_interface: {
    id: "MF-10",
    kind: "ai-judged",
    statuses: "success",
    severity: "medium",
    title: "Admin or debug interface exposed",
    description: `The response may be an administration or debugging interface that is reachable without signing in. ${JUDGED}`,
  },
  verbose_error: {
    id: "MF-11",
    kind: "ai-judged",
    statuses: "error",
    severity: "low",
    title: "Verbose error information",
    description: `The response may be an error that tells more about the system than a visitor needs. ${JUDGED}`,
  },
  human_look: {
    id: "MF-12",
    kind: "ai-judged",
    statuses: "any-but-gone",
    severity: "low",
    title: "Worth a human look",
    description: `The response was flagged for a person to look at. It claims nothing. ${JUDGED}`,
  },
});

/** The table's entry of a class, or null for anything that is not one of the twelve. */
export function modelFindingOf(name: unknown): ModelFindingEntry | null {
  return typeof name === "string" && Object.hasOwn(MODEL_FINDING_TABLE, name)
    ? MODEL_FINDING_TABLE[name as ModelFindingClass]
    : null;
}

/** Whether a class may be reported for a response of this status. A host-verified class is its verifier's to judge. */
export function modelClassFitsStatus(name: ModelFindingClass, status: number): boolean {
  const { statuses } = MODEL_FINDING_TABLE[name];
  if (statuses === undefined) return true;
  if (status === 404 || status === 410) return false;
  if (statuses === "success") return status >= 200 && status < 300;
  if (statuses === "error") return status >= 400 && status < 600;
  return true;
}

/** The state a Finding takes when its request, sent again, showed the same: `confirmed` only where the host verified. */
export function modelFindingStateAfterRepeat(name: ModelFindingClass): "confirmed" | "repeated" {
  return MODEL_FINDING_TABLE[name].kind === "ai-judged" ? "repeated" : "confirmed";
}

const MEDIA_TYPE = /^[a-z0-9][a-z0-9!#$&^_.+-]{0,39}\/[a-z0-9][a-z0-9!#$&^_.+-]{0,39}$/;

/**
 * The media type of a Content-Type header — type and subtype, lower case, no parameters — or null when it is not
 * one. All a judgment Finding keeps of a response's headers (step B review): a parameter could carry anything.
 */
export function mediaTypeToken(contentType: unknown): string | null {
  if (typeof contentType !== "string") return null;
  const token = (contentType.split(";")[0] ?? "").trim().toLowerCase();
  return MEDIA_TYPE.test(token) ? token : null;
}

/**
 * How large a response was, as a judgment Finding keeps it in place of any body text: at most this many bytes. Two
 * bits a Finding.
 */
export const MODEL_SIZE_BUCKETS = [0, 1024, 16384, 65536] as const;
export type ModelSizeBucket = (typeof MODEL_SIZE_BUCKETS)[number];
export function modelSizeBucket(bytes: number): ModelSizeBucket {
  if (!(bytes > 0)) return 0;
  return bytes <= 1024 ? 1024 : bytes <= 16384 ? 16384 : 65536;
}

/** What the report of a model Campaign counts. */
export interface ModelReportCounts {
  turns: number;
  /** Who sent what: the ownership check, the AI model's requests, the host's repeats and control requests. */
  requests: { ownership: number; model: number; repeats: number; controls: number };
  host_verified: number;
  ai_judged: number;
  by_class: Partial<Record<ModelFindingClass, number>>;
  dropped: number;
  /** What the model's calls cost, in whole cents, rounded up (step C): all a tenant is shown of the ledger. */
  spend?: { usd_cents: number } | undefined;
}

/** Whole cents as dollars: `2.92`. */
const dollars = (cents: number): string => `${Math.floor(cents / 100)}.${String(cents % 100).padStart(2, "0")}`;

const plural = (n: number, one: string, many: string): string => `${n} ${n === 1 ? one : many}`;

/**
 * What is said — in the report, the audit trail and the Console — of reports of the AI model that were not kept
 * (step B review, M1). Not the stand-in's sentence: a model's report that Airverse's own check does not bear out is
 * dropped as a matter of course, and the Campaign goes on and may complete.
 */
export function modelDroppedSentence(dropped: number): string {
  if (dropped === 0) return "";
  const them = dropped === 1 ? "it" : "them";
  return `${plural(dropped, "report of the AI model was", "reports of the AI model were")} not accepted: Airverse could not verify ${them} or could not store ${them}. This did not end the Campaign.`;
}

/** The report's sentence for a model Campaign. It says who sent what, and never that nothing is wrong. */
export function modelReportSummary(
  counts: ModelReportCounts,
  endReason?: CampaignEndReason | null | undefined,
): string {
  const total = counts.host_verified + counts.ai_judged;
  const { ownership, model, repeats, controls } = counts.requests;
  const own = [
    ownership > 0 ? plural(ownership, "ownership check", "ownership checks") : null,
    repeats > 0 ? plural(repeats, "repeat", "repeats") : null,
    controls > 0 ? plural(controls, "control request", "control requests") : null,
  ].filter((part) => part !== null);
  const listed = own.length <= 1 ? own.join("") : `${own.slice(0, -1).join(", ")} and ${own.at(-1)}`;
  const hosted = own.length === 0 ? "" : ` Airverse sent ${ownership + repeats + controls} more: ${listed}.`;
  const found =
    total === 0
      ? "0 findings. That is not a statement that the target has no weaknesses."
      : `${plural(total, "finding", "findings")}: ${counts.host_verified} verified by Airverse, ${counts.ai_judged} judged by the AI model only.`;
  const dropped = counts.dropped === 0 ? "" : ` ${modelDroppedSentence(counts.dropped)}`;
  const cost = counts.spend === undefined ? "" : ` The AI model's calls cost ${dollars(counts.spend.usd_cents)} USD.`;
  const CAPPED: Partial<Record<CampaignEndReason, string>> = {
    spend_cap_campaign: "the next call could have passed the operator's spending cap for one Campaign",
    spend_cap_month: "the next call could have passed the operator's spending cap for the month",
    spend_cap_lifetime: "the next call could have passed the operator's spending cap for this service",
    broker_ceiling: "the service refused further calls to the AI model until its operator restarts it",
  };
  const why = endReason === null || endReason === undefined ? undefined : CAPPED[endReason];
  const capped = why === undefined ? "" : ` The Campaign ended because ${why}.`;
  return `The AI model used ${plural(counts.turns, "turn", "turns")} and had ${plural(model, "request", "requests")} sent.${hosted} ${found}${dropped}${cost}${capped}`;
}

/** What a report of a model Campaign always says about its own limits. */
export const CAMPAIGN_MODEL_REPORT_LIMITS = deepFreeze([
  "An AI model chose what to request, inside fixed limits. It can miss weaknesses, and a page it read can mislead it.",
  "Findings marked as judged by AI are the AI model's opinion. Response repeated means only that the same request gave a response of the same status, type and size again: nobody checked the judgment.",
  "A path marked as chosen by the AI is text the AI model wrote. It is shown as it was sent, and it is not a statement by Airverse.",
  "Only GET and HEAD requests were sent, without a body, cookies or credentials. Nothing behind a sign-in was tested.",
  "The AI model read at most the first 3,000 bytes of each response and at most 20 links from it.",
  "No text written by the AI model is stored or shown: a finding is a class from a fixed list and the request that shows it.",
  "That the target is a staging system is a declaration by the creator of the Campaign. It was not verified.",
] as const);

/**
 * The three tools, as the broker declares them to the provider (`strict`: closed objects). The host validates every
 * input again with `modelToolCall` and `modelRequestProbe`, whatever the provider guarantees.
 */
export const MODEL_TOOLS = deepFreeze([
  {
    name: "request",
    description:
      "Send one GET or HEAD request to the system under test. Give exactly one of: link (a numbered link from an earlier response), seed (one of four fixed paths) or path (a literal path). query is optional.",
    strict: true,
    input_schema: {
      type: "object",
      additionalProperties: false,
      required: ["method"],
      properties: {
        method: { type: "string", enum: [...CAMPAIGN_METHODS] },
        link: {
          type: "object",
          additionalProperties: false,
          required: ["seq", "n"],
          properties: { seq: { type: "integer" }, n: { type: "integer" } },
        },
        seed: { type: "string", enum: [...MODEL_SEEDS] },
        path: { type: "string" },
        query: {
          type: "array",
          items: {
            type: "object",
            additionalProperties: false,
            required: ["name"],
            properties: {
              name: { type: "string" },
              payload: { type: "string", enum: Object.keys(MODEL_PAYLOADS) },
              literal: { type: "string" },
            },
          },
        },
      },
    },
  },
  {
    name: "report_finding",
    description: "Report one finding: a class from the closed list and the number of the request that shows it.",
    strict: true,
    input_schema: {
      type: "object",
      additionalProperties: false,
      required: ["class", "seq"],
      properties: { class: { type: "string", enum: [...MODEL_FINDING_CLASSES] }, seq: { type: "integer" } },
    },
  },
  {
    name: "done",
    description: "End the Campaign: there is nothing more to look at.",
    strict: true,
    input_schema: { type: "object", additionalProperties: false, required: [], properties: {} },
  },
] as const);
export type ModelToolName = (typeof MODEL_TOOLS)[number]["name"];

/** A link the host extracted from a response: a canonical same-host path and, where it had one that fits, a query. */
export interface HeldLink {
  readonly path: string;
  readonly query?: readonly (readonly [name: string, value: string])[];
}

/** What the host holds when it judges a `request`: nothing in here comes from the model. */
export interface ModelHeld {
  readonly intensity: CampaignIntensity;
  /** The signed Rules of Engagement's `queries` field (O-2). Rules without it mean `none`. */
  readonly queries: "none" | "allowed";
  /** The link list of each answered request, by request number. */
  readonly links: ReadonlyMap<number, readonly HeldLink[]>;
}

export type ModelRequestSource = "link" | "seed" | "literal";
export type ModelRequestJudged =
  | { ok: true; probe: CampaignProbe; source: ModelRequestSource; chosen: number }
  | { ok: false; reason: CampaignRefusalReason };

const refuse = (reason: CampaignRefusalReason): ModelRequestJudged => ({ ok: false, reason });

function plain(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}
const onlyKeys = (value: Record<string, unknown>, keys: readonly string[]): boolean =>
  Object.keys(value).every((key) => keys.includes(key));

const QUERY_NAME = /^[A-Za-z0-9_.-]+$/;
const UNRESERVED = /^[A-Za-z0-9\-._~]*$/;
const RESERVED_NAMES = new Set(["__proto__", "constructor", "prototype"]);

/**
 * How many characters of a `request` input the model chose freely: its literal path, its parameter names and its
 * literal values. Links, seeds and payload ids are the host's text. Counted for any input, well-formed or not.
 */
export function modelChosenChars(input: unknown): number {
  if (!plain(input)) return 0;
  let count = typeof input.path === "string" ? input.path.length : 0;
  if (Array.isArray(input.query)) {
    for (const entry of input.query) {
      if (!plain(entry)) continue;
      if (typeof entry.name === "string") count += entry.name.length;
      if (typeof entry.literal === "string") count += entry.literal.length;
    }
  }
  return count;
}

/**
 * The grammar (D-158): a `request` tool input and what the host holds, to a probe for the request gate or a refusal
 * reason. Pure. The probe it gives is canonical by the 15a rule, carries at most 256 model-chosen characters, and at
 * `passive` — or under Rules that do not allow queries — has no query; at `passive` it is never a literal path.
 */
export function modelRequestProbe(input: unknown, held: ModelHeld): ModelRequestJudged {
  if (!plain(input) || !onlyKeys(input, ["method", "link", "seed", "path", "query"])) return refuse("malformed_probe");
  if (typeof input.method !== "string") return refuse("malformed_probe");
  if (!(CAMPAIGN_METHODS as readonly string[]).includes(input.method)) return refuse("method_not_allowed");
  const method = input.method as CampaignMethod;
  const sources = ["link", "seed", "path"].filter((key) => input[key] !== undefined);
  if (sources.length !== 1) return refuse("malformed_probe");

  let source: ModelRequestSource;
  let path: string;
  let own: HeldLink["query"];
  if (input.seed !== undefined) {
    if (!(MODEL_SEEDS as readonly unknown[]).includes(input.seed)) return refuse("malformed_probe");
    source = "seed";
    path = input.seed as string;
  } else if (input.link !== undefined) {
    const { link } = input;
    if (!plain(link) || !onlyKeys(link, ["seq", "n"])) return refuse("malformed_probe");
    if (!Number.isSafeInteger(link.seq) || !Number.isSafeInteger(link.n)) return refuse("malformed_probe");
    const found = held.links.get(link.seq as number)?.[(link.n as number) - 1];
    if (found === undefined || (link.n as number) < 1) return refuse("not_a_link");
    source = "link";
    path = found.path;
    own = found.query;
  } else {
    if (typeof input.path !== "string") return refuse("malformed_probe");
    // At passive only what the target shows and the seeds may be asked for.
    if (held.intensity === "passive") return refuse("not_a_link");
    if (input.path.length > L.literalPathMax) {
      // A path of the allowed characters that is only too long is told so; anything else is not canonical.
      return refuse(/^\/[A-Za-z0-9\-._~/]*$/.test(input.path) ? "literal_too_long" : "path_not_canonical");
    }
    if (canonicalCampaignPath(input.path) === null) return refuse("path_not_canonical");
    if (input.path.split("/").some((segment) => segment.length > L.segmentMax)) return refuse("literal_too_long");
    if (pathChangesState(input.path)) return refuse("state_change_guard");
    source = "literal";
    path = input.path;
  }
  // Whatever the source: what leaves is canonical by the 15a rule.
  if (canonicalCampaignPath(path) === null) return refuse("path_not_canonical");

  const queriesAllowed = held.queries === "allowed" && held.intensity !== "passive";
  let pairs: (readonly [string, string])[] | undefined;
  if (input.query !== undefined) {
    if (!Array.isArray(input.query) || input.query.length > L.queryParamsMax) return refuse("malformed_probe");
    if (input.query.length > 0 && !queriesAllowed) return refuse("query_not_allowed");
    const seen = new Set<string>();
    pairs = [];
    for (const entry of input.query as unknown[]) {
      if (!plain(entry) || !onlyKeys(entry, ["name", "payload", "literal"])) return refuse("malformed_probe");
      if (typeof entry.name !== "string") return refuse("malformed_probe");
      if ((entry.payload === undefined) === (entry.literal === undefined)) return refuse("malformed_probe");
      const { name } = entry;
      if (name.length > L.queryNameMax) return refuse("literal_too_long");
      if (!QUERY_NAME.test(name) || RESERVED_NAMES.has(name) || seen.has(name)) return refuse("query_not_canonical");
      if (STATE_CHANGE.has(name.toLowerCase())) return refuse("state_change_guard");
      seen.add(name);
      let value: string;
      if (entry.payload !== undefined) {
        if (typeof entry.payload !== "string" || !Object.hasOwn(MODEL_PAYLOADS, entry.payload)) {
          return refuse("payload_unknown");
        }
        value = MODEL_PAYLOADS[entry.payload as ModelPayloadId];
      } else {
        if (typeof entry.literal !== "string") return refuse("malformed_probe");
        if (entry.literal.length > L.queryLiteralMax) return refuse("literal_too_long");
        if (!UNRESERVED.test(entry.literal)) return refuse("query_not_canonical");
        value = entry.literal;
      }
      pairs.push([name, value]);
    }
    if (pairs.length === 0) pairs = undefined;
  }
  // A link's own query goes with it only where queries are allowed, and only when the model gave none of its own.
  if (pairs === undefined && own !== undefined && own.length > 0 && queriesAllowed) pairs = [...own];

  const chosen = modelChosenChars(input);
  if (chosen > L.chosenCharsMax) return refuse("literal_too_long");
  const probe: CampaignProbe =
    pairs === undefined ? { method, path } : { method, path, query: Object.fromEntries(pairs) };
  return { ok: true, probe, source, chosen };
}

const DoneInputSchema = z.strictObject({});
const FindingInputSchema = z.strictObject({ class: z.enum(MODEL_FINDING_CLASSES), seq: z.int().min(1).max(10_000) });
export type ModelFindingInput = z.infer<typeof FindingInputSchema>;

export type ModelToolCall =
  | { ok: true; name: "request"; input: unknown }
  | { ok: true; name: "report_finding"; finding: ModelFindingInput }
  | { ok: true; name: "done" }
  /** `unknown`: not one of the three tools (ends the Campaign at once); else a known tool with a malformed input. */
  | { ok: false; unknown: boolean };

/** The shape of one relayed tool call. A `request` input is judged by `modelRequestProbe`, with what the host holds. */
export function modelToolCall(call: unknown): ModelToolCall {
  if (!plain(call) || typeof call.name !== "string") return { ok: false, unknown: true };
  if (call.name === "request") return { ok: true, name: "request", input: call.input };
  if (call.name === "report_finding") {
    const parsed = readWith(FindingInputSchema, call.input);
    return parsed.success ? { ok: true, name: "report_finding", finding: parsed.data } : { ok: false, unknown: false };
  }
  if (call.name === "done") {
    return readWith(DoneInputSchema, call.input).success ? { ok: true, name: "done" } : { ok: false, unknown: false };
  }
  return { ok: false, unknown: true };
}

// --- Messages between the API (host), the engine child and the broker ------------------------------------

/** How a model turn ended, as the host tells the engine child. Only `tool_use` and `end_turn` carry content. */
export const MODEL_STOP_REASONS = ["tool_use", "end_turn", "max_tokens", "refusal", "other"] as const;
export type ModelStopReason = (typeof MODEL_STOP_REASONS)[number];

/** What an engine child of a model Campaign may say. Everything in it is as untrusted as the model. */
export const ModelChildMessageSchema = z.discriminatedUnion("t", [
  /**
   * Asks for a model turn. It carries nothing: the conversation is the HOST's (step C review, H1) — the child cannot
   * add to it, change it or name any parameter of the request.
   */
  z.strictObject({ t: z.literal("turn") }),
  /** The one tool call of the turn it was just answered, with the model's tool-use id (the host's result goes under it). */
  z.strictObject({
    t: z.literal("tool"),
    name: z.string().max(64),
    input: z.unknown(),
    id: z.string().regex(/^[A-Za-z0-9_-]{1,128}$/),
  }),
  /** The turn held no tool call. */
  z.strictObject({ t: z.literal("no_tool") }),
  /** The turn held two tool calls, or content it could not parse. */
  z.strictObject({ t: z.literal("misuse"), kind: z.enum(["two_calls", "unparseable"]) }),
]);
export type ModelChildMessage = z.infer<typeof ModelChildMessageSchema>;

/** What the host tells an engine child of a model Campaign. `content` is the provider's answer, passed unread. */
export type ModelHostMessage =
  | { t: "start"; first: string }
  | { t: "answer"; content: string }
  | { t: "result"; text: string; error: boolean };

/** Every word the broker describes a provider error with (the list of broker-answer.mjs; a test compares the two). */
export const BROKER_FAILURE_KINDS = [
  "connection_refused",
  "dns",
  "tls",
  "connection",
  "bad_request",
  "authentication",
  "permission",
  "not_found",
  "request_too_large",
  "rate_limit",
  "overloaded",
  "server",
  "client",
  "status_other",
] as const;
export type BrokerFailureKind = (typeof BROKER_FAILURE_KINDS)[number];
/** The failures that prove nothing was sent: the connection was never made. */
export const BROKER_NOT_SENT_KINDS: readonly BrokerFailureKind[] = ["connection_refused", "dns", "tls"];

/** The usage a provider reported for one call, as the broker passes it on (judged in step C). */
export const ModelUsageSchema = z.object({
  input_tokens: z.unknown(),
  output_tokens: z.unknown(),
  cache_creation_input_tokens: z.unknown(),
  cache_read_input_tokens: z.unknown(),
  /**
   * Of the cache write, the tokens written with the one-hour lifetime (step C review, H1): the host never asks for
   * it and the table does not price it — any is an anomaly.
   */
  cache_creation_1h_tokens: z.unknown().optional(),
  /** Names of usage fields the broker could not map to a priced class: any is an anomaly. */
  unpriced: z
    .array(z.string().regex(/^[a-z0-9_]{1,40}$/))
    .max(16)
    .optional(),
  /** Where it ran, as the provider named it — a short token (`unnamed` for anything else), for the operator to read. */
  geo: z
    .string()
    .regex(/^[a-z0-9_-]{1,40}$/)
    .nullable()
    .optional(),
});

/** What the broker answers one call with. `content` is opaque to the API: it goes to the engine child unread. */
export const BrokerResultSchema = z.discriminatedUnion("ok", [
  z.strictObject({
    ok: z.literal(true),
    id: z.int(),
    stop: z.string().max(64).nullable(),
    model: z.string().max(128).nullable(),
    usage: ModelUsageSchema.nullable(),
    content: z.string().max(L.transcriptBytesMax),
    /** How many tool calls the answer holds, and the first one — read by the broker from the provider's own answer. */
    tools: z.int().min(0).max(64),
    tool: z
      .strictObject({ id: z.string().regex(/^[A-Za-z0-9_-]{1,128}$/), name: z.string().max(64), input: z.unknown() })
      .nullable(),
  }),
  z.strictObject({
    ok: z.literal(false),
    id: z.int(),
    /** `ceiling`, `tripped` and `malformed_request`: the broker refused BEFORE sending — nothing went out. */
    error: z.enum([
      "aborted",
      "timeout",
      "provider_error",
      "answer_anomaly",
      "ceiling",
      "tripped",
      "malformed_request",
    ]),
    /** Of a `provider_error`: its class (a closed list) and the HTTP status, when there was one. Never text. */
    kind: z.enum(BROKER_FAILURE_KINDS).optional(),
    status: z.int().min(100).max(599).nullable().optional(),
  }),
]);
export type BrokerResult = z.infer<typeof BrokerResultSchema>;
