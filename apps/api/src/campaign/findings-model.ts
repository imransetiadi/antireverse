// The host's side of a Finding of a model Campaign (slice 15b, step B; D-161). A model names a class from the closed
// list and the number of a request; nothing else it says about a Finding reaches this process. What is stored is
// decided here, from what the request gate holds of that request's response:
//
// - a HOST-VERIFIED class is stored only when its verifier — a pure function of the held response — matches; the
//   evidence is the status, the headers that class reads (each cut to 80 characters), the media type and a window of
//   at most 200 characters around what the VERIFIER matched (D-107). A report whose verifier does not match is
//   dropped and counted. A file that is usually private must, besides, differ from what the system answers for a
//   path beside it that the host made up (the control request): a page that answers every path is not that file.
// - an AI-JUDGED class is the model's opinion and is labelled so. It is taken only for a GET whose body the model
//   was given and whose status fits the class (D-178: refused otherwise). Its evidence is the status, the media type
//   and how large the response was (a bucket) — no text of the body, no other header, no parameter.
//
// Title, description and severity come from the protocol's class table when the Finding is stored (stores/campaigns).
import { randomBytes } from "node:crypto";
import {
  CAMPAIGN_LIMITS,
  type CampaignEvidence,
  type CampaignFindingClass,
  MODEL_FINDING_TABLE,
  MODEL_PAYLOADS,
  type ModelFindingClass,
  mediaTypeToken,
  modelClassFitsStatus,
  modelSizeBucket,
} from "@antireverse/protocol";
import type { GateHeld } from "./gate.ts";
import { evidenceWindow } from "./redact.ts";

// A stack frame as Node prints it (the 15a pattern): every part is bounded and none can match a line break.
export const STACK_FRAME = /\n[ \t]{1,16}at [^\s()]{1,200} \([^\s()]{1,400}:\d{1,7}:\d{1,7}\)/;
const LISTING_TITLE = /<title>Index of \/[^<\n]{0,200}<\/title>/i;
const VERSION = /\d{1,4}\.\d{1,4}/;
const SECURITY_HEADERS = ["content-security-policy", "x-content-type-options", "x-frame-options"] as const;
/** Characters kept before a match, for context. */
const WINDOW_LEAD = 40;
/** Characters kept of a header's value. */
const HEADER_VALUE_MAX = 80;
/** The host the host's own redirect payload names. */
const CANARY_HOST = new URL(MODEL_PAYLOADS.canary).host;
const HTML = new Set(["text/html", "application/xhtml+xml"]);

/** The lines of a text file, without the line ends; a last empty line is the file's own end. */
function lines(body: string): string[] {
  const all = body.split(/\r?\n/);
  if (all[all.length - 1] === "") all.pop();
  return all;
}
/** Every line is one the file's format has, and at least one is `needed`. Each pattern is linear in the line. */
const eachLine = (allowed: RegExp, needed: RegExp) => (body: string) => {
  const all = lines(body);
  return all.length > 0 && all.every((line) => allowed.test(line)) && all.some((line) => needed.test(line));
};
const GIT_REF = /^(?:ref: refs\/[A-Za-z0-9._/-]{1,200}|[0-9a-f]{40})$/;
const INI_SECTION = /^\[[A-Za-z0-9 ."_-]{1,100}\]$/;
const INI_LINE =
  /^(?:\[[A-Za-z0-9 ."_-]{1,100}\]|[ \t]*[#;][^\n]*|[ \t]*[A-Za-z][A-Za-z0-9.-]{0,63}[ \t]*=[^\n]*|[ \t]*)$/;
const ENV_ASSIGNMENT = /^(?:export[ \t]+)?[A-Za-z_][A-Za-z0-9_]{0,63}=[^\n]*$/;
const ENV_LINE = /^(?:(?:export[ \t]+)?[A-Za-z_][A-Za-z0-9_]{0,63}=[^\n]*|[ \t]*#[^\n]*|[ \t]*)$/;
const HTPASSWD_ENTRY = /^[^\s:<>]{1,64}:[A-Za-z0-9$./+={}_-]{8,255}$/;
const HTPASSWD_LINE = /^(?:[^\s:<>]{1,64}:[A-Za-z0-9$./+={}_-]{8,255}|[ \t]*#[^\n]*|[ \t]*)$/;

/**
 * Files that are usually private, each with a test of the shape its WHOLE content has (step B review, M2): a line
 * that looks like the file inside a page is not the file. Only files whose content the gate holds as text. Their
 * content is never stored.
 */
export const WELL_KNOWN_FILES: readonly { readonly path: string; readonly shape: (body: string) => boolean }[] =
  Object.freeze([
    { path: "/.git/HEAD", shape: (body: string) => lines(body).length === 1 && GIT_REF.test(lines(body)[0] as string) },
    {
      path: "/.git/config",
      shape: (body: string) => INI_SECTION.test(lines(body)[0] ?? "") && eachLine(INI_LINE, INI_SECTION)(body),
    },
    { path: "/.env", shape: eachLine(ENV_LINE, ENV_ASSIGNMENT) },
    { path: "/.htpasswd", shape: eachLine(HTPASSWD_LINE, HTPASSWD_ENTRY) },
  ]);

const wellKnown = (target: string) => {
  const path = target.split("?")[0];
  return WELL_KNOWN_FILES.find((entry) => entry.path === path);
};

/** The response is that file: found, read whole, not a page, and of the file's shape from its first to its last line. */
function isFile(file: (typeof WELL_KNOWN_FILES)[number], held: GateHeld): boolean {
  if (held.status !== 200 || held.withheld || held.truncated) return false;
  const media = mediaTypeToken(held.headers["content-type"]);
  return !(media !== null && HTML.has(media)) && file.shape(held.body);
}

/**
 * The path of the control request for a Finding on a usually-private file: a path beside it that the host makes up
 * and that no system has. Null for a target that is not such a file.
 */
export function wellKnownControl(target: string): string | null {
  const file = wellKnown(target);
  if (file === undefined) return null;
  const name = randomBytes(8).toString("hex");
  return file.path.startsWith("/.git/") ? `/.git/${name}` : `/.${name}`;
}

/**
 * Whether the answer to the control request shows that the system does NOT answer every such path with that file:
 * true only when the host read an answer that is not the file. A control it could not read says nothing.
 */
export function controlDiffers(target: string, control: GateHeld): boolean {
  const file = wellKnown(target);
  if (file === undefined) return false;
  if (control.status !== 200) return true;
  if (control.withheld || control.truncated) return false;
  return !isFile(file, control);
}

export const around = (body: string, needle: string | RegExp): string | null => {
  const index = typeof needle === "string" ? body.indexOf(needle) : body.search(needle);
  if (index === -1) return null;
  const start = Math.max(0, index - WINDOW_LEAD);
  return body.slice(start, start + CAMPAIGN_LIMITS.evidenceWindowMax);
};

/** Whether the request's query carried a payload of the host's catalog. */
function carried(target: string, payload: string): boolean {
  const query = target.split("?")[1];
  if (query === undefined) return false;
  return query.split("&").some((part) => {
    try {
      return decodeURIComponent(part.slice(part.indexOf("=") + 1)) === payload;
    } catch {
      return false;
    }
  });
}

/** The window of a host-verified class for this response ("" for a class that reads no body), or null: no match. */
function verify(name: ModelFindingClass, held: GateHeld): string | null {
  const body = held.withheld ? "" : held.body;
  switch (name) {
    case "security_headers_missing":
      return held.status === 200 && SECURITY_HEADERS.some((header) => held.headers[header] === undefined) ? "" : null;
    case "stack_trace":
      return held.status >= 500 ? around(body, STACK_FRAME) : null;
    case "marker_reflected":
      return carried(held.target, MODEL_PAYLOADS.marker) ? around(body, MODEL_PAYLOADS.marker) : null;
    case "open_redirect":
      return carried(held.target, MODEL_PAYLOADS.canary) &&
        held.status >= 300 &&
        held.status < 400 &&
        held.location === "other-host" &&
        // To the host the HOST put in the request — not to wherever this system sends everyone.
        held.locationHost === CANARY_HOST
        ? ""
        : null;
    case "directory_listing":
      return held.status === 200 ? around(body, LISTING_TITLE) : null;
    case "server_version":
      return VERSION.test(held.headers.server ?? "") || VERSION.test(held.headers["x-powered-by"] ?? "") ? "" : null;
    case "well_known_exposed": {
      const file = wellKnown(held.target);
      // The fact is the evidence: nothing of such a file's content is kept.
      return file !== undefined && isFile(file, held) ? "" : null;
    }
    default:
      return null;
  }
}

/** The headers each host-verified class reads: all of a response's headers its Finding keeps, besides the media type. */
const CLASS_HEADERS: Partial<Record<CampaignFindingClass, readonly string[]>> = {
  security_headers_missing: SECURITY_HEADERS,
  server_version: ["server", "x-powered-by"],
  cross_origin_readable: ["access-control-allow-origin", "access-control-allow-credentials"],
  personal_answer_cacheable: ["cache-control", "vary"],
};

function keptHeaders(name: CampaignFindingClass, held: GateHeld): Record<string, string> {
  const kept: Record<string, string> = {};
  const media = mediaTypeToken(held.headers["content-type"]);
  if (media !== null) kept["content-type"] = media;
  for (const header of CLASS_HEADERS[name] ?? []) {
    const value = held.headers[header];
    if (value !== undefined) kept[header] = value.slice(0, HEADER_VALUE_MAX);
  }
  return kept;
}

/**
 * Whether a report of class `name` on this response is refused outright (D-178). A judgment is taken only on what
 * the model was shown: a GET whose body it was given, with a status the class can have. A host-verified class has
 * its verifier instead.
 */
export function modelFindingRefused(name: ModelFindingClass, held: GateHeld): boolean {
  if (MODEL_FINDING_TABLE[name].kind !== "ai-judged") return false;
  return held.method !== "GET" || held.withheld || !modelClassFitsStatus(name, held.status);
}

/**
 * The evidence the host keeps for a Finding of class `name` on the held response, or null when a host-verified
 * class's verifier does not match (the report is dropped). Never anything a model said.
 */
export function judgeModelFinding(name: ModelFindingClass, held: GateHeld): CampaignEvidence | null {
  if (MODEL_FINDING_TABLE[name].kind === "ai-judged") {
    return { ...evidenceOf(name, held, ""), size_bucket: modelSizeBucket(held.bodyBytes) };
  }
  const window = verify(name, held);
  return window === null ? null : evidenceOf(name, held, window);
}

/** The evidence of a host-verified Finding: the status, the headers its class reads and `window`. */
export function evidenceOf(name: CampaignFindingClass, held: GateHeld, window: string): CampaignEvidence {
  // Stored as a piece of what the host held: a window the cleaning would change is not kept at all.
  const stored = evidenceWindow(window);
  return {
    method: held.method,
    target: held.target,
    status: held.status,
    truncated: held.truncated,
    location: held.location,
    headers: keptHeaders(name, held),
    excerpt: stored === window || held.body.includes(stored) ? stored : "",
    // As whom it was asked for, where that was a test account (slice 55).
    ...(held.account === null ? {} : { account: held.account }),
    // …and whether it was asked for as if by another website (slice 57).
    ...(held.foreignOrigin ? { foreign_origin: true } : {}),
  };
}

/**
 * Whether the automatic repeat shows the Finding again (SC-AI-05). For a host-verified class the verifier must match
 * the repeat's response. For a judgment class the repeat must be a response the judgment could have been made on,
 * with the same status, media type and size bucket — which says that the response repeated, not that the judgment
 * is right (the state is `repeated`, never `confirmed`: D-176). The first evidence is what stays stored.
 */
export function confirmsModelFinding(name: ModelFindingClass, first: GateHeld, repeat: GateHeld): boolean {
  if (MODEL_FINDING_TABLE[name].kind !== "ai-judged") return judgeModelFinding(name, repeat) !== null;
  return (
    !modelFindingRefused(name, repeat) &&
    repeat.status === first.status &&
    mediaTypeToken(repeat.headers["content-type"]) === mediaTypeToken(first.headers["content-type"]) &&
    modelSizeBucket(repeat.bodyBytes) === modelSizeBucket(first.bodyBytes)
  );
}
