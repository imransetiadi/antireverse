// Isomorphic: this module is safe for browsers. It must not import a Node built-in.
import { z } from "zod";
import { DECISION_MODES, ENVIRONMENTS, ID_PATTERNS } from "./constants.ts";
import { AdvisoryIdSchema, ComponentSchema } from "./exposure.ts";
import { type Field, fieldsThrough, hexValue, jsonThrough, textThrough } from "./object-path.ts";
import { deepFreeze, HttpMethodSchema, RULE_PATH_PATTERN, trimmedText } from "./shared.ts";

// The Virtual patch contract (slice 20, D-061): a catalog entry that Airverse maintains for an advisory with a
// request-level exploit, the form a patch takes in the signed bundle, and the reference matcher that says what a
// patch matches. A patch is a list of declarative conditions on the request — never a regular expression — that
// must all hold. Shield implements the same semantics by hand (it has no zod); a bound that changes here must
// change in Shield as well. Every object schema is a plain `z.object`, which strips unknown keys.
//
// Matching semantics, in short (the tests pin each of them):
// - ASCII letters compare without regard to case; no other character is folded (no Unicode case folding).
// - A string is compared in two forms, raw and decoded; a match on either counts. Decoding is ONE pass of
//   percent-decoding, byte by byte (`%XX` becomes the character of that byte value, malformed sequences stay), and,
//   in the query only, `+` as a space. A double-encoded `%255f` therefore decodes to `%5f`, never to `_`: a patch
//   that must see through a second encoding names the once-decoded form in its value.
// - The query is split on `&` only, each pair as qs splits it (amendment A6, F3): at `]=` when the segment has one
//   (the `=` after the `]`, which may be written `%5D`), else at its first `=`; empty segments are skipped; a key
//   without `=` has the value "". Where other parsers and older versions split elsewhere (`splitsOf`), what they read
//   is a candidate as well. Every value of a duplicated key is seen. A `name` stands for the field as an application
//   finds it (slice 43): `a[]`, `a[b]` and, with qs, `[a]` are in the field `a`.
// - Header values lose surrounding spaces and tabs, and are compared raw and percent-decoded once (no `+`).
// - The body's bytes are decoded by the `charset` parameter of `content-type`, read as content-type 2.x reads it
//   (`charsetOfContentType`: quoted values, the first `charset` wins) and canonicalised as iconv-lite does (letters
//   and digits only): UTF-8 (an empty `charset=` too), UTF-16LE/BE or UTF-32LE/BE, or — for the ASCII-compatible
//   single-byte charsets of `LATIN1_CHARSETS` — Latin-1, one character per byte. `utf-16` and `utf-32` without an
//   order follow the byte order mark and, without one, are read in both orders (A11, H1); a body without a charset
//   follows the mark (and is read as UTF-8 too), UTF-8 without one. Invalid sequences become U+FFFD. A non-empty
//   body in any other
//   character set cannot be read: every body condition counts as holding (D-062: refused under enforce, recorded in
//   monitor, `undecodable`). The text is compared in up to three forms: as decoded, percent-decoded once (no `+`), and with JSON
//   `\uXXXX` escapes decoded (every code point; a surrogate pair becomes its code point; a malformed escape stays as
//   written). A form identical to the text is not scanned again (F8).
// - `json_key` (body only, F6) holds when the value written as a JSON string literal (`"name"`, a quote or backslash
//   escaped), followed by optional JSON whitespace (space, tab, CR, LF) and `:`, appears in any form of the body.
// - `form_key` (body only, slice 33d) holds when the name of a form field contains the value, raw or decoded, as
//   `query_key` and `contains` do for the query. Every body is read as a form except one that is JSON both by its
//   content type and by `JSON.parse`: a parser may be mounted for any type. In a body that is called neither, the
//   header that names a multipart field counts as well.
// - `object_path` (body and query, slice 33d) holds for a path that lodash follows through the names of the value and on
//   to the name of a property (`object-path.ts`): in the strings, keys and lists of a JSON body, in the fields of a
//   form or of the query, each split at its first `=` too, and in the text of a body that `JSON.parse` refuses and that
//   is not called a form. Here case counts, and only decoded forms do. The body is read only when a form of it holds
//   the first name, or an escape that can hide it from that search (`mayHide`).
// - The target `query` is the whole query, read as fields; only `object_path` takes it.
// - Path, query and each header value are scanned over their first 16,384 characters (Node's default header
//   limit, `PATCH_LIMITS`); a longer field is scanned only to the cap and what lies beyond is not seen.
//   `length_over` measures the whole field (the body in bytes), not the scanned prefix.
// - Each decoded form is ASCII-lower-cased once per request and searched with the engine's native string search
//   (`indexOf`, `startsWith`, `endsWith`; Jev native_indexof_latin1). A condition costs at most its input's length ×
//   the value's length (≤ 256); `json_key` the same, each occurrence followed by a scan of whitespace that no other
//   occurrence scans. No regular expression ever runs on request data.

export const PATCH_TARGETS = deepFreeze([
  "method",
  "path",
  "query_key",
  "query_value",
  "header_name",
  "header",
  "body",
  "query",
] as const);
export type PatchTarget = (typeof PATCH_TARGETS)[number];

export const PATCH_OPS = deepFreeze([
  "equals",
  "contains",
  "starts_with",
  "ends_with",
  "length_over",
  "present",
  "json_key",
  "form_key",
  "object_path",
] as const);
export type PatchOp = (typeof PATCH_OPS)[number];

export const PATCH_LIMITS = deepFreeze({
  /** Conditions of one patch; all must hold. */
  conditionsMax: 8,
  /** Patches in one bundle, and so evaluated per request at most. */
  perBundle: 50,
  /** Characters of a condition value (printable ASCII). */
  valueMin: 1,
  valueMax: 256,
  /** The largest `length_over` value. */
  lengthOverMax: 1_000_000,
  /** Characters of a patch title, after trimming. */
  titleMax: 120,
  /** Advisory ids of one patch. */
  advisoriesMax: 10,
  /** Methods of one patch; an absent or empty list means every method. */
  methodsMax: 8,
  /** Characters of a header name in a condition. */
  headerNameMax: 128,
  /** Characters of the path (each form) scanned; a longer path is scanned only to here. */
  pathMax: 16_384,
  /** Characters of the raw query string scanned. */
  queryMax: 16_384,
  /** Characters of each header value scanned. */
  headerValueMax: 16_384,
  /** Characters of a reference request's target (path and query). */
  referenceTargetMax: 16_384,
  /** Headers of a reference request. */
  referenceHeadersMax: 32,
  /** Characters of a reference request's body. */
  referenceBodyMax: 65_536,
  /** UTF-8 bytes of a bundle's `patches` member as JSON; the API ships patches by severity, then id, within it. */
  bundleBytesMax: 16_384,
} as const);

/**
 * What a patch decision records about a body condition: `checked` by `verifyBody`; `unchecked` — the hook never saw
 * the body (never blocks; action allow, mode monitor); `undecodable` (A11, M2) — the hook saw a body in a character
 * set that cannot be read, under a patch whose other conditions held: refused under enforce (D-062; block, enforce),
 * recorded as allow in monitor; never an exploit attempt or a hit.
 */
export const PATCH_BODY_STATES = deepFreeze(["checked", "unchecked", "undecodable"] as const);
export type PatchBodyState = (typeof PATCH_BODY_STATES)[number];

/** A patch id: `vp_` and a slug of 3..48 lower-case letters, digits and underscores; stable across catalog versions. */
export const PATCH_ID_PATTERN = /^vp_[a-z0-9_]{3,48}$/;
export const PatchIdSchema = z.string().regex(PATCH_ID_PATTERN);

const PRINTABLE_ASCII = /^[\x20-\x7e]+$/;
/** A lower-case HTTP header name (RFC 9110 token characters). */
const HEADER_NAME = /^[a-z0-9!#$%&'*+.^_`|~-]+$/;
/** One name or two, each a JavaScript identifier in ASCII: the value of `object_path`. The two must differ. */
const OBJECT_PATH = /^([A-Za-z_$][A-Za-z0-9_$]*)(?:\.(?!\1$)[A-Za-z_$][A-Za-z0-9_$]*)?$/;
/** A decimal without a leading zero, at most 7 digits; the upper bound is checked separately. */
const DECIMAL = /^[1-9][0-9]{0,6}$/;

const ValueSchema = z.string().min(PATCH_LIMITS.valueMin).max(PATCH_LIMITS.valueMax).regex(PRINTABLE_ASCII);

/**
 * One condition: `target` names the part of the request, `op` the comparison. `name` is required for `header` (a
 * lower-case header name), optional for `query_value` (that key's values, else every value) and refused elsewhere.
 * `value` is refused for `present` and required otherwise; for `length_over` it is a decimal 1..1,000,000, for
 * `object_path` one name or two joined by a dot.
 */
export const ConditionSchema = z
  .object({
    target: z.enum(PATCH_TARGETS),
    name: ValueSchema.optional(),
    op: z.enum(PATCH_OPS),
    value: ValueSchema.optional(),
  })
  .superRefine((condition, context) => {
    const { target, name, op, value } = condition;
    if (target === "header") {
      if (name === undefined || name.length > PATCH_LIMITS.headerNameMax || !HEADER_NAME.test(name)) {
        context.addIssue({
          code: "custom",
          path: ["name"],
          message: `A header condition names a lower-case header of at most ${PATCH_LIMITS.headerNameMax} characters.`,
        });
      }
    } else if (target !== "query_value" && name !== undefined) {
      context.addIssue({ code: "custom", path: ["name"], message: "Only header and query_value take a name." });
    }
    if ((op === "json_key" || op === "form_key") && target !== "body") {
      context.addIssue({ code: "custom", path: ["op"], message: `${op} applies to the body only.` });
    }
    if (op === "object_path" ? target !== "body" && target !== "query" : target === "query") {
      context.addIssue({
        code: "custom",
        path: ["op"],
        message: "object_path applies to the body and the query, and the query takes nothing else.",
      });
    }
    if (op === "present") {
      if (value !== undefined)
        context.addIssue({ code: "custom", path: ["value"], message: "present takes no value." });
    } else if (value === undefined) {
      context.addIssue({ code: "custom", path: ["value"], message: `${op} needs a value.` });
    } else if (op === "length_over" && (!DECIMAL.test(value) || Number(value) > PATCH_LIMITS.lengthOverMax)) {
      context.addIssue({
        code: "custom",
        path: ["value"],
        message: `length_over takes a decimal from 1 to ${PATCH_LIMITS.lengthOverMax}.`,
      });
    } else if (op === "object_path" && !OBJECT_PATH.test(value)) {
      context.addIssue({
        code: "custom",
        path: ["value"],
        message: "object_path takes one name or two different ones, joined by a dot.",
      });
    }
  });
export type Condition = z.infer<typeof ConditionSchema>;

const ConditionsSchema = z.array(ConditionSchema).min(1).max(PATCH_LIMITS.conditionsMax);
const MethodsSchema = z
  .array(HttpMethodSchema)
  .max(PATCH_LIMITS.methodsMax)
  .refine((methods) => new Set(methods).size === methods.length, "Must not list a method twice.");
/** A path glob in the syntax of Rules (`PATH_PATTERN`). */
const PatchPathSchema = z.string().regex(RULE_PATH_PATTERN);

/**
 * A request as a catalog entry documents it: method, origin-form target (`/path?query`, printable ASCII without
 * spaces), optional lower-case headers, body and content type. `patchRequestOf` turns it into a `PatchRequest`.
 */
export const ReferenceRequestSchema = z.object({
  method: HttpMethodSchema,
  target: z
    .string()
    .max(PATCH_LIMITS.referenceTargetMax)
    .regex(/^\/[\x21-\x7e]*$/),
  headers: z
    .record(
      z.string().min(1).max(PATCH_LIMITS.headerNameMax).regex(HEADER_NAME),
      z
        .string()
        .max(PATCH_LIMITS.headerValueMax)
        .regex(/^[\t\x20-\x7e]*$/),
    )
    .refine(
      (headers) => Object.keys(headers).length <= PATCH_LIMITS.referenceHeadersMax,
      `At most ${PATCH_LIMITS.referenceHeadersMax} headers.`,
    )
    .optional(),
  body: z.string().max(PATCH_LIMITS.referenceBodyMax).optional(),
  content_type: z.string().min(1).max(256).regex(PRINTABLE_ASCII).optional(),
});
export type ReferenceRequest = z.infer<typeof ReferenceRequestSchema>;

/**
 * A catalog entry: the advisories it covers (CVE or GHSA ids, each once), the npm package, optional methods and
 * path glob that scope it, its conditions, and one exploit request that must match and one benign request that
 * must not (`matchPatch` over `patchRequestOf`). `fallback` (slice 33d) are the conditions for a Shield that does not
 * know an operator or a target of `conditions`: without them such a Shield passes over the patch.
 */
export const VirtualPatchSchema = z.object({
  id: PatchIdSchema,
  title: trimmedText(PATCH_LIMITS.titleMax),
  advisories: z
    .array(AdvisoryIdSchema)
    .min(1)
    .max(PATCH_LIMITS.advisoriesMax)
    .refine((ids) => new Set(ids).size === ids.length, "Must not list an advisory twice."),
  package: ComponentSchema.shape.name,
  methods: MethodsSchema.optional(),
  path: PatchPathSchema.optional(),
  conditions: ConditionsSchema,
  fallback: ConditionsSchema.optional(),
  reference: z.object({ exploit: ReferenceRequestSchema, benign: ReferenceRequestSchema }),
});
export type VirtualPatch = z.infer<typeof VirtualPatchSchema>;

/**
 * A patch as the bundle carries it: what Shield needs to match it, the mode the admin chose (monitor by default),
 * and the advisory of the Finding that activated it. Title, package and reference requests stay in the API.
 */
export const BundlePatchSchema = z.object({
  id: PatchIdSchema,
  mode: z.enum(DECISION_MODES),
  methods: MethodsSchema.optional(),
  path: PatchPathSchema.optional(),
  conditions: ConditionsSchema,
  advisory: AdvisoryIdSchema,
});
export type BundlePatch = z.infer<typeof BundlePatchSchema>;

/**
 * Whether a bundle lists each patch once, or twice in a row for a patch with a `fallback`: first its conditions, then
 * the fallback, alike in all else. A Shield applies the first of an id that it can read (0.2.0 does so too).
 */
export function listsPatchesOnce(patches: readonly BundlePatch[]): boolean {
  const ids = new Set<string>();
  return patches.every((patch, at) => {
    if (!ids.has(patch.id)) return ids.add(patch.id);
    const before = patches[at - 1];
    if (before === undefined || patches[at - 2]?.id === patch.id) return false;
    const alike = JSON.stringify({ ...before, conditions: patch.conditions }) === JSON.stringify(patch);
    return alike && JSON.stringify(before) !== JSON.stringify(patch);
  });
}

// --- API -----------------------------------------------------------------------------------------------------

/**
 * One catalog patch in one App Environment, as `GET /v1/apps/:appId/patches?environment=` lists it (admin key):
 * its catalog data, the mode stored for this App Environment (monitor without one; kept while the patch is not
 * active), whether it is active (an open or ignored Finding there for one of its advisories and its package),
 * whether the signed bundle carries it (false for an active patch left out by `PATCH_LIMITS`), the Findings that
 * activate it (most severe first, then id), and the Events naming it: received in the last 24 hours, and the last.
 */
export const PatchSummarySchema = z.object({
  id: PatchIdSchema,
  title: trimmedText(PATCH_LIMITS.titleMax),
  advisories: z.array(AdvisoryIdSchema).min(1).max(PATCH_LIMITS.advisoriesMax),
  package: ComponentSchema.shape.name,
  mode: z.enum(DECISION_MODES),
  active: z.boolean(),
  shipped: z.boolean(),
  findings: z.array(z.string().regex(ID_PATTERNS.fnd)),
  hits_24h: z.int().min(0),
  last_hit: z.iso.datetime().nullable(),
});
export type PatchSummary = z.infer<typeof PatchSummarySchema>;

/** 200 of `GET /v1/apps/:appId/patches?environment=`: every catalog patch, active ones first. */
export const ListPatchesResponseSchema = z.object({ patches: z.array(PatchSummarySchema) });
export type ListPatchesResponse = z.infer<typeof ListPatchesResponseSchema>;

/**
 * Body of `POST /v1/apps/:appId/patches/:patchId/mode`. Going to enforce, `confirm` must equal the patch id (the API
 * answers 400 otherwise); back to monitor it is not needed.
 */
export const SetPatchModeRequestSchema = z.object({
  environment: z.enum(ENVIRONMENTS),
  mode: z.enum(DECISION_MODES),
  confirm: z.string().max(64).optional(),
});
export type SetPatchModeRequest = z.infer<typeof SetPatchModeRequestSchema>;

/** 200 of `POST /v1/apps/:appId/patches/:patchId/mode`: the patch as listed after the change. */
export const PatchModeResponseSchema = z.object({ patch: PatchSummarySchema });
export type PatchModeResponse = z.infer<typeof PatchModeResponseSchema>;

// --- Reference matcher -------------------------------------------------------------------------------------

/** What a patch is matched against. Shield builds it per request; `patchRequestOf` builds it from a reference. */
export interface PatchRequest {
  /** The method in upper case. */
  readonly method: string;
  /** The path as Shield reads it: decoded and with dot segments resolved, without the query. */
  readonly path: string;
  /** The path as received, without the query. */
  readonly rawPath: string;
  /** The raw query string, without `?`. */
  readonly query: string;
  /** Header names in lower case; each value a string (repeated headers joined as Node joins them). */
  readonly headers: Readonly<Record<string, string>>;
  /** The raw body when it was checked (`verifyBody`); absent or null when it was not. */
  readonly body?: Uint8Array | null;
}

/** The part of a catalog entry or bundle entry that matching reads. */
export interface MatchablePatch {
  readonly methods?: readonly string[] | undefined;
  readonly path?: string | undefined;
  readonly conditions: readonly Condition[];
}

/**
 * The result of `matchPatch`. `matched`: every condition held, the body conditions included. `bodyPending`: every
 * non-body condition held and a body condition still has to be checked, because the request carries no checked
 * body — then `matched` is false. Shield checks a pending patch in `verifyBody`; when the body is never checked it
 * records the patch with `patch_body: "unchecked"`, action allow and mode monitor, and never blocks (A6, F2). The two are never both true.
 */
export interface PatchMatch {
  readonly matched: boolean;
  readonly bodyPending: boolean;
  /**
   * Present, and true, only when `matched` rests on a body that could not be read (a character set not understood,
   * D-062): the body conditions were not compared (A11, M2).
   */
  readonly undecodable?: true;
}

const PERCENT = 37;
const PLUS = 43;
const SPACE = 32;
const TAB = 9;
const SLASH = 47;
/** Characters handed to `String.fromCharCode` at once: well below the argument limit of any engine. */
const CHUNK = 8192;

const lower = (code: number): number => (code >= 65 && code <= 90 ? code + 32 : code);

/** One pass of percent-decoding, byte by byte; with `plus`, `+` becomes a space. Returns `text` when unchanged. */
function decodeOnce(text: string, plus: boolean): string {
  if (text.indexOf("%") === -1 && (!plus || text.indexOf("+") === -1)) return text;
  const length = text.length;
  const codes = new Uint16Array(length);
  let written = 0;
  for (let i = 0; i < length; i++) {
    const code = text.charCodeAt(i);
    if (code === PERCENT && i + 2 < length) {
      const high = hexValue(text.charCodeAt(i + 1));
      const low = high === -1 ? -1 : hexValue(text.charCodeAt(i + 2));
      if (low !== -1) {
        codes[written++] = high * 16 + low;
        i += 2;
        continue;
      }
    }
    codes[written++] = plus && code === PLUS ? SPACE : code;
  }
  return fromCodes(codes, written);
}

/**
 * JSON `\uXXXX` escapes decoded, every code point: each escape becomes its UTF-16 code unit, so an escaped surrogate
 * pair becomes the code point it encodes. A malformed escape (fewer than four hex digits) stays as written. Returns
 * `text` when unchanged.
 */
function decodeJsonEscapes(text: string): string {
  let at = text.indexOf("\\u");
  if (at === -1) return text;
  // From one `\u` to the next with the native `indexOf`; the text between is copied as a slice.
  const length = text.length;
  const parts: string[] = [];
  let copied = 0;
  while (at !== -1) {
    let value = 0;
    let k = 2;
    if (at + 5 < length) {
      for (; k < 6; k++) {
        const digit = hexValue(text.charCodeAt(at + k));
        if (digit === -1) break;
        value = value * 16 + digit;
      }
    }
    if (k === 6) {
      parts.push(text.slice(copied, at), String.fromCharCode(value));
      copied = at + 6;
      at = text.indexOf("\\u", copied);
    } else {
      at = text.indexOf("\\u", at + 1);
    }
  }
  parts.push(text.slice(copied));
  return parts.join("");
}

function fromCodes(codes: Uint16Array, written: number): string {
  let out = "";
  for (let at = 0; at < written; at += CHUNK) {
    out += String.fromCharCode.apply(null, codes.subarray(at, Math.min(written, at + CHUNK)) as unknown as number[]);
  }
  return out;
}

const cap = (text: string, max: number): string => (text.length > max ? text.slice(0, max) : text);

function trimOws(text: string): string {
  let start = 0;
  let end = text.length;
  while (start < end && (text.charCodeAt(start) === SPACE || text.charCodeAt(start) === TAB)) start++;
  while (end > start && (text.charCodeAt(end - 1) === SPACE || text.charCodeAt(end - 1) === TAB)) end--;
  return start === 0 && end === text.length ? text : text.slice(start, end);
}

/** Whether `text` at `start` reads `needle` (already in lower case), ASCII letters folded. */
function readsAt(text: string, start: number, needle: string): boolean {
  for (let k = 0; k < needle.length; k++) if (lower(text.charCodeAt(start + k)) !== needle.charCodeAt(k)) return false;
  return true;
}

const equalsFolded = (text: string, needle: string): boolean =>
  text.length === needle.length && readsAt(text, 0, needle);

/** A condition prepared for one evaluation: its value in lower case (for `json_key`, as a JSON string literal). */
interface Prepared {
  readonly condition: Condition;
  readonly needle: string;
  readonly over: number;
}

/** `text` with ASCII letters in lower case, nothing else changed; `text` itself when it has none. One pass. */
function fold(text: string): string {
  // Native and fast: when lower-casing changes nothing, there is no ASCII capital (it would have changed).
  if (text.toLowerCase() === text) return text;
  const length = text.length;
  const codes = new Uint16Array(length);
  for (let i = 0; i < length; i++) codes[i] = lower(text.charCodeAt(i));
  return fromCodes(codes, length);
}

function prepare(condition: Condition): Prepared {
  const value = condition.value ?? "";
  const needle = fold(condition.op === "json_key" ? JSON.stringify(value) : value);
  return { condition, needle, over: condition.op === "length_over" ? Number(value) : 0 };
}

/** Whether one candidate string (already folded) satisfies the comparison (not `present`, not `length_over`). */
function compare(prepared: Prepared, text: string): boolean {
  const { needle } = prepared;
  switch (prepared.condition.op) {
    case "equals":
      return text === needle;
    case "starts_with":
      return text.startsWith(needle);
    case "ends_with":
      return text.endsWith(needle);
    case "contains":
    case "form_key":
      return text.indexOf(needle) !== -1;
    case "json_key":
      return jsonKeyIn(text, needle);
    default:
      return false;
  }
}

/**
 * Candidates of one target: the strings compared (scanned forms, each distinct form once) and the lengths
 * `length_over` measures (the whole field). A target with no candidate is absent: `present` fails, and so does every
 * other operator. `undecodable`: a body in a character set not understood — every body condition holds (D-062).
 */
interface Candidates {
  readonly texts: readonly string[];
  readonly lengths: readonly number[];
  readonly undecodable?: boolean;
  /** The body only: its text in each encoding, before any other decoding. */
  readonly decoded?: readonly string[];
  /** The body only: what its content type calls it. */
  readonly kind?: BodyKind;
  /** The query only. */
  readonly fields?: readonly Field[];
}

type BodyKind = "json" | "form" | "other";
const DISPOSITION = "content-disposition";

/** A body text as a parser reads it: the value when it is JSON, and its form fields unless its type says JSON too. */
function readText(text: string, kind: BodyKind): { value?: unknown; fields: readonly QueryPair[] } {
  try {
    const value: unknown = JSON.parse(text);
    return { value, fields: kind === "json" ? [] : fieldsOf(text) };
  } catch {
    return { fields: fieldsOf(text) };
  }
}

/**
 * Whether lodash can read a name in the body that no form of it shows: `["__pro\to__"]` is `__proto__` there. It takes
 * a backslash and an opened quotation, each as JSON or a form writes it, or JSON in a form that is encoded whole.
 */
function mayHide(text: string, kind: BodyKind): boolean {
  const holds = (...written: string[]) => written.some((each) => text.includes(each));
  // JSON: a backslash is written twice, a quotation mark behind one. An escape for one of `[ \ " '` is reason enough.
  if (holds("\\\\") && holds("['", "[\\")) return true;
  if (holds("\\u005", "\\u0022", "\\u0027")) return true;
  if (kind === "json") return false;
  const read = decodeOnce(text, false);
  return read.includes("\\") && ["['", '["', "[\\", "\\u00"].some((each) => read.includes(each));
}

function objectPathIn(value: string, candidates: Candidates): boolean {
  const names = value.split(".");
  if (candidates.fields !== undefined) return fieldsThrough(candidates.fields, names);
  const { decoded = [], kind = "other", texts } = candidates;
  const word = fold(names[0] as string);
  if (!texts.some((text) => text.includes(word)) && !decoded.some((text) => mayHide(text, kind))) return false;
  return decoded.some((text) => {
    const read = readText(text, kind);
    if ("value" in read ? jsonThrough(read.value, names) : kind !== "form" && textThrough(text, names)) return true;
    return fieldsThrough(read.fields, names);
  });
}

/** The names of the form fields of the body, as `query_key` has those of the query. */
function formKeysOf({ decoded = [], kind = "other" }: Candidates): string[] {
  return decoded.flatMap((text) => {
    const names = keysOf(readText(text, kind).fields);
    if (kind === "other")
      for (const header of partHeaders(text)) pushDistinct(names, header, decodeOnce(header, false));
    return names;
  });
}

/** The `Content-Disposition` headers in a multipart body, each with the lines that continue it: they name its fields. */
function partHeaders(text: string): string[] {
  const headers: string[] = [];
  let open = false;
  for (const line of text.split("\n")) {
    open =
      (open && (line.startsWith(" ") || line.startsWith("\t"))) ||
      fold(line.slice(0, DISPOSITION.length)) === DISPOSITION;
    if (open) headers.push(line);
  }
  return headers;
}

function test(prepared: Prepared, candidates: Candidates): boolean {
  if (candidates.undecodable === true) return true;
  const op = prepared.condition.op;
  if (op === "object_path") return objectPathIn(prepared.condition.value ?? "", candidates);
  if (op === "form_key") return formKeysOf(candidates).some((text) => compare(prepared, text));
  if (op === "present") return candidates.texts.length > 0;
  if (op === "length_over") return candidates.lengths.some((length) => length > prepared.over);
  return candidates.texts.some((text) => compare(prepared, text));
}

/** A field of a query or a form body: what stands before and behind an `=`, as written and decoded once. */
interface QueryPair {
  readonly rawKey: string;
  readonly key: string;
  readonly rawValue: string;
  readonly value: string;
}

/**
 * The fields of a query or a form body: split on `&`, empty segments skipped, each segment in every way that a parser
 * splits it (`splitsOf`).
 */
function fieldsOf(text: string): QueryPair[] {
  const segments = text.split("&").filter((segment) => segment !== "");
  return segments.flatMap((segment) => splitsOf(segment).map((equals) => pairAt(segment, equals)));
}

/**
 * Where parsers split `segment`: at the `=` behind the first `]`, written so or as `%5D` (qs); behind the first `]`
 * written so (qs before 6.12.2); at the first `=` (`querystring`, qs without such a bracket). Each place once; -1 when
 * it has no `=`.
 */
function splitsOf(segment: string): number[] {
  const behind = (bracket: string): number => {
    const at = segment.indexOf(`${bracket}=`);
    return at === -1 ? Number.POSITIVE_INFINITY : at + bracket.length;
  };
  const written = behind("]");
  const places = [Math.min(written, behind("%5D"), behind("%5d")), written, segment.indexOf("=")];
  return [...new Set(places)].filter(Number.isFinite);
}

/** `segment` as a field, split at its `=` at `equals` (-1: it has none). */
function pairAt(segment: string, equals: number): QueryPair {
  const rawKey = equals === -1 ? segment : segment.slice(0, equals);
  const rawValue = equals === -1 ? "" : segment.slice(equals + 1);
  return { rawKey, key: decodeOnce(rawKey, true), rawValue, value: decodeOnce(rawValue, true) };
}

/**
 * Whether an application that reads the field `name` (in lower case) finds the one with this key there (slice 43): the
 * key itself, or as qs reads it (`pathOf`), is `name`, or goes on behind it in brackets, as `a[]` and `a[b]` do.
 */
function isNamed({ rawKey, key }: QueryPair, name: string): boolean {
  const forms = [rawKey, key].flatMap((form) => [fold(form), fold(pathOf(form))]);
  return forms.some((form) => form === name || form.startsWith(`${name}[`));
}

/**
 * The path that qs reads in a key: `a[b]c[d]` is `a[b][d]`, for what stands between a `]` and the next `[` is dropped,
 * `[a][b]` is `a[b]`, and the rest behind a `[` that nothing closes is one name.
 */
function pathOf(key: string): string {
  let open = key.indexOf("[");
  if (open === -1) return key;
  let path = key.slice(0, open);
  let bare = open === 0;
  while (open !== -1) {
    const close = closingOf(key, open);
    const name = close === -1 ? key.slice(open) : key.slice(open + 1, close);
    path = bare ? name : `${path}[${name}]`;
    bare = false;
    open = close === -1 ? -1 : key.indexOf("[", close + 1);
  }
  return path;
}

/** Where the bracket that opens at `open` is closed, those within it counted; -1 when it is not. */
function closingOf(key: string, open: number): number {
  let depth = 0;
  for (let at = open; at < key.length; at++) {
    const char = key.charAt(at);
    if (char === "[") depth += 1;
    else if (char === "]") depth -= 1;
    if (depth === 0) return at;
  }
  return -1;
}

/** Every form of the keys of `fields`, folded. */
function keysOf(fields: readonly QueryPair[]): string[] {
  const texts: string[] = [];
  for (const field of fields) pushDistinct(texts, field.rawKey, field.key);
  return texts;
}

/** Adds the raw form, and the decoded form unless it is the same text (F8: no form scanned twice), both folded. */
function pushDistinct(texts: string[], raw: string, decoded: string): void {
  texts.push(fold(raw));
  if (decoded !== raw) texts.push(fold(decoded));
}

const NONE: Candidates = { texts: [], lengths: [] };
const UNDECODABLE: Candidates = { texts: [], lengths: [], undecodable: true };

/** The request read lazily, once per `matchPatch` call: each target's forms are computed once. */
class RequestView {
  #fields: QueryPair[] | undefined;
  #path: Candidates | undefined;
  #queryKeys: Candidates | undefined;
  #headerNames: Candidates | undefined;
  #headers: Map<string, Candidates> | undefined;
  #values: Map<string | null, Candidates> | undefined;
  #body: Candidates | undefined;

  readonly request: PatchRequest;

  constructor(request: PatchRequest) {
    this.request = request;
  }

  get fields(): QueryPair[] {
    this.#fields ??= fieldsOf(cap(this.request.query, PATCH_LIMITS.queryMax));
    return this.#fields;
  }

  candidates(condition: Condition): Candidates {
    const request = this.request;
    switch (condition.target) {
      case "method":
        return { texts: [fold(request.method)], lengths: [request.method.length] };
      case "path": {
        if (this.#path === undefined) {
          const texts: string[] = [];
          pushDistinct(texts, cap(request.path, PATCH_LIMITS.pathMax), cap(request.rawPath, PATCH_LIMITS.pathMax));
          this.#path = { texts, lengths: [request.path.length, request.rawPath.length] };
        }
        return this.#path;
      }
      case "query_key": {
        if (this.#queryKeys === undefined) {
          const texts = keysOf(this.fields);
          this.#queryKeys = { texts, lengths: texts.map((text) => text.length) };
        }
        return this.#queryKeys;
      }
      case "query_value": {
        const name = condition.name === undefined ? null : fold(condition.name);
        this.#values ??= new Map();
        let found = this.#values.get(name);
        if (found === undefined) {
          const texts: string[] = [];
          for (const field of this.fields) {
            if (name === null || isNamed(field, name)) pushDistinct(texts, field.rawValue, field.value);
          }
          found = { texts, lengths: texts.map((text) => text.length) };
          this.#values.set(name, found);
        }
        return found;
      }
      case "header_name": {
        if (this.#headerNames === undefined) {
          const names = Object.keys(request.headers);
          this.#headerNames = {
            texts: names.map((name) => fold(cap(name, PATCH_LIMITS.headerValueMax))),
            lengths: names.map((name) => name.length),
          };
        }
        return this.#headerNames;
      }
      case "header": {
        const name = condition.name ?? "";
        this.#headers ??= new Map();
        let found = this.#headers.get(name);
        if (found === undefined) {
          found = NONE;
          if (Object.hasOwn(request.headers, name)) {
            const value = request.headers[name];
            if (typeof value === "string") {
              const trimmed = trimOws(value);
              const scanned = cap(trimmed, PATCH_LIMITS.headerValueMax);
              const texts: string[] = [];
              pushDistinct(texts, scanned, decodeOnce(scanned, false));
              found = { texts, lengths: [trimmed.length] };
            }
          }
          this.#headers.set(name, found);
        }
        return found;
      }
      case "body": {
        this.#body ??= readBody(request.body, contentTypeOf(request.headers));
        return this.#body;
      }
      case "query":
        return { texts: [], lengths: [], fields: this.fields };
    }
  }
}

/** The request's `content-type` value, read without the prototype chain; undefined without one. */
function contentTypeOf(headers: Readonly<Record<string, unknown>>): string | undefined {
  if (!Object.hasOwn(headers, "content-type")) return undefined;
  const value = headers["content-type"];
  return typeof value === "string" ? value : undefined;
}

/** JSON is `application/json`, or a type such as `application/vnd.api+json`. */
function kindOf(contentType: string | undefined): BodyKind {
  const type = trimOws((contentType ?? "").split(";", 1)[0] as string).toLowerCase();
  if (type.endsWith("/json") || type.endsWith("+json")) return "json";
  return type === "application/x-www-form-urlencoded" ? "form" : "other";
}

function readBody(body: Uint8Array | null | undefined, contentType: string | undefined): Candidates {
  if (body === undefined || body === null || body.byteLength === 0) return NONE;
  const decoded = decodeBody(body, contentType);
  if (decoded === null) return UNDECODABLE;
  const texts: string[] = [];
  for (const text of decoded) {
    texts.push(fold(text));
    const percent = decodeOnce(text, false);
    if (percent !== text) texts.push(fold(percent));
    const escapes = decodeJsonEscapes(text);
    if (escapes !== text && escapes !== percent) texts.push(fold(escapes));
  }
  return { texts, lengths: [body.byteLength], decoded, kind: kindOf(contentType) };
}

// --- Body decoding (A6, F1): UTF-8, UTF-16LE/BE, UTF-32LE/BE by charset or byte order mark ------------------------

type BodyEncoding = "utf-8" | "utf-16le" | "utf-16be" | "utf-32le" | "utf-32be" | "latin1";

/**
 * The ASCII-compatible single-byte charsets, read as Latin-1 (one character per byte): every ASCII byte is the ASCII
 * character, so an ASCII pattern is found exactly where the application's decoder finds it. The names are those
 * iconv-lite 0.7 accepts for such charsets (IANA names and aliases, code page numbers), in its canonical form: lower
 * case, letters and digits only (`canonicalCharset`). A test checks each against iconv-lite.
 */
// biome-ignore format: a list of names, packed.
export const LATIN1_CHARSETS = deepFreeze([
  "437", "737", "775", "808", "850", "852", "855", "856", "857", "858", "860", "861", "862", "863", "865", "866",
  "869", "874", "922", "1046", "1124", "1125", "1129", "1133", "1161", "1162", "1163", "1250", "1251", "1252",
  "1253", "1254", "1255", "1256", "1257", "1258", "10000", "10006", "10007", "10029", "10079", "10081", "20866",
  "21866", "28591", "28592", "28593", "28594", "28595", "28596", "28597", "28598", "28599", "28600", "28601",
  "28603", "28604", "28605", "28606", "binary", "maccenteuro", "ibm808", "cp808", "mik", "cp720", "ascii8bit",
  "usascii", "ansix34", "ansix341968", "ansix341986", "csascii", "cp367", "ibm367", "isoir6", "iso646us",
  "iso646irv", "us", "latin1", "latin2", "latin3", "latin4", "latin5", "latin6", "latin7", "latin8", "latin9",
  "latin10", "csisolatin1", "csisolatin2", "csisolatin3", "csisolatin4", "csisolatincyrillic", "csisolatinarabic",
  "csisolatingreek", "csisolatinhebrew", "csisolatin5", "csisolatin6", "l1", "l2", "l3", "l4", "l5", "l6", "l7",
  "l8", "l9", "l10", "isoir100", "isoir101", "isoir109", "isoir110", "isoir144", "isoir127", "isoir126", "isoir138",
  "isoir148", "isoir157", "isoir166", "isoir179", "isoir199", "isoir203", "isoir226", "cp819", "ibm819", "cyrillic",
  "arabic", "arabic8", "ecma114", "asmo708", "greek", "greek8", "ecma118", "elot928", "hebrew", "hebrew8",
  "iso88598i", "iso88598e", "turkish", "turkish8", "thai", "thai8", "celtic", "celtic8", "isoceltic", "tis6200",
  "tis62025291", "tis62025330", "cspc8codepage437", "cspc775baltic", "cspc850multilingual", "cspcp852",
  "cspc862latinhebrew", "cpgr", "msee", "mscyrl", "msansi", "msgreek", "msturk", "mshebr", "msarab", "winbaltrim",
  "cp20866", "ibm878", "cskoi8r", "cp21866", "ibm1168", "strk10482002", "cshproman8", "r8", "roman8", "xroman8",
  "ibm1051", "mac", "csmacintosh", "windows874", "win874", "cp874", "windows1250", "win1250", "cp1250",
  "windows1251", "win1251", "cp1251", "windows1252", "win1252", "cp1252", "windows1253", "win1253", "cp1253",
  "windows1254", "win1254", "cp1254", "windows1255", "win1255", "cp1255", "windows1256", "win1256", "cp1256",
  "windows1257", "win1257", "cp1257", "windows1258", "win1258", "cp1258", "iso88591", "cp28591", "iso88592",
  "cp28592", "iso88593", "cp28593", "iso88594", "cp28594", "iso88595", "cp28595", "iso88596", "cp28596", "iso88597",
  "cp28597", "iso88598", "cp28598", "iso88599", "cp28599", "iso885910", "cp28600", "iso885911", "cp28601",
  "iso885913", "cp28603", "iso885914", "cp28604", "iso885915", "cp28605", "iso885916", "cp28606", "cp437", "ibm437",
  "csibm437", "cp737", "ibm737", "csibm737", "cp775", "ibm775", "csibm775", "cp850", "ibm850", "csibm850", "cp852",
  "ibm852", "csibm852", "cp855", "ibm855", "csibm855", "cp856", "ibm856", "csibm856", "cp857", "ibm857", "csibm857",
  "cp858", "ibm858", "csibm858", "cp860", "ibm860", "csibm860", "cp861", "ibm861", "csibm861", "cp862", "ibm862",
  "csibm862", "cp863", "ibm863", "csibm863", "cp865", "ibm865", "csibm865", "cp866", "ibm866", "csibm866", "cp869",
  "ibm869", "csibm869", "cp922", "ibm922", "csibm922", "cp1046", "ibm1046", "csibm1046", "cp1124", "ibm1124",
  "csibm1124", "cp1125", "ibm1125", "csibm1125", "cp1129", "ibm1129", "csibm1129", "cp1133", "ibm1133", "csibm1133",
  "cp1161", "ibm1161", "csibm1161", "cp1162", "ibm1162", "csibm1162", "cp1163", "ibm1163", "csibm1163",
  "maccroatian", "maccyrillic", "macgreek", "maciceland", "macroman", "macromania", "macthai", "macturkish",
  "macukraine", "koi8r", "koi8u", "koi8ru", "koi8t", "armscii8", "rk1048", "georgianacademy", "georgianps", "pt154",
  "hproman8", "macintosh", "ascii", "tis620",
] as const);
const LATIN1_SET: ReadonlySet<string> = new Set(LATIN1_CHARSETS);

/** The Unicode charsets understood, in canonical form; `utf16`/`utf32` without an order read the byte order mark. */
const CHARSETS: Readonly<Record<string, BodyEncoding | "utf-16" | "utf-32">> = {
  "": "utf-8", // an empty `charset=`
  utf8: "utf-8",
  unicode11utf8: "utf-8",
  cesu8: "utf-8",
  utf16le: "utf-16le",
  ucs2: "utf-16le",
  utf16be: "utf-16be",
  utf16: "utf-16",
  utf32le: "utf-32le",
  ucs4le: "utf-32le",
  utf32be: "utf-32be",
  ucs4be: "utf-32be",
  utf32: "utf-32",
  ucs4: "utf-32",
};

const SEMI = 59;
const EQUALS = 61;
const DQUOTE = 34;
const BSLASH = 92;

const skipOws = (text: string, from: number): number => {
  let index = from;
  while (index < text.length && (text.charCodeAt(index) === SPACE || text.charCodeAt(index) === TAB)) index++;
  return index;
};
const skipValue = (text: string, from: number): number => {
  const next = text.indexOf(";", from);
  return next === -1 ? text.length : next;
};
const trimEnd = (text: string, start: number, from: number): number => {
  let end = from;
  while (end > start && (text.charCodeAt(end - 1) === SPACE || text.charCodeAt(end - 1) === TAB)) end--;
  return end;
};

/**
 * The `charset` parameter of a content-type value in lower case, as body-parser 2 reads it
 * (`contentType.parse(header).parameters.charset?.toLowerCase()`, content-type 2.x, whose parameter parser this
 * repeats by hand): parameter names without regard to case, the first `charset` wins, a quoted value with backslash
 * escapes in which `;` is no separator, an unterminated quoted value is no parameter. Undefined without one. A test
 * checks it against content-type on generated headers. No regular expression.
 */
export function charsetOfContentType(header: string): string | undefined {
  const length = header.length;
  let charset: string | undefined;
  const keep = (key: string, value: string): void => {
    if (charset === undefined && key === "charset") charset = value;
  };
  let index = skipValue(header, skipOws(header, 0));
  parameter: while (index < length) {
    index = skipOws(header, index + 1); // past the `;`
    const keyStart = index;
    while (index < length) {
      const code = header.charCodeAt(index);
      if (code === SEMI) continue parameter;
      if (code === EQUALS) {
        const key = header.slice(keyStart, trimEnd(header, keyStart, index)).toLowerCase();
        index = skipOws(header, index + 1);
        if (index < length && header.charCodeAt(index) === DQUOTE) {
          index++;
          let value = "";
          while (index < length) {
            const quoted = header.charCodeAt(index++);
            if (quoted === DQUOTE) {
              index = skipValue(header, index);
              keep(key, value);
              break;
            }
            if (quoted === BSLASH && index < length) {
              value += header[index++];
              continue;
            }
            value += String.fromCharCode(quoted);
          }
          continue parameter;
        }
        const valueStart = index;
        index = skipValue(header, index);
        keep(key, header.slice(valueStart, trimEnd(header, valueStart, index)));
        continue parameter;
      }
      index++;
    }
  }
  return charset === undefined ? undefined : (charset as string).toLowerCase();
}

/**
 * A charset name as iconv-lite canonicalises it: lower case, a trailing `:` and four digits (a year) dropped, every
 * character that is not a letter or a digit dropped. By hand: no regular expression.
 */
function canonicalCharset(name: string): string {
  let text = name;
  const colon = text.length - 5;
  if (colon >= 0 && text.charCodeAt(colon) === 58) {
    let digits = true;
    for (let i = colon + 1; i < text.length; i++) {
      const code = text.charCodeAt(i);
      if (code < 48 || code > 57) digits = false;
    }
    if (digits) text = text.slice(0, colon);
  }
  let out = "";
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if ((code >= 48 && code <= 57) || (code >= 97 && code <= 122)) out += text[i];
  }
  return out;
}

/**
 * The encodings a body is read in: by charset, else by its byte order mark, else UTF-8. `utf-16` and `utf-32`
 * without a byte order mark give both byte orders (A11, H1: the application's decoder guesses, so a match in either
 * counts). Null for a charset not understood.
 */
function encodingsOf(charset: string | undefined, body: Uint8Array): BodyEncoding[] | null {
  const b0 = body[0];
  const b1 = body[1];
  const le32 = b0 === 0xff && b1 === 0xfe && body[2] === 0 && body[3] === 0;
  const be32 = b0 === 0 && b1 === 0 && body[2] === 0xfe && body[3] === 0xff;
  const le16 = b0 === 0xff && b1 === 0xfe;
  const be16 = b0 === 0xfe && b1 === 0xff;
  if (charset !== undefined) {
    const name = canonicalCharset(charset);
    if (LATIN1_SET.has(name)) return ["latin1"];
    if (!Object.hasOwn(CHARSETS, name)) return null;
    const named = CHARSETS[name] as BodyEncoding | "utf-16" | "utf-32";
    if (named === "utf-16") return be16 ? ["utf-16be"] : le16 ? ["utf-16le"] : ["utf-16le", "utf-16be"];
    if (named === "utf-32") return be32 ? ["utf-32be"] : le32 ? ["utf-32le"] : ["utf-32le", "utf-32be"];
    return [named];
  }
  // A byte order mark alone: also read as UTF-8, so that a mark put in front of a UTF-8 body hides nothing.
  if (le32) return ["utf-32le", "utf-8"];
  if (be32) return ["utf-32be", "utf-8"];
  if (le16) return ["utf-16le", "utf-8"];
  if (be16) return ["utf-16be", "utf-8"];
  return ["utf-8"];
}

const REPLACEMENT = 0xfffd;

/** UTF-16 by hand: code units as they are (a mark at the start dropped), an odd last byte as U+FFFD. */
function decodeUtf16(body: Uint8Array, big: boolean): string {
  let at = (big ? body[0] === 0xfe && body[1] === 0xff : body[0] === 0xff && body[1] === 0xfe) ? 2 : 0;
  const units = new Uint16Array(((body.length - at) >> 1) + 1);
  let written = 0;
  for (; at + 1 < body.length; at += 2) {
    units[written++] = big
      ? ((body[at] as number) << 8) | (body[at + 1] as number)
      : (body[at] as number) | ((body[at + 1] as number) << 8);
  }
  if (at < body.length) units[written++] = REPLACEMENT;
  return fromCodes(units, written);
}

/**
 * UTF-32 by hand: each code point to UTF-16 (a mark at the start dropped); a value above U+10FFFF, a surrogate, or
 * 1–3 trailing bytes become U+FFFD.
 */
function decodeUtf32(body: Uint8Array, big: boolean): string {
  const marked = big
    ? body[0] === 0 && body[1] === 0 && body[2] === 0xfe && body[3] === 0xff
    : body[0] === 0xff && body[1] === 0xfe && body[2] === 0 && body[3] === 0;
  let at = marked ? 4 : 0;
  const units = new Uint16Array(((body.length - at) >> 1) + 2);
  let written = 0;
  for (; at + 3 < body.length; at += 4) {
    const point = big
      ? (((body[at] as number) << 24) |
          ((body[at + 1] as number) << 16) |
          ((body[at + 2] as number) << 8) |
          (body[at + 3] as number)) >>>
        0
      : ((body[at] as number) |
          ((body[at + 1] as number) << 8) |
          ((body[at + 2] as number) << 16) |
          ((body[at + 3] as number) << 24)) >>>
        0;
    if (point > 0x10ffff || (point >= 0xd800 && point <= 0xdfff)) {
      units[written++] = REPLACEMENT;
    } else if (point > 0xffff) {
      const offset = point - 0x10000;
      units[written++] = 0xd800 + (offset >> 10);
      units[written++] = 0xdc00 + (offset & 0x3ff);
    } else {
      units[written++] = point;
    }
  }
  if (at < body.length) units[written++] = REPLACEMENT;
  return fromCodes(units, written);
}

function decodeAs(body: Uint8Array, encoding: BodyEncoding): string {
  if (encoding === "latin1") return decodeLatin1(body);
  if (encoding === "utf-16le") return decodeUtf16(body, false);
  if (encoding === "utf-16be") return decodeUtf16(body, true);
  if (encoding === "utf-32le") return decodeUtf32(body, false);
  if (encoding === "utf-32be") return decodeUtf32(body, true);
  return new TextDecoder("utf-8").decode(body);
}

/** The body as text in each encoding it is read in; null when its character set is not understood. */
function decodeBody(body: Uint8Array, contentType: string | undefined): string[] | null {
  const encodings = encodingsOf(contentType === undefined ? undefined : charsetOfContentType(contentType), body);
  return encodings === null ? null : encodings.map((encoding) => decodeAs(body, encoding));
}

/** JSON whitespace: space, tab, line feed, carriage return. */
const isJsonSpace = (code: number): boolean => code === 32 || code === 9 || code === 10 || code === 13;

/** Latin-1: each byte its own character. */
function decodeLatin1(body: Uint8Array): string {
  const codes = new Uint16Array(body.length);
  codes.set(body);
  return fromCodes(codes, body.length);
}

/**
 * `json_key` on a folded text: each occurrence of `needle` (the quoted name) found with `indexOf`, the following JSON
 * whitespace skipped and a `:` looked for. At most the text's length × the needle's length; a run of whitespace
 * follows at most one occurrence (an occurrence ends with `"`), so the skipping adds at most the text's length.
 */
function jsonKeyIn(text: string, needle: string): boolean {
  let at = text.indexOf(needle);
  while (at !== -1) {
    let j = at + needle.length;
    while (j < text.length && isJsonSpace(text.charCodeAt(j))) j++;
    if (j < text.length && text.charCodeAt(j) === 58) return true;
    at = text.indexOf(needle, at + 1);
  }
  return false;
}

/** The segments of a path, one trailing slash ignored; null when it does not start with `/`. */
function segmentsOf(path: string): string[] | null {
  if (path.charCodeAt(0) !== SLASH) return null;
  const end = path.length > 1 && path.charCodeAt(path.length - 1) === SLASH ? path.length - 1 : path.length;
  return end <= 1 ? [] : path.slice(1, end).split("/");
}

/** Whether `path` matches a Rule-syntax glob: `*` one non-empty segment, a final `**` zero or more. */
function matchGlob(pattern: string, path: string): boolean {
  const segments = segmentsOf(path);
  if (segments === null) return false;
  const parts = pattern === "/" ? [] : pattern.slice(1).split("/");
  const rest = parts[parts.length - 1] === "**";
  const fixed = rest ? parts.length - 1 : parts.length;
  if (segments.length < fixed || (segments.length > fixed && !rest)) return false;
  for (let i = 0; i < fixed; i++) {
    const part = parts[i] as string;
    const segment = segments[i] as string;
    if (part === "*") {
      if (segment.length === 0) return false;
    } else if (!equalsFolded(segment, part.toLowerCase())) {
      return false;
    }
  }
  return true;
}

function matchMethods(methods: readonly string[] | undefined, method: string): boolean {
  if (methods === undefined || methods.length === 0) return true;
  return methods.some((listed) => listed === method || (method === "HEAD" && listed === "GET"));
}

const BODY_TARGET: Condition = { target: "body", op: "present" };

/**
 * The reference matcher: whether `request` matches `patch` (a catalog entry or a bundle entry). The patch's methods
 * (HEAD counts as GET) and path glob (on the decoded or the raw path) scope it; then every non-body condition must
 * hold, then — only when the request carries a checked body — every body condition; without a body a body-dependent
 * patch is pending, never matched. Pure; never throws on a request of the documented shape; time linear in the
 * scanned input per condition.
 */
export function matchPatch(patch: MatchablePatch, request: PatchRequest): PatchMatch {
  const miss: PatchMatch = { matched: false, bodyPending: false };
  if (!matchMethods(patch.methods, request.method)) return miss;
  if (
    patch.path !== undefined &&
    !matchGlob(patch.path, cap(request.path, PATCH_LIMITS.pathMax)) &&
    !matchGlob(patch.path, cap(request.rawPath, PATCH_LIMITS.pathMax))
  ) {
    return miss;
  }
  const view = new RequestView(request);
  let bodyDependent = false;
  for (const condition of patch.conditions) {
    if (condition.target === "body") {
      bodyDependent = true;
      continue;
    }
    if (!test(prepare(condition), view.candidates(condition))) return miss;
  }
  if (!bodyDependent) return { matched: true, bodyPending: false };
  if (request.body === undefined || request.body === null) return { matched: false, bodyPending: true };
  for (const condition of patch.conditions) {
    if (condition.target === "body" && !test(prepare(condition), view.candidates(condition))) return miss;
  }
  if (view.candidates(BODY_TARGET).undecodable === true)
    return { matched: true, bodyPending: false, undecodable: true };
  return { matched: true, bodyPending: false };
}

/**
 * A reference request as Shield would see it: the target split at `?` (a fragment dropped), the path decoded once
 * with empty, `.` and `..` segments resolved (never above the root), the content type as the `content-type` header,
 * and the body as UTF-8 bytes — an empty, checked body when the reference has none.
 */
export function patchRequestOf(reference: ReferenceRequest): PatchRequest {
  const hash = reference.target.indexOf("#");
  const target = hash === -1 ? reference.target : reference.target.slice(0, hash);
  const question = target.indexOf("?");
  const rawPath = question === -1 ? target : target.slice(0, question);
  const query = question === -1 ? "" : target.slice(question + 1);
  const resolved: string[] = [];
  for (const segment of decodeOnce(rawPath, false).split("/")) {
    if (segment === "" || segment === ".") continue;
    if (segment === "..") resolved.pop();
    else resolved.push(segment);
  }
  const headers: Record<string, string> = Object.create(null);
  for (const [name, value] of Object.entries(reference.headers ?? {})) headers[name] = value;
  if (reference.content_type !== undefined) headers["content-type"] = reference.content_type;
  return {
    method: reference.method,
    path: `/${resolved.join("/")}`,
    rawPath,
    query,
    headers,
    body: new TextEncoder().encode(reference.body ?? ""),
  };
}

// Documented examples, reused by the tests of every workspace. They are synthetic (the package and advisory of
// `EXAMPLE_ADVISORY`) and deeply frozen: build a variant by spreading.

/** A catalog entry: prototype pollution through a query key of `example-parser`. */
export const EXAMPLE_VIRTUAL_PATCH: VirtualPatch = deepFreeze({
  id: "vp_example_parser_proto",
  title: "Prototype pollution through query keys in example-parser",
  advisories: ["GHSA-2c3m-4p5q-6r7v", "CVE-2026-10001"],
  package: "example-parser",
  methods: ["GET"],
  conditions: [{ target: "query_key", op: "contains", value: "__proto__" }],
  reference: {
    exploit: { method: "GET", target: "/search?q[__proto__][polluted]=1" },
    benign: { method: "GET", target: "/search?q[name]=proto&sort=__proto__" },
  },
});

/** `EXAMPLE_VIRTUAL_PATCH` as a bundle carries it, in monitor, activated by `EXAMPLE_FINDING`'s advisory. */
export const EXAMPLE_BUNDLE_PATCH: BundlePatch = deepFreeze({
  id: "vp_example_parser_proto",
  mode: "monitor",
  methods: ["GET"],
  conditions: [{ target: "query_key", op: "contains", value: "__proto__" }],
  advisory: "GHSA-2c3m-4p5q-6r7v",
});

/** `EXAMPLE_VIRTUAL_PATCH` as the patch list shows it: active through `EXAMPLE_FINDING`, in monitor, shipped. */
export const EXAMPLE_PATCH_SUMMARY: PatchSummary = deepFreeze({
  id: "vp_example_parser_proto",
  title: "Prototype pollution through query keys in example-parser",
  advisories: ["GHSA-2c3m-4p5q-6r7v", "CVE-2026-10001"],
  package: "example-parser",
  mode: "monitor",
  active: true,
  shipped: true,
  findings: ["fnd_0123456789abcdef01234567"],
  hits_24h: 3,
  last_hit: "2026-11-11T08:15:30.123Z",
});
