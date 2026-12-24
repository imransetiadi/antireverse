// What the scanner (slice 52) must know of a response body and redaction takes away: whether two records differ,
// whether a field named as a secret holds a value, how many people's addresses are in it, the endpoints an API
// description lists. The request gate calls this on the body as it was read and keeps the answer beside the redacted
// text. What comes out is names, counts, paths and a hash: never a value of the body, with two bounded exceptions —
// the identifiers of a list's first records (`ids`), which become the path of a request, and the short example values
// of an API description, which become the same.
//
// The body is the target's: hostile until shown otherwise. Every walk is bounded and nothing here throws.
import { createHash } from "node:crypto";
import { type EndpointReading, parseCutJson, readApiDescription } from "@antireverse/protocol";

export interface BodyFacts {
  /** SHA-256 of the body: whether two answers are the same. */
  readonly digest: string;
  /** What kind of JSON it is, or null when it is none. */
  readonly json: "object" | "list" | "value" | null;
  /** The names of a JSON object's members, those of its nested objects one level down too, sorted: its shape. */
  readonly keys: readonly string[];
  /** The JSON gives something: a member beside status words that is not empty, or a list with an entry. */
  readonly data: boolean;
  /** The JSON says that the request was refused or failed, whatever its status. */
  readonly denies: boolean;
  /** It says so for want of a sign-in or a right. */
  readonly refuses: boolean;
  /** Names of fields that are called a secret and hold what looks like one. */
  readonly secrets: readonly string[];
  /** Different email addresses of people in fields called email. */
  readonly people: number;
  /** Identifiers of the first records of a list, for the address of one record. */
  readonly ids: readonly string[];
  /** Paths in the JSON's own values: `/orders/1`, or a full address of this host. */
  readonly paths: readonly string[];
  /** The body as an API description, or null. */
  readonly description: EndpointReading | null;
  /** The body answers the GraphQL introspection request. */
  readonly introspection: boolean;
  /** Members that name a page for operators: `env`, `vars`. */
  readonly operator: "env" | "vars" | null;
}

const NODES_MAX = 50_000;
const DEPTH_MAX = 40;
const KEYS_MAX = 200;
const PATHS_MAX = 200;
const IDS_MAX = 2;
const PEOPLE_MAX = 100;

const SECRET_NAME =
  /^(?:user|admin|db|database|client|account|hashed|encrypted|plain)?(?:password|passwd|pwd|passphrase|passwordhash|passwordsalt|passworddigest|secret|secretkey|clientsecret|secretaccesskey|privatekey|apikey|apisecret|accesstoken|refreshtoken|authtoken|sessiontoken|bearertoken|totpsecret|otpsecret|mfasecret|cardnumber|creditcard|creditcardnumber|cvv|cvc|ssn)$/;
/** Keys that are meant to be public: a browser's Firebase key, a payment provider's publishable key. */
const PUBLIC_VALUE = /^(?:AIza|pk_|pk\.|public|sk_test_\*)/;
const ROLE_ADDRESS =
  /^(?:info|support|admin|sales|contact|help|hello|hi|office|no-?reply|do-?not-?reply|service|services|billing|press|media|jobs|careers|hr|legal|privacy|security|abuse|webmaster|postmaster|team|marketing|cs|customer-?service|feedback|partners?)$/;
const EMAIL = /^[^\s@<>"']{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$/;
/** Members that say how a request went and nothing about the application's data. */
const STATUS_NAME =
  /^(?:status|statuscode|code|ok|success|message|msg|detail|details|error|errors|title|type|instance|uptime|version|timestamp|time|date|service|name|env|environment|requestid|traceid|path|meta)$/;
/** Members that say which part of a list this is. */
const PAGING_NAME =
  /^(?:total|count|pages?|perpage|pagesize|pagenumber|pagecount|currentpage|lastpage|limit|offset|size|skip|take|total(?:pages|count|items|elements|results|records)|numberofelements|hasmore|hasnext|hasprevious|hasnextpage|haspreviouspage|cursor|nextcursor|took|links?|sort|order|query)$/;

// How systems say no in a JSON answer. Names are read without case, `-`, `_` and spaces.
/** Members that are false when it did not work, or nobody is signed in. */
const SUCCESS_NAME = /^(?:is)?(?:success|successful|successed|succeeded|ok)$/;
const SIGNED_IN_NAME = /^(?:is)?(?:logged|signed|log|sign)in$|^(?:is)?(?:authenticated|authori[sz]ed)$/;
/** Members that are there, or not empty, when it did not work. */
const ERROR_NAME =
  /^(?:is|has)?(?:error|err)s?(?:code|no|num|msg|message|messages|type|description|details?|reason)?$|^(?:fault|faultstring|faultcode|exception)$/;
const CODE_NAME = /^(?:http)?(?:status|statuscode|responsecode|resultcode|returncode|code|rc)$/;
const TEXT_NAME = /^(?:message|msg|detail|details|description|reason|title|status|result|error|hint)$/;
/** Members that hold the whole of how it went. */
const ENVELOPE_NAME = /^(?:response|result|meta|status|header|head|body|data|responsestatus|apistatus|error|fault)$/;
const FAILED_WORD = /^(?:error|err|fail|failed|failure|notfound|badrequest|invalid)$/;
const REFUSED_WORD =
  /^(?:unauthori[sz]ed|unauthenticated|notauthenticated|notauthori[sz]ed|forbidden|denied|accessdenied|permissiondenied|(?:auth|authentication|authori[sz]ation|login|signin|token)required)$/;
const REFUSED_TEXT =
  /unauthori[sz]ed|unauthenticated|forbidden|(?:not|must be|to be|please|need to) (?:be )?(?:logged|signed|log|sign|authenticated|authori[sz]ed)|(?:log-?in|sign-?in|authentication|authori[sz]ation|token|api[ -]?key)(?: is)? (?:required|missing|needed)|(?:access|permission) (?:is )?denied|(?:invalid|missing|expired|no) (?:access |auth |bearer |api )?(?:credentials?|token|api ?key|session)|(?:token|session)(?: has| is)? (?:expired|invalid)/i;
/** What a member called an error holds when there is none. */
const NO_ERROR = /^(?:0{1,8}|ok|success|none|no|false|null|no error)$/i;
const RECORD_ID =
  /^(?:\d{1,18}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-f]{24}|[0-9A-HJKMNP-TV-Z]{26}|c[a-z0-9]{24})$/;

type Dict = Record<string, unknown>;
const isDict = (value: unknown): value is Dict => typeof value === "object" && value !== null && !Array.isArray(value);
const own = (value: unknown, name: string): unknown =>
  isDict(value) && Object.hasOwn(value, name) ? value[name] : undefined;
const plainName = (name: string): string => name.replace(/[-_ ]/g, "").toLowerCase();
const empty = (value: unknown): boolean =>
  value === null ||
  value === undefined ||
  value === "" ||
  value === false ||
  value === 0 ||
  (Array.isArray(value) && value.length === 0) ||
  (isDict(value) && Object.keys(value).length === 0);

/** Whether an object is a record of someone: it holds an identifier or a real address, not the labels of a form. */
const isSomeone = (owner: Dict): boolean =>
  ["id", "_id", "uid", "uuid", "userId", "user_id"].some((name) => {
    const id = own(owner, name);
    return typeof id === "number" || (typeof id === "string" && RECORD_ID.test(id));
  }) ||
  ["email", "Email", "mail", "user_email", "userEmail", "login", "username"].some((name) => {
    const address = own(owner, name);
    return typeof address === "string" && address.length <= 254 && EMAIL.test(address);
  });

/** Whether a value of a field that is called a secret looks like one: no label, no mask, no sentence. */
function looksSecret(value: unknown, name: string, owner: Dict): boolean {
  if (typeof value !== "string" || value.length < 4 || value.length > 8192 || /\s/.test(value.trim())) return false;
  if (PUBLIC_VALUE.test(value) || /^[*•x.#-]+$/i.test(value) || /[*•]{3}/.test(value)) return false;
  if (/redact|hidden|masked|removed|undefined|required|invalid|example|placeholder/i.test(value)) return false;
  if (plainName(value) === plainName(name)) return false;
  // A word alone may be a label of a translation: it counts only in a record of someone.
  if (value.length <= 40 && /^[\p{L}\p{M}'’:*.…?!-]+$/u.test(value)) return isSomeone(owner);
  return true;
}

/** What a JSON answer says of the request itself: refused for want of a sign-in or a right, failed, or nothing. */
function verdictOf(value: unknown, depth = 0): "refused" | "failed" | null {
  if (!isDict(value)) return null;
  // A record says things of itself: a payment that failed or is not authorised, a text about signing in.
  const record = depth === 0 && isSomeone(value);
  let failed = false;
  for (const name of Object.keys(value).slice(0, KEYS_MAX)) {
    const said = value[name];
    const plain = plainName(name);
    const text = typeof said === "string" ? said.slice(0, 300).trim() : "";
    const word = plainName(text);
    const no = said === false || said === 0 || /^(?:false|0|no)$/i.test(text);
    if (SIGNED_IN_NAME.test(plain) && no && !record) return "refused";
    if (SUCCESS_NAME.test(plain) && no) failed = true;
    if (CODE_NAME.test(plain) && (plain !== "code" || !record)) {
      const number = typeof said === "number" ? said : Number(/^[45]\d\d(?!\d)/.exec(text)?.[0] ?? Number.NaN);
      if (number === 401 || number === 403 || number === 407) return "refused";
      if (number >= 400 && number <= 599) failed = true;
      if (REFUSED_WORD.test(word)) return "refused";
      if (FAILED_WORD.test(word) && !record) failed = true;
    }
    const wrong = ERROR_NAME.test(plain) && !empty(said) && !NO_ERROR.test(text);
    if (wrong) {
      if (said === 401 || said === 403 || REFUSED_WORD.test(word)) return "refused";
      failed = true;
    }
    const tells = wrong || (record ? plain === "message" || plain === "msg" : TEXT_NAME.test(plain));
    if (tells && text !== "" && REFUSED_TEXT.test(text)) return "refused";
    if (depth === 0 && isDict(said) && ENVELOPE_NAME.test(plain)) {
      const inner = verdictOf(said, 1);
      if (inner === "refused") return inner;
      // `data` may be the record.
      if (inner === "failed" && (plain !== "data" || !isSomeone(said))) failed = true;
    }
  }
  return failed ? "failed" : null;
}

/** Whether a value holds anything of the application's: not only counts and empty lists. */
function holds(value: unknown, depth: number): boolean {
  if (empty(value)) return false;
  if (depth > 3) return true;
  if (Array.isArray(value)) return value.some((entry) => holds(entry, depth + 1));
  if (!isDict(value)) return true;
  return Object.keys(value).some((name) => !PAGING_NAME.test(plainName(name)) && holds(value[name], depth + 1));
}

function gives(value: unknown): boolean {
  if (!isDict(value)) return Array.isArray(value) && holds(value, 0);
  return Object.keys(value).some((name) => {
    const plain = plainName(name);
    return !STATUS_NAME.test(plain) && !PAGING_NAME.test(plain) && holds(value[name], 1);
  });
}

/** The members' names of an object and of the objects in it: what stays the same between two records of one kind. */
function shapeOf(value: unknown): string[] {
  if (!isDict(value)) return [];
  const names: string[] = [];
  for (const name of Object.keys(value).slice(0, KEYS_MAX)) {
    names.push(name.slice(0, 64));
    const inner = value[name];
    if (isDict(inner))
      for (const nested of Object.keys(inner).slice(0, KEYS_MAX))
        names.push(`${name.slice(0, 64)}.${nested.slice(0, 64)}`);
  }
  return names.sort().slice(0, KEYS_MAX);
}

/** The list a JSON answer is about: itself, or the one list in it (`{ "data": [...] }`, `{ "data": { "items": [...] } }`). */
function listIn(value: unknown, depth = 0): unknown[] | null {
  if (Array.isArray(value)) return value;
  if (!isDict(value) || depth > 1) return null;
  const inner = Object.keys(value)
    .slice(0, KEYS_MAX)
    .map((name) => listIn(value[name], depth + 1))
    .filter((list): list is unknown[] => list?.some((entry) => isDict(entry)) === true);
  return inner.length === 1 ? (inner[0] as unknown[]) : null;
}

function idsIn(value: unknown): string[] {
  const ids: string[] = [];
  for (const entry of (listIn(value) ?? []).slice(0, 10)) {
    const id = own(entry, "id") ?? own(entry, "_id") ?? own(entry, "uuid");
    const text = typeof id === "number" && Number.isSafeInteger(id) ? String(id) : typeof id === "string" ? id : "";
    if (RECORD_ID.test(text) && !ids.includes(text)) ids.push(text);
    if (ids.length === IDS_MAX) break;
  }
  return ids;
}

const NOTHING: Omit<BodyFacts, "digest"> = Object.freeze({
  json: null,
  keys: [],
  data: false,
  denies: false,
  refuses: false,
  secrets: [],
  people: 0,
  ids: [],
  paths: [],
  description: null,
  introspection: false,
  operator: null,
});

export function bodyFacts(text: string, host: string): BodyFacts {
  const digest = createHash("sha256").update(text).digest("hex");
  try {
    return { digest, ...read(text, host) };
  } catch {
    return { digest, ...NOTHING };
  }
}

function read(text: string, host: string): Omit<BodyFacts, "digest"> {
  const description = readApiDescription(text, host);
  // A description's fields are names and examples, not anyone's data: only its endpoints are read.
  if (description !== null) return { ...NOTHING, json: /^\s*\{/.test(text) ? "object" : null, description };
  if (!/^\s*[[{]/.test(text)) return NOTHING;
  const value = parseCutJson(text);
  if (value === undefined) return NOTHING;

  const secrets = new Set<string>();
  const people = new Set<string>();
  const paths = new Set<string>();
  const stack: { value: unknown; depth: number }[] = [{ value, depth: 0 }];
  for (let seen = 0; stack.length > 0 && seen < NODES_MAX; seen++) {
    const at = stack.pop() as { value: unknown; depth: number };
    if (typeof at.value === "string") {
      const said = at.value;
      if (paths.size < PATHS_MAX && said.length <= 300 && (/^\/[A-Za-z0-9]/.test(said) || said.startsWith("https://")))
        paths.add(said);
      continue;
    }
    if (typeof at.value !== "object" || at.value === null || at.depth > DEPTH_MAX) continue;
    if (Array.isArray(at.value)) {
      for (let i = Math.min(at.value.length, NODES_MAX) - 1; i >= 0; i--)
        stack.push({ value: at.value[i], depth: at.depth + 1 });
      continue;
    }
    const owner = at.value as Dict;
    for (const name of Object.keys(owner).slice(0, NODES_MAX)) {
      const inner = owner[name];
      const plain = plainName(name);
      if (secrets.size < 10 && SECRET_NAME.test(plain) && looksSecret(inner, name, owner)) secrets.add(name);
      if (/e?mail/.test(plain) && typeof inner === "string" && inner.length <= 254 && EMAIL.test(inner)) {
        const address = inner.toLowerCase();
        if (people.size < PEOPLE_MAX && !ROLE_ADDRESS.test(address.split("@")[0] as string)) people.add(address);
      }
      stack.push({ value: inner, depth: at.depth + 1 });
    }
  }
  const schema = own(own(value, "data"), "__schema");
  const verdict = verdictOf(value);
  return {
    json: Array.isArray(value) ? "list" : isDict(value) ? "object" : "value",
    keys: shapeOf(value),
    data: gives(value),
    denies: verdict !== null,
    refuses: verdict === "refused",
    secrets: [...secrets].map((name) => name.slice(0, 64)).sort(),
    people: people.size,
    ids: idsIn(value),
    paths: [...paths],
    description: null,
    introspection: typeof own(own(schema, "queryType"), "name") === "string",
    operator: Array.isArray(own(value, "propertySources"))
      ? "env"
      : own(value, "cmdline") !== undefined && own(value, "memstats") !== undefined
        ? "vars"
        : null,
  };
}
