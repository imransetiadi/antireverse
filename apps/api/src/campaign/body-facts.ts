// What the scanner (slice 52) must know of a response body and redaction takes away: whether two records differ,
// whether a field named as a secret holds a value, how many people's addresses are in it, the endpoints an API
// description lists. The request gate calls this on the body as it was read and keeps the answer beside the redacted
// text. What comes out is names, counts, paths and a hash: never a value of the body, with three bounded exceptions —
// the identifiers of a list's first records (`ids`), which become the path of a request, the short example values
// of an API description, which become the same, and (slice 55) the identifiers of a list's records and of a record
// (`records`, `own`), which are compared between two test accounts and stored nowhere.
//
// The body is the target's: hostile until shown otherwise. Every walk is bounded and nothing here throws.
import { createHash } from "node:crypto";
import { type EndpointReading, parseCutJson, readApiDescription, speaksOfAdministrators } from "@antireverse/protocol";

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
  /** Those of them that no client needs, signed in or not: passwords, their hashes and salts, private keys. */
  readonly passwords: readonly string[];
  /** Different email addresses of people in fields called email. */
  readonly people: number;
  /** Identifiers of the first records of a list, for the address of one record. */
  readonly ids: readonly string[];
  /** The records of the one list in it, by their identifiers of any kind, or null: there is no such list. */
  readonly records: RecordsShown | null;
  /** The identifiers of the record it is, or of the one record in it (`{ "data": { "id": 7 } }`). */
  readonly own: readonly string[];
  /**
   * A digest of each value of the record, or of the first records of the list, by its name: whether two answers say
   * the same. Without identifiers, empty values and hidden ones (`t***`).
   */
  readonly fields: Readonly<Record<string, string>>;
  /** Paths in the JSON's own values: `/orders/1`, or a full address of this host. */
  readonly paths: readonly string[];
  /** The body as an API description, or null. */
  readonly description: EndpointReading | null;
  /** The body answers the GraphQL introspection request. */
  readonly introspection: boolean;
  /** Members that name a page for operators: `env`, `vars`. */
  readonly operator: "env" | "vars" | null;
  /** The record it is, or the one in it, has the role or the mark of an administrator (slice 62). */
  readonly administrator: boolean;
}

/** What the answer said beside its body, where a list says that it goes on. */
export interface AnswerHead {
  readonly status: number;
  readonly headers: Readonly<Record<string, string | string[] | undefined>>;
}

export interface RecordsShown {
  readonly ids: readonly string[];
  /** How many entries the list has. */
  readonly size: number;
  /**
   * Nothing says that there are more, and every one was read. Of a body that was cut this says nothing: whoever reads
   * it looks at that first.
   */
  readonly whole: boolean;
}

const NODES_MAX = 50_000;
const DEPTH_MAX = 40;
const KEYS_MAX = 200;
const PATHS_MAX = 200;
const IDS_MAX = 2;
const PEOPLE_MAX = 100;
const RECORDS_MAX = 200;
const RECORD_ID_MAX = 128;

const SECRET_NAME =
  /^(?:user|admin|db|database|client|account|hashed|encrypted|plain)?(?:password|passwd|pwd|passphrase|passwordhash|passwordsalt|passworddigest|secret|secretkey|clientsecret|secretaccesskey|privatekey|apikey|apisecret|accesstoken|refreshtoken|authtoken|sessiontoken|bearertoken|totpsecret|otpsecret|mfasecret|cardnumber|creditcard|creditcardnumber|cvv|cvc|ssn)$/;
/** Of those, what is no use to a signed-in client either: not the tokens and keys it works with. */
const PASSWORD_NAME =
  /^(?:user|admin|db|database|client|account|hashed|encrypted|plain)?(?:password|passwd|pwd|passphrase|passwordhash|passwordsalt|passworddigest|privatekey|totpsecret|otpsecret|mfasecret)$/;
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

// Whether a list goes on. Systems say it in a hundred ways, and a list that is wrongly taken for a whole one would
// call a shared record private: a member that sounds like paging and is not understood counts as "it may go on".
/** Members that are true, or not empty, when there is another page. */
const NEXT_NAME = /next|^more|more$|truncat|partial|incomplete|remain/;
/** Members that are true on the last page. */
const LAST_NAME = /^(?:is|at|on)?(?:last|end|final|complete|completed|finished|done)(?:page)?$/;
/** Members that count the pages, all records, or say how many one page has, or which one this is. */
const PAGES_NAME = /^(?:(?:num|number|n|total|last|max)?(?:of)?pages|(?:last|max)page|pagecount|pagestotal)$/;
const TOTAL_NAME = /total|found$|matched$/;
const COUNT_NAME =
  /count$|^(?:num|number)of|^(?:records|results|items|rows|hits|entries|elements)(?:filtered|available)?$/;
const PAGE_SIZE_NAME = /^(?:limit|size|take|pagelimit|(?:items|results|records)?perpage|(?:max)?pagesize)$/;
const PAGE_AT_NAME = /^(?:page|(?:current|this)page|page(?:number|no|index)|offset|skip|start|startindex)$/;
/** What sounds like paging, and what beside it says nothing of what follows. */
const PAGING_LIKE = /pag(?:e|ing|ination)|cursor|continu|scroll|^after$|^last/;
const PAGING_ELSE =
  /^(?:is|has)?(?:prev|first|before)|^(?:last|self|current|relation|sort|order|path|type|direction|field|query|filter|by|url|href|base|from|to|number|took|start)/;
/** How many records a page usually has: a list of just as many may go on. */
const PAGE_SIZES: ReadonlySet<number> = new Set([10, 12, 15, 20, 24, 25, 30, 40, 50, 60, 75, 100, 150, 200]);
/** Members that hold the one record an answer is about. */
const RECORD_IN = /^(?:data|result|item|record|user|account|profile|customer|member|me)$/;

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
/** `inv_1a2b3c4d`: a short word, and characters of which one is a digit. */
export const PREFIXED_ID = /^[a-z]{2,10}_(?=[A-Za-z]{0,40}\d)[A-Za-z0-9]{6,40}$/;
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

/** What such a field holds when it speaks of a password: an address, a rule for it, a date, a word of a state, a key of a text. */
const ABOUT_SECRET =
  /^(?:\/[\w.{}:~-]*(?:\/[\w.{}:~-]*)*|[a-z][a-z0-9+.-]{1,20}:\/\/[^@]*|\d{4}-\d\d-\d\d(?:T.*)?|(?:min|max|len|length|between|size|regex|same|string|nullable|sometimes|confirmed)(?::.*|\|.*)|(?:not|never|un)[_-]?(?:set|changed|given|stored)|none|empty|disabled|enabled|expired|unknown|default|[a-z]{1,30}(?:\.[a-z]{1,30}(?:_[a-z]{1,30})*)+)$/i;

/** Whether a value of a field that is called a secret looks like one: no label, no mask, no sentence. */
function looksSecret(value: unknown, name: string, owner: Dict): boolean {
  if (typeof value !== "string" || value.length < 4 || value.length > 8192 || /\s/.test(value.trim())) return false;
  if (PUBLIC_VALUE.test(value) || /^[*•x.#-]+$/i.test(value) || /[*•]{3}/.test(value)) return false;
  if (/redact|hidden|masked|removed|undefined|required|invalid|example|placeholder/i.test(value)) return false;
  if (plainName(value) === plainName(name)) return false;
  if (ABOUT_SECRET.test(value)) return false;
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

const ID_NAMES = ["id", "_id", "uuid", "uid", "Id", "ID"] as const;
const NAMED_ID = /^[A-Za-z]{2,40}(?:_id|Id|ID)$/;

function idsIn(value: unknown): string[] {
  const ids: string[] = [];
  for (const entry of (listIn(value) ?? []).slice(0, 10)) {
    const text = idsOf(entry).find((id) => RECORD_ID.test(id) || PREFIXED_ID.test(id));
    if (text !== undefined && !ids.includes(text)) ids.push(text);
    if (ids.length === IDS_MAX) break;
  }
  return ids;
}

/**
 * The identifiers an object carries: some have a number and a longer one. Without a member of these names its first
 * one counts (`{ "invoice_id": 7, "customer_id": 71 }`): the others name what it belongs to.
 */
function idsOf(value: unknown): string[] {
  const ids: string[] = [];
  const add = (id: unknown): void => {
    if (typeof id === "number" && Number.isSafeInteger(id)) ids.push(String(id));
    else if (typeof id === "string" && id !== "" && id.length <= RECORD_ID_MAX) ids.push(id);
  };
  for (const name of ID_NAMES) add(own(value, name));
  if (ids.length > 0 || !isDict(value)) return ids;
  for (const first in value) {
    if (NAMED_ID.test(first)) add(own(value, first));
    break;
  }
  return ids;
}

/** The identifiers of the record an answer is, or of the one in it. */
function ownIds(value: unknown): string[] {
  if (!isDict(value)) return [];
  const ids = idsOf(value);
  if (ids.length > 0) return ids;
  const inner = Object.keys(value)
    .slice(0, KEYS_MAX)
    .filter((name) => RECORD_IN.test(plainName(name)) && isDict(value[name]));
  return inner.length === 1 ? idsOf(value[inner[0] as string]) : [];
}

/** `isAdmin`, `is_superuser`, `admin`, `is_staff` (who may open the pages of Django's administrators): set or not. */
const ADMIN_MARK =
  /^(?:is|has)?(?:super|site|sys|system|global)?(?:admin|administrator|superuser)(?:user|access)?$|^isstaff$/;
/** What a profile calls the part a person has. */
const ROLE_NAME =
  /^(?:user|account|member|system|global|access)?(?:roles?|rolenames?|types?|groups?|levels?|authorit(?:y|ies)|scopes?|permissions?|privileges?)$/;
/** The members that hold the profile, besides those of a record: of JSON:API, and of a token of Keycloak. */
const PROFILE_IN = /^(?:attributes|realmaccess)$/;
/** What the name of a role is called, where the role is a record. */
const ROLE_TEXTS = ["name", "title", "label", "role", "authority", "code", "slug", "key", "value"];
/** Roles that are read of one answer. */
const ROLES_MAX = 500;

/** Whether a profile says that it is an administrator's. */
function isAdministrator(profile: unknown): boolean {
  let left = ROLES_MAX;
  const names = (text: unknown): boolean => typeof text === "string" && left-- > 0 && speaksOfAdministrators(text);
  const isSet = (said: unknown): boolean =>
    said === true || said === 1 || (typeof said === "string" && /^(?:true|1|yes)$/i.test(said));
  const isRole = (role: unknown): boolean =>
    isDict(role) ? ROLE_TEXTS.some((name) => names(own(role, name))) : names(role);
  const look = (at: unknown, depth: number): boolean =>
    isDict(at) &&
    Object.keys(at)
      .slice(0, KEYS_MAX)
      .some((name) => {
        const said = at[name];
        const plain = plainName(name);
        if (ADMIN_MARK.test(plain) && isSet(said)) return true;
        if (ROLE_NAME.test(plain)) {
          if (Array.isArray(said)) return said.slice(0, 50).some(isRole);
          // One role, or a table of what the person may: `{ "admin": true }`.
          const marks = isDict(said) ? Object.keys(said).slice(0, 50) : [];
          return isRole(said) || marks.some((mark) => ADMIN_MARK.test(plainName(mark)) && isSet(own(said, mark)));
        }
        return depth < 3 && (RECORD_IN.test(plain) || PROFILE_IN.test(plain)) && look(said, depth + 1);
      });
  return look(profile, 0);
}

/** The one list of an answer, an empty one too, or null. */
function onlyList(value: unknown): unknown[] | null {
  const list = listIn(value);
  if (list !== null) return list;
  const lists: unknown[][] = [];
  const look = (at: unknown, depth: number): void => {
    if (!isDict(at)) return;
    for (const name of Object.keys(at).slice(0, KEYS_MAX)) {
      const inner = at[name];
      if (Array.isArray(inner)) lists.push(inner);
      else if (depth < 1) look(inner, depth + 1);
    }
  };
  look(value, 0);
  return lists.length === 1 && lists[0]?.length === 0 ? [] : null;
}

/**
 * Whether the members beside a list of `size` records, or the headers of the answer, say that it goes on, that it
 * does not, or nothing.
 */
function goesOn(value: unknown, size: number, head: AnswerHead | undefined): boolean | null {
  let more = false;
  let all = false;
  let may = false;
  let short = false;
  let full = false;
  const judge = (plain: string, said: unknown, paging: boolean): void => {
    const text = typeof said === "string" ? said.trim() : "";
    const no = empty(said) || (typeof said === "string" && /^(?:|false|null|none|0)$/i.test(text));
    const number = /^\d{1,12}$/.test(text) ? Number(text) : said;
    if (LAST_NAME.test(plain) && (typeof said === "boolean" || /^(?:true|false)$/i.test(text))) {
      if (no) more = true;
      else all = true;
    } else if (NEXT_NAME.test(plain)) {
      if (!no) more = true;
      // "There is none" is said outright; an empty address may be left out by mistake.
      else if (said === false || /^false$/i.test(text)) all = true;
    } else if (typeof number === "number") {
      if (PAGES_NAME.test(plain) || PAGE_AT_NAME.test(plain)) more ||= number > 1;
      else if (TOTAL_NAME.test(plain) || COUNT_NAME.test(plain)) {
        if (number > size) more = true;
        else all ||= number === size && TOTAL_NAME.test(plain);
      } else if (PAGE_SIZE_NAME.test(plain)) {
        if (size < number) short = true;
        else if (number > 0) full = true;
      } else may ||= paging && !PAGING_ELSE.test(plain);
    } else if (!no && (paging || PAGING_LIKE.test(plain)) && !PAGING_ELSE.test(plain)) may = true;
  };
  const look = (at: unknown, depth: number, paging: boolean, total: boolean): void => {
    if (!isDict(at)) return;
    for (const name of Object.keys(at).slice(0, KEYS_MAX)) {
      const said = at[name];
      const plain = plainName(name);
      if (Array.isArray(said)) continue;
      if (!isDict(said)) judge(total && /^(?:value|count|number)$/.test(plain) ? "total" : plain, said, paging);
      // `{ "next": { "href": … } }`
      else if (NEXT_NAME.test(plain)) judge(plain, said, paging);
      else if (depth < 2) look(said, depth + 1, PAGING_LIKE.test(plain), TOTAL_NAME.test(plain));
    }
    // The addresses of the first and the last page are there on a list of one page too: they are the same then.
    const [first, last] = [own(at, "first") ?? own(at, "self"), own(at, "last")];
    if (
      last !== undefined &&
      typeof last !== "boolean" &&
      !empty(last) &&
      JSON.stringify(first) !== JSON.stringify(last)
    )
      more = true;
  };
  look(value, 0, false, false);
  if (head !== undefined) {
    if (head.status === 206) may = true;
    for (const name of Object.keys(head.headers).slice(0, KEYS_MAX)) {
      const given = head.headers[name];
      const said = (Array.isArray(given) ? given.join(", ") : (given ?? "")).slice(0, 4096);
      const plain = plainName(name.toLowerCase().replace(/^x-/, ""));
      if (plain === "link") more ||= /;\s{0,4}rel\s{0,4}=\s{0,4}"?(?:[\w-]{1,30} ){0,4}next\b/i.test(said);
      else if (plain === "contentrange") {
        const of = /\/(\d{1,12}|\*)\s*$/.exec(said)?.[1];
        if (of !== undefined) judge("total", of === "*" ? size + 1 : of, false);
      } else if (/total|pag(?:e|ing|ination)|next|cursor|more|truncat/.test(plain) && !/rate/.test(plain)) {
        if (said.startsWith("{")) look(parseCutJson(said), 0, true, false);
        else judge(plain, said, false);
      }
    }
  }
  if (more) return true;
  if (all) return false;
  return may || full ? true : short ? false : null;
}

function recordsIn(value: unknown, head: AnswerHead | undefined): RecordsShown | null {
  const list = onlyList(value);
  if (list === null) return null;
  const ids: string[] = [];
  let named = true;
  for (const entry of list.slice(0, RECORDS_MAX)) {
    const its = idsOf(entry);
    if (its.length === 0) named = false;
    ids.push(...its);
  }
  const on = goesOn(value, list.length, head);
  return { ids, size: list.length, whole: named && list.length <= RECORDS_MAX && !(on ?? PAGE_SIZES.has(list.length)) };
}

const HIDDEN = /[*•]{2}|^[x#]{4,}$|redact|hidden|masked|^\[credential\]$/i;

function fieldsOf(value: unknown): Record<string, string> {
  const fields: Record<string, string> = Object.create(null);
  let left = KEYS_MAX;
  const take = (at: Dict, before: string, depth: number): void => {
    for (const name of Object.keys(at).slice(0, KEYS_MAX)) {
      const said = at[name];
      if (left <= 0) return;
      if (isDict(said) && depth < 1) {
        take(said, `${before}${name.slice(0, 64)}.`, depth + 1);
        continue;
      }
      if (empty(said) || (ID_NAMES as readonly string[]).includes(name)) continue;
      if (typeof said === "string" && HIDDEN.test(said.slice(0, 1000))) continue;
      left -= 1;
      fields[`${before}${name.slice(0, 64)}`] = createHash("sha256")
        .update(JSON.stringify(said))
        .digest("base64url")
        .slice(0, 16);
    }
  };
  const list = listIn(value);
  if (list === null) {
    if (isDict(value)) take(value, "", 0);
  } else
    list.slice(0, 5).forEach((entry, index) => {
      if (isDict(entry)) take(entry, `${index}.`, 1);
    });
  return fields;
}

const NOTHING: Omit<BodyFacts, "digest"> = Object.freeze({
  json: null,
  keys: [],
  data: false,
  denies: false,
  refuses: false,
  secrets: [],
  passwords: [],
  people: 0,
  ids: [],
  records: null,
  own: [],
  fields: {},
  paths: [],
  description: null,
  introspection: false,
  operator: null,
  administrator: false,
});

export function bodyFacts(text: string, host: string, head?: AnswerHead): BodyFacts {
  const digest = createHash("sha256").update(text).digest("hex");
  try {
    return { digest, ...read(text, host, head) };
  } catch {
    return { digest, ...NOTHING };
  }
}

function read(text: string, host: string, head: AnswerHead | undefined): Omit<BodyFacts, "digest"> {
  const description = readApiDescription(text, host);
  // A description's fields are names and examples, not anyone's data: only its endpoints are read.
  if (description !== null) return { ...NOTHING, json: /^\s*\{/.test(text) ? "object" : null, description };
  if (!/^\s*[[{]/.test(text)) return NOTHING;
  const value = parseCutJson(text);
  if (value === undefined) return NOTHING;

  const secrets = new Set<string>();
  const passwords = new Set<string>();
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
      if (secrets.size < 10 && SECRET_NAME.test(plain) && looksSecret(inner, name, owner)) {
        secrets.add(name);
        if (PASSWORD_NAME.test(plain)) passwords.add(name);
      }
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
    passwords: [...passwords].map((name) => name.slice(0, 64)).sort(),
    people: people.size,
    ids: idsIn(value),
    records: recordsIn(value, head),
    own: ownIds(value),
    fields: fieldsOf(value),
    paths: [...paths],
    description: null,
    introspection: typeof own(own(schema, "queryType"), "name") === "string",
    operator: Array.isArray(own(value, "propertySources"))
      ? "env"
      : own(value, "cmdline") !== undefined && own(value, "memstats") !== undefined
        ? "vars"
        : null,
    administrator: isAdministrator(value),
  };
}
