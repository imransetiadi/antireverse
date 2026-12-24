// Isomorphic: this module is safe for browsers. It must not import a Node built-in.
import { CAMPAIGN_ENDPOINTS_MAX, type CampaignChecks, type CampaignCoverage } from "./campaign.ts";
import { changesState, MODEL_FINDING_TABLE, type ModelFindingClass, type ModelFindingEntry } from "./campaign-model.ts";
import { deepFreeze } from "./shared.ts";

// The contract of the scanner (slice 52): a Campaign engine of rules, without an AI model. It learns the endpoints of
// the target — from its own answers and from a list the creator gives — and tests each one. Its limits, the classes
// of Finding it may report, what it says of its coverage, and the names it does not touch.

/**
 * The budgets of a scanner Campaign, with test accounts or without (D-454), fixed in code like `CAMPAIGN_LIMITS`. No
 * setting changes them. They hold the tests of about ninety endpoints (D-474); a Campaign ends when nothing is left.
 */
export const CAMPAIGN_SCAN_LIMITS = deepFreeze({
  /** Requests sent, in all: the ownership file's when the file is the proof, control requests and repeats too. */
  requestsMax: 800,
  /** Seconds from the start to the end. */
  wallTimeS: 2400,
  /** Response bytes read, in all. */
  responseBytesMax: 16 * 1024 * 1024,
  /** Bytes read of one API description or script; anything else: `CAMPAIGN_LIMITS.responseReadBytesMax`. */
  wideReadBytesMax: 512 * 1024,
  /** Such wide reads in one Campaign. */
  wideReadsMax: 8,
  /** Refused requests a Campaign survives: with `requestsMax` they fit the rows of the log. */
  refusalsMax: 19,
  /** Findings one Campaign keeps, as `CAMPAIGN_LIMITS.findingsMax`. */
  findingsMax: 50,
  /** Endpoints one list or one API description gives. */
  endpointsMax: CAMPAIGN_ENDPOINTS_MAX,
  /** Endpoints known to one Campaign. */
  knownMax: 400,
  /** Paths looked at in one API description. */
  descriptionPathsMax: 5000,
  /** Lines looked at in a typed list. */
  listedLinesMax: 5000,
  /** Requests for the plain round (one for each endpoint) before test values get their turn. */
  plainRequestsMax: 300,
  /** Requests kept back for repeats while anything else is still sent. */
  repeatsKept: 12,
  /** Addresses of one shape (`/orders/1`, `/orders/2`) requested as endpoints. */
  sameShapeMax: 2,
  /** Query parameters of one endpoint that get a test value. */
  testedParamsMax: 4,
  /** Endpoints asked for as if by another website's script, of different first path parts (slice 57, D-441). */
  foreignOriginMax: 3,
  /** Endpoints that want a sign-in and are asked for in an earlier version, at most two versions each (D-442). */
  oldVersionsMax: 4,
  /** Findings of endpoints for administrators, of different first path parts (slice 62, D-504). */
  administratorsMax: 10,
  /** Findings of session cookies without a flag: one for each answer that gives a new one (D-444). */
  sessionCookiesMax: 5,
} as const);

/** The budgets of a scanner Campaign with test accounts (slice 55): those of any other, and two of its own. */
export const CAMPAIGN_SCAN_ACCOUNT_LIMITS = deepFreeze({
  ...CAMPAIGN_SCAN_LIMITS,
  /** Endpoints that get a changed copy of the credential, of different first path parts (D-394). */
  changedMax: 3,
  /** Endpoints reported because a shared cache may keep what they give an account (slice 57, D-440). */
  cacheableMax: 10,
} as const);

/**
 * Paths asked for although the target did not show them, at `safe-active` only: where an API description usually is…
 */
export const SCAN_DESCRIPTION_PATHS = [
  "/openapi.json",
  "/swagger.json",
  "/v3/api-docs",
  "/v2/api-docs",
  "/swagger/v1/swagger.json",
  "/api-docs",
  "/api/openapi.json",
  "/api/swagger.json",
  "/api-json",
  "/docs-json",
  "/api/docs-json",
  "/api/v1/openapi.json",
  "/openapi.yaml",
] as const;
/** …where an API usually starts… */
export const SCAN_ROOT_PATHS = ["/api", "/api/v1", "/v1", "/graphql"] as const;
/** …and pages meant for operators. Their shapes are in the API (`findings-scan.ts`). */
export const SCAN_OPERATOR_PATHS = [
  "/metrics",
  "/actuator/env",
  "/actuator/prometheus",
  "/debug/vars",
  "/debug/pprof/",
  "/server-status",
  "/phpinfo.php",
] as const;

/** The scanner's test values. Fixed text of ours: inert, and nothing in it reads or changes data. */
export const SCAN_PAYLOADS = deepFreeze({
  /** Ends a text literal where a value is glued into a database query. Alone it reads and changes nothing. */
  quote: "'",
  /** The plain value the quote is compared with. */
  plain: "airverse",
  /** In place of a number in a path. */
  word: "airverse-probe",
  /** A number no record is expected to have. */
  absent: "987654321",
  /** GraphQL introspection: asks for the name of one type. */
  introspection: "{__schema{queryType{name}}}",
} as const);

/** Where a value may be put into a query: as a number, as a text, or as a text between two `%`. */
export type ScanConditionWay = "number" | "text" | "like";
/**
 * True and false conditions in place of a value (slice 58, D-447, D-453), five pairs with numbers of their own. A
 * database that gets them as part of its query gives for `yes` what it gives for the value. No `OR`, no comment sign
 * that cuts off the rest of a query, no second statement, no delay. The two of a pair have the same words in another
 * order, or begin with the same number: a search by words or by likeness, and a reader of the first number, tell them
 * not apart. That number is a large one, so that such a reader opens no record; the false calculation gives the number
 * after the value.
 */
export const scanConditions = (value: string, way: ScanConditionWay): readonly { yes: string; no: string }[] =>
  way === "number"
    ? [3, 5, 8, 4, 6].map((n) => {
        const less = 900_000_000 + n;
        const from = Number(value) + less;
        return { yes: `${from}-${less}`, no: `${from}-${less - 1}` };
      })
    : [4821, 7352, 2964, 6137, 8405].map((n) => {
        const before = `${value}${way === "like" ? "%" : ""}' AND '`;
        return { yes: `${before}${n + 1}' > '${n}`, no: `${before}${n}' > '${n + 1}` };
      });

/**
 * In place of a value that names a file (slice 60, D-470): the public description of a Linux system, which names no
 * user and holds no secret, eight folders up and as an absolute path.
 */
export const SCAN_FILE_VALUES = ["../../../../../../../../etc/os-release", "/etc/os-release"] as const;

/**
 * In place of a value that comes back (slice 60, D-471): a multiplication in the signs of four families of template
 * languages. Nothing but the numbers is in it. `SCAN_TEMPLATE_RESULT` is what a server makes of it that runs it.
 */
export const SCAN_TEMPLATE_VALUES = [
  "airverse{{29*31}}probe",
  // biome-ignore lint/suspicious/noTemplateCurlyInString: the signs of a template language, as they are sent.
  "airverse${29*31}probe",
  "airverse<%= 29*31 %>probe",
  "airverse#{29*31}probe",
] as const;
export const SCAN_TEMPLATE_RESULT = "airverse899probe";

/**
 * What a parameter's name may end with in a request of the scanner (slice 60, D-472): the operator of document
 * databases that finds what the plain value finds, and one that does not exist. None that finds other records.
 */
export const SCAN_OPERATORS = { equal: "$eq", unknown: "$airverse" } as const;

/**
 * The website that a request of the scanner says it comes from, where it tests who may read an answer (slice 57,
 * D-399). Fixed: a name under `.example` belongs to nobody, and no list of allowed websites holds it.
 */
export const SCAN_FOREIGN_ORIGIN = "https://airverse-canary.example";

/** The classes that need a test account (slice 55, D-393). */
export const SCAN_ACCOUNT_CLASSES = [
  "object_access_crossed",
  "credential_not_checked",
  "secret_field_signed_in",
  "personal_answer_cacheable",
  "unsigned_token_accepted",
  "known_secret_accepted",
] as const;

/** The classes only the scanner reports. The seven host-verified classes of the AI engine come on top. */
export const SCAN_ONLY_CLASSES = [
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
  "object_access_crossed",
  "credential_not_checked",
  "secret_field_signed_in",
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
] as const;
export type ScanOnlyClass = (typeof SCAN_ONLY_CLASSES)[number];

/** Every class the scanner may report: what "checks" counts in its report. */
export const SCAN_FINDING_CLASSES = [
  "security_headers_missing",
  "stack_trace",
  "marker_reflected",
  "open_redirect",
  "directory_listing",
  "server_version",
  "well_known_exposed",
  ...SCAN_ONLY_CLASSES,
] as const satisfies readonly (ModelFindingClass | ScanOnlyClass)[];
export type ScanFindingClass = (typeof SCAN_FINDING_CLASSES)[number];

const SCAN_ONLY_TABLE: Readonly<Record<ScanOnlyClass, ModelFindingEntry>> = deepFreeze({
  declared_auth_missing: {
    id: "SC-01",
    kind: "host-verified",
    severity: "high",
    title: "Declared sign-in not enforced",
    description:
      "The API's own description says that this endpoint needs a sign-in. It answered a request without one with data.",
  },
  records_enumerable: {
    id: "SC-02",
    kind: "host-verified",
    severity: "medium",
    title: "Records readable by counting",
    description:
      "Two neighbouring numbers in the path gave two different records, without a sign-in, and a number no record should have gave none. Anyone can read them all by counting. Check whether they are meant to be public.",
  },
  secret_field_exposed: {
    id: "SC-03",
    kind: "host-verified",
    severity: "high",
    title: "Secret field in an open response",
    description:
      "The response to a request without a sign-in holds a field named as a secret, such as a password or a private key, with a value. The value is not stored.",
  },
  personal_data_exposed: {
    id: "SC-04",
    kind: "host-verified",
    severity: "high",
    title: "Personal data in an open response",
    description:
      "The response to a request without a sign-in holds the email addresses of at least two people. The addresses are not stored.",
  },
  database_error: {
    id: "SC-05",
    kind: "host-verified",
    severity: "high",
    title: "Database error after a quote",
    description:
      "A quote in a query value brought the error text of a database. The same request with a plain value did not. The value may be glued into a database query (SQL injection).",
  },
  unhandled_error: {
    id: "SC-06",
    kind: "host-verified",
    severity: "low",
    title: "Server error on an unexpected value",
    description:
      "A value the endpoint did not expect made it answer with a server error. The same request with a plain value did not.",
  },
  operator_page_exposed: {
    id: "SC-07",
    kind: "host-verified",
    severity: "medium",
    title: "Page for operators exposed",
    description:
      "A page meant for the operators of the system (metrics, environment, debug or status) answers without a sign-in. Its content is not stored.",
  },
  api_description_public: {
    id: "SC-08",
    kind: "host-verified",
    severity: "low",
    title: "API description is public",
    description:
      "The description of the API (OpenAPI or Swagger) can be read without a sign-in. It lists every endpoint. Check whether it is meant to be public.",
  },
  graphql_introspection: {
    id: "SC-09",
    kind: "host-verified",
    severity: "low",
    title: "GraphQL schema is public",
    description:
      "GraphQL introspection answers without a sign-in. It lists every type and operation. Check whether it is meant to be public.",
  },
  hsts_missing: {
    id: "SC-10",
    kind: "host-verified",
    severity: "low",
    title: "No Strict-Transport-Security",
    description:
      "The response came over HTTPS without the Strict-Transport-Security header, which tells browsers never to use plain HTTP for this host.",
  },
  object_access_crossed: {
    id: "SC-11",
    kind: "host-verified",
    severity: "high",
    title: "Record of another account readable",
    description:
      "Test account B got a record that account A's own list or profile shows and B's does not, and that nobody gets without a sign-in. Any signed-in user may be able to read the records of others by their identifier. Check whether B is meant to see it.",
  },
  credential_not_checked: {
    id: "SC-12",
    kind: "host-verified",
    severity: "high",
    title: "Credential not checked",
    description:
      "The endpoint refuses a request without a sign-in. It answered a credential that Airverse had changed, so that it is not valid, with the data it gives test account A. Anyone may be able to sign in with a credential they made up.",
  },
  secret_field_signed_in: {
    id: "SC-13",
    kind: "host-verified",
    severity: "medium",
    title: "Password or key in a signed-in response",
    description:
      "The response to test account A holds a field named as a password, a password hash or a private key, with a value. No client needs it. The value is not stored.",
  },
  cross_origin_readable: {
    id: "SC-14",
    kind: "host-verified",
    severity: "medium",
    title: "Any website may read with the visitor's cookies",
    description:
      "Asked as if by a script of a website that Airverse made up, the response allows that website to read it together with the visitor's cookies. Where people sign in with a cookie that browsers send to other sites' requests (SameSite=None), any page they visit can read what they see. An API that takes only tokens in a header is not at risk from it.",
  },
  old_version_open: {
    id: "SC-15",
    kind: "host-verified",
    severity: "high",
    title: "Old version of the API without the sign-in",
    description:
      "The endpoint asks for a sign-in. The same address of an earlier version of the API answered a request without one with data. Check whether the earlier version is still meant to be there.",
  },
  session_cookie_unprotected: {
    id: "SC-16",
    kind: "host-verified",
    severity: "low",
    title: "Session cookie without Secure or HttpOnly",
    description:
      "The response sets a cookie that is named like a session or a token without Secure, which keeps it off plain HTTP, or without HttpOnly, which keeps it from scripts of the page. Its value is not stored.",
  },
  personal_answer_cacheable: {
    id: "SC-17",
    kind: "host-verified",
    severity: "medium",
    title: "Signed-in response open to shared caches",
    description:
      "Nobody gets this response without a sign-in, and it is marked as one that a cache which many people share may keep and give to others, or a request without a sign-in got it right after test account A. Other endpoints may do the same.",
  },
  value_in_query: {
    id: "SC-18",
    kind: "host-verified",
    severity: "high",
    title: "Value becomes part of a database query",
    description:
      "One value of the request got a condition or a calculation, five true and five false ones. The response followed them: with a true one it was the plain request's, with a false one it was not. The value is glued into a query or an expression that the server runs (SQL injection). An endpoint that is meant to calculate shows the same. The scanner took no data through it.",
  },
  file_outside_folder: {
    id: "SC-19",
    kind: "host-verified",
    severity: "high",
    title: "File outside its folder readable",
    description:
      "One value of the request named /etc/os-release, the public description of a Linux system, as an absolute path or with ../ before it. The response held its content, and that of the plain request did not. Other files of the server may be readable the same way (path traversal). The scanner asked for no other file.",
  },
  template_evaluated: {
    id: "SC-20",
    kind: "host-verified",
    severity: "high",
    title: "Value is run as a template",
    description:
      "One value of the request held a multiplication, written in the signs of a template language, between two words. The response held the product between the same words. The server runs what a visitor sends as a template (template injection), which often leads to running any command. The scanner ran nothing but the multiplication.",
  },
  operator_accepted: {
    id: "SC-21",
    kind: "host-verified",
    severity: "high",
    title: "Operators of a document database accepted",
    description:
      "A parameter got an operator of a document database in place of its value. With $eq and its own value the response was the plain request's; with another value, and with an operator that does not exist, it was not. Visitors can send operators that find the records a filter hides (NoSQL injection). An API that offers operators on purpose shows the same. The scanner sent none that finds other records.",
  },
  administrator_endpoint_open: {
    id: "SC-22",
    kind: "host-verified",
    severity: "high",
    title: "Endpoint for administrators readable",
    description:
      "Its address or the API's own description says that this endpoint is for administrators. It gave data to a request without a sign-in, or to test account A, which is meant to be an ordinary user. Others like it may do the same. Check who may read it. Nothing is wrong if account A is an administrator. The data is not stored.",
  },
  unsigned_token_accepted: {
    id: "SC-23",
    kind: "host-verified",
    severity: "high",
    title: "Token without a signature accepted",
    description:
      "The endpoint refuses a token whose signature is wrong. It accepted one without any signature, written by Airverse, and gave it the data it gives test account A. Anyone can write such a token for any user. Let the library that checks tokens accept only the algorithm you sign with, never none, and refuse a token whose signature is missing.",
  },
  known_secret_accepted: {
    id: "SC-24",
    kind: "host-verified",
    severity: "high",
    title: "Token signed with a well-known secret",
    description:
      "Tokens are signed with a secret that stands in tutorials or in the documentation of a library, or is an ordinary word. Airverse found it from the token of test account A and signed a token of its own, which the endpoint accepted. Anyone can write a token for any user. Set a long random secret: every token given out before then stops working. The secret is not stored.",
  },
});

/** The class table of Campaigns that store classes: the AI engine's twelve, word for word, and the scanner's own. */
export type CampaignFindingClass = ModelFindingClass | ScanOnlyClass;
export const CAMPAIGN_FINDING_TABLE: Readonly<Record<CampaignFindingClass, ModelFindingEntry>> = deepFreeze({
  ...MODEL_FINDING_TABLE,
  ...SCAN_ONLY_TABLE,
});

/** Classes that are a property of the whole host: reported once in a Campaign, for the first answer that shows it. */
export const SCAN_HOST_WIDE: ReadonlySet<ScanFindingClass> = new Set([
  "security_headers_missing",
  "server_version",
  "hsts_missing",
  "cross_origin_readable",
]);

/** Words in an address that suggest a change or a heavy job, beside `MODEL_STATE_CHANGE_WORDS`. */
export const SCAN_GUARD_WORDS = [
  "signoff",
  "logoff",
  "shutdown",
  "restart",
  "reboot",
  "heapdump",
  "threaddump",
  "disable",
  "approve",
  "reject",
  "refund",
  "withdraw",
  "execute",
  "trigger",
  "flush",
  "clear",
  "kill",
  "stop",
  "send",
  "truncate",
  "wipe",
  "erase",
  "optout",
  // What ends a session or changes a key of whoever is signed in (slice 55).
  "endsession",
  "impersonate",
  "refresh",
  "regenerate",
  "rotate",
  "accept",
  "checkout",
  "close",
] as const;
const GUARD = new Set<string>(SCAN_GUARD_WORDS);
/** Words that say the same glued to another one: `deleteall`, `bulkdelete`. Not `deleted`, `removes`. */
const GLUED_START = /^(?:delete|remove|destroy|logout|signout|unsubscribe)(?!(?:d|s|r|ed|er)?$)/;
const GLUED_END = /(?:delete|remove|destroy|logout|signout|unsubscribe)$/;

/** The words of a text: split at whatever is no letter, and where a capital letter starts one. */
const wordsOf = (text: string): string[] =>
  text
    .replace(/([a-z])([A-Z])/g, "$1 $2")
    .replace(/([A-Z])([A-Z][a-z])/g, "$1 $2")
    .split(/[^A-Za-z]+/)
    .filter((word) => word !== "")
    .map((word) => word.toLowerCase());

/**
 * Whether an address looks as if it changed something: a word of a segment, of a parameter's name or of its value —
 * or two words beside each other (`sign_out`) — is on one of the two lists. A courtesy to systems that change things
 * on GET, not a control: an address that hides what it does is not seen.
 */
export function scanGuards(path: string, names: readonly string[] = []): boolean {
  const listed = (word: string) => changesState(word) || GUARD.has(word);
  // `/session/end`: as the name of a parameter the word says when something ends.
  if (/\/end\/?$/i.test(path)) return true;
  return [...path.split("/"), ...names].some((part) =>
    wordsOf(part).some(
      (word, index, words) =>
        listed(word) || GLUED_START.test(word) || GLUED_END.test(word) || listed(`${word}${words[index + 1] ?? ""}`),
    ),
  );
}

/** What is for administrators is named with one of these (slice 62, D-500): `/v1/admin/users`, the tag `Admin`. */
const ADMINISTRATOR_WORDS = new Set(
  (
    "admin admins administrator administrators administration superadmin superadmins superadministrator sysadmin " +
    "sysadmins siteadmin siteadmins superuser superusers backoffice"
  ).split(" "),
);
/** `administration` is the subject of many things (a course, a medicine). Beside these words it is a system's. */
const ADMINISTRATION_OF =
  /^(?:users?|accounts?|system|site|server|platform|tenants?|api|panel|area|internal|read|write|all|full|manage|scope|role)$/;
/** Collections in which `admin` is the name of a person, a role or a subject. */
const NAMED_ADMIN = new RegExp(
  `^(?:${[
    "users?|accounts?|members?|profiles?|people|persons?|customers?|employees?|authors?|roles?|groups?|permissions?|u",
    "repos|repositories|orgs?|organi[sz]ations?|docs|documentation|guides?|articles?|channels?|topics?|tags?",
    "categor(?:y|ies)|facult(?:y|ies)|departments?|courses?",
  ].join("|")})$`,
  "i",
);
/** The parts with which an API starts: `/api/v1`. */
const API_START = /^(?:api|apis|rest|v[1-9]\d?)$/i;

/** The start of an address that its API shares: `/api/v1` of `/api/v1/orders/7`, "" of `/orders/7`. */
export function apiStart(path: string): string {
  const parts = path.split("/").slice(1);
  const end = parts.findIndex((part) => !API_START.test(part));
  return parts
    .slice(0, end === -1 ? parts.length : end)
    .map((part) => `/${part}`)
    .join("");
}

/**
 * Whether an address is one for administrators by a part of it. The last part counts only where the API starts:
 * `/v1/admin` is one, `/v1/users/admin` may be a person.
 */
export function namesAdministrators(path: string): boolean {
  const parts = path.replace(/\/$/, "").split("/");
  const start = apiStart(path).split("/").length;
  return parts.some(
    (part, at) =>
      ADMINISTRATOR_WORDS.has(part.replace(/[-_.~]/g, "").toLowerCase()) &&
      !NAMED_ADMIN.test(parts[at - 1] ?? "") &&
      (at < parts.length - 1 || at === start),
  );
}

/** Whether a short text of an API description or a profile names administrators: `Admin`, `admin:read`, `ROLE_ADMIN`. */
export function speaksOfAdministrators(text: string): boolean {
  const words = wordsOf(text.slice(0, 100));
  if (words.some((word) => /^(?:non|not|no|without)$/.test(word))) return false;
  return words.some((word, at) =>
    word === "administration"
      ? words.every((other) => other === word || ADMINISTRATION_OF.test(other))
      : ADMINISTRATOR_WORDS.has(word) || ADMINISTRATOR_WORDS.has(`${word}${words[at + 1] ?? ""}`),
  );
}

const plural = (n: number, one: string, many: string): string => `${n} ${n === 1 ? one : many}`;
const listed = (parts: readonly string[]): string =>
  parts.length <= 1 ? parts.join("") : `${parts.slice(0, -1).join(", ")} and ${parts.at(-1)}`;

/** What the test accounts opened, of the `behind` endpoints that asked for a sign-in, and what was compared. */
function accountsSentence(accounts: NonNullable<CampaignCoverage["accounts"]>, behind: number): string {
  const { given, asked, opened, refused, failed, compared, uncompared, unproven, unnamed, not_accepted, expired } =
    accounts;
  const { administrator = false } = accounts;
  if (asked === 0 && behind === 0) return "No endpoint asked for a sign-in: the test accounts were not used.";
  const refusing =
    behind === 0
      ? `No endpoint asked for a sign-in. ${plural(asked, "was", "were")} requested as account A too`
      : `${behind} refused access or asked for a sign-in`;
  if (not_accepted.includes("A"))
    return `${refusing}. The target gave account A nothing that it does not give everyone: its credential may not be valid. Nothing behind a sign-in was tested.`;
  const left = Math.max(0, behind - opened - refused - failed);
  const parts = [
    opened > 0 ? `${opened} answered account A` : null,
    refused > 0 ? `${refused} refused account A too` : null,
    failed > 0 ? `${failed} answered account A with an error or a redirect` : null,
    left > 0
      ? `${plural(left, "was not tested as account A", "were not tested as account A")}${
          // Its credential is the reason otherwise, and is told below.
          expired.includes("A") ? "" : " because the Campaign reached its limits or ended first"
        }`
      : null,
  ].filter((part) => part !== null);
  const more = compared > 0 ? "more " : "";
  const sentences = [
    behind === 0 ? `${refusing}.` : `${refusing}: ${parts.join(", ")}.`,
    expired.includes("A")
      ? "The target stopped accepting the credential of account A before the Campaign ended: not everything behind the sign-in was tested."
      : null,
  ];
  if (given === 2 && not_accepted.includes("B"))
    sentences.push(
      "The target gave account B nothing that it does not give everyone: its credential may not be valid. No record of account A was compared with what B gets.",
    );
  else if (given === 2)
    sentences.push(
      `${plural(compared, "record of account A was", "records of account A were")} requested as account B.`,
      uncompared > 0
        ? `${uncompared} ${more}${uncompared === 1 ? "was" : "were"} not, because the Campaign reached its limits or ended first.`
        : null,
      unproven > 0
        ? `${unproven} ${more}could not be compared: nothing showed that ${unproven === 1 ? "it is" : "they are"} A's alone.`
        : null,
      unnamed > 0
        ? `${plural(unnamed, "list shows", "lists show")} records without an identifier that Airverse knows: those were not compared.`
        : null,
      expired.includes("B")
        ? "The target stopped accepting the credential of account B before the Campaign ended."
        : null,
    );
  if (administrator)
    sentences.push(
      "Account A is an administrator by its own profile: whether ordinary accounts reach what is for administrators was not tested.",
    );
  return sentences.filter((part) => part !== null).join(" ");
}

/** What was covered, in sentences: the report's, the audit trail's and the Console's. */
export function scanCoverageSentence(coverage: CampaignCoverage): string {
  const { found, tested, partly = 0, sign_in, missing, unreadable, untested, writes, accounts } = coverage;
  const total = found.listed + found.description + found.link + found.script + found.seed;
  const where = [
    found.listed > 0 ? `${found.listed} from the list` : null,
    found.description > 0 ? `${found.description} from the API description` : null,
    found.link > 0 ? `${found.link} from links` : null,
    found.script > 0 ? `${found.script} from scripts` : null,
    found.seed > 0 ? `${found.seed} at usual places` : null,
  ].filter((part) => part !== null);
  const why = [
    untested.budget > 0 ? `${untested.budget} because the Campaign reached its limits or ended first` : null,
    untested.excluded > 0 ? `${untested.excluded} excluded by the Rules of Engagement` : null,
    untested.guarded > 0 ? `${untested.guarded} with a name that suggests a change` : null,
    untested.unknown_id > 0 ? `${untested.unknown_id} whose identifier would have to be made up` : null,
    untested.no_answer > 0 ? `${untested.no_answer} without an answer` : null,
  ].filter((part) => part !== null);
  return [
    total === 0
      ? "No endpoint was found."
      : `${plural(total, "endpoint", "endpoints")} known (${listed(where)}), ${tested} tested.`,
    partly > 0
      ? `${plural(partly, "of them was", "of them were")} not given every test, because the Campaign reached its limits.`
      : null,
    sign_in > 0 && accounts === undefined
      ? `${sign_in} refused access or asked for a sign-in: what is behind it was not tested.`
      : null,
    accounts === undefined ? null : accountsSentence(accounts, sign_in),
    missing > 0 ? `${plural(missing, "does", "do")} not exist on the target.` : null,
    unreadable > 0
      ? `${unreadable} answered with something that is not plain text: only the status and the headers were checked.`
      : null,
    why.length > 0 ? `Not tested: ${listed(why)}.` : null,
    writes > 0
      ? `${plural(writes, "operation that writes was", "operations that write were")} seen and not sent.`
      : null,
  ]
    .filter((part) => part !== null)
    .join(" ");
}

/** The checks of a scanner Campaign, counted: one check reads many answers. */
export function scanChecksSentence({ ran, reported, inconclusive, skipped }: CampaignChecks): string {
  const unread =
    inconclusive === 0
      ? ""
      : ` ${inconclusive} ${inconclusive === 1 ? "was" : "were"} inconclusive because answers were missing, could not be read or compared, or the Campaign reached its limits,`;
  return `${plural(ran, "check", "checks")} ran, ${reported} reported a finding,${unread} ${skipped} ${
    skipped === 1 ? "was" : "were"
  } skipped.`;
}

/** The report's sentence for a scanner Campaign. It never says that nothing is wrong. */
export function scanReportSummary(input: { coverage: CampaignCoverage; findings: number; sent: number }): string {
  const found =
    input.findings === 0
      ? "0 findings. That is not a statement that the target has no weaknesses."
      : `${plural(input.findings, "finding", "findings")}.`;
  return `${scanCoverageSentence(input.coverage)} ${plural(input.sent, "request was", "requests were")} sent. ${found}`;
}

/** The report's sentence for Findings of a scanner Campaign that were not kept. */
export function scanDroppedSentence(dropped: number): string {
  return `${plural(dropped, "finding was", "findings were")} not kept: a Campaign keeps at most ${CAMPAIGN_SCAN_LIMITS.findingsMax}, with a place for each kind that is tested last, and one that could not be stored is counted here too.`;
}

/** What a report of a scanner Campaign always says about its own limits. */
export const CAMPAIGN_SCAN_REPORT_LIMITS = deepFreeze([
  "Fixed checks were run on the endpoints that were listed or found. They find known kinds of weakness and do not understand what the application is for.",
  "An endpoint that nobody listed and that the target did not show was not tested.",
  "Only GET and HEAD requests were sent, without a body, cookies or credentials. Nothing behind a sign-in was tested, and no operation that writes.",
  "A finding is confirmed when the same request showed the same again. Whether it matters for this application is for a person to judge.",
  "That the target is a staging system is a declaration by the creator of the Campaign. It was not verified.",
] as const);

/** The same for a Campaign that was given `given` test accounts (slice 55). */
export function scanReportLimits(given: number): string[] {
  if (given === 0) return [...CAMPAIGN_SCAN_REPORT_LIMITS];
  return CAMPAIGN_SCAN_REPORT_LIMITS.flatMap((limit) =>
    limit.startsWith("Only GET and HEAD requests")
      ? [
          `Only GET and HEAD requests were sent, without a body, and no operation that writes. What is behind a sign-in was requested as the ${
            given === 1 ? "test account that was" : "test accounts that were"
          } given, and as nobody else: what other users or roles can reach was not tested.`,
          ...(given === 1
            ? ["Whether one account can read the records of another was not tested: that needs two."]
            : []),
          "The credentials were kept in memory until the Campaign ended. They are not stored.",
        ]
      : [limit],
  );
}
