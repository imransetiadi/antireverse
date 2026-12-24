// The scanner (slice 52): a Campaign engine of rules, in this process. It learns the endpoints of the target — from
// the creator's list, from its API description, from links, forms, JSON and scripts — requests each one, tests each
// one, and confirms what it finds with a repeat. No AI model, no child process: nothing here runs what a target sent.
//
// It holds no way to send anything but the request gate: every request is judged there as an engine's is — GET only,
// the pinned address, authorization with its own path, the bound Rules, one request a second, the budgets, the
// switches — and logged before it goes out. The rules of this file come on top:
//
// - `passive`: the front page, robots.txt, the sitemap, what the target shows and what the creator listed. No guessed
//   path, no control request to a made-up one, no test value;
// - a query — a link's own too — only where the signed Rules of Engagement allow queries;
// - an address with a word that suggests a change is not requested, wherever it was learned;
// - it stops before a budget is spent, so that the Campaign ends in order and says what it did not test.
//
// The order: what the system says of a path it does not have; the front page, robots.txt, the sitemap; the creator's
// list; the usual places of an API description; then every other known endpoint once; private files and operator
// pages; the tests; and what is left of the endpoints. A description that is read late still counts for what was
// requested before it: that an endpoint needs a sign-in is judged on the answer that is held. The Findings are classes
// of `CAMPAIGN_FINDING_TABLE` with evidence from findings-scan.ts.
//
// Then two questions about the API as a whole (slice 57): whether an earlier version of it still answers without the
// sign-in, and whether another website may read its answers.
//
// Last, with the requests that are left: true and false conditions for a database query (slice 58), then files,
// templates and the operators of document databases (slice 60). A class is clean only if all its values had their turn.
//
// Whether an endpoint for administrators answers somebody who is none (slice 62, scan-administrators.ts) is judged on
// answers that are there anyway, after every older test; then come the addresses of such endpoints that nobody told.
// The very last requests are for the tokens that Airverse writes itself (slice 63).
//
// With test accounts (slice 55) what asked for a sign-in is asked for again as account A right after the known
// endpoints (scan-accounts.ts), and the tests of what A opened run as A. Without them nothing here is different.
import { randomBytes, randomUUID } from "node:crypto";
import {
  CAMPAIGN_ACCOUNT_NAMES,
  CAMPAIGN_LIMITS,
  CAMPAIGN_SCAN_LIMITS,
  type CampaignAccountName,
  type CampaignAccountUse,
  type CampaignChecks,
  type CampaignCoverage,
  type CampaignEndpoint,
  type CampaignEndpointSource,
  type CampaignEvidence,
  type CampaignIntensity,
  type EndpointReading,
  isPathExcluded,
  namesAdministrators,
  SCAN_ACCOUNT_CLASSES,
  SCAN_DESCRIPTION_PATHS,
  SCAN_FILE_VALUES,
  SCAN_FINDING_CLASSES,
  SCAN_HOST_WIDE,
  SCAN_OPERATOR_PATHS,
  SCAN_OPERATORS,
  SCAN_PAYLOADS,
  SCAN_ROOT_PATHS,
  SCAN_TEMPLATE_VALUES,
  type ScanConditionWay,
  type ScanFindingClass,
  scanConditions,
  scanGuards,
} from "@antireverse/protocol";
import { bodyFacts } from "./body-facts.ts";
import { CONDITION_ORDER, compare, saysNothing, waysFor } from "./conditions.ts";
import type { AccountsGiven } from "./credentials.ts";
import { discoverEndpoints, endpointShape, isRecordId } from "./discover.ts";
import { controlDiffers, judgeModelFinding, WELL_KNOWN_FILES, wellKnownControl } from "./findings-model.ts";
import {
  asksSignIn,
  comparedEvidence,
  givesData,
  HEALTH,
  isAbsent,
  isAsUnknown,
  isMissing,
  isNeighbour,
  isOfOldVersion,
  isPage,
  isSameRecord,
  judgeable,
  judgeScanFinding,
  PLAIN_CLASSES,
  recordEvidence,
  SCAN_CANARY,
  SCAN_MARKER,
  type ScanContext,
  SIGNED_CLASSES,
  type Unknown,
  unknownOf,
  unreadableFor,
} from "./findings-scan.ts";
import type { Gate, GateHeld, GateJudged, GateProfile } from "./gate.ts";
import {
  type AccountsState,
  createAccountsState,
  createSignedPart,
  farApart,
  SELF,
  type SignedPart,
  tokenTests,
} from "./scan-accounts.ts";
import { createAdministratorsPart } from "./scan-administrators.ts";

const L = CAMPAIGN_SCAN_LIMITS;

export const SCAN_GATE_PROFILE: GateProfile = Object.freeze({
  requestsMax: L.requestsMax,
  wallTimeS: L.wallTimeS,
  responseBytesMax: L.responseBytesMax,
  wideReadBytesMax: L.wideReadBytesMax,
  refusalsMax: L.refusalsMax,
  refusalEnd: "refusal_limit",
  // The scanner's own mistake in an address costs that request, not the Campaign.
  survivable: Object.freeze(["malformed_probe", "path_not_canonical", "query_not_canonical"] as const),
  asked: () => 0,
  queryOperators: Object.values(SCAN_OPERATORS),
  facts: bodyFacts,
});

/** What the scanner asks its judge for. */
export interface ScanAsk {
  path: string;
  query?: Readonly<Record<string, string>>;
  source: CampaignEndpointSource;
  wide?: boolean;
  /** Signed in as this test account. */
  account?: CampaignAccountUse;
  /** As if by a script of another website (slice 57): the one of `SCAN_FOREIGN_ORIGIN`. */
  foreignOrigin?: true;
}

export interface Endpoint {
  path: string;
  /** `value` goes with every request; `example` is what a test puts in where there is no value (D-450). */
  query: readonly { name: string; value?: string | undefined; example?: string | undefined }[];
  source: CampaignEndpointSource;
  secured: boolean;
  /** It is for administrators, by its address or by the API description, and no page about oneself (slice 62). */
  administrators: boolean;
  /** The order it was learned in. */
  order: number;
  /** One of the scanner's own guesses: it counts only if the target has it. */
  guess: boolean;
  /** Its path holds a number or an identifier that was made up for a parameter. */
  madeUp: boolean;
  /** The shape of its path, as it was learned. */
  shape: string;
  state: "known" | "excluded" | "guarded" | "unknown_id" | "no_answer" | "missing" | "sign_in" | "answered";
  /** It answered with something that is no plain text. */
  unreadable: boolean;
  /** The plain request. */
  seq?: number;
  /** The address of a record that a list showed. */
  record: boolean;
  /** It is for administrators, and somebody who may be none got data there (slice 62). */
  gave?: true;
  /** What test account A got, once it was asked for as A (slice 55). */
  signed?: { state: "opened" | "refused" | "failed" | "missing" | "no_answer"; seq?: number };
}

/** One test of one endpoint, waiting for its turn. */
export interface PlannedTest {
  endpoint: Endpoint;
  run(): Promise<void>;
}

export interface ScanFindingStore {
  report(finding: {
    class: ScanFindingClass;
    seq: number;
    path: string;
    path_source: CampaignEndpointSource;
    evidence: CampaignEvidence;
  }): Promise<"unverified" | null>;
  confirm(finding: { class: ScanFindingClass; path: string }): Promise<boolean>;
}

/** What the host holds of a running scanner Campaign. The runner reads it when the Campaign ends, however it ends. */
export interface ScanState {
  readonly intensity: CampaignIntensity;
  readonly queries: "none" | "allowed";
  readonly endpoints: Endpoint[];
  /** Endpoints beyond what one Campaign keeps, by source. */
  readonly beyond: Record<CampaignEndpointSource, number>;
  /** Operations that write, seen in API descriptions. */
  writes: number;
  readonly checks: Map<ScanFindingClass, "clean" | "reported" | "inconclusive">;
  findings: number;
  /** Findings beyond the number a Campaign keeps. */
  omitted: number;
  /** Endpoints with a test that got no turn, because the Campaign reached its limits (D-459). */
  readonly cutShort: Set<Endpoint>;
  /** Findings that could not be stored: the Campaign then does not end as completed. */
  unstored: number;
  /** The test accounts (slice 55), or null: the Campaign was given none. */
  readonly accounts: AccountsState | null;
}

/** `accounts`: what is known of the test accounts, if any were given. */
export function createScanState(
  intensity: CampaignIntensity,
  queries: "none" | "allowed",
  accounts?: AccountsGiven,
): ScanState {
  return {
    intensity,
    queries,
    endpoints: [],
    beyond: { listed: 0, description: 0, link: 0, script: 0, seed: 0 },
    writes: 0,
    checks: new Map(),
    findings: 0,
    omitted: 0,
    cutShort: new Set(),
    unstored: 0,
    accounts: accounts === undefined ? null : createAccountsState(accounts),
  };
}

const PASSIVE_PATHS: ReadonlySet<string> = new Set(["/", "/robots.txt", "/sitemap.xml"]);

/** Whether test values and guessed paths may be sent at all. */
const mayTest = (state: Pick<ScanState, "intensity">): boolean => state.intensity !== "passive";
const mayQuery = (state: Pick<ScanState, "intensity" | "queries">): boolean =>
  mayTest(state) && state.queries === "allowed";

/** The gate's judge of a scanner Campaign: the rules above once more, for whatever the scanner asks. */
export function scanJudge(state: ScanState): (asked: unknown) => GateJudged {
  return (asked) => {
    const { path, query, source, wide, account, foreignOrigin } = asked as ScanAsk;
    const names = Object.keys(query ?? {});
    if (scanGuards(path, [...names, ...Object.values(query ?? {})])) return { ok: false, reason: "state_change_guard" };
    if (names.length > 0 && !mayQuery(state)) return { ok: false, reason: "query_not_allowed" };
    if (source === "seed" && !mayTest(state) && !PASSIVE_PATHS.has(path)) return { ok: false, reason: "not_a_link" };
    // Another account's records and a credential that is not valid are tests.
    if (account !== undefined && !mayAsk(state, account)) return { ok: false, reason: "malformed_probe" };
    // So is a request that says it comes from another website (D-399).
    if (foreignOrigin === true && !mayTest(state)) return { ok: false, reason: "malformed_probe" };
    return {
      ok: true,
      probe: { method: "GET", path, ...(names.length === 0 ? {} : { query: { ...query } }) },
      source,
      wide: wide === true,
      ...(account === undefined ? {} : { account }),
      ...(foreignOrigin === true ? { foreignOrigin } : {}),
    };
  };
}

function mayAsk(state: ScanState, account: CampaignAccountUse): boolean {
  if (state.accounts === null) return false;
  if (account === "changed") return mayTest(state) && state.accounts.changed;
  if (account !== "A" && account !== "B") return mayTest(state) && state.accounts.tokens.includes(account);
  const index = CAMPAIGN_ACCOUNT_NAMES.indexOf(account);
  return index < state.accounts.given && (index === 0 || mayTest(state));
}

export function scanChecks(state: ScanState): CampaignChecks {
  const results = [...state.checks.values()];
  const inconclusive = results.filter((result) => result === "inconclusive").length;
  return {
    ran: results.length - inconclusive,
    reported: results.filter((result) => result === "reported").length,
    inconclusive,
    skipped:
      // Checks that need a test account are none of a Campaign that was given none.
      SCAN_FINDING_CLASSES.length - (state.accounts === null ? SCAN_ACCOUNT_CLASSES.length : 0) - results.length,
  };
}

export function scanCoverage(state: ScanState): CampaignCoverage {
  const coverage: CampaignCoverage = {
    found: { ...state.beyond },
    tested: 0,
    sign_in: 0,
    missing: 0,
    unreadable: 0,
    untested: {
      budget: Object.values(state.beyond).reduce((sum, n) => sum + n, 0),
      excluded: 0,
      guarded: 0,
      no_answer: 0,
      unknown_id: 0,
    },
    writes: state.writes,
  };
  let partly = 0;
  const as = { asked: 0, opened: 0, refused: 0, failed: 0 };
  const askedAsA = new Set(state.endpoints.filter((one) => one.signed !== undefined).map((one) => one.shape));
  for (const endpoint of state.endpoints) {
    // A made-up record whose place a real one took when account A was asked for it: the same endpoint.
    if (endpoint.madeUp && endpoint.signed === undefined && askedAsA.has(endpoint.shape)) continue;
    // Many systems refuse every address under `/admin`: a guess there counts once it gave something.
    if (endpoint.guess && endpoint.administrators && endpoint.gave !== true) continue;
    // What strangers are told does not exist, and account A opened, is behind the sign-in. What wants a sign-in, and
    // account A is told does not exist, is not there.
    const asA = endpoint.signed?.state;
    if (endpoint.signed?.seq !== undefined) as.asked += 1;
    const to =
      endpoint.state === "missing" && asA === "opened"
        ? "sign_in"
        : endpoint.state === "sign_in" && asA === "missing"
          ? "missing"
          : endpoint.state;
    // A guess that the target does not have was never an endpoint.
    if (endpoint.guess && to !== "answered" && to !== "sign_in") continue;
    coverage.found[endpoint.source] += 1;
    if (to === "known") coverage.untested.budget += 1;
    else if (to === "excluded" || to === "guarded" || to === "no_answer" || to === "unknown_id")
      coverage.untested[to] += 1;
    else {
      coverage.tested += 1;
      if (endpoint.unreadable) coverage.unreadable += 1;
      if (to === "missing") coverage.missing += 1;
      if (state.cutShort.has(endpoint)) partly += 1;
      if (to === "sign_in") {
        coverage.sign_in += 1;
        if (asA === "opened" || asA === "refused" || asA === "failed") as[asA] += 1;
      }
    }
  }
  if (partly > 0) coverage.partly = partly;
  const { accounts } = state;
  if (accounts === null) return coverage;
  const lost = (how: "not_accepted" | "expired") =>
    CAMPAIGN_ACCOUNT_NAMES.filter((name) => accounts.lost.get(name) === how);
  return {
    ...coverage,
    accounts: {
      given: accounts.given,
      ...as,
      compared: accounts.compared.size,
      uncompared: accounts.uncompared.size,
      unproven: accounts.unproven.size,
      unnamed: accounts.unnamed.size,
      ...(accounts.administrator ? { administrator: true as const } : {}),
      not_accepted: lost("not_accepted"),
      expired: lost("expired"),
    },
  };
}

export interface ScanCampaignDeps {
  campaign: { host: string };
  /** The bound Rules of Engagement's exclusions. */
  exclusions: readonly string[];
  /** The creator's list. */
  endpoints: readonly CampaignEndpoint[];
  /** The Campaign's gate, created with `scanJudge(state)` and `SCAN_GATE_PROFILE`. */
  gate: Gate;
  state: ScanState;
  findings: ScanFindingStore;
}

/** A path that no system has. */
const madeUpPath = (): string => `/airverse-${randomBytes(6).toString("hex")}`;
/** Plain requests for what the answers to account A teach, on top of the plain round's own. */
const SIGNED_NEW_MAX = 40;

/** The gate ended the Campaign. */
class Ended extends Error {}
/** A budget would not hold for another request of this kind. */
class NoRoom extends Error {}

export interface Answer {
  seq: number;
  held: GateHeld;
}

/** A Finding before it is in the report. `again`: whether a repeat of the request shows the same. */
interface Found {
  name: ScanFindingClass;
  path: string;
  answer: Answer;
  source: CampaignEndpointSource;
  evidence: CampaignEvidence;
  again: (repeat: GateHeld) => boolean;
}

const PRIORITY: Record<CampaignEndpointSource, number> = { listed: 0, description: 1, link: 2, seed: 2, script: 3 };
/** Parameters whose value may be where a redirect leads. */
const REDIRECT_NAME =
  /^(?:next|url|uri|to|goto|dest|destination|continue|target|forward|callback|return|return_?(?:to|url|uri|path)|redirect|redirect_?(?:to|url|uri)|back|back_?url|success_?url|cancel_?url|service)$/i;
/** What a parameter that says which file is read is named after (slice 60, D-470)… */
const FILE_WORDS = new Set(
  (
    "file files filename filepath path pathname dir directory folder doc document template tpl include inc download " +
    "attachment report image img picture photo avatar logo lang language locale theme layout view asset resource src " +
    "config log pdf"
  ).split(" "),
);
/** …and values that are the name of one. */
const FILE_VALUE =
  /^[\w.-]{1,60}\.(?:pdf|txt|csv|html?|xml|json|jpe?g|png|gif|svg|webp|docx?|xlsx?|pptx?|zip|log|md|tpl|php|ya?ml|js|css|mp[34])$/i;
/** Whether a parameter names a file: `file`, `imagePath`, `template_name`, not `file_size`; a page by its name. */
function namesFile(name: string, value: string): boolean {
  const words = name
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^a-z]+/)
    .filter((word) => word !== "");
  while (words.length > 1 && /^(?:name|path)$/.test(words.at(-1) as string)) words.pop();
  const word = words.at(-1) ?? "";
  return FILE_WORDS.has(word) || (word === "page" && /^[a-z]/i.test(value)) || FILE_VALUE.test(value);
}
/** A quote as an answer may write it: as it is, or for a page, or for JSON. */
const QUOTE_FORMS = ["'", "&#39;", "&#039;", "&#x27;", "&apos;", "\\'", "\\u0027"] as const;
/** Values that come back and are tried as a template before the operators: some APIs repeat every one (D-475). */
const TEMPLATES_FIRST = 10;
/** What has to be open so that administrators can sign in. */
const SIGN_IN_PAGE =
  /^(?:log-?[io]n|sign-?in|sso|saml|oauth2?|auth|session|csrf(?:-?token)?|captcha|(?:forgot|reset)-?password|password-?(?:forgot|reset))$/i;
/**
 * The classes that are tested after all others: each has a place in the report until its turn is over (D-506). Only a
 * class that has a Finding already has to leave them free (D-507).
 */
const LATE_CLASSES = [
  "value_in_query",
  "file_outside_folder",
  "template_evaluated",
  "operator_accepted",
  "administrator_endpoint_open",
] as const satisfies readonly ScanFindingClass[];
const GRAPHQL = /(?:^|\/)(?:graphql|gql)\/?$/i;
const PLACEHOLDER = /^(?:1|00000000-0000-4000-8000-000000000001)$/;
/** The part of a path that says which version of the API it is: `v2`. */
const VERSION_PART = /^v([1-9]\d?)$/i;
/** The first words of an API description. */
const DESCRIBES = /["']?(?:openapi|swagger)["']?[ \t]{0,8}:/i;
/** Failures in a row (5xx, no answer) after which a page that worked is asked for: is it the target, or the address? */
const HEALTH_AFTER = 3;

/** Runs the scanner of one Campaign to its end. How it ended is the gate's to say (`gate.ended()`). */
export async function runScanCampaign(deps: ScanCampaignDeps): Promise<void> {
  const { gate, state, exclusions } = deps;
  const { host } = deps.campaign;
  /** Endpoints by shape: how many of one shape are known. */
  const shapes = new Map<string, number>();
  const known = new Set<string>();
  const scripts: string[] = [];
  const descriptions: string[] = [];
  const readWide = new Set<string>();
  /** What was reported: a class once for a shape, or once for the host. */
  const told = new Set<string>();
  /** The classes whose place in the report is still kept for them. */
  const waiting = new Set<ScanFindingClass>(
    mayTest(state) ? [...LATE_CLASSES, ...tokenTests(state.accounts?.tokens ?? []).map(({ name }) => name)] : [],
  );
  /** The classes that have a Finding in the report, and what found no place because of the ones that are kept. */
  const inReport = new Set<ScanFindingClass>();
  const noPlace: Found[] = [];
  /** The repeat of a request, by its number: one for all Findings on it. */
  const repeats = new Map<number, GateHeld | null>();
  const described = new Set<string>();
  /** The lists that showed records, by their path: the identifiers of the first ones. */
  const lists = new Map<string, readonly string[]>();
  /** Shapes of paths that an API description says need a sign-in. */
  const secured = new Set<string>();
  /** …that they are for administrators… */
  const forAdministrators = new Set<string>();
  /** …and that they need none. */
  const open = new Set<string>();
  /** Endpoints that were answered before a description said so. */
  const late: Endpoint[] = [];
  /** The host sent Strict-Transport-Security once: browsers keep it for all of it. */
  let hsts = false;
  let visits = 0;
  let unknown: Unknown | null = null;
  /** A page that the target answered, one that worked if there is any: what refuses strangers shows that it is up. */
  let healthy: { path: string; works: boolean } | null = null;
  let failing = 0;

  const ended = (): void => {
    if (gate.ended() !== null) throw new Ended();
  };
  const allowed = (path: string): boolean => !isPathExcluded(path, exclusions) && !scanGuards(path);

  /** What is left for the tokens that Airverse writes itself, as long as they have not had their turn (D-517). */
  let heldForTokens = 0;

  /** Whether one more request can be sent and answered, with `kept` left for repeats. */
  function hasRoom(kept: number): boolean {
    const room = gate.room();
    return room.requests > kept + heldForTokens && room.bytes >= 65_536 && room.ms > 0;
  }

  /** Counts failures in a row, and asks a page that worked before a run of bad addresses ends the Campaign. */
  async function watch(held: GateHeld | null): Promise<void> {
    if (held !== null && held.status < 500) {
      failing = 0;
      return;
    }
    failing += 1;
    if (failing === HEALTH_AFTER && healthy !== null && hasRoom(0)) {
      await gate.control(healthy.path);
      ended();
      failing = 0;
    }
  }

  /** Sends one request. Null: refused or not answered. `kept`: the requests that must be left for repeats. */
  async function send(ask: ScanAsk, kept: number = L.repeatsKept): Promise<Answer | null> {
    ended();
    // The gate would refuse it, and a Campaign survives few refusals.
    if (!allowed(ask.path)) return null;
    if (!hasRoom(kept)) throw new NoRoom();
    const exchange = await gate.request(ask);
    ended();
    if (!exchange.ok) {
      if (!("refused" in exchange)) await watch(null);
      return null;
    }
    const held = gate.held(exchange.seq);
    await watch(held);
    if (held === null) return null;
    if (held.headers["strict-transport-security"] !== undefined) hsts = true;
    return { seq: exchange.seq, held };
  }

  async function repeatOf(seq: number): Promise<GateHeld | null> {
    const before = repeats.get(seq);
    if (before !== undefined) return before;
    const room = gate.room();
    let held: GateHeld | null = null;
    if (room.requests > heldForTokens && room.bytes > 0 && room.ms > 0) {
      const again = await gate.repeat(seq);
      ended();
      if (again.ok) held = gate.held(again.seq);
      if (!("refused" in again)) await watch(held);
    }
    repeats.set(seq, held);
    return held;
  }

  const ran = (name: ScanFindingClass): void => {
    if (state.checks.get(name) !== "reported") state.checks.set(name, "clean");
  };
  /** It should have run on an answer that cannot be read. */
  const unread = (name: ScanFindingClass): void => {
    if (!state.checks.has(name)) state.checks.set(name, "inconclusive");
  };
  const judged = (name: ScanFindingClass, held: GateHeld): void => (held.withheld ? unread(name) : ran(name));

  const keyOf = (name: ScanFindingClass, path: string): string =>
    SCAN_HOST_WIDE.has(name) ? name : `${name} ${endpointShape(path)}`;

  /** Stores a Finding once for its class and shape, repeats its request and confirms it when `again` holds. */
  async function report(
    name: ScanFindingClass,
    answer: Answer,
    source: CampaignEndpointSource,
    evidence: CampaignEvidence,
    again: (repeat: GateHeld) => boolean,
  ): Promise<void> {
    ran(name);
    const path = answer.held.target.split("?")[0] as string;
    const key = keyOf(name, path);
    if (told.has(key)) return;
    told.add(key);
    state.checks.set(name, "reported");
    // A class that has its first Finding takes the place that was kept for it.
    waiting.delete(name);
    const found: Found = { name, path, answer, source, evidence, again };
    if (state.findings >= L.findingsMax - (inReport.has(name) ? waiting.size : 0)) {
      state.omitted += 1;
      if (noPlace.length < waiting.size) noPlace.push(found);
      return;
    }
    await store(found);
  }

  /** Places that no class waits for any more go to what had none. */
  async function giveBack(): Promise<void> {
    while (state.findings < L.findingsMax - waiting.size) {
      const found = noPlace.shift();
      if (found === undefined) return;
      state.omitted -= 1;
      await store(found);
    }
  }

  async function store({ name, path, answer, source, evidence, again }: Found): Promise<void> {
    let stored: "unverified" | null = null;
    try {
      stored = await deps.findings.report({ class: name, seq: answer.seq, path, path_source: source, evidence });
    } catch {
      // Counted below: never swallowed.
    }
    if (stored === null) {
      state.unstored += 1;
      return;
    }
    state.findings += 1;
    inReport.add(name);
    const repeat = await repeatOf(answer.seq);
    if (repeat === null || !again(repeat)) return;
    try {
      await deps.findings.confirm({ class: name, path });
    } catch {
      // It stays unverified.
    }
  }

  // --- What is known ----------------------------------------------------------------------------------------------

  function learn(
    found: Pick<Endpoint, "path" | "source"> & {
      query?: Endpoint["query"] | undefined;
      secured?: boolean | undefined;
      administrators?: boolean | undefined;
      guess?: boolean;
      madeUp?: boolean;
      record?: boolean;
    },
  ): void {
    // Where the Rules allow no query, an address is its path: `/search` and `/search?q=` are one.
    const query = (mayQuery(state) ? (found.query ?? []) : []).map(({ name, value, example }) =>
      example === undefined || scanGuards(found.path, [example]) ? { name, value } : { name, value, example },
    );
    const names = query.map((entry) => entry.name);
    const words = query.flatMap((entry) => [entry.name, entry.value ?? ""]);
    const to = stateOf(found.path, words, found.madeUp === true && found.source !== "listed");
    // Of links that differ in a value only, one that is not requested does not stand for one that may be.
    const key = `${found.path}?${[...names].sort().join("&")}${to === "guarded" ? " guarded" : ""}`;
    const pathShape = endpointShape(found.path);
    if (found.secured === false) open.add(pathShape);
    // Not the page about oneself, the state of the system or the sign-in: they are judged as what they are.
    const last = found.path.replace(/\/$/, "").split("/").at(-1) as string;
    const theirs = found.administrators === true || namesAdministrators(found.path);
    if (theirs && !SELF.test(last) && !HEALTH.test(found.path) && !SIGN_IN_PAGE.test(last)) {
      forAdministrators.add(pathShape);
      for (const endpoint of state.endpoints) if (endpoint.shape === pathShape) endpoint.administrators = true;
    }
    if (found.secured === true && !secured.has(pathShape)) {
      secured.add(pathShape);
      for (const endpoint of state.endpoints) {
        if (endpoint.shape !== pathShape || endpoint.secured) continue;
        endpoint.secured = true;
        if (endpoint.state === "answered") late.push(endpoint);
      }
    }
    if (known.has(key)) return;
    const shape = endpointShape(found.path, names);
    const same = shapes.get(shape) ?? 0;
    // One shape is one endpoint: a second record of it is worth a look, a third is not. The creator's list is taken
    // as it is.
    if (found.source !== "listed" && same >= L.sameShapeMax) return;
    if (known.size >= L.knownMax) {
      // Counted, up to a bound: what is not kept is not tested.
      if (found.guess !== true && state.beyond[found.source] < 10_000) state.beyond[found.source] += 1;
      return;
    }
    known.add(key);
    if (to !== "guarded") shapes.set(shape, same + 1);
    state.endpoints.push({
      path: found.path,
      query,
      source: found.source,
      secured: secured.has(pathShape),
      administrators: forAdministrators.has(pathShape),
      guess: found.guess === true,
      madeUp: found.madeUp === true,
      record: found.record === true,
      order: state.endpoints.length,
      shape: pathShape,
      state: to,
      unreadable: false,
    });
  }

  /** What becomes of an address before it is requested. */
  function stateOf(path: string, words: readonly string[], made: boolean): Endpoint["state"] {
    if (isPathExcluded(path, exclusions)) return "excluded";
    if (scanGuards(path, words)) return "guarded";
    // `passive` asks for nothing the target did not show or the creator did not list.
    return made && !mayTest(state) ? "unknown_id" : "known";
  }

  /** A path whose identifiers were put in for parameters: the first answers of a list give real ones. */
  const madeUp = (path: string): boolean => path.split("/").some((segment) => PLACEHOLDER.test(segment));

  /**
   * A list at `path` showed records: the addresses under it that hold a made-up identifier get a real one. An address
   * the creator listed stays as it is, and the real one comes beside it.
   */
  function useIds(path: string, ids: readonly string[]): void {
    const base = path.replace(/\/$/, "");
    const id = ids.find((one) => allowed(`${base}/${one}`)) ?? ids[0];
    if (id === undefined || !mayTest(state)) return;
    for (const endpoint of [...state.endpoints]) {
      if (!endpoint.madeUp || !endpoint.path.startsWith(`${base}/`)) continue;
      const rest = endpoint.path.slice(base.length + 1).split("/");
      if (!PLACEHOLDER.test(rest[0] as string) || rest[0] === id) continue;
      const real = [base, id, ...rest.slice(1)].join("/");
      const names = endpoint.query.map((entry) => entry.name).sort();
      const key = `${real}?${names.join("&")}`;
      if (known.has(key)) continue;
      if (endpoint.source === "listed") {
        if (endpoint.state !== "excluded" && endpoint.state !== "guarded")
          learn({ path: real, query: endpoint.query, source: "link", guess: true, madeUp: madeUp(real), record: true });
      } else if (endpoint.state === "known") {
        // Not requested yet: the real address takes the place of the made-up one.
        known.add(key);
        endpoint.path = real;
        endpoint.madeUp = madeUp(real);
        const words = endpoint.query.flatMap((entry) => [entry.name, entry.value ?? ""]);
        endpoint.state = stateOf(real, words, false);
      } else if (
        endpoint.state === "missing" ||
        endpoint.state === "answered" ||
        (signed && endpoint.state === "sign_in")
      )
        learn({ ...endpoint, path: real, madeUp: madeUp(real), record: true });
    }
  }

  /** Lists of records with no address known for one: the usual one is a guess. Whether there was any. */
  function guessRecords(): boolean {
    const before = known.size;
    for (const [base, ids] of lists) {
      const id = ids.find((one) => allowed(`${base}/${one}`));
      if (id === undefined || !mayTest(state)) continue;
      const one = state.endpoints.some(({ path }) => {
        const rest = path.startsWith(`${base}/`) ? path.slice(base.length + 1) : "";
        return rest !== "" && isRecordId(rest);
      });
      if (!one) learn({ path: `${base}/${id}`, source: "seed", guess: true, record: true });
    }
    return known.size > before;
  }

  function addDescription(reading: EndpointReading, of: string): void {
    if (described.has(of)) return;
    described.add(of);
    state.writes += reading.writes;
    state.beyond.description += reading.more;
    const made = new Set(reading.filled);
    for (const endpoint of reading.endpoints)
      learn({ ...endpoint, source: "description", madeUp: made.has(endpoint.path) });
    for (const [base, ids] of lists) useIds(base, ids);
  }

  /** Everything an answer teaches. */
  function study(answer: Answer): void {
    const { held } = answer;
    if (held.facts?.description != null) {
      addDescription(held.facts.description, held.facts.digest);
      return;
    }
    const found = discoverEndpoints(held, host, gate.redirect(answer.seq));
    for (const { filled, ...endpoint } of found.endpoints) learn({ ...endpoint, madeUp: filled === true });
    for (const path of found.scripts) if (!scripts.includes(path) && scripts.length < 50) scripts.push(path);
    for (const path of found.descriptions)
      if (!descriptions.includes(path) && descriptions.length < 20) descriptions.push(path);
    if (held.facts !== null && held.facts.ids.length > 0) {
      const base = (held.target.split("?")[0] as string).replace(/\/$/, "");
      const { ids } = held.facts;
      // The list above it once more: a system that reads only the beginning of a path. There is nothing under it.
      const above = lists.get(base.slice(0, base.lastIndexOf("/")));
      if (above?.join() === ids.join()) return;
      if (!lists.has(base)) lists.set(base, ids);
      useIds(base, ids);
    }
  }

  /** Session cookies without a flag: an answer that gives one which no Finding names yet (D-444). */
  const cookiesTold = new Set<string>();
  let cookieFindings = 0;
  async function examineCookies(answer: Answer, source: CampaignEndpointSource): Promise<void> {
    const name = "session_cookie_unprotected";
    ran(name);
    const found = judgeScanFinding(name, answer.held);
    const more = answer.held.cookies.map((cookie) => cookie.name).filter((cookie) => !cookiesTold.has(cookie));
    if (found === null || more.length === 0 || cookieFindings >= L.sessionCookiesMax) return;
    // This address has its Finding: the new name is left for the next one that gives it.
    if (told.has(keyOf(name, answer.held.target.split("?")[0] as string))) return;
    for (const cookie of more) cookiesTold.add(cookie);
    cookieFindings += 1;
    await report(name, answer, source, found, ({ cookies }) => cookies.some((cookie) => more.includes(cookie.name)));
  }

  async function examineAs(
    names: readonly ScanFindingClass[],
    answer: Answer,
    source: CampaignEndpointSource,
    context: ScanContext,
  ): Promise<void> {
    for (const name of names) {
      if (name === "session_cookie_unprotected") {
        await examineCookies(answer, source);
        continue;
      }
      if (unreadableFor(name, answer.held, context)) unread(name);
      if (judgeable(name, answer.held, context)) ran(name);
      const evidence = name === "hsts_missing" && hsts ? null : judgeScanFinding(name, answer.held, context);
      if (evidence === null) continue;
      await report(name, answer, source, evidence, (repeat) => judgeScanFinding(name, repeat, context) !== null);
    }
  }

  /** Judges a plain answer by every class it can show, and those that a description now says need a sign-in. */
  async function examine(answer: Answer, source: CampaignEndpointSource, context: ScanContext): Promise<void> {
    await examineAs(answer.held.account === null ? PLAIN_CLASSES : SIGNED_CLASSES, answer, source, context);
    for (let endpoint = late.shift(); endpoint !== undefined; endpoint = late.shift()) {
      const before = answerOf(endpoint);
      if (before !== null) await examineAs(["declared_auth_missing"], before, endpoint.source, { secured: true });
    }
  }

  // --- The requests -----------------------------------------------------------------------------------------------

  /** An endpoint's plain request: with the values it needs, or those of the link it was found as. */
  function plainAsk({ path, source, query }: Endpoint): ScanAsk {
    const given = query.flatMap(({ name, value }) => (value === undefined ? [] : [[name, value] as const]));
    return { path, source, query: Object.fromEntries(given) };
  }

  async function visit(endpoint: Endpoint): Promise<void> {
    const answer = await send(plainAsk(endpoint));
    if (answer === null) {
      endpoint.state = "no_answer";
      return;
    }
    const { held } = answer;
    endpoint.seq = answer.seq;
    const redirect = gate.redirect(answer.seq);
    const front = endpoint.path === "/";
    const nothing = (isMissing(held, unknown) && !front) || (endpoint.guess && isAsUnknown(held, redirect, unknown));
    endpoint.state = nothing ? "missing" : asksSignIn(held, redirect) ? "sign_in" : "answered";
    endpoint.unreadable = held.withheld;
    const works = held.status < 400;
    if (held.status < 500 && (healthy === null || (works && !healthy.works))) healthy = { path: endpoint.path, works };
    // The system's page for paths it does not have shows nothing of this endpoint.
    if (endpoint.state === "missing" && !front && held.status < 400) return;
    study(answer);
    await examine(answer, endpoint.source, { secured: endpoint.secured });
  }

  const next = (only?: CampaignEndpointSource): Endpoint | undefined => {
    let best: Endpoint | undefined;
    const rank = (endpoint: Endpoint) =>
      PRIORITY[endpoint.source] * 1e6 + endpoint.path.split("/").length * 1e4 + endpoint.order;
    for (const endpoint of state.endpoints)
      if (
        endpoint.state === "known" &&
        (only === undefined || endpoint.source === only) &&
        (best === undefined || rank(endpoint) < rank(best))
      )
        best = endpoint;
    return best;
  };

  /** `plain`, or what account A gets where it asks for a sign-in. */
  async function readAs(ask: ScanAsk, plain: Answer | null): Promise<Answer | null> {
    if (signed === null || plain === null || !asksSignIn(plain.held, gate.redirect(plain.seq))) return plain;
    return (await signed.read(ask, plain.held)) ?? plain;
  }

  /** Scripts and API descriptions the target showed: read further than other answers. */
  async function readWider(): Promise<void> {
    for (;;) {
      const description = descriptions.shift();
      const path = description ?? scripts.shift();
      if (path === undefined || readWide.size >= L.wideReadsMax) return;
      if (readWide.has(path) || !allowed(path)) continue;
      readWide.add(path);
      const answer = await readAs(
        { path, source: "link", wide: true },
        await send({ path, source: "link", wide: true }),
      );
      if (answer === null || isMissing(answer.held, unknown)) continue;
      study(answer);
      await examine(answer, "link", { secured: false });
    }
  }

  /** The creator's list, or every endpoint, until `max` were requested in all. */
  async function visitAll(max: number, only?: CampaignEndpointSource): Promise<void> {
    while (visits < max) {
      if (only === undefined) await readWider();
      const endpoint = next(only);
      if (endpoint === undefined) {
        if (only !== undefined || !guessRecords()) return;
        continue;
      }
      visits += 1;
      await visit(endpoint);
    }
  }

  /** A fixed path that is no endpoint of the application: asked for once, unless the target showed it already. */
  async function place(path: string): Promise<{ asked: boolean; answer: Answer | null }> {
    if (readWide.has(path)) return { asked: false, answer: null };
    const answer = await send({ path, source: "seed" });
    return { asked: answer !== null, answer: answer === null || isMissing(answer.held, unknown) ? null : answer };
  }

  async function findDescription(): Promise<void> {
    /** Those that may be there, for someone who is signed in. */
    const behind: Answer[] = [];
    for (const path of SCAN_DESCRIPTION_PATHS) {
      const { asked, answer: short } = await place(path);
      if (asked) ran("api_description_public");
      if (short === null) continue;
      let answer: Answer | null = short;
      // Longer than one read, and it starts as a description does: it is worth a wide one.
      if (short.held.truncated && !isPage(short.held) && DESCRIBES.test(short.held.body.slice(0, 8192))) {
        if (readWide.size >= L.wideReadsMax) return;
        readWide.add(path);
        answer = await send({ path, source: "seed", wide: true });
      }
      if (answer?.held.facts?.description == null) {
        if (asksSignIn(short.held, gate.redirect(short.seq))) behind.push(short);
        continue;
      }
      readWide.add(path);
      study(answer);
      await examine(answer, "seed", { secured: false });
      return;
    }
    if (signed === null) return;
    for (const { held } of behind) {
      const path = held.target;
      if (readWide.size >= L.wideReadsMax) return;
      const answer = await signed.read({ path, source: "seed", wide: true }, held);
      if (answer?.held.facts?.description == null) continue;
      readWide.add(path);
      study(answer);
      await examine(answer, "seed", { secured: false });
      return;
    }
  }

  async function privateFiles(): Promise<void> {
    for (const { path } of WELL_KNOWN_FILES) {
      const { asked, answer } = await place(path);
      if (asked) ran("well_known_exposed");
      if (answer === null) continue;
      const evidence = judgeModelFinding("well_known_exposed", answer.held);
      const beside = evidence === null ? null : wellKnownControl(answer.held.target);
      if (evidence === null || beside === null || !allowed(beside)) continue;
      if (!hasRoom(0)) throw new NoRoom();
      const control = await gate.control(beside);
      ended();
      const held = control.ok ? gate.held(control.seq) : null;
      if (held === null || !controlDiffers(answer.held.target, held)) continue;
      await report("well_known_exposed", answer, "seed", evidence, (repeat) => {
        return judgeModelFinding("well_known_exposed", repeat) !== null;
      });
    }
  }

  async function operatorPages(): Promise<void> {
    for (const path of SCAN_OPERATOR_PATHS) {
      const { asked, answer } = await place(path);
      if (asked) ran("operator_page_exposed");
      if (answer !== null) await examine(answer, "seed", { secured: false });
    }
  }

  // --- The tests of the API as a whole (slice 57) -----------------------------------------------------------------

  /**
   * May a script of another website read an answer with the visitor's cookies? Asked first where the plain answer
   * speaks of other websites, then of what the account opened, then of what refuses strangers — the rule is on its
   * refusals too — then of what is open, pages last (D-441).
   */
  async function askFromElsewhere(): Promise<void> {
    const kinds: { endpoint: Endpoint; send: Subject["send"] }[][] = [[], [], [], [], []];
    for (const endpoint of state.endpoints) {
      const subject = subjectOf(endpoint);
      const plain = endpoint.state === "sign_in" ? answerOf(endpoint) : null;
      const held = subject?.base.held ?? plain?.held;
      if (held === undefined || held.status >= 500) continue;
      const speaks =
        held.headers["access-control-allow-credentials"] !== undefined || /\borigin\b/i.test(held.headers.vary ?? "");
      const kind = speaks ? 0 : held.account !== null ? 1 : subject === null ? 2 : isPage(held) ? 4 : 3;
      (kinds[kind] as (typeof kinds)[number]).push({ endpoint, send: subject?.send ?? send });
    }
    const chosen: (typeof kinds)[number] = [];
    for (const kind of kinds) chosen.push(...farApart(kind, L.foreignOriginMax - chosen.length));
    for (const { endpoint, send: ask } of chosen) {
      const answer = await ask({ ...plainAsk(endpoint), foreignOrigin: true });
      if (answer === null) continue;
      ran("cross_origin_readable");
      const evidence = judgeScanFinding("cross_origin_readable", answer.held);
      if (evidence === null) continue;
      await report("cross_origin_readable", answer, endpoint.source, evidence, (repeat) => {
        return judgeScanFinding("cross_origin_readable", repeat) !== null;
      });
      return;
    }
  }

  /**
   * The address of nothing beside `path`: a number or an identifier that no record has in place of the last part, or
   * a made-up name.
   */
  function besideOf(path: string): { path: string; key: string } {
    const parts = path.replace(/\/$/, "").split("/");
    const last = parts.at(-1) as string;
    const above = parts.slice(0, -1).join("/");
    if (/^\d+$/.test(last)) return { path: `${above}/${SCAN_PAYLOADS.absent}`, key: `${above}/1` };
    if (isRecordId(last)) return { path: `${above}/${randomUUID()}`, key: `${above}/id` };
    return { path: `${above}${madeUpPath()}`, key: `${above}/` };
  }

  /** Whether the address of nothing beside `path` is answered with data: null when that is not known. */
  const givesAnyone = new Map<string, boolean | null>();
  async function answersEverything(
    path: string,
    account: CampaignAccountName | null = null,
    kept: number = L.repeatsKept,
  ): Promise<boolean | null> {
    const beside = besideOf(path);
    const key = `${account ?? ""} ${beside.key}`;
    const before = givesAnyone.get(key);
    if (before !== undefined) return before;
    if (!allowed(beside.path)) return null;
    if (!hasRoom(kept)) throw new NoRoom();
    const control = await gate.control(beside.path, account ?? undefined);
    ended();
    const held = control.ok ? gate.held(control.seq) : null;
    if (!("refused" in control)) await watch(held);
    // One that answers with something that cannot be read may give data: nobody knows.
    const undecided = held === null || held.status >= 500 || (held.withheld && held.status < 300);
    const all = undecided ? null : givesData(held);
    givesAnyone.set(key, all);
    return all;
  }

  /** Does an earlier version of the API give without a sign-in what this one asks one for? */
  async function askOldVersions(): Promise<void> {
    const versioned = state.endpoints.flatMap((endpoint) => {
      const parts = endpoint.path.split("/");
      const at = parts.findIndex((part) => VERSION_PART.test(part));
      const version = Number(VERSION_PART.exec(parts[at] ?? "")?.[1] ?? 0);
      if (endpoint.state !== "sign_in" || endpoint.signed?.state === "missing" || version < 2) return [];
      return [{ endpoint, parts, at, version }];
    });
    // What an account opened, and what needs no made-up identifier, says more.
    const rank = ({ endpoint }: (typeof versioned)[number]) =>
      (endpoint.madeUp ? 2 : 0) + (endpoint.signed?.state === "opened" ? 0 : 1);
    versioned.sort((one, other) => rank(one) - rank(other));
    /** Versions that failed: gone, and not worth another request that counts against the target's health. */
    const down = new Set<string>();
    for (const { endpoint, parts, at, version } of farApart(versioned, L.oldVersionsMax)) {
      const mine = signed?.opened(endpoint)?.held ?? null;
      for (const older of new Set([version - 1, 1])) {
        // `v` as this address writes it.
        const base = [...parts.slice(0, at), `${(parts[at] as string)[0]}${older}`].join("/");
        const path = [base, ...parts.slice(at + 1)].join("/");
        // One that a description calls open is open on purpose.
        if (down.has(base) || !allowed(path) || open.has(endpointShape(path))) continue;
        // One that is known was asked for already. That a description wants a sign-in for it is a Finding of its own.
        const known = state.endpoints.find((one) => one.path === path && one.seq !== undefined);
        if (known?.secured === true) continue;
        const answer =
          known === undefined ? await send({ ...plainAsk(endpoint), path, source: "seed" }) : answerOf(known);
        if (answer === null || answer.held.status >= 500) down.add(base);
        if (answer === null) continue;
        const { held } = answer;
        if (known === undefined && !isMissing(held, unknown)) await examine(answer, "seed", { secured: false });
        if (!isOfOldVersion(held, mine)) {
          ran("old_version_open");
          continue;
        }
        unread("old_version_open");
        const all = await answersEverything(path);
        if (all !== null) ran("old_version_open");
        if (all !== false) continue;
        const evidence = comparedEvidence("old_version_open", held);
        await report("old_version_open", answer, known?.source ?? "seed", evidence, (repeat) =>
          isOfOldVersion(repeat, mine),
        );
        break;
      }
    }
  }

  // --- The tests --------------------------------------------------------------------------------------------------

  const answerOf = (endpoint: Endpoint): Answer | null => {
    const held = endpoint.seq === undefined ? null : gate.held(endpoint.seq);
    return held === null ? null : { seq: endpoint.seq as number, held };
  };

  /** A record behind a number: is the next one there too, and is there none for a number that no record has? */
  async function countRecords(endpoint: Endpoint, base: Answer): Promise<void> {
    const segments = endpoint.path.split("/");
    const number = Number(segments.at(-1));
    const evidence = recordEvidence(base.held);
    if (!Number.isSafeInteger(number) || !/^\d{1,15}$/.test(segments.at(-1) as string) || evidence === null) return;
    const at = (value: number | string): string => [...segments.slice(0, -1), String(value)].join("/");
    const ask = plainAsk(endpoint);
    let neighbour = false;
    for (const other of [number + 1, number - 1]) {
      if (other < 0 || neighbour) continue;
      const answer = await send({ ...ask, path: at(other) });
      neighbour = answer !== null && isNeighbour(base.held, answer.held);
    }
    ran("records_enumerable");
    if (!neighbour) return;
    const control = await send({ ...ask, path: at(SCAN_PAYLOADS.absent) });
    if (control === null || !isAbsent(base.held, control.held)) return;
    await report("records_enumerable", base, endpoint.source, evidence, (repeat) => isSameRecord(base.held, repeat));
  }

  /**
   * What an answer to a test value shows that the plain request's did not: the error of a database (only after a
   * quote), a stack trace, a server error. The first that holds is reported.
   */
  async function judgeError(
    { endpoint }: Subject,
    answer: Answer | null,
    plain: () => Promise<GateHeld | null>,
    quoted: boolean,
  ): Promise<void> {
    if (answer === null) return;
    ran("unhandled_error");
    if (quoted) judged("database_error", answer.held);
    const names: readonly ScanFindingClass[] = quoted
      ? ["database_error", "stack_trace", "unhandled_error"]
      : ["stack_trace", "unhandled_error"];
    for (const name of names) {
      const evidence = judgeScanFinding(name, answer.held);
      if (evidence === null) continue;
      const before = await plain();
      // Without the comparison nothing is known; with the same error in it the value did nothing.
      if (before === null || judgeScanFinding(name, before) !== null) return;
      await report(name, answer, endpoint.source, evidence, (repeat) => judgeScanFinding(name, repeat) !== null);
      return;
    }
  }

  async function oddId(subject: Subject): Promise<void> {
    const { endpoint } = subject;
    const segments = endpoint.path.split("/");
    const last = segments.findLastIndex((segment) => isRecordId(segment));
    if (last === -1) return;
    const path = segments.with(last, SCAN_PAYLOADS.word).join("/");
    if (!allowed(path)) return;
    const answer = await subject.send({ ...plainAsk(endpoint), path });
    // The plain address once more: it may be the target that went down, not the value.
    await judgeError(subject, answer, async () => (await subject.send(plainAsk(endpoint), 0))?.held ?? null, false);
  }

  /** What the tests of an endpoint start from: its plain answer, or the one that account A got. */
  interface Subject {
    readonly endpoint: Endpoint;
    readonly base: Answer;
    /** Sends a test as the one who got `base`. */
    send(ask: ScanAsk, kept?: number): Promise<Answer | null>;
  }
  function subjectOf(endpoint: Endpoint): Subject | null {
    const opened = signed?.opened(endpoint) ?? null;
    if (opened !== null && signed !== null)
      return { endpoint, base: opened, send: (ask, kept) => signed.test(endpoint, ask, kept) };
    const base = endpoint.state === "answered" ? answerOf(endpoint) : null;
    return base === null ? null : { endpoint, base, send };
  }

  /** The query of a test: every parameter with its own value, its example or a plain one; `over` with test values. */
  function testQuery(endpoint: Endpoint, over: Record<string, string>): Record<string, string> {
    const query: Record<string, string> = {};
    for (const { name, value, example } of endpoint.query) query[name] = value || example || SCAN_PAYLOADS.plain;
    return { ...query, ...over };
  }

  /** Classes with a value whose test ended without an answer, or for want of requests: nothing is clean then. */
  const left = new Set<ScanFindingClass>();

  /** One request of a comparison: whether the answer should be the plain one still. */
  interface Try {
    readonly holds: boolean;
    readonly ask: ScanAsk;
    /** Paths it may lead to, beside its own. */
    readonly opens?: readonly string[];
    /** A server error (500) is an answer to it as well. 502, 503 and none are not: it may have gone down (D-478). */
    readonly mayFail?: boolean;
  }

  /**
   * Does the answer follow what is tried, one after the other? Most values end the test with the first or second
   * request. True: nothing else has to be tried on this value.
   */
  async function follows(
    name: "value_in_query" | "operator_accepted",
    { endpoint, send: ask }: Subject,
    plain: GateHeld,
    tries: readonly Try[],
  ): Promise<boolean> {
    const compared = compare(plain);
    if (compared === null) return true;
    // A calculation leads to another record: none that the Rules exclude.
    if (tries.some((one) => [one.ask.path, ...(one.opens ?? [])].some((path) => !allowed(path)))) return true;
    let other: { answer: Answer; mayFail: boolean } | null = null;
    for (const one of tries) {
      const answer = await ask(one.ask);
      const mayFail = one.mayFail === true;
      const failed = mayFail && answer?.held.status === 500;
      if (answer === null || (saysNothing(answer.held) && !failed)) {
        left.add(name);
        return false;
      }
      ran(name);
      if (!one.holds) other ??= { answer, mayFail };
      if (failed) continue;
      if (one.holds ? compared.yes(answer.held) : compared.no(answer.held)) continue;
      // A value that changes nothing, whatever it says, is not read.
      return !one.holds && compared.ignored(answer.held);
    }
    if (other === null) return false;
    const { answer, mayFail } = other;
    await report(name, answer, endpoint.source, comparedEvidence(name, answer.held), (repeat) => {
      return (mayFail && repeat.status === 500) || compared.no(repeat);
    });
    told.add(keyOf(name, endpoint.path));
    return true;
  }

  /** `yes` and `no` in the order of D-451, each with how many of its kind came before it. */
  const inOrder = <T>(make: (holds: boolean, before: number) => T): T[] =>
    CONDITION_ORDER.map((holds, n) =>
      make(holds, CONDITION_ORDER.slice(0, n).filter((other) => other === holds).length),
    );

  /**
   * Does the answer follow true and false conditions in one value (slice 58)? `at`: the request with another value in
   * its place. `opens`: the paths it may lead to.
   */
  async function conditions(
    subject: Subject,
    value: string,
    plain: GateHeld,
    ways: readonly ScanConditionWay[],
    at: (value: string) => ScanAsk,
    opens: (value: string) => readonly string[] = () => [],
  ): Promise<void> {
    for (const way of ways) {
      const pairs = scanConditions(value, way);
      const tries = inOrder((holds, before): Try => {
        const pair = pairs[before];
        const tried = (holds ? pair?.yes : pair?.no) as string;
        return { holds, ask: at(tried), opens: opens(tried) };
      });
      if (await follows("value_in_query", subject, plain, tries)) return;
    }
  }

  /** What an endpoint answers with an example in place of a value: asked for once. */
  const withExample = new Map<string, GateHeld | null>();
  async function plainWith({ endpoint, base, send: ask }: Subject, name: string, value: string) {
    const plain = plainAsk(endpoint);
    if (plain.query?.[name] === value) return base.held;
    const query = { ...plain.query, [name]: value };
    // With its other parameters: two endpoints may have one path.
    const key = JSON.stringify([endpoint.path, query]);
    const before = withExample.get(key);
    if (before !== undefined) return before;
    const held = (await ask({ ...plain, query }))?.held ?? null;
    withExample.set(key, held);
    return held;
  }

  async function conditionsInQuery(subject: Subject, name: string): Promise<void> {
    const { endpoint } = subject;
    const ask = plainAsk(endpoint);
    const at = (value: string): ScanAsk => ({ ...ask, query: { ...ask.query, [name]: value } });
    const given = ask.query?.[name];
    // Without a value the example is tried, and then the empty one: a search for nothing often gives everything.
    const values = given ? [given] : [endpoint.query.find((entry) => entry.name === name)?.example ?? "", ""];
    for (const value of new Set(values)) {
      const plain = await plainWith(subject, name, value);
      if (plain === null || compare(plain) === null) continue;
      await conditions(subject, value, plain, waysFor(value), at);
      return;
    }
  }

  /** The last number of a path. A calculation needs no character that a path does not have. */
  async function conditionsInPath(subject: Subject): Promise<void> {
    const { endpoint, base } = subject;
    const segments = endpoint.path.split("/");
    const last = segments.findLastIndex((segment) => /^\d{1,9}$/.test(segment));
    if (last === -1) return;
    const path = (value: string | number): string => segments.with(last, String(value)).join("/");
    const at = (value: string): ScanAsk => ({ ...plainAsk(endpoint), path: path(value) });
    const opens = (value: string) => {
      const [from = 0, less = 0] = value.split("-").map(Number);
      return [path(from), path(from - less)];
    };
    await conditions(subject, segments[last] as string, base.held, ["number"], at, opens);
  }

  /**
   * Does a parameter take the operators of a document database (slice 60, D-472)? `user[$eq]=…` with its own value,
   * and in turns with another one and as an operator that does not exist: a server that reads any value in brackets
   * gives its plain answer for the last one, a database fails or finds nothing. A server that does not know brackets
   * answers as without the parameter (D-477).
   */
  async function operators(subject: Subject, name: string): Promise<void> {
    const { endpoint } = subject;
    const entry = endpoint.query.find((one) => one.name === name);
    const value = entry?.value || entry?.example;
    if (!value || name.length + SCAN_OPERATORS.unknown.length + 2 > CAMPAIGN_LIMITS.queryNameMax) return;
    const plain = await plainWith(subject, name, value);
    if (plain === null) return;
    const ask = plainAsk(endpoint);
    const { [name]: _, ...others } = ask.query ?? {};
    const at = (operator: string, tried: string): ScanAsk => ({
      ...ask,
      query: { ...others, [`${name}[${operator}]`]: tried },
    });
    const other = /^\d+(?:\.\d+)?$/.test(value) ? SCAN_PAYLOADS.absent : SCAN_PAYLOADS.word;
    const tries = inOrder((holds, before): Try => {
      if (holds) return { holds, ask: at(SCAN_OPERATORS.equal, value) };
      // A database that wants a date or an identifier fails on another text.
      if (before % 2 === 0) return { holds, ask: at(SCAN_OPERATORS.equal, other), mayFail: true };
      return { holds, ask: at(SCAN_OPERATORS.unknown, value), mayFail: true };
    });
    await follows("operator_accepted", subject, plain, tries);
  }

  /** The tests that compare answers, of every endpoint that answered: conditions, and operators. */
  function planComparisons(): Record<"conditions" | "operators", PlannedTest[]> {
    const rounds: PlannedTest[][] = Array.from({ length: 1 + L.testedParamsMax }, () => []);
    const last: PlannedTest[] = [];
    const shapesDone = new Set<string>();
    for (const endpoint of state.endpoints) {
      const subject = subjectOf(endpoint);
      const names = mayQuery(state) ? endpoint.query.map((entry) => entry.name).slice(0, L.testedParamsMax) : [];
      const shape = endpointShape(endpoint.path, names);
      if (subject === null || shapesDone.has(shape)) continue;
      shapesDone.add(shape);
      const unless = (known: readonly ScanFindingClass[], test: () => Promise<void>): PlannedTest => ({
        endpoint,
        async run() {
          if (!known.some((name) => told.has(keyOf(name, endpoint.path)))) await test();
        },
      });
      const add = (round: number, test: () => Promise<void>) =>
        rounds[round]?.push(unless(["value_in_query", "database_error"], test));
      // The first parameter of every endpoint, the numbers in paths, then further parameters.
      names.forEach((name, index) => {
        add(index === 0 ? 0 : 1 + index, () => conditionsInQuery(subject, name));
        last.push(unless(["operator_accepted"], () => operators(subject, name)));
      });
      add(1, () => conditionsInPath(subject));
    }
    return { conditions: rounds.flat(), operators: last };
  }

  /** Runs the tests of one class. It is clean only if every one of them had its turn and its answers. */
  async function finish(name: ScanFindingClass, tests: readonly PlannedTest[], more = false): Promise<void> {
    // Where not one was tried, the check did not run, and says so.
    if (!(await runTests(tests)) && state.checks.has(name)) left.add(name);
    if (left.has(name) && state.checks.get(name) !== "reported") state.checks.set(name, "inconclusive");
    if (more) return;
    waiting.delete(name);
    await giveBack();
  }

  async function quote(subject: Subject, name: string): Promise<void> {
    const { endpoint } = subject;
    const query = testQuery(endpoint, {});
    const answer = await subject.send({
      path: endpoint.path,
      query: { ...query, [name]: `${query[name]}${SCAN_PAYLOADS.quote}` },
      source: endpoint.source,
    });
    if (answer !== null && QUOTE_FORMS.some((form) => answer.held.body.includes(`${query[name]}${form}`)))
      templateTests.push({ endpoint, run: () => templates(subject, name) });
    await judgeError(
      subject,
      answer,
      async () => (await subject.send({ path: endpoint.path, query, source: endpoint.source }, 0))?.held ?? null,
      true,
    );
  }

  async function reflect({ endpoint, send }: Subject): Promise<void> {
    const over = Object.fromEntries(endpoint.query.map(({ name }) => [name, SCAN_MARKER]));
    const answer = await send({ path: endpoint.path, query: testQuery(endpoint, over), source: endpoint.source });
    if (answer !== null) judged("marker_reflected", answer.held);
    const evidence = answer === null ? null : judgeScanFinding("marker_reflected", answer.held);
    if (answer === null || evidence === null) return;
    await report("marker_reflected", answer, endpoint.source, evidence, (repeat) => {
      return judgeScanFinding("marker_reflected", repeat) !== null;
    });
  }

  async function redirects({ endpoint, send }: Subject, name: string): Promise<void> {
    const query = testQuery(endpoint, { [name]: SCAN_CANARY });
    const answer = await send({ path: endpoint.path, query, source: endpoint.source });
    if (answer !== null) ran("open_redirect");
    const evidence = answer === null ? null : judgeScanFinding("open_redirect", answer.held);
    if (answer === null || evidence === null) return;
    await report("open_redirect", answer, endpoint.source, evidence, (repeat) => {
      return judgeScanFinding("open_redirect", repeat) !== null;
    });
  }

  /**
   * Does a value leave the folder that files are read from (slice 60, D-470)? What the server gives for a name it does
   * not know is asked for only when an answer shows the file.
   */
  async function files({ endpoint, base, send: ask }: Subject, name: string): Promise<void> {
    const kind = "file_outside_folder";
    const shows = (held: GateHeld) => judgeScanFinding(kind, held) !== null;
    const as = (value: string): ScanAsk => ({
      path: endpoint.path,
      query: testQuery(endpoint, { [name]: value }),
      source: endpoint.source,
    });
    for (const value of SCAN_FILE_VALUES) {
      if (told.has(keyOf(kind, endpoint.path))) return;
      const answer = await ask(as(value));
      if (answer === null || answer.held.withheld) left.add(kind);
      if (answer === null) continue;
      judged(kind, answer.held);
      const evidence = judgeScanFinding(kind, answer.held);
      if (evidence === null) continue;
      const control = await ask(as(SCAN_PAYLOADS.word), 0);
      if (control === null) left.add(kind);
      // An answer that always shows such a text read no file.
      if (control === null || shows(control.held) || shows(base.held)) return;
      await report(kind, answer, endpoint.source, evidence, shows);
      // It is there after all: only the file that was asked for first was not.
      if (endpoint.state === "missing") endpoint.state = "answered";
      else if (endpoint.signed?.state === "missing") endpoint.signed = { ...endpoint.signed, state: "opened" };
    }
  }

  /** What the file tests of an endpoint start from. That a made-up name gives 404 does not say that it is missing. */
  function readerOf(endpoint: Endpoint): Subject | null {
    const subject = subjectOf(endpoint);
    if (subject !== null || (endpoint.source !== "listed" && endpoint.source !== "description")) return subject;
    const base = answerOf(endpoint);
    if (base === null) return null;
    if (endpoint.state === "missing") return { endpoint, base, send };
    return signed !== null && endpoint.signed?.state === "missing"
      ? { endpoint, base, send: (ask, kept) => signed.test(endpoint, ask, kept) }
      : null;
  }

  function planFiles(): PlannedTest[] {
    const shapesDone = new Set<string>();
    return state.endpoints.flatMap((endpoint) => {
      const names = mayQuery(state)
        ? endpoint.query.filter(({ name, value, example }) => namesFile(name, value || example || "")).slice(0, 2)
        : [];
      const subject = names.length === 0 ? null : readerOf(endpoint);
      const shape = endpointShape(
        endpoint.path,
        endpoint.query.map((entry) => entry.name),
      );
      if (subject === null || subject.base.held.status >= 500 || shapesDone.has(shape)) return [];
      shapesDone.add(shape);
      return names.map(({ name }) => ({ endpoint, run: () => files(subject, name) }));
    });
  }

  /** Is a value that comes back run as a template first (slice 60, D-471)? */
  async function templates(subject: Subject, name: string): Promise<void> {
    const { endpoint } = subject;
    const kind = "template_evaluated";
    for (const value of SCAN_TEMPLATE_VALUES) {
      if (told.has(keyOf(kind, endpoint.path))) return;
      const query = testQuery(endpoint, { [name]: value });
      const answer = await subject.send({ path: endpoint.path, query, source: endpoint.source });
      if (answer === null || answer.held.withheld) left.add(kind);
      if (answer === null) continue;
      judged(kind, answer.held);
      const evidence = judgeScanFinding(kind, answer.held);
      if (evidence !== null)
        await report(kind, answer, endpoint.source, evidence, (repeat) => judgeScanFinding(kind, repeat) !== null);
    }
  }

  async function introspect(endpoint: Endpoint): Promise<void> {
    const query = { query: SCAN_PAYLOADS.introspection };
    const answer = await send({ path: endpoint.path, query, source: endpoint.source });
    if (answer !== null) judged("graphql_introspection", answer.held);
    const evidence = answer === null ? null : judgeScanFinding("graphql_introspection", answer.held);
    if (answer === null || evidence === null) return;
    await report("graphql_introspection", answer, endpoint.source, evidence, (repeat) => {
      return judgeScanFinding("graphql_introspection", repeat) !== null;
    });
  }

  /** Shapes of endpoints whose tests were planned. */
  const planned = new Set<string>();
  /** Templates, for each value that came back in the answer to a quote. */
  const templateTests: PlannedTest[] = [];

  /**
   * The tests of every endpoint that answered and has none yet, the most telling first: each kind for all endpoints,
   * then the next.
   */
  function plan(): PlannedTest[] {
    const kinds: PlannedTest[][] = Array.from({ length: 5 + L.testedParamsMax }, () => []);
    for (const endpoint of state.endpoints) {
      const subject = subjectOf(endpoint);
      if (subject === null) continue;
      const { base } = subject;
      // What says that something is open to anyone is tested without a sign-in only.
      const open = base.held.account === null;
      const names = endpoint.query.map((entry) => entry.name);
      const shape = endpointShape(endpoint.path, names);
      if (planned.has(shape)) continue;
      planned.add(shape);
      const add = (kind: number, run: () => Promise<void>) => kinds[kind]?.push({ endpoint, run });
      // An address that fails as it is shows nothing with a test value.
      if (base.held.status >= 500) continue;
      if (open && base.held.status === 200) add(0, () => countRecords(endpoint, base));
      if (mayQuery(state)) {
        if (open && GRAPHQL.test(endpoint.path)) add(1, () => introspect(endpoint));
        names
          .filter((name) => REDIRECT_NAME.test(name))
          .slice(0, 2)
          .forEach((name) => {
            add(3, () => redirects(subject, name));
          });
        names.slice(0, L.testedParamsMax).forEach((name, index) => {
          add(index === 0 ? 2 : 5 + index, () => quote(subject, name));
        });
        if (names.length > 0 && isPage(base.held)) add(4, () => reflect(subject));
      }
      add(5, () => oddId(subject));
    }
    return kinds.flat();
  }

  // --- The run ----------------------------------------------------------------------------------------------------

  /** Runs one part; a part that finds no room for its next request is over, the Campaign is not. False: it was cut. */
  async function part(run: () => Promise<void>): Promise<boolean> {
    try {
      await run();
      return true;
    } catch (error) {
      if (!(error instanceof NoRoom)) throw error;
      return false;
    }
  }

  /** Runs tests, each in its turn. The report names how many endpoints had one that found no room. False: some had. */
  async function runTests(tests: readonly PlannedTest[]): Promise<boolean> {
    let all = true;
    for (const { endpoint, run } of tests) {
      if (await part(run)) continue;
      state.cutShort.add(endpoint);
      all = false;
    }
    return all;
  }

  /** The part that is signed in, or null: the Campaign was given no account. */
  const signed: SignedPart | null =
    state.accounts === null
      ? null
      : createSignedPart({
          state,
          accounts: state.accounts,
          gate,
          send,
          repeat: repeatOf,
          async control(account) {
            if (!hasRoom(L.repeatsKept)) throw new NoRoom();
            const control = await gate.control(madeUpPath(), account);
            ended();
            const held = control.ok ? gate.held(control.seq) : null;
            return control.ok && held !== null ? { seq: control.seq, held } : null;
          },
          unknown: () => unknown,
          plainAsk,
          visitNew: () => visitAll(L.plainRequestsMax + SIGNED_NEW_MAX),
          async learnFrom(answer, source) {
            study(answer);
            await examine(answer, source, { secured: false });
          },
          useIds,
          ran,
          unread,
          undecided(name) {
            if (state.checks.get(name) !== "reported") state.checks.set(name, "inconclusive");
          },
          report,
        });

  const administrators = createAdministratorsPart({
    state,
    plain: answerOf,
    opened: (endpoint) => signed?.opened(endpoint) ?? null,
    // The older tests are done: what is kept for repeats is there for these (D-505).
    answersEverything: (path, account) => answersEverything(path, account, 0),
    learn,
    reported: (name, path) => told.has(keyOf(name, path)),
    ran,
    leave: (name) => void left.add(name),
    report,
  });

  try {
    for (const endpoint of deps.endpoints) learn({ ...endpoint, source: "listed", madeUp: madeUp(endpoint.path) });
    learn({ path: "/", source: "seed", guess: true });
    const front = state.endpoints.find((endpoint) => endpoint.path === "/" && endpoint.state === "known");
    await part(async () => {
      if (mayTest(state)) {
        const control = await gate.control(madeUpPath());
        ended();
        const held = control.ok ? gate.held(control.seq) : null;
        if (control.ok && held !== null) unknown = unknownOf(held, gate.redirect(control.seq));
        if (held?.headers["strict-transport-security"] !== undefined) hsts = true;
        if (!("refused" in control)) await watch(held);
      }
      if (front !== undefined) await visit(front);
      for (const path of ["/robots.txt", "/sitemap.xml"]) {
        const { answer } = await place(path);
        if (answer !== null) study(answer);
      }
    });
    await part(() => visitAll(L.plainRequestsMax, "listed"));
    if (mayTest(state)) {
      await part(findDescription);
      for (const path of SCAN_ROOT_PATHS) learn({ path, source: "seed", guess: true });
    }
    await part(() => visitAll(L.plainRequestsMax));
    if (signed !== null) {
      await part(() => signed.round("first"));
      await part(() => signed.compare("first"));
      await part(signed.tryChanged);
      heldForTokens = signed.tokensNeed();
      await part(signed.cacheable);
    }
    if (mayTest(state)) {
      await part(askOldVersions);
      await part(askFromElsewhere);
      await part(privateFiles);
      await part(operatorPages);
      await runTests(plan());
    }
    await part(() => visitAll(Number.POSITIVE_INFINITY));
    if (signed !== null) {
      await part(() => signed.round("last"));
      await part(() => signed.compare("last"));
      await part(signed.cacheable);
    }
    if (mayTest(state)) {
      // What was answered only now.
      await runTests(plan());
      // Last of all, with what the other tests left (D-452): the newer kinds after the older ones (D-476).
      const comparisons = planComparisons();
      await finish("value_in_query", comparisons.conditions);
      await finish("file_outside_folder", planFiles());
      await finish("template_evaluated", templateTests.slice(0, TEMPLATES_FIRST), true);
      await finish("operator_accepted", comparisons.operators);
      await finish("template_evaluated", templateTests.slice(TEMPLATES_FIRST));
      // After every older test: the known endpoints for administrators, with the requests that were kept for repeats
      // (D-505), and the addresses that nobody told (D-503).
      await finish("administrator_endpoint_open", administrators.tests(), true);
      administrators.guess();
      await part(() => visitAll(Number.POSITIVE_INFINITY));
      if (signed !== null) {
        await part(() => signed.round("last"));
        await part(() => signed.compare("last"));
        await part(signed.cacheable);
      }
      await finish("administrator_endpoint_open", administrators.tests(true));
      await runTests(plan());
    }
    if (signed !== null) {
      await part(signed.settle);
      // Nothing comes after them: a target that locks the account or says 429 because of them costs no other test its
      // turn (D-515).
      heldForTokens = 0;
      await part(signed.tryTokens);
      await finish("known_secret_accepted", []);
      await finish("unsigned_token_accepted", []);
    }
    ended();
    gate.end("checks_complete");
  } catch (error) {
    // The gate ended the Campaign: how is its to say.
    if (!(error instanceof Ended)) throw error;
    // Nothing more is tested: no class waits for its place, and what goes there now stays unverified.
    waiting.clear();
    while (noPlace.length > 0) {
      try {
        await giveBack();
        break;
      } catch (over) {
        if (!(over instanceof Ended)) throw over;
      }
    }
  }
}
