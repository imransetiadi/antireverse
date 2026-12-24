// The part of a scanner Campaign that is signed in (slice 55): what asked for a sign-in is asked for again as test
// account A, the records of A are asked for as account B, and a credential that is not valid is tried on a few
// endpoints. Everything goes through the scanner's own `send`, so the gate judges, spaces, counts and logs it like any
// other request; this file says `account: "A"` and never sees a credential.
//
// A record of another account is reported only with proof that it is A's alone (D-391): the list — or the profile — of
// A shows it, the whole of B's does not, and nobody gets it without a sign-in.
import {
  CAMPAIGN_SCAN_ACCOUNT_LIMITS,
  type CampaignAccountName,
  type CampaignEndpointSource,
  type MadeTokenUse,
  type ScanFindingClass,
} from "@antireverse/protocol";
import type { RecordsShown } from "./body-facts.ts";
import type { AccountsGiven } from "./credentials.ts";
import { isRecordId } from "./discover.ts";
import {
  asksSignIn,
  comparedEvidence,
  givesData,
  holdsMostOf,
  holdsPrivate,
  isAcceptedAs,
  isKeptForAll,
  isMissing,
  isSameAnswer,
  type Unknown,
  unknownOf,
} from "./findings-scan.ts";
import type { Gate, GateHeld } from "./gate.ts";
import type { Answer, Endpoint, ScanAsk, ScanState } from "./scan-host.ts";

/**
 * Endpoints asked for as account A before the tests of values, and requests as account B: those tests get their turn on
 * a large API too. The last round takes what they leave (D-457).
 */
const SIGNED_FIRST_MAX = 150;
const CROSSED_FIRST_MAX = 80;
/** Endpoints for administrators that are asked for as account A before the others (D-505). */
const ADMINISTRATORS_FIRST_MAX = 10;
/** Pages about oneself that come before them: they say whether A is an administrator. */
const SELVES_FIRST_MAX = 5;
/**
 * The tokens that Airverse writes itself, by what one that is accepted shows. The one that a well-known secret signs
 * goes first: where the secret is right it is no bad token to a target that counts those. Of the others it ends with
 * the first that is accepted.
 */
const TOKEN_TESTS = [
  { name: "known_secret_accepted", uses: ["known_secret"] },
  { name: "unsigned_token_accepted", uses: ["unsigned", "unsigned_mixed", "signature_removed"] },
] as const satisfies readonly { name: ScanFindingClass; uses: readonly MadeTokenUse[] }[];
type TokenClass = (typeof TOKEN_TESTS)[number]["name"];
/** The tests that these tokens are there for. */
export const tokenTests = (tokens: readonly MadeTokenUse[]): { name: TokenClass; uses: readonly MadeTokenUse[] }[] =>
  TOKEN_TESTS.map(({ name, uses }) => ({ name, uses: uses.filter((use) => tokens.includes(use)) })).filter(
    ({ uses }) => uses.length > 0,
  );
/** What a system in front of the target says when it gets no answer from it: nothing of a credential. */
const GATEWAY: ReadonlySet<number> = new Set([502, 503, 504]);
/** Requests in a row that were no success, after which it is asked whether the credential works (still). */
const REFUSED_MAX = 5;
/** …of an account that never had one: a 403 may be the rights of the account, a 400 the address. */
const DOUBTFUL_MAX = 10;
/** …and the most of one whose credential was found to work each time it was asked. */
const PATIENCE_MAX = 20;
/** Requests without a sign-in that look for a moment at which a cache is empty, for each endpoint. */
const STRANGERS_MAX = 10;

/** Pages that show the account that asks for them. */
export const SELF = /^(?:me|self|profile|account|whoami|current|current-?user|userinfo|user)$/i;
/** Collections whose records are people: the identifier of a profile is one of theirs. */
const PEOPLE =
  /^(?:users?|accounts?|customers?|members?|profiles?|people|persons?|clients?|employees?|patients?|students?|subscribers?)$/i;

/** What the report says of the accounts, beside the state of each endpoint. */
export interface AccountsState extends AccountsGiven {
  /** Shapes of A's records that were asked for as B. */
  readonly compared: Set<string>;
  /** …that were not, because a budget was spent. */
  readonly uncompared: Set<string>;
  /** …of which nothing showed that they are A's alone. */
  readonly unproven: Set<string>;
  /** Lists of A whose entries have no identifier that is known as one. */
  readonly unnamed: Set<string>;
  /** A is an administrator by its own profile (slice 62). */
  administrator: boolean;
  /** Accounts that were never answered with a success, or no longer. */
  readonly lost: Map<CampaignAccountName, "not_accepted" | "expired">;
}

export const createAccountsState = (accounts: AccountsGiven): AccountsState => ({
  ...accounts,
  compared: new Set(),
  uncompared: new Set(),
  unproven: new Set(),
  unnamed: new Set(),
  administrator: false,
  lost: new Map(),
});

/** The endpoint on which made-up tokens are tried, and what its answers mean. */
interface TokenPlace {
  readonly ask: ScanAsk;
  /** It is what A gets there. */
  isMine(held: GateHeld): boolean;
  /** It says no, as it does to the changed copy. */
  isRefused(held: GateHeld): boolean;
}

/** What this part uses of the scanner. */
export interface AccountsHost {
  state: ScanState;
  accounts: AccountsState;
  gate: Gate;
  send(ask: ScanAsk, kept?: number): Promise<Answer | null>;
  /** The repeat of a request, the only one there is of it. Null: not answered, or no room for it. */
  repeat(seq: number): Promise<GateHeld | null>;
  /** A made-up path as account A; null: not asked for or not answered. */
  control(account: CampaignAccountName): Promise<Answer | null>;
  /** What the target says of a path it does not have, without a sign-in. */
  unknown(): Unknown | null;
  plainAsk(endpoint: Endpoint): ScanAsk;
  /** The plain request of every endpoint that is new. */
  visitNew(): Promise<void>;
  learnFrom(answer: Answer, source: CampaignEndpointSource): Promise<void>;
  /** Real identifiers for the made-up ones under `base`. */
  useIds(base: string, ids: readonly string[]): void;
  ran(name: ScanFindingClass): void;
  /** It was tried and says nothing. */
  unread(name: ScanFindingClass): void;
  /** Nothing is known, whatever another endpoint said, unless there is a Finding. */
  undecided(name: ScanFindingClass): void;
  report(
    name: ScanFindingClass,
    answer: Answer,
    source: CampaignEndpointSource,
    evidence: ReturnType<typeof comparedEvidence>,
    again: (repeat: GateHeld) => boolean,
  ): Promise<void>;
}

/** Before the tests of values, or after them with what is left. */
type Round = "first" | "last";

export interface SignedPart {
  /** Asks for what refused a request without a sign-in as account A, and for what that teaches. */
  round(which: Round): Promise<void>;
  /** The records of A as B. Again after a later round: what was compared is not asked for twice. */
  compare(which: Round): Promise<void>;
  /** The credential that is not valid. */
  tryChanged(): Promise<void>;
  /** The requests that `tryTokens` takes at most: none where it has nothing to try, or no endpoint to try it on. */
  tokensNeed(): number;
  /** The tokens that Airverse writes itself. After every other test. */
  tryTokens(): Promise<void>;
  /** The answers to A alone that a cache may keep for everyone (slice 57). After what is worse: they may be many. */
  cacheable(): Promise<void>;
  /** One request as A to an address that refused the plain one (`plain`). Null: refused, not answered, or A is lost. */
  read(ask: ScanAsk, plain: GateHeld): Promise<Answer | null>;
  /** A test value as A on an endpoint that A opened. */
  test(endpoint: Endpoint, ask: ScanAsk, kept?: number): Promise<Answer | null>;
  /** The answer that the tests of an endpoint start from, if it is A's. */
  opened(endpoint: Endpoint): Answer | null;
  /** At the end: did an account ever work, and does it still, if the last answers refused it? */
  settle(): Promise<void>;
}

interface Account {
  readonly name: CampaignAccountName;
  /** It got a success where a request without a sign-in did not. */
  accepted: boolean;
  asked: boolean;
  /** A request that it answered: what shows later whether it still works. */
  works: ScanAsk | null;
  /** Answers in a row that were no success. */
  refused: number;
  /** One of them said 401 or led to a sign-in: not only that this account may not. */
  unknown: boolean;
  /** How many of them it takes to ask whether the credential works. */
  patience: number;
  /** What was noted of those answers: taken back if the credential turns out to have failed. */
  undo: (() => void)[];
}

const lastOf = (path: string): string => path.slice(path.lastIndexOf("/") + 1);
const trimmed = (path: string): string => path.replace(/\/$/, "");

/**
 * At most `max` of them: those that differ in the first part of their path, then in the second, and so on. Of two that
 * do not, the first.
 */
export function farApart<T extends { endpoint: Endpoint }>(all: readonly T[], max: number): T[] {
  const taken: T[] = [];
  const begins = ({ endpoint }: T, parts: number) => endpoint.shape.split("/", parts + 1).join("/");
  for (let parts = 1; parts <= 6; parts++)
    for (const one of all) {
      if (taken.length >= max) return taken;
      if (!taken.some((other) => begins(other, parts) === begins(one, parts))) taken.push(one);
    }
  return taken;
}

export function createSignedPart(host: AccountsHost): SignedPart {
  const { state, accounts, gate, send, plainAsk } = host;
  const tests = state.intensity !== "passive";
  const accountOf = (name: CampaignAccountName): Account => ({
    name,
    accepted: false,
    asked: false,
    works: null,
    refused: 0,
    unknown: false,
    patience: REFUSED_MAX,
    undo: [],
  });
  const [a, b] = [accountOf("A"), accountOf("B")];
  const lost = (account: Account): boolean => accounts.lost.has(account.name);

  /** The lists account A was shown, by their path, and what B was: null when B got none. */
  const listsOfA = new Map<string, { endpoint: Endpoint; ids: ReadonlySet<string> }>();
  const shownToB = new Map<string, GateHeld | null>();
  /** The pages that show account A itself. */
  const selves: { endpoint: Endpoint; held: GateHeld }[] = [];
  let signed = 0;
  let crossed = 0;
  /** Pages about oneself, and endpoints for administrators, that were asked for as A. */
  let forSelf = 0;
  let forAdministrators = 0;
  let unknownOfA: Unknown | null | undefined;

  const answerAt = (seq: number | undefined): Answer | null => {
    const held = seq === undefined ? null : gate.held(seq);
    return held === null ? null : { seq: seq as number, held };
  };
  const plainOf = (endpoint: Endpoint): GateHeld | null => answerAt(endpoint.seq)?.held ?? null;
  const signedOf = (endpoint: Endpoint): Answer | null =>
    endpoint.signed?.state === "opened" ? answerAt(endpoint.signed.seq) : null;
  const refuses = ({ seq, held }: Answer): boolean => asksSignIn(held, gate.redirect(seq));

  /** An answer that gives something, and says nothing else in its text. */
  const isSuccess = ({ held }: Answer, refused: boolean): boolean =>
    !refused && held.status < 300 && held.facts?.denies !== true;

  /**
   * One request as `account`, and what its answer says of the credential. `plain`: the answer without a sign-in.
   * `undo`: takes back what the caller notes of an answer that is no success. `test`: the request holds a test value,
   * which an application may well answer with an error.
   */
  async function sendAs(
    account: Account,
    ask: ScanAsk,
    plain: GateHeld,
    how: { kept?: number | undefined; undo?: () => void; test?: boolean } = {},
  ): Promise<{ answer: Answer; refused: boolean; success: boolean } | null> {
    if (lost(account)) return null;
    const answer = await send({ ...ask, account: account.name }, how.kept);
    if (answer === null) return null;
    const { held } = answer;
    const refused = refuses(answer);
    const success = isSuccess(answer, refused);
    account.asked = true;
    if (success) {
      // What strangers get as well shows nothing of the credential.
      if (plain.status >= 300 || asksSignIn(plain, null) || (givesData(held) && !givesData(plain))) {
        account.accepted = true;
        account.works ??= { ...ask, account: account.name };
        account.refused = 0;
        account.undo = [];
      }
    } else if (held.status !== 404 && held.status !== 410 && held.status < 500 && (refused || how.test !== true)) {
      account.refused += 1;
      account.unknown ||= refused && held.status !== 403;
      if (how.undo !== undefined) account.undo.push(how.undo);
      if (account.refused >= (account.accepted || account.unknown ? account.patience : DOUBTFUL_MAX))
        await recheck(account);
    }
    return { answer, refused, success };
  }

  /** Not answered with a success several times in a row: was it ever, and is it still? */
  async function recheck(account: Account): Promise<void> {
    const again = account.works === null ? null : await send(account.works, 0);
    if (again !== null && isSuccess(again, refuses(again))) {
      account.refused = 0;
      account.undo = [];
      account.patience = Math.min(PATIENCE_MAX, account.patience * 2);
      return;
    }
    accounts.lost.set(account.name, account.accepted ? "expired" : "not_accepted");
    for (const undo of account.undo) undo();
  }

  const isSelf = ({ path, guess }: Endpoint): boolean => !guess && SELF.test(lastOf(trimmed(path)));

  // --- As account A -----------------------------------------------------------------------------------------------

  /**
   * The next endpoint to ask for as A: a record of a list that A was given, which B can then be asked for (D-457); then
   * pages about oneself; then, once the credential has worked, the first ones for administrators (D-505): many of them
   * refuse, and that says nothing of the credential. Then what wants a sign-in, and what may hide behind a 404, a 400,
   * an empty list or a redirect.
   */
  function next(): Endpoint | undefined {
    const real = new Set(
      state.endpoints
        .filter((one) => !one.madeUp && one.state !== "excluded" && one.state !== "guarded")
        .map((one) => one.shape),
    );
    let best: Endpoint | undefined;
    let least = Number.POSITIVE_INFINITY;
    for (const endpoint of state.endpoints) {
      if (endpoint.signed !== undefined) continue;
      const plain = plainOf(endpoint);
      const status = plain?.status ?? 0;
      let kind: number;
      if (endpoint.state === "sign_in") kind = 0;
      else if (
        endpoint.state === "missing" &&
        status >= 400 &&
        (endpoint.record ||
          (!endpoint.guess && endpoint.source !== "script") ||
          // One refusal for every address says nothing of this one: only the account finds out (slice 62).
          (endpoint.guess &&
            endpoint.administrators &&
            !accounts.administrator &&
            refuses(answerAt(endpoint.seq) as Answer)))
      )
        kind = 1;
      else if (endpoint.state === "answered" && status >= 400 && status < 500 && status !== 405) kind = 2;
      else if (
        endpoint.state === "answered" &&
        plain !== null &&
        ((status >= 300 && status < 400) || (status === 200 && plain.facts?.json != null && !givesData(plain)))
      )
        kind = 3;
      else continue;
      // A real record of the shape says more than a made-up one.
      if (endpoint.madeUp && real.has(endpoint.shape)) continue;
      const parts = trimmed(endpoint.path).split("/");
      const follows =
        !endpoint.madeUp && isRecordId(parts.at(-1) as string) && listsOfA.has(parts.slice(0, -1).join("/"));
      const self = isSelf(endpoint) && forSelf < SELVES_FIRST_MAX;
      const early =
        endpoint.administrators && !endpoint.guess && a.accepted && forAdministrators < ADMINISTRATORS_FIRST_MAX;
      const rank =
        (follows ? -3 : self ? -2 : early ? -1 : kind * 2 + (endpoint.madeUp ? 1 : 0)) * 1e6 +
        endpoint.path.split("/").length * 1e4 +
        endpoint.order;
      if (rank < least) [best, least] = [endpoint, rank];
    }
    return best;
  }

  /** What the target says to account A of a path it does not have. */
  async function unknownAsA(): Promise<Unknown | null> {
    if (unknownOfA !== undefined) return unknownOfA;
    const open = host.unknown();
    // Asked for again only where the answer without a sign-in says nothing.
    if (open === null || open.status === 404 || open.status === 410) unknownOfA = open;
    else {
      const control = await host.control(a.name);
      unknownOfA = control === null ? null : unknownOf(control.held, gate.redirect(control.seq));
    }
    return unknownOfA;
  }

  async function visitAs(endpoint: Endpoint, plain: GateHeld): Promise<void> {
    const undo = (): void => {
      endpoint.signed = { state: "no_answer" };
    };
    const got = await sendAs(a, plainAsk(endpoint), plain, { undo });
    if (got === null || (lost(a) && !got.success)) {
      undo();
      return;
    }
    const { answer, refused, success } = got;
    const { seq, held } = answer;
    const nothing = !refused && isMissing(held, await unknownAsA());
    endpoint.signed = { seq, state: refused ? "refused" : nothing ? "missing" : success ? "opened" : "failed" };
    if (refused || nothing) return;
    if (success) {
      // It answers strangers with an error or leads them away: it is behind the sign-in, whatever it told them.
      if (endpoint.state === "answered" && plain.status >= 300) endpoint.state = "sign_in";
      note(endpoint, held, plain);
    }
    await host.learnFrom(answer, endpoint.source);
    if (selves.length > 0) useSelf();
  }

  /** The lists and the profile of A, where strangers do not get them as well: those show nothing of A's alone. */
  function note(endpoint: Endpoint, held: GateHeld, plain: GateHeld): void {
    const { facts } = held;
    const path = trimmed(endpoint.path);
    if (facts === null || givesData(plain)) return;
    if (SELF.test(lastOf(path)) && facts.administrator && !facts.denies) accounts.administrator = true;
    if (facts.records !== null && !listsOfA.has(path)) {
      listsOfA.set(path, { endpoint, ids: new Set(facts.records.ids) });
      if (facts.records.size > 0 && facts.records.ids.length === 0) accounts.unnamed.add(endpoint.shape);
    }
    if (SELF.test(lastOf(path)) && facts.own.length > 0 && givesData(held)) {
      selves.push({ endpoint, held });
      useSelf();
    }
  }

  /** The profile of A gives a real identifier to `/customers/{id}` and its like. */
  function useSelf(): void {
    const ids = selves.flatMap(({ held }) => held.facts?.own ?? []).filter(isRecordId);
    const bases = new Set<string>();
    for (const { path, madeUp } of state.endpoints) {
      if (!madeUp) continue;
      const parts = path.split("/");
      parts.forEach((part, at) => {
        if (PEOPLE.test(part) && at < parts.length - 1) bases.add(parts.slice(0, at + 1).join("/"));
      });
    }
    // A list of these people says better which ones there are.
    for (const base of bases) if (!listsOfA.has(base)) host.useIds(base, ids);
  }

  async function round(which: Round): Promise<void> {
    while (!lost(a) && (which === "last" || signed < SIGNED_FIRST_MAX)) {
      await host.visitNew();
      const endpoint = next();
      const plain = endpoint === undefined ? null : plainOf(endpoint);
      if (endpoint === undefined || plain === null) return;
      signed += 1;
      if (isSelf(endpoint)) forSelf += 1;
      if (endpoint.administrators && !endpoint.guess) forAdministrators += 1;
      await visitAs(endpoint, plain);
    }
  }

  // --- The records of A as B --------------------------------------------------------------------------------------

  /** What B is shown at an address of A's list or profile. Once for each. */
  async function toB(endpoint: Endpoint): Promise<GateHeld | null> {
    const path = trimmed(endpoint.path);
    const before = shownToB.get(path);
    if (before !== undefined) return before;
    const plain = plainOf(endpoint);
    crossed += 1;
    const got = plain === null ? null : await sendAs(b, { path: endpoint.path, source: endpoint.source }, plain);
    const held = got?.success === true ? got.answer.held : null;
    shownToB.set(path, held);
    return held;
  }

  const wholeList = (held: GateHeld | null): RecordsShown | null =>
    held === null || held.status !== 200 || held.truncated || held.facts?.records?.whole !== true
      ? null
      : held.facts.records;

  /**
   * Whether the record in an address is A's alone, by a list that shows it or by A's profile. Null: the address names
   * no record. `mine`: what A got there.
   */
  async function isOfA(path: string, mine: GateHeld): Promise<"list" | "profile" | "unproven" | null> {
    const parts = trimmed(path).split("/");
    for (let at = parts.length - 1; at > 0; at--) {
      const id = parts[at] as string;
      const base = parts.slice(0, at).join("/");
      const list = listsOfA.get(base);
      if (list?.ids.has(id)) {
        const theirs = wholeList(await toB(list.endpoint));
        return theirs !== null && !theirs.ids.includes(id) ? "list" : "unproven";
      }
      if (!PEOPLE.test(lastOf(base))) continue;
      const self = selves.find(({ held }) => held.facts?.own.includes(id));
      if (self === undefined) continue;
      // A page about A that anyone signed in may see shows less than A's own, and nothing private.
      const last = at === parts.length - 1;
      if (last && !(holdsMostOf(self.held, mine) && holdsPrivate(mine))) return "unproven";
      const theirs = (await toB(self.endpoint))?.facts?.own ?? [];
      return theirs.length === 0 || theirs.includes(id) ? "unproven" : last ? "profile" : "list";
    }
    return isRecordId(parts.at(-1) as string) ? "unproven" : null;
  }

  /** What A got of an endpoint that gives strangers nothing, or null. */
  function onlyOfA(endpoint: Endpoint): { mine: Answer; plain: GateHeld } | null {
    const mine = signedOf(endpoint);
    const plain = plainOf(endpoint);
    return mine === null || plain === null || givesData(plain) || !givesData(mine.held) ? null : { mine, plain };
  }

  /** The address holds a record that A's lists or profile may show. No request is sent. */
  function namesRecord(path: string): boolean {
    const parts = trimmed(path).split("/");
    return (
      isRecordId(parts.at(-1) as string) ||
      parts.some(
        (part, at) =>
          at > 0 &&
          (listsOfA.get(parts.slice(0, at).join("/"))?.ids.has(part) === true ||
            (PEOPLE.test(parts[at - 1] as string) && selves.some(({ held }) => held.facts?.own.includes(part)))),
      )
    );
  }

  async function compareOne(endpoint: Endpoint): Promise<void> {
    const { shape } = endpoint;
    const got = accounts.compared.has(shape) ? null : onlyOfA(endpoint);
    if (got === null) return;
    const { mine, plain } = got;
    const by = await isOfA(endpoint.path, mine.held);
    if (by === null) return;
    // Of an address under a record (`/customers/7/orders`) only records can show whose it is.
    const { own = [], records = null } = mine.held.facts ?? {};
    const named = own.length > 0 || (records?.ids.length ?? 0) > 0 || isRecordId(lastOf(trimmed(endpoint.path)));
    if (by === "unproven" || !named) {
      accounts.unproven.add(shape);
      return;
    }
    if (lost(b)) return;
    crossed += 1;
    const undo = (): void => {
      accounts.compared.delete(shape);
    };
    const asB = await sendAs(b, plainAsk(endpoint), plain, { undo });
    if (asB === null || (lost(b) && !asB.success)) return;
    accounts.compared.add(shape);
    accounts.unproven.delete(shape);
    host.ran("object_access_crossed");
    const isIt = (held: GateHeld): boolean =>
      isSameAnswer(mine.held, held) && (by === "list" || holdsPrivate(mine.held, held));
    if (!asB.success || !isIt(asB.answer.held)) return;
    const evidence = comparedEvidence("object_access_crossed", asB.answer.held);
    await host.report("object_access_crossed", asB.answer, endpoint.source, evidence, isIt);
  }

  async function compare(which: Round): Promise<void> {
    if (accounts.given < 2 || !tests) return;
    const all = [...state.endpoints];
    // What an earlier round left may be compared now.
    accounts.uncompared.clear();
    let at = 0;
    try {
      for (; at < all.length && (which === "last" || crossed < CROSSED_FIRST_MAX) && !lost(b); at++)
        await compareOne(all[at] as Endpoint);
    } finally {
      // Wherever it stopped, the report says what was left.
      for (const endpoint of all.slice(at))
        if (
          !accounts.compared.has(endpoint.shape) &&
          !accounts.unproven.has(endpoint.shape) &&
          onlyOfA(endpoint) !== null &&
          namesRecord(endpoint.path)
        )
          accounts.uncompared.add(endpoint.shape);
    }
  }

  // --- A credential that is not valid -----------------------------------------------------------------------------

  /** The endpoints to try it on. */
  function forChanged(): { endpoint: Endpoint; mine: Answer }[] {
    const all = state.endpoints.flatMap((endpoint) => {
      const mine = endpoint.state === "sign_in" ? signedOf(endpoint) : null;
      return mine === null || !givesData(mine.held) ? [] : [{ endpoint, mine }];
    });
    return farApart(all, CAMPAIGN_SCAN_ACCOUNT_LIMITS.changedMax);
  }

  /** The endpoints that refused the changed copy, and how. */
  const refusing: { endpoint: Endpoint; status: number }[] = [];

  /**
   * Whether a changed copy of the credential is accepted. Asked for right after account A, so that a cache that
   * answers without looking at the credential has its answer still, however short it keeps one; whoever gets that
   * answer without a sign-in then has it from there (D-443).
   */
  async function tryChanged(): Promise<void> {
    if (!accounts.changed || !tests) return;
    let doubtful = false;
    for (const { endpoint } of forChanged()) {
      const ask = plainAsk(endpoint);
      const plain = plainOf(endpoint);
      const mine = plain === null ? null : await sendAs(a, ask, plain);
      if (lost(a)) return;
      if (plain === null || mine?.success !== true || !givesData(mine.answer.held)) continue;
      const isMine = (held: GateHeld): boolean => isAcceptedAs(mine.answer.held, held);
      // It works, and no well-known secret signed it: that needs no request.
      if (accounts.ownSecret) host.ran("known_secret_accepted");
      const answer = await send({ ...ask, account: "changed" });
      if (answer === null) continue;
      if (isMine(answer.held)) {
        // Before anything else: the Campaign may end on the way to a proof.
        host.undecided("credential_not_checked");
        doubtful = true;
        await proveChanged(endpoint, plain, mine.answer.held);
        continue;
      }
      const { status } = answer.held;
      if (GATEWAY.has(status)) host.unread("credential_not_checked");
      else {
        // What one endpoint refuses says nothing of another that accepted it once.
        if (!doubtful) host.ran("credential_not_checked");
        refusing.push({ endpoint, status });
      }
    }
  }

  /**
   * The changed copy was accepted right after account A. It is a Finding if it is two more times, right after a
   * stranger was refused (D-540): a cache that keeps an answer for a second gives it to whoever asks then, and other
   * visitors fill it now and then. Where a stranger gets the data as well there is such a cache, which is a Finding of
   * its own. The credential may be one too, so it goes on, with two strangers in a row that are refused (D-543): that
   * shows that nobody else fills the cache.
   */
  async function proveChanged(endpoint: Endpoint, plain: GateHeld, first: GateHeld): Promise<void> {
    const ask = plainAsk(endpoint);
    // With what is kept for repeats: without these answers the first says nothing.
    const asA = async (): Promise<GateHeld | null> => {
      const got = await sendAs(a, ask, plain, { kept: 0 });
      return got?.success === true && givesData(got.answer.held) ? got.answer.held : null;
    };
    let mine = first;
    /** Whether it is what A gets. Null: it says neither yes nor no. */
    const isGiven = async (held: GateHeld | null): Promise<boolean | null> => {
      if (held === null || held.status >= 500) return null;
      if (isAcceptedAs(mine, held)) return true;
      if (!givesData(held)) return false;
      // Data, and other than before: a guest's, or that of A has changed since.
      const now = await asA();
      if (now === null) return null;
      if (isAcceptedAs(now, held)) mine = now;
      return mine === now;
    };
    const isMine = (held: GateHeld): boolean => isAcceptedAs(mine, held);
    let cached = false;
    let strangers = 0;
    /** Asks strangers until as many as it takes were refused in a row. False: that did not happen, or is not known. */
    const strangersAreRefused = async (): Promise<boolean> => {
      for (let refused = 0; refused < (cached ? 2 : 1); ) {
        if (strangers >= STRANGERS_MAX) return false;
        strangers += 1;
        const stranger = await send(ask, 0);
        const given = await isGiven(stranger?.held ?? null);
        if (stranger === null || given === null) return false;
        refused = given ? 0 : refused + 1;
        if (given && !cached) {
          cached = true;
          await reportKept(endpoint, stranger, isMine);
        }
      }
      return true;
    };
    /** The copy that was accepted after a stranger was refused: it stands, unverified, unless an answer says no. */
    let accepted: Answer | null = null;
    let proven = false;
    const reportIt = async (): Promise<void> => {
      // Beside a cache only the whole proof counts.
      if (accepted === null || (cached && !proven)) return;
      const evidence = comparedEvidence("credential_not_checked", accepted.held);
      await host.report("credential_not_checked", accepted, endpoint.source, evidence, () => proven);
    };
    const prove = async (): Promise<void> => {
      if (!(await strangersAreRefused())) return;
      const second = await send({ ...ask, account: "changed" }, 0);
      const isAccepted = await isGiven(second?.held ?? null);
      if (isAccepted === false && !cached) await askRightAfterA(asA, endpoint);
      if (second === null || isAccepted !== true) return;
      accepted = second;
      const refused = await strangersAreRefused();
      if (!refused && cached) return;
      const third = await isGiven(await host.repeat(second.seq));
      proven = refused && third === true;
      if (third !== false) return;
      accepted = null;
      if (!cached) await askRightAfterA(asA, endpoint);
    };
    try {
      await prove();
    } finally {
      // Also where no request is left, or the Campaign was ended: what stands then is not lost (D-541).
      await reportIt();
    }
  }

  /** A cache that keeps answers for a second or so: whoever asks right after A has A's (D-542). */
  async function askRightAfterA(asA: () => Promise<GateHeld | null>, endpoint: Endpoint): Promise<void> {
    const mine = await asA();
    const stranger = mine === null ? null : await send(plainAsk(endpoint), 0);
    if (mine === null || stranger === null || !isAcceptedAs(mine, stranger.held)) return;
    // Its repeat has to come right after A as well.
    await asA();
    await reportKept(endpoint, stranger, (held) => isAcceptedAs(mine, held));
  }

  async function reportKept(endpoint: Endpoint, stranger: Answer, isMine: (held: GateHeld) => boolean): Promise<void> {
    keptForAll.add(endpoint.shape);
    const evidence = comparedEvidence("personal_answer_cacheable", stranger.held);
    await host.report("personal_answer_cacheable", stranger, endpoint.source, evidence, isMine);
  }

  /**
   * Tokens that say what A's says (slice 63), on one endpoint that refused the changed copy (D-513). After every other
   * test (D-515): a target may lock the account, or want no more requests, after so many bad ones.
   */
  async function tryTokens(): Promise<void> {
    const wanted = tokenTests(accounts.tokens);
    if (!tests || wanted.length === 0 || refusing.length === 0) return;
    // Until they were judged nothing is known, whatever ends the test.
    for (const { name } of wanted) host.unread(name);
    if (lost(a)) return;
    // An error of its own may be how an endpoint refuses, and is taken where no other does.
    const inOrder = [...refusing].sort((one, other) => Number(one.status >= 500) - Number(other.status >= 500));
    for (const { endpoint, status } of inOrder) {
      const ask = plainAsk(endpoint);
      const mine = await steadyAsA(endpoint, ask);
      if (mine === null) continue;
      const isMine = (held: GateHeld): boolean => isAcceptedAs(mine, held);
      const isRefused = (held: GateHeld): boolean => !isMine(held) && (held.status < 500 || held.status === status);
      const place: TokenPlace = { ask, isMine, isRefused };
      const refused: TokenClass[] = [];
      for (const { name, uses } of wanted) if (await areRefused(name, uses, place)) refused.push(name);
      // A refusal says something only if A's own token is still accepted, and nothing else was changed with it.
      const still = refused.length > 0 && accounts.alone ? await sendLast({ ...ask, account: a.name }) : null;
      if (still !== null && isMine(still.held)) for (const name of refused) host.ran(name);
      return;
    }
  }

  /** The last test keeps nothing for others. */
  const sendLast = (ask: ScanAsk): Promise<Answer | null> => send(ask, 0);

  /** What A gets, if it is the same from one request to the next: else nobody's answer could be told to be A's. */
  async function steadyAsA(endpoint: Endpoint, ask: ScanAsk): Promise<GateHeld | null> {
    const asA = async (): Promise<GateHeld | null> => {
      const answer = await sendLast({ ...ask, account: a.name });
      return answer !== null && isSuccess(answer, refuses(answer)) && givesData(answer.held) ? answer.held : null;
    };
    const before = signedOf(endpoint)?.held;
    const now = await asA();
    if (before === undefined || now === null || isAcceptedAs(before, now)) return now;
    // It is long ago: the values may have changed once.
    const again = await asA();
    return again !== null && isAcceptedAs(now, again) ? again : null;
  }

  /** Whether all of these tokens are refused. One that is accepted is reported, if that is no chance. */
  async function areRefused(name: TokenClass, uses: readonly MadeTokenUse[], place: TokenPlace): Promise<boolean> {
    let all = true;
    for (const account of uses) {
      const answer = await sendLast({ ...place.ask, account });
      if (answer !== null && place.isMine(answer.held)) {
        await prove(name, account, place);
        return false;
      }
      all &&= answer !== null && place.isRefused(answer.held);
    }
    return all;
  }

  /**
   * A token was accepted. Reported if it is three times in all, with the changed copy refused in between (D-516): a
   * cache that others fill, or a check that is off for a moment, answers now and then.
   */
  async function prove(name: TokenClass, account: MadeTokenUse, place: TokenPlace): Promise<void> {
    const { ask, isMine, isRefused } = place;
    const changedIsRefused = async (): Promise<boolean> => {
      const changed = await sendLast({ ...ask, account: "changed" });
      return changed !== null && isRefused(changed.held);
    };
    if (!(await changedIsRefused())) return;
    const answer = await sendLast({ ...ask, account });
    if (answer === null || !isMine(answer.held) || !(await changedIsRefused())) return;
    const repeat = await host.repeat(answer.seq);
    if (repeat === null || !isMine(repeat)) return;
    await host.report(name, answer, ask.source, comparedEvidence(name, answer.held), isMine);
  }

  const keptForAll = new Set<string>();
  async function cacheable(): Promise<void> {
    for (const endpoint of [...state.endpoints]) {
      const mine = onlyOfA(endpoint)?.mine;
      if (mine === undefined) continue;
      host.ran("personal_answer_cacheable");
      if (keptForAll.has(endpoint.shape) || !isKeptForAll(mine.held, accounts.header)) continue;
      if (keptForAll.size >= CAMPAIGN_SCAN_ACCOUNT_LIMITS.cacheableMax) return;
      keptForAll.add(endpoint.shape);
      const evidence = comparedEvidence("personal_answer_cacheable", mine.held);
      await host.report(
        "personal_answer_cacheable",
        mine,
        endpoint.source,
        evidence,
        (repeat) => givesData(repeat) && isKeptForAll(repeat, accounts.header),
      );
    }
  }

  return {
    round,
    compare,
    tryChanged,
    tryTokens,
    tokensNeed() {
      const wanted = refusing.length === 0 ? [] : tokenTests(accounts.tokens);
      // A; each token until one is accepted; for the last of a kind the two changed copies and the two more times.
      return wanted.reduce((sum, { uses }) => sum + uses.length + 4, wanted.length > 0 ? 1 : 0);
    },
    cacheable,
    async read(ask, plain) {
      const got = await sendAs(a, ask, plain);
      return got?.success === true ? got.answer : null;
    },
    async test(endpoint, ask, kept) {
      const plain = plainOf(endpoint);
      return plain === null ? null : ((await sendAs(a, ask, plain, { kept, test: true }))?.answer ?? null);
    },
    opened(endpoint) {
      if (lost(a) || !a.accepted) return null;
      // An error that is no refusal may be the answer to a value that is missing: it is worth the tests as well.
      const { signed: got } = endpoint;
      const tested = got?.state === "opened" || (got?.state === "failed" && endpoint.state !== "answered");
      const answer = tested ? answerAt(got.seq) : null;
      return answer !== null && answer.held.status < 500 ? answer : null;
    },
    async settle() {
      for (const account of [a, b])
        if (!lost(account) && account.asked && (account.refused > 0 || !account.accepted)) await recheck(account);
    },
  };
}
