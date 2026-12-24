// The part of a scanner Campaign that looks at endpoints for administrators (slice 62): one that answers anybody, or
// test account A, which is meant to be an ordinary user. What is for administrators is told by a part of the address
// or by the API's own description (D-500); a few usual addresses are asked for although nobody told them (D-501).
//
// Reported only with data in the answer, where a made-up address beside it gives none as the same account, and not for
// A where A's own profile names an administrator's role (D-502).
import {
  apiStart,
  CAMPAIGN_SCAN_LIMITS,
  type CampaignAccountName,
  type CampaignEndpointSource,
  namesAdministrators,
  type ScanFindingClass,
} from "@antireverse/protocol";
import { isRecordId } from "./discover.ts";
import { comparedEvidence, givesData, HEALTH, unreadableFor } from "./findings-scan.ts";
import type { GateHeld } from "./gate.ts";
import { farApart, SELF } from "./scan-accounts.ts";
import type { Answer, Endpoint, PlannedTest, ScanState } from "./scan-host.ts";

const NAME = "administrator_endpoint_open" satisfies ScanFindingClass;
/** Starts of the API under which addresses are guessed, and collections whose name is tried there. */
const STARTS_MAX = 2;
const COLLECTIONS_MAX = 3;

/** What this part uses of the scanner. */
export interface AdministratorsHost {
  state: ScanState;
  /** The answer to the plain request. */
  plain(endpoint: Endpoint): Answer | null;
  /** What test account A got, where it was let in. */
  opened(endpoint: Endpoint): Answer | null;
  /** Whether a made-up address beside `path` is answered with data: null when that is not known. */
  answersEverything(path: string, account: CampaignAccountName | null): Promise<boolean | null>;
  learn(found: { path: string; source: CampaignEndpointSource; guess: true }): void;
  /** Whether class `name` was reported for the shape of `path`. */
  reported(name: ScanFindingClass, path: string): boolean;
  ran(name: ScanFindingClass): void;
  /** Something of class `name` stays unknown: the check is not clean. */
  leave(name: ScanFindingClass): void;
  report(
    name: ScanFindingClass,
    answer: Answer,
    source: CampaignEndpointSource,
    evidence: ReturnType<typeof comparedEvidence>,
    again: (repeat: GateHeld) => boolean,
  ): Promise<void>;
}

export interface AdministratorsPart {
  /**
   * A test for each answer that is to be judged. Again later: what had its turn is not judged twice. `last`: nothing
   * more will be asked for, and what was not is unknown.
   */
  tests(last?: boolean): PlannedTest[];
  /** Learns the usual addresses that nobody told. */
  guess(): void;
}

export function createAdministratorsPart(host: AdministratorsHost): AdministratorsPart {
  const { state } = host;
  /** Answers that were judged, by the number of their request. */
  const judged = new Set<number>();
  let findings = 0;

  /** The answers that somebody got who may be no administrator: anybody's first, then those of account A. */
  function answers(endpoint: Endpoint): { endpoint: Endpoint; answer: Answer; account: CampaignAccountName | null }[] {
    if (!endpoint.administrators) return [];
    const plain = endpoint.state === "answered" || endpoint.state === "sign_in" ? host.plain(endpoint) : null;
    const mine = state.accounts?.administrator === true ? null : host.opened(endpoint);
    return [
      ...(plain === null ? [] : [{ endpoint, answer: plain, account: null }]),
      ...(mine === null ? [] : [{ endpoint, answer: mine, account: "A" as const }]),
    ].filter(({ answer }) => !judged.has(answer.seq));
  }

  async function judge({ endpoint, answer, account }: ReturnType<typeof answers>[number]): Promise<void> {
    const { path } = endpoint;
    // That the declared sign-in is not enforced says it already.
    const told = host.reported("declared_auth_missing", path) || host.reported(NAME, path);
    if (!told && findings < CAMPAIGN_SCAN_LIMITS.administratorsMax) {
      // Of `/v1/admin` itself the addresses below it say whether one page stands at all of them.
      const bare = path.replace(/\/$/, "").split("/").length === apiStart(path).split("/").length + 1;
      const all = await host.answersEverything(bare ? `${path.replace(/\/$/, "")}/x` : path, account);
      if (all === null) host.leave(NAME);
      else if (!all) {
        findings += 1;
        await host.report(NAME, answer, endpoint.source, comparedEvidence(NAME, answer.held), givesData);
      }
    }
    judged.add(answer.seq);
  }

  function tests(last = false): PlannedTest[] {
    const known = state.endpoints.some(
      (endpoint) =>
        endpoint.administrators &&
        !endpoint.guess &&
        endpoint.state === "sign_in" &&
        (endpoint.signed === undefined || state.accounts?.administrator === true),
    );
    if (last && known && state.accounts !== null) host.leave(NAME);
    const open = state.endpoints.flatMap((endpoint) =>
      answers(endpoint).filter(({ answer }) => {
        host.ran(NAME);
        if (unreadableFor(NAME, answer.held, { secured: false })) host.leave(NAME);
        // A list without a record may be all that others than administrators are shown.
        if (givesData(answer.held) && answer.held.facts?.records?.size !== 0) {
          endpoint.gave = true;
          return true;
        }
        judged.add(answer.seq);
        return false;
      }),
    );
    return farApart(open, open.length).map((one) => ({ endpoint: one.endpoint, run: () => judge(one) }));
  }

  function guess(): void {
    /** The endpoints that are there, by the start of their API: `/api/v1`. */
    const starts = new Map<string, string[]>();
    for (const { path, state: how, guess: guessed } of state.endpoints) {
      if (guessed || (how !== "answered" && how !== "sign_in") || path === "/") continue;
      const start = apiStart(path);
      const [name = ""] = path.slice(start.length + 1).split("/");
      const names = starts.get(start) ?? [];
      starts.set(start, names);
      names.push(name);
    }
    const most = [...starts].sort(([, one], [, other]) => other.length - one.length).slice(0, STARTS_MAX);
    for (const [start, names] of most) {
      const collections = [...new Set(names)].filter(
        (name) =>
          /^[A-Za-z][\w-]*$/.test(name) &&
          name !== "users" &&
          !isRecordId(name) &&
          !SELF.test(name) &&
          !HEALTH.test(`/${name}`) &&
          !namesAdministrators(`${start}/${name}`),
      );
      // Not `/admin` itself: where names of people stand there, it is one of them (D-508).
      for (const name of ["users", ...collections.slice(0, COLLECTIONS_MAX)])
        host.learn({ path: `${start}/admin/${name}`, source: "seed", guess: true });
    }
  }

  return { tests, guess };
}
