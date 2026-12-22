// From what the replay saw to the counts of TC-RDR-002, and to what the command prints. Pure. What the counts mean —
// targets, rates, comparison with the baseline — is the release gate's to say (tools/gate/src/detection.ts).
import type { DetectionRuleKey } from "@antireverse/protocol";
import {
  compare,
  type DetectionBaseline,
  type DetectionCounts,
  misses,
  type PackCounts,
  rates,
} from "../../../tools/gate/src/detection.ts";
import { PACK_IDS, PACKS, type Pack, type Step, type Target } from "./corpus.ts";

export interface AttackOutcome {
  pack: Pack;
  variant: string;
  target: Target;
  /** The rules of the Incidents that opened while the session ran. */
  rules: readonly DetectionRuleKey[];
}
export interface BenignOutcome {
  persona: string;
  target: Target;
  /** The pack the session was made to test, if it was made for one. */
  madeFor?: Pack | undefined;
  /** What the session sent: a report of a page can raise no rule about requests, and the other way round. */
  kinds: readonly Step["kind"][];
  /** The rules of the Incidents that cover a step of the session. */
  rules: readonly DetectionRuleKey[];
}

export interface ReplayCounts extends DetectionCounts {
  packs: Record<Pack, PackCounts>;
}

export function count(
  corpusVersion: number,
  attacks: readonly AttackOutcome[],
  benign: readonly BenignOutcome[],
): ReplayCounts {
  const packs = {} as Record<Pack, PackCounts>;
  for (const pack of PACK_IDS) {
    const { rules, evidence, on } = PACKS[pack] as (typeof PACKS)[Pack] & { rules: readonly DetectionRuleKey[] };
    const own = (outcome: { rules: readonly DetectionRuleKey[] }) => outcome.rules.some((rule) => rules.includes(rule));

    const tally = new Map<string, { found: number; sessions: number }>();
    for (const attack of attacks) {
      if (attack.pack !== pack) continue;
      const name = attack.target === "plain" ? `${attack.variant} (no Rule)` : attack.variant;
      const { found, sessions } = tally.get(name) ?? { found: 0, sessions: 0 };
      tally.set(name, { found: found + (own(attack) ? 1 : 0), sessions: sessions + 1 });
    }
    const variants: PackCounts["variants"] = {};
    for (const [name, { found, sessions }] of tally) variants[name] = `${found}/${sessions}`;

    // Only the sessions that could have been flagged: a rate over all of them would look better than it is.
    const able = benign.filter(
      (outcome) =>
        rules.length > 0 &&
        outcome.kinds.includes(evidence) &&
        (on as readonly Target[]).includes(outcome.target) &&
        (outcome.madeFor === undefined || outcome.madeFor === pack || own(outcome)),
    );
    const flagged: PackCounts["flagged"] = {};
    for (const outcome of able) if (own(outcome)) flagged[outcome.persona] = (flagged[outcome.persona] ?? 0) + 1;
    packs[pack] = { variants, benign: able.length, flagged };

    const elsewhere = benign.find((outcome) => own(outcome) && !able.includes(outcome));
    if (elsewhere !== undefined) {
      throw new Error(`${pack} flagged a session it was said to be unable to flag: ${elsewhere.persona}`);
    }
  }
  return { corpusVersion, packs };
}

/** Attack sessions that opened an Incident of any rule at all, per pack: noticed, perhaps under another name. */
export const noticed = (attacks: readonly AttackOutcome[], pack: Pack): number =>
  attacks.filter((attack) => attack.pack === pack && attack.rules.length > 0).length;

/**
 * What the command prints and how it exits. 1: the counts are not the baseline's. Worse is a regression, better asks
 * for a new baseline in the same change.
 */
export function report(
  counts: ReplayCounts,
  attacks: readonly AttackOutcome[],
  baseline: DetectionBaseline,
): { lines: string[]; exitCode: 0 | 1 } {
  const lines: string[] = [];
  for (const pack of PACK_IDS) {
    const { variants, benign, flagged } = counts.packs[pack];
    const { found, sessions, recall, falsePositives, falsePositiveRate } = rates(counts.packs[pack]);
    lines.push(
      `${pack}: recall ${recall} % (${found} of ${sessions} found, ${noticed(attacks, pack)} noticed by any rule), false positives ${falsePositiveRate} % (${falsePositives} of ${benign} benign sessions)`,
      ...Object.entries(variants).map(([name, found]) => `    ${found}  ${name}`),
      ...Object.entries(flagged).map(([persona, n]) => `    flagged: ${n} × ${persona}`),
    );
  }
  const { worse, better } = compare(counts, baseline);
  lines.push(
    ...misses(counts).map((line) => `under the target  ${line}`),
    ...worse.map((line) => `WORSE THAN THE BASELINE  ${line}`),
    ...better.map((line) => `better: record it with --write-baseline <decision>  ${line}`),
    `GATE-RESULT ${JSON.stringify(counts)}`,
  );
  return { lines, exitCode: worse.length + better.length > 0 ? 1 : 0 };
}

/** The decision that accepts a new baseline, from the command line; null: no baseline is written. */
export function newBaselineDecision(args: readonly string[]): string | null {
  if (args.length === 0) return null;
  const [flag, decision, ...rest] = args;
  if (flag !== "--write-baseline" || decision === undefined || !/^D-\d+$/.test(decision) || rest.length > 0) {
    throw new Error("Usage: npm run detection-replay [-- --write-baseline D-<number of the decision in MEMORY.md>]");
  }
  return decision;
}
