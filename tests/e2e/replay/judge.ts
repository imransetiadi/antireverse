// From what the replay saw to the two numbers of TC-RDR-002, and the comparison with a baseline. Pure.
import type { DetectionRuleKey } from "@antireverse/protocol";
import { PACK_IDS, PACKS, type Pack, type Target } from "./corpus.ts";

export interface AttackOutcome {
  pack: Pack;
  variant: string;
  target: Target;
  /** The rules of the Incidents that opened while the session ran. */
  rules: readonly DetectionRuleKey[];
}
export interface BenignOutcome {
  persona: string;
  /** The rules of the Incidents that cover a request of the session. */
  rules: readonly DetectionRuleKey[];
}

export interface PackResult {
  sessions: number;
  /** Sessions a rule of the pack found. */
  found: number;
  /** Sessions any rule at all opened an Incident for: noticed, perhaps under another name. */
  noticed: number;
  /** Per cent, rounded down to one decimal: 94.99 is not 95. */
  recall: number;
  /** Benign sessions that an Incident of one of the pack's rules covers. */
  falsePositives: number;
  /** Per cent of all benign sessions, rounded up to two decimals. */
  falsePositiveRate: number;
  /** Per variant: found / sessions. */
  variants: Record<string, string>;
}
export interface ReplayResult {
  corpusVersion: number;
  benignSessions: number;
  /** Benign sessions with a false positive, by persona. */
  benignFlagged: Record<string, number>;
  packs: Record<Pack, PackResult>;
}

/** PRD G3, QASUITE TC-RDR-002. */
export const TARGETS = { recall: 95, falsePositiveRate: 0.1 } as const;

const floor1 = (part: number, whole: number) => (whole === 0 ? 0 : Math.floor((part * 1_000) / whole) / 10);
const ceil2 = (part: number, whole: number) => (whole === 0 ? 0 : Math.ceil((part * 10_000) / whole) / 100);

export function judge(
  corpusVersion: number,
  attacks: readonly AttackOutcome[],
  benign: readonly BenignOutcome[],
): ReplayResult {
  const packs = {} as Record<Pack, PackResult>;
  for (const pack of PACK_IDS) {
    const rules: readonly DetectionRuleKey[] = PACKS[pack].rules;
    const own = (outcome: { rules: readonly DetectionRuleKey[] }) => outcome.rules.some((rule) => rules.includes(rule));
    const sessions = attacks.filter((attack) => attack.pack === pack);
    const variants: Record<string, string> = {};
    for (const name of new Set(sessions.map((s) => (s.target === "plain" ? `${s.variant} (no Rule)` : s.variant)))) {
      const of = sessions.filter((s) => (s.target === "plain" ? `${s.variant} (no Rule)` : s.variant) === name);
      variants[name] = `${of.filter(own).length}/${of.length}`;
    }
    const found = sessions.filter(own).length;
    const falsePositives = benign.filter(own).length;
    packs[pack] = {
      sessions: sessions.length,
      found,
      noticed: sessions.filter((session) => session.rules.length > 0).length,
      recall: floor1(found, sessions.length),
      falsePositives,
      falsePositiveRate: ceil2(falsePositives, benign.length),
      variants,
    };
  }
  const benignFlagged: Record<string, number> = {};
  for (const { persona, rules } of benign) {
    if (rules.length > 0) benignFlagged[persona] = (benignFlagged[persona] ?? 0) + 1;
  }
  return { corpusVersion, benignSessions: benign.length, benignFlagged, packs };
}

/** What a pack misses of the targets; empty: nothing. */
export function misses(result: ReplayResult): string[] {
  return PACK_IDS.flatMap((pack) => {
    const { recall, falsePositiveRate, sessions } = result.packs[pack];
    const out: string[] = [];
    if (sessions === 0 || recall < TARGETS.recall) out.push(`${pack}: recall ${recall} % < ${TARGETS.recall} %`);
    if (falsePositiveRate > TARGETS.falsePositiveRate) {
      out.push(`${pack}: false positives ${falsePositiveRate} % > ${TARGETS.falsePositiveRate} %`);
    }
    return out;
  });
}

export interface ReplayBaseline {
  decision: string;
  /** YYYY-MM-DD. */
  recorded: string;
  corpusVersion: number;
  benignSessions: number;
  packs: Record<Pack, { recall: number; falsePositives: number }>;
}

export const baselineOf = (result: ReplayResult, decision: string, recorded: string): ReplayBaseline => ({
  decision,
  recorded,
  corpusVersion: result.corpusVersion,
  benignSessions: result.benignSessions,
  packs: Object.fromEntries(
    PACK_IDS.map((pack) => [
      pack,
      { recall: result.packs[pack].recall, falsePositives: result.packs[pack].falsePositives },
    ]),
  ) as ReplayBaseline["packs"],
});

/**
 * What is worse than the baseline, and what is better. A better number asks for a new baseline in the same change:
 * otherwise a later fall back to the old one would pass.
 */
export function compare(result: ReplayResult, baseline: ReplayBaseline): { worse: string[]; better: string[] } {
  const worse: string[] = [];
  const better: string[] = [];
  if (result.corpusVersion !== baseline.corpusVersion || result.benignSessions !== baseline.benignSessions) {
    worse.push(
      `the baseline is of corpus version ${baseline.corpusVersion} with ${baseline.benignSessions} benign sessions, the run of ${result.corpusVersion} with ${result.benignSessions}`,
    );
    return { worse, better };
  }
  for (const pack of PACK_IDS) {
    const was = baseline.packs[pack];
    const is = result.packs[pack];
    if (was === undefined) {
      worse.push(`${pack}: not in the baseline`);
      continue;
    }
    if (is.recall !== was.recall) {
      (is.recall < was.recall ? worse : better).push(`${pack}: recall ${was.recall} % → ${is.recall} %`);
    }
    if (is.falsePositives !== was.falsePositives) {
      (is.falsePositives > was.falsePositives ? worse : better).push(
        `${pack}: false positives ${was.falsePositives} → ${is.falsePositives}`,
      );
    }
  }
  return { worse, better };
}
