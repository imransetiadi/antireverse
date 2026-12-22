// The detection replay's numbers, judged (ticket 33): against the targets of TC-RDR-002 and against the recorded
// baseline. The replay counts (tests/e2e/replay/) and the gate judges those counts itself, with the baseline file of
// its own checkout: what the replay says of itself decides nothing.

/** The rule packs a replay has to measure. tests/e2e/detection-replay.test.ts holds them to the corpus and SDD §11. */
export const DETECTION_PACKS = [
  "credential-stuffing",
  "scraping",
  "enumeration",
  "api-probing",
  "fake-accounts",
  "replayed-request",
  "canary-use",
  "known-exploit",
  "clone",
  "tampered-client",
] as const;
export type DetectionPack = (typeof DETECTION_PACKS)[number];

/** PRD G3, QASUITE TC-RDR-002. Per cent. */
export const DETECTION_TARGETS = { recall: 95, falsePositiveRate: 0.1 } as const;
/** With fewer benign sessions than this, one false positive is over the target and none says little. */
export const MIN_BENIGN_SESSIONS = 1_000;

/** Attack sessions as "found/all". */
export type Share = `${number}/${number}`;

export interface PackCounts {
  /** Per attack variant: the sessions a rule of the pack found, of all. */
  variants: Record<string, Share>;
  /** Benign sessions that a rule of the pack could have flagged. */
  benign: number;
  /** Of those, the flagged ones, by persona. */
  flagged: Record<string, number>;
}
export interface DetectionCounts {
  corpusVersion: number;
  packs: Record<string, PackCounts>;
}
export interface DetectionBaseline extends DetectionCounts {
  /** The entry of the decision log that accepts these numbers. */
  decision: string;
  /** YYYY-MM-DD. */
  recorded: string;
}

export const DETECTION_BASELINE = "tools/gate/baselines/detection-replay.json";

const share = (text: Share) => text.split("/").map(Number) as [found: number, sessions: number];
const sum = (numbers: readonly number[]) => numbers.reduce((a, b) => a + b, 0);

/** A pack's two numbers. Both are rounded against us: 94.99 is not 95, and 0.101 is over 0.1. */
export function rates(pack: PackCounts) {
  const shares = Object.values(pack.variants).map(share);
  const found = sum(shares.map(([n]) => n));
  const sessions = sum(shares.map(([, n]) => n));
  const falsePositives = sum(Object.values(pack.flagged));
  return {
    found,
    sessions,
    recall: sessions === 0 ? 0 : Math.floor((found * 1_000) / sessions) / 10,
    falsePositives,
    falsePositiveRate: pack.benign === 0 ? 0 : Math.ceil((falsePositives * 10_000) / pack.benign) / 100,
  };
}

/** What the packs miss of the targets; empty: nothing. A pack that was not measured misses them. */
export function misses(counts: DetectionCounts): string[] {
  return DETECTION_PACKS.flatMap((id) => {
    const pack = counts.packs[id];
    if (pack === undefined) return [`${id}: not measured`];
    const { recall, falsePositiveRate } = rates(pack);
    const { recall: least, falsePositiveRate: most } = DETECTION_TARGETS;
    return [
      ...(recall < least ? [`${id}: recall ${recall} % < ${least} %`] : []),
      ...(pack.benign < MIN_BENIGN_SESSIONS ? [`${id}: only ${pack.benign} benign sessions could show a mistake`] : []),
      ...(falsePositiveRate > most ? [`${id}: false positives ${falsePositiveRate} % > ${most} %`] : []),
    ];
  });
}

/**
 * What is worse than the baseline, and what is better, variant by variant and persona by persona: one gain does not
 * hide one loss. A better number asks for a new baseline in the same change: otherwise a later fall back to the old
 * one would pass. Another set of sessions is no comparison, and counts as worse.
 */
export function compare(counts: DetectionCounts, baseline: DetectionBaseline): { worse: string[]; better: string[] } {
  const worse: string[] = [];
  const better: string[] = [];
  if (counts.corpusVersion !== baseline.corpusVersion) {
    worse.push(`the baseline is of corpus version ${baseline.corpusVersion}, the run of ${counts.corpusVersion}`);
    return { worse, better };
  }
  for (const id of new Set([...DETECTION_PACKS, ...Object.keys(counts.packs), ...Object.keys(baseline.packs)])) {
    const was = baseline.packs[id];
    const is = counts.packs[id];
    if (was === undefined || is === undefined) {
      worse.push(`${id}: not in the ${was === undefined ? "baseline" : "run"}`);
      continue;
    }
    for (const name of new Set([...Object.keys(was.variants), ...Object.keys(is.variants)])) {
      const [before, after] = [was.variants[name], is.variants[name]];
      if (before === after) continue;
      const line = `${id}: ${name}: found ${before ?? "–"} → ${after ?? "–"}`;
      const same = before !== undefined && after !== undefined && share(before)[1] === share(after)[1];
      (same && share(after)[0] > share(before)[0] ? better : worse).push(line);
    }
    if (is.benign !== was.benign) worse.push(`${id}: benign sessions ${was.benign} → ${is.benign}`);
    for (const persona of new Set([...Object.keys(was.flagged), ...Object.keys(is.flagged)])) {
      const [before, after] = [was.flagged[persona] ?? 0, is.flagged[persona] ?? 0];
      if (before === after) continue;
      (after < before ? better : worse).push(`${id}: flagged ${persona}: ${before} → ${after}`);
    }
  }
  return { worse, better };
}
