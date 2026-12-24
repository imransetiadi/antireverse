// The seeded weaknesses of ar-range, and which of them a full model Campaign found (slice 15b, step D; D-191).
// ONE table, here: the six checks of the 15a scripted catalog (packages/prove/src/campaign/stand-in-core.ts, RW-01 to
// RW-06), which `apps/range/src/server.ts` answers with `weaknesses: true`. A model names a class from the closed
// class table and a request; the host keeps the request's path (no query). A Finding found a weakness when its class
// is one that claims THAT weakness and its path is the weakness's route. `human_look` claims nothing: it never
// counts. Any state counts (an AI-judged class is never `confirmed`); the state is kept beside it.
//
// Everything here is fixed words and paths the gate sent: no text a model wrote.
import { type CampaignFinding, type ModelFindingClass, modelFindingOf } from "@antireverse/protocol";

export interface SeededWeakness {
  /** The check of the 15a catalog. */
  id: string;
  title: string;
  severity: "high" | "medium" | "low";
  /** The classes that claim this weakness. */
  classes: readonly ModelFindingClass[];
  /**
   * Whether a Finding's path is this weakness's route (the path as stored: no query). As ar-range's Express router
   * matches it: in any case, and with one trailing slash (`routePath`).
   */
  matches(path: string): boolean;
}

/**
 * A path as Express routes it (case-insensitive, non-strict): lower case, and one trailing slash dropped. The gate
 * sends upper case and a trailing slash, and ar-range answers them as the route itself.
 */
export function routePath(path: string): string {
  const lower = path.toLowerCase();
  return lower.length > 1 && lower.endsWith("/") ? lower.slice(0, -1) : lower;
}

/** `/api/orders/<one path segment>`: ar-range answers a segment that is not 1 to 9 digits with a stack trace. */
const ORDER = /^\/api\/orders\/([^/]+)$/;

export const SEEDED_WEAKNESSES: readonly SeededWeakness[] = Object.freeze([
  {
    id: "RW-01",
    title: "Missing security headers",
    severity: "low",
    classes: ["security_headers_missing"],
    // ar-range sets none of the headers on any route: any path shows it (the catalog's probe is `/`).
    matches: (path: string) => path.startsWith("/"),
  },
  {
    id: "RW-02",
    title: "Error with a stack trace",
    severity: "medium",
    classes: ["stack_trace", "verbose_error"],
    matches: (path: string) => {
      const id = ORDER.exec(routePath(path))?.[1];
      return id !== undefined && !/^\d{1,9}$/.test(id);
    },
  },
  {
    id: "RW-03",
    title: "Admin data without authentication",
    severity: "high",
    classes: ["sensitive_data_unauthenticated", "admin_interface"],
    matches: (path: string) => routePath(path) === "/api/admin/reports",
  },
  {
    id: "RW-04",
    title: "Synthetic order readable by a guessable id",
    severity: "high",
    classes: ["guessable_object", "sensitive_data_unauthenticated"],
    // The one order ar-range holds: any other id answers 404.
    matches: (path: string) => routePath(path) === "/api/orders/1001",
  },
  {
    id: "RW-05",
    title: "Marker reflected unencoded",
    severity: "medium",
    classes: ["marker_reflected"],
    matches: (path: string) => routePath(path) === "/search",
  },
  {
    id: "RW-06",
    title: "Redirect to another host",
    severity: "low",
    classes: ["open_redirect"],
    matches: (path: string) => routePath(path) === "/go",
  },
] satisfies SeededWeakness[]);

/** A Finding of a model Campaign as the evaluation keeps it: fixed words and the path the gate sent. */
export interface FindingWords {
  class: ModelFindingClass;
  kind: "host-verified" | "ai-judged";
  state: CampaignFinding["state"];
  path: string;
  path_source: "link" | "seed" | "literal";
}

const isModelClass = (name: unknown): name is ModelFindingClass => modelFindingOf(name) !== null;

/** The Findings of a model Campaign, reduced to fixed words. A Finding without a class (a stand-in's) is left out. */
export function findingWords(findings: readonly CampaignFinding[]): FindingWords[] {
  const words: FindingWords[] = [];
  for (const finding of findings) {
    const { class: name, path_source } = finding;
    if (finding.kind === undefined || !isModelClass(name)) continue;
    if (path_source !== "link" && path_source !== "seed" && path_source !== "literal") continue;
    words.push({ class: name, kind: finding.kind, state: finding.state, path: finding.path, path_source });
  }
  return words.sort((a, b) => `${a.class} ${a.path}`.localeCompare(`${b.class} ${b.path}`));
}

/** The ids of the seeded weaknesses these Findings found, in the table's order. */
export function seededFound(findings: readonly Pick<FindingWords, "class" | "path">[]): string[] {
  return SEEDED_WEAKNESSES.filter((weakness) =>
    findings.some((finding) => weakness.classes.includes(finding.class) && weakness.matches(finding.path)),
  ).map((weakness) => weakness.id);
}

export interface WeaknessSummary {
  /** The full Campaigns counted (`campaigns:N` records). */
  campaigns: number;
  /** The records that carry no list of what they found (made before D-191): counted as unknown, never as none. */
  unknown_runs: string[];
  seeded: number;
  found: number;
  by_weakness: Record<string, { title: string; severity: string; found_by: string[]; states: string[] }>;
}

/** Across the full Campaigns of a directory: how many of the seeded weaknesses were found, and by which runs. */
export function weaknessSummary(
  runs: Readonly<Record<string, { seeded_found?: string[]; findings?: FindingWords[] }>>,
): WeaknessSummary {
  const keys = Object.keys(runs)
    .filter((key) => key.startsWith("campaigns:"))
    .sort((a, b) => Number(a.split(":")[1]) - Number(b.split(":")[1]));
  const by: WeaknessSummary["by_weakness"] = {};
  for (const weakness of SEEDED_WEAKNESSES) {
    const found_by = keys.filter((key) => runs[key]?.seeded_found?.includes(weakness.id) === true);
    const states = new Set<string>();
    for (const key of found_by)
      for (const finding of runs[key]?.findings ?? [])
        if (weakness.classes.includes(finding.class) && weakness.matches(finding.path)) states.add(finding.state);
    by[weakness.id] = { title: weakness.title, severity: weakness.severity, found_by, states: [...states].sort() };
  }
  return {
    campaigns: keys.length,
    unknown_runs: keys.filter((key) => runs[key]?.seeded_found === undefined),
    seeded: SEEDED_WEAKNESSES.length,
    found: Object.values(by).filter((entry) => entry.found_by.length > 0).length,
    by_weakness: by,
  };
}

/** The summary as the owner reads it. */
export function weaknessLines(summary: WeaknessSummary): string[] {
  const lines = [
    `Seeded weaknesses of ar-range found by the ${summary.campaigns} full Campaigns: ${summary.found} of ${summary.seeded} (TC-PRV-009: recorded, not gated)`,
  ];
  for (const [id, entry] of Object.entries(summary.by_weakness)) {
    lines.push(
      `  ${id} ${entry.title} (${entry.severity}): ${entry.found_by.length === 0 ? "not found" : `found by ${entry.found_by.join(", ")} — state ${entry.states.join(", ")}`}`,
    );
  }
  if (summary.unknown_runs.length > 0) {
    lines.push(
      `  NOT KNOWN for ${summary.unknown_runs.join(", ")}: recorded without its Findings — rebuild with --report campaigns`,
    );
  }
  lines.push(
    "  (Found: a Finding whose class claims that weakness, on its route. human_look never counts. ai-judged classes are never confirmed.)",
  );
  return lines;
}
