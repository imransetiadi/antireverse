// Judges the security scans of CI (slice 31a): secrets in the git history (gitleaks), our own code (CodeQL) and the
// container images (Grype). One committed list holds every finding a person looked at and accepted, with the reason;
// a finding that is not in it fails (Jev one_reviewed_list 0.94). Entries name the rule, the file and a SHA-256 of
// the matched text — no line and no commit, which change with every edit and every squash merge.
//
// This file and scan-cli.ts run on plain Node (type stripping) before any `npm ci`: they import nothing but Node.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

export const ACCEPTED_FILE = "tools/gate/baselines/scan-accepted.json";
const SCHEMA = "airverse.scan-accepted/1";
/** Grype's ratings that are neither listed nor failed. Anything else that is not High or Critical is not rated yet. */
const LOWER = ["negligible", "low", "medium"];
/** CodeQL gives each security query a CVSS-like number; High starts at 7.0. */
const HIGH = 7;

export interface AcceptedSecret {
  rule: string;
  file: string;
  /** Of the secret itself, as gitleaks reports it; of the path for a file that is a finding by its name. */
  sha256: string;
  reason: string;
}
export interface AcceptedCode {
  rule: string;
  file: string;
  /** Of the reported source line, trimmed. */
  sha256: string;
  /** How many such lines of the file are accepted: one more of the same is a new finding. */
  count: number;
  reason: string;
}
export interface AcceptedImage {
  vulnerability: string;
  package: string;
  reason: string;
}
export interface Accepted {
  secrets: AcceptedSecret[];
  code: AcceptedCode[];
  images: AcceptedImage[];
}

export interface Verdict {
  ok: boolean;
  /** For the log and the job summary. Never holds a secret. */
  lines: string[];
}

type Json = Record<string, unknown>;
const isObject = (value: unknown): value is Json =>
  typeof value === "object" && value !== null && !Array.isArray(value);
const text = (value: unknown): string => (typeof value === "string" ? value : "");
const sha256 = (value: string): string => createHash("sha256").update(value).digest("hex");
const plural = (n: number, one: string, many = `${one}s`): string => `${n} ${n === 1 ? one : many}`;

const FIELDS = {
  secrets: ["rule", "file", "sha256", "reason"],
  code: ["rule", "file", "sha256", "count", "reason"],
  images: ["vulnerability", "package", "reason"],
} as const;

/** The committed list, or an error that names the entry: a list that is half understood would accept too much. */
export function parseAccepted(value: unknown): Accepted {
  if (!isObject(value) || value.schema !== SCHEMA) throw new Error(`${ACCEPTED_FILE}: the schema is not ${SCHEMA}`);
  for (const key of Object.keys(value))
    if (key !== "schema" && !(key in FIELDS)) throw new Error(`${ACCEPTED_FILE}: unknown list ${key}`);
  for (const [list, fields] of Object.entries(FIELDS)) {
    const entries = value[list];
    if (!Array.isArray(entries)) throw new Error(`${ACCEPTED_FILE}: ${list} is not a list`);
    const seen = new Set<string>();
    entries.forEach((entry: unknown, i) => {
      const at = `${ACCEPTED_FILE}: ${list}[${i}]`;
      if (!isObject(entry)) throw new Error(`${at} is not an object`);
      for (const key of Object.keys(entry))
        if (!(fields as readonly string[]).includes(key)) throw new Error(`${at}: unknown field ${key}`);
      for (const key of fields) {
        if (key === "count") {
          if (!Number.isInteger(entry.count) || (entry.count as number) < 1)
            throw new Error(`${at}: count is not a whole number of 1 or more`);
        } else if (text(entry[key]).trim() === "") throw new Error(`${at}: ${key} is missing`);
      }
      if ("sha256" in entry && !/^[0-9a-f]{64}$/.test(text(entry.sha256))) throw new Error(`${at}: bad sha256`);
      const id = JSON.stringify(fields.filter((f) => f !== "reason" && f !== "count").map((f) => entry[f]));
      if (seen.has(id)) throw new Error(`${at} is there twice`);
      seen.add(id);
    });
  }
  return value as unknown as Accepted;
}

export function loadAccepted(root: string): Accepted {
  return parseAccepted(JSON.parse(readFileSync(join(root, ACCEPTED_FILE), "utf8")));
}

const toAccept = (entry: Json): string =>
  `    to accept it, with a reason: ${JSON.stringify({ ...entry, reason: "" })}`;

/** The JSON report of `gitleaks git`, made without --redact (its values are hashed here and never printed). */
export function judgeSecrets(report: unknown, accepted: Accepted): Verdict {
  if (!Array.isArray(report)) throw new Error("not a gitleaks report: a list is expected");
  const listed = new Map(accepted.secrets.map((e) => [JSON.stringify([e.rule, e.file, e.sha256]), e]));
  const used = new Set<string>();
  const fresh: string[] = [];
  for (const leak of report as unknown[]) {
    if (!isObject(leak) || !text(leak.RuleID) || !text(leak.File) || typeof leak.Secret !== "string")
      throw new Error("not a gitleaks report: an entry lacks RuleID, File or Secret");
    if (leak.Secret === "REDACTED") throw new Error("the gitleaks report is redacted: its values cannot be told apart");
    // A key file that is known by its name (a .p12) comes with no value: its path stands for it.
    const found = { rule: text(leak.RuleID), file: text(leak.File), sha256: sha256(leak.Secret || text(leak.File)) };
    const id = JSON.stringify([found.rule, found.file, found.sha256]);
    if (listed.has(id)) used.add(id);
    else
      fresh.push(
        `NEW  ${found.rule} at ${found.file}:${leak.StartLine} (commit ${text(leak.Commit).slice(0, 7) || "none"})`,
        toAccept(found),
      );
  }
  const stale = [...listed].filter(([id]) => !used.has(id)).map(([, e]) => e);
  const blind = listed.size > 0 && used.size === 0;
  return {
    ok: fresh.length === 0 && !blind,
    lines: [
      `Secrets: ${plural(fresh.length / 2, "new finding")}, ${report.length - fresh.length / 2} accepted.`,
      ...(fresh.length > 0
        ? ["A real key must be revoked where it was issued: it stays in the public history whatever is deleted now."]
        : []),
      ...fresh,
      ...(blind ? ["None of the accepted findings was found: the scan did not read the whole history."] : []),
      ...(blind ? [] : stale.map((e) => `can go: the entry ${e.rule} in ${e.file} matches nothing (${e.reason})`)),
    ],
  };
}

interface CodeFinding {
  rule: string;
  file: string;
  line: number;
  /** Null when the report does not say. */
  severity: number | null;
  message: string;
}

function codeFindings(sarif: unknown): CodeFinding[] {
  const runs = isObject(sarif) && Array.isArray(sarif.runs) ? (sarif.runs as unknown[]) : [];
  if (runs.length === 0) throw new Error("not a SARIF report with a run in it");
  return runs.flatMap((run) => {
    if (!isObject(run) || !isObject(run.tool) || !Array.isArray(run.results))
      throw new Error("not a SARIF report: a run lacks its tool or its results");
    const components = [run.tool.driver, ...(Array.isArray(run.tool.extensions) ? run.tool.extensions : [])];
    const severity = new Map<string, number>();
    for (const component of components) {
      if (!isObject(component) || !Array.isArray(component.rules)) continue;
      for (const rule of component.rules as unknown[]) {
        if (!isObject(rule) || !isObject(rule.properties)) continue;
        const value = Number.parseFloat(text(rule.properties["security-severity"]));
        if (Number.isFinite(value)) severity.set(text(rule.id), value);
      }
    }
    return (run.results as unknown[]).map((result): CodeFinding => {
      const r = result as {
        ruleId?: string;
        message?: { text?: string };
        locations?: { physicalLocation?: { artifactLocation?: { uri?: string }; region?: { startLine?: number } } }[];
      };
      const place = r.locations?.[0]?.physicalLocation;
      const rule = text(r.ruleId);
      const file = text(place?.artifactLocation?.uri);
      if (!rule || !file) throw new Error("not a SARIF report: a result lacks its rule or its file");
      return {
        rule,
        file,
        line: place?.region?.startLine ?? 1,
        severity: severity.get(rule) ?? null,
        message: text(r.message?.text).replace(/\s+/g, " "),
      };
    });
  });
}

/** The SARIF files of CodeQL, against the checkout they were made from (`root`). */
export function judgeCode(reports: readonly unknown[], accepted: Accepted, root: string): Verdict {
  if (reports.length === 0) throw new Error("no SARIF report");
  const all = reports.flatMap(codeFindings);
  const serious = all.filter((f) => f.severity === null || f.severity >= HIGH);
  const lower = all.filter((f) => f.severity !== null && f.severity < HIGH);
  const lineOf = (f: CodeFinding): string => {
    const line = readFileSync(join(root, decodeURIComponent(f.file)), "utf8")
      .split("\n")
      [f.line - 1]?.trim();
    // Every empty line has the same hash: accepting one would accept them all.
    if (!line) throw new Error(`${f.rule} at ${f.file}:${f.line}: the checkout has no such line`);
    return line;
  };
  const groups = new Map<string, { rule: string; file: string; sha256: string; findings: CodeFinding[] }>();
  for (const finding of serious) {
    const hash = sha256(lineOf(finding));
    const id = JSON.stringify([finding.rule, finding.file, hash]);
    const group = groups.get(id) ?? { rule: finding.rule, file: finding.file, sha256: hash, findings: [] };
    group.findings.push(finding);
    groups.set(id, group);
  }
  const lines: string[] = [];
  let fresh = 0;
  let known = 0;
  const allowed = new Map(accepted.code.map((e) => [JSON.stringify([e.rule, e.file, e.sha256]), e]));
  for (const [id, group] of groups) {
    const count = allowed.get(id)?.count ?? 0;
    if (group.findings.length <= count) {
      known += group.findings.length;
      continue;
    }
    fresh += group.findings.length - count;
    known += count;
    for (const f of group.findings)
      lines.push(`NEW  ${f.rule} (${f.severity ?? "severity unknown"}) at ${f.file}:${f.line}: ${f.message}`);
    if (count > 0) lines.push(`    ${count} of these ${group.findings.length} equal lines are accepted`);
    const { rule, file, sha256: hash } = group;
    lines.push(toAccept({ rule, file, sha256: hash, count: group.findings.length }));
  }
  const stale = [...allowed].filter(([id, e]) => (groups.get(id)?.findings.length ?? 0) < e.count);
  for (const [id, e] of stale) {
    const n = groups.get(id)?.findings.length ?? 0;
    lines.push(
      n === 0
        ? `STALE  the entry ${e.rule} in ${e.file} matches nothing: delete it (${e.reason})`
        : `STALE  the entry ${e.rule} in ${e.file} accepts ${e.count} lines and only ${n} match: lower its count`,
    );
  }
  const byRule = new Map<string, number>();
  for (const f of lower) byRule.set(f.rule, (byRule.get(f.rule) ?? 0) + 1);
  return {
    ok: fresh === 0 && stale.length === 0,
    lines: [
      `Own code: ${plural(fresh, "new High or Critical finding")}, ${known} accepted, ${lower.length} below High.`,
      ...lines,
      ...[...byRule].sort().map(([rule, n]) => `below High, not failing: ${rule} × ${n}`),
    ],
  };
}

/** Grype's JSON reports, one per image. High and Critical ones with a fix fail; without a fix they are counted. */
export function judgeImage(reports: readonly unknown[], accepted: Accepted): Verdict & { unfixed: number } {
  if (reports.length === 0) throw new Error("no Grype report");
  const fixable = new Map<string, { id: string; name: string; line: string }>();
  const unfixed = new Map<string, string>();
  const unrated = new Map<string, string>();
  for (const report of reports) {
    if (!isObject(report) || !Array.isArray(report.matches) || !isObject(report.source))
      throw new Error("not a Grype report of an image");
    if (!isObject(report.distro) || !text(report.distro.name))
      throw new Error("Grype found no Linux distribution in the image: it did not read its layers");
    for (const match of report.matches as unknown[]) {
      const m = match as {
        vulnerability?: { id?: string; severity?: string; fix?: { state?: string; versions?: string[] } };
        artifact?: { name?: string; version?: string };
      };
      const id = text(m.vulnerability?.id);
      const name = text(m.artifact?.name);
      const severity = text(m.vulnerability?.severity);
      if (!id || !name || !severity) throw new Error("not a Grype report: a match lacks its id, severity or package");
      if (LOWER.includes(severity.toLowerCase())) continue;
      const version = text(m.artifact?.version);
      const key = JSON.stringify([id, name, version]);
      const fixed = m.vulnerability?.fix?.state === "fixed";
      const to = fixed ? `: fixed in ${m.vulnerability?.fix?.versions?.join(", ") || "a later version"}` : "";
      const line = `${severity} ${id} in ${name} ${version}${to}`;
      if (!["high", "critical"].includes(severity.toLowerCase())) unrated.set(key, line);
      else if (fixed) fixable.set(key, { id, name, line });
      else unfixed.set(key, line);
    }
  }
  const listed = new Map(accepted.images.map((e) => [JSON.stringify([e.vulnerability, e.package]), e]));
  const used = new Set<string>();
  const fresh: string[] = [];
  for (const { id, name, line } of fixable.values()) {
    const key = JSON.stringify([id, name]);
    if (listed.has(key)) used.add(key);
    else fresh.push(`NEW  ${line}`, toAccept({ vulnerability: id, package: name }));
  }
  const stale = [...listed].filter(([key]) => !used.has(key)).map(([, e]) => e);
  return {
    ok: fresh.length === 0,
    unfixed: unfixed.size,
    lines: [
      `Images: ${plural(fresh.length / 2, "new High or Critical vulnerability", "new High or Critical vulnerabilities")} with a fix, ${fixable.size - fresh.length / 2} accepted.`,
      ...fresh,
      `${unfixed.size} High or Critical without a published fix (not failing):`,
      ...[...unfixed.values()].sort().map((line) => `    ${line}`),
      ...(unrated.size > 0 ? [`${unrated.size} not rated yet (not failing):`] : []),
      ...[...unrated.values()].sort().map((line) => `    ${line}`),
      ...stale.map((e) => `can go: the entry ${e.vulnerability} in ${e.package} matches nothing (${e.reason})`),
    ],
  };
}
