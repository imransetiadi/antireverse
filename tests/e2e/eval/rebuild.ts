// `--report campaigns` (slice 15b, step D; D-191): the report of stage 3 rebuilt from what a data directory already
// holds — for a stage 3 that was paid for and recorded before its records kept Campaign ids and Findings. No key is
// read for use, no model engine or sandbox is started, nothing is called, nothing is paid.
//
// READ-ONLY (L-009). The directory's database is COPIED to a fresh directory under the system's temporary directory
// and only the copy is opened (PGlite has no read-only mode: opening takes a lock and may migrate). The original is
// never opened, locked, migrated or written. The only file this writes into the data directory is a NEW report,
// `report-campaigns-rebuilt-<time>.json`, created exclusively: no existing file is replaced or edited.
//
// Before anything is copied, every entry of the directory is looked at WITHOUT following it (lstat): a regular file
// is hashed, a directory is entered, and anything else — a symbolic link, a FIFO, a socket, a device — is refused by
// name, as is `db/` when it is not a real directory and a file that cannot be read. A link copied into the copy would
// point back into the original, and a write through it would change the original. The copy is walked the same way
// before it is opened. After the run — whether it ended, refused or failed — the directory is hashed again: any
// difference is an ANOMALY (exit 5); otherwise a failure says that nothing was written there.
//
// The key files of the throwaway API (`audit-key.json`, …) lie beside `db/`. They are not needed to read the copy:
// they are read only to hash them (like every file of the directory), never copied, stored or printed.
//
// The marker's `campaigns:N` records of that time carry no Campaign id. Each run made an Organization of its own,
// named `Evaluation campaigns:N <time>` (runner.ts), and ran one Campaign in it: a run is matched by that name AND by
// the record's end reason, status, requests sent and turns, on a model engine (`recordFits`). Exactly one Campaign must
// match each record; otherwise the command refuses and names the run. Nothing is guessed.
import { createHash } from "node:crypto";
import {
  cpSync,
  existsSync,
  lstatSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  type Stats,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import type { Campaign } from "@antireverse/protocol";
import { openDb } from "../../../apps/api/src/db/db.ts";
import { listCampaignFindings, listCampaigns } from "../../../apps/api/src/stores/campaigns.ts";
import type { EvalMarker } from "./plan.ts";
import { findingWords, seededFound, weaknessLines, weaknessSummary } from "./weaknesses.ts";

type RunRecord = NonNullable<EvalMarker["runs"]>[string];
const COPY_PREFIX = "ar-eval-report-";

/** What an entry is, in words, when it is neither a regular file nor a directory. */
function kindOf(entry: Stats): string {
  if (entry.isSymbolicLink()) return "a symbolic link";
  if (entry.isFIFO()) return "a FIFO";
  if (entry.isSocket()) return "a socket";
  if (entry.isBlockDevice() || entry.isCharacterDevice()) return "a device";
  return "not a file";
}

/**
 * Every regular file under `root`, by its path inside it, with the SHA-256 of its bytes — or, at the first entry that
 * is neither a regular file nor a directory, or a file that cannot be read, the reason, naming it. Nothing is followed
 * and nothing but a regular file is opened.
 */
function scan(root: string): { ok: true; hashes: Map<string, string> } | { ok: false; reason: string } {
  const hashes = new Map<string, string>();
  const walk = (at: string): string | null => {
    for (const name of readdirSync(at).sort()) {
      const path = join(at, name);
      const shown = relative(root, path);
      const entry = lstatSync(path);
      if (entry.isDirectory()) {
        const inner = walk(path);
        if (inner !== null) return inner;
      } else if (entry.isFile()) {
        try {
          hashes.set(shown, createHash("sha256").update(readFileSync(path)).digest("hex"));
        } catch (error) {
          return `${shown} cannot be read (${(error as NodeJS.ErrnoException).code ?? "error"}).`;
        }
      } else return `${shown} is not a regular file or a directory (${kindOf(entry)}).`;
    }
    return null;
  };
  const reason = walk(root);
  return reason === null ? { ok: true, hashes } : { ok: false, reason };
}

/** The pid in the database's lock file (`<dir>/db.lock`, written by the API while it holds `db/`), if it is alive. */
function holder(dir: string): number | null {
  const file = join(dir, "db.lock");
  if (!existsSync(file)) return null;
  const pid = Number.parseInt(readFileSync(file, "utf8").trim(), 10);
  if (!Number.isInteger(pid) || pid <= 0) return null;
  try {
    process.kill(pid, 0);
    return pid;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "EPERM" ? pid : null;
  }
}

/** Whether `path` is `dir` or lies inside it. */
const within = (dir: string, path: string): boolean => {
  const inside = relative(dir, path);
  return inside === "" || (!inside.startsWith(`..${sep}`) && inside !== ".." && !isAbsolute(inside));
};

/** The real place of `path`, also when its last parts do not exist yet. */
function realOf(path: string): string {
  const missing: string[] = [];
  let probe = resolve(path);
  while (!existsSync(probe) && dirname(probe) !== probe) {
    missing.unshift(basename(probe));
    probe = dirname(probe);
  }
  return join(realpathSync(probe), ...missing);
}

/** Whether a Campaign of the database is the one a marker record describes — a model Campaign, never a stand-in. */
export const recordFits = (campaign: Campaign, record: RunRecord): boolean =>
  campaign.engine.model !== "stand-in" &&
  campaign.status === record.status &&
  campaign.end_reason === record.end_reason &&
  campaign.requests_sent === record.requests_sent &&
  (campaign.model_turns ?? 0) === record.model_turns &&
  (record.campaign_id === undefined || record.campaign_id === campaign.id);

/**
 * Rebuilds the campaigns report of `dir` (already checked: this command's directory, with its marker). Exit: 0 the
 * report was written · 2 refused or failed, with the reason (nothing written) · 5 the directory changed while this ran.
 */
export async function rebuildCampaignsReport(options: {
  dir: string;
  marker: EvalMarker;
  out: (line: string) => void;
  now?: () => Date;
  /** Tests only: called right after the copy, before it is checked and opened. */
  testing?: { afterCopy?: (copy: string) => void };
}): Promise<number> {
  const { dir, marker, out } = options;
  const now = options.now ?? (() => new Date());
  const refuse = (reason: string): number => {
    out(`REFUSED: ${reason} Nothing was written.`);
    return 2;
  };
  const keys = Object.keys(marker.runs ?? {})
    .filter((key) => /^campaigns:\d+$/.test(key))
    .sort((a, b) => Number(a.split(":")[1]) - Number(b.split(":")[1]));
  if (keys.length === 0) return refuse("No full Campaign (campaigns:N) is recorded in this directory's marker.");
  const db = join(dir, "db");
  const top = lstatSync(db, { throwIfNoEntry: false });
  if (top === undefined) return refuse("This directory has no database (db/).");
  if (!top.isDirectory()) return refuse(`db is not a real directory (${kindOf(top)}).`);
  // The copy must land outside the directory it is a copy of.
  const temporary = realOf(tmpdir());
  if (within(dir, temporary)) {
    return refuse(`the temporary directory ${temporary} is inside the data directory: set TMPDIR elsewhere.`);
  }
  const before = scan(dir);
  if (!before.ok) return refuse(before.reason);
  const pid = holder(dir);
  if (pid !== null) {
    return refuse(
      `The database is in use by process ${pid} (db.lock): a copy taken now may be torn. Stop that process first.`,
    );
  }

  out(`Rebuilding the campaigns report of ${dir} from a COPY of its database. The directory is only read.`);
  const copy = mkdtempSync(join(temporary, COPY_PREFIX));
  let exit: number;
  let written: string | null = null;
  try {
    cpSync(db, join(copy, "db"), { recursive: true });
    options.testing?.afterCopy?.(copy);
    // The copy holds regular files and directories only: nothing in it leads back to the original.
    const copied = scan(join(copy, "db"));
    if (!copied.ok) exit = refuse(`the copy of the database: ${copied.reason}`);
    else {
      const built = await build(join(copy, "db"));
      if (typeof built === "string") exit = refuse(built);
      else {
        // Created exclusively: an existing file is never replaced.
        writeFileSync(join(dir, built.name), built.body, { flag: "wx" });
        written = built.name;
        exit = 0;
      }
    }
  } catch (error) {
    const message = (error instanceof Error ? error.message : String(error)).split("\n")[0]?.slice(0, 300);
    out(`The rebuild failed (${message}): nothing was written to ${dir}.`);
    exit = 2;
  } finally {
    // Only the directory made above, under the system's temporary directory.
    if (within(temporary, copy) && copy !== temporary && copy.includes(COPY_PREFIX))
      rmSync(copy, { recursive: true, force: true });
  }

  // The original directory: every file as it was, and — when one was written — one file more, the new report.
  const after = scan(dir);
  const changed = !after.ok
    ? [after.reason]
    : [
        ...[...before.hashes].filter(([path, hash]) => after.hashes.get(path) !== hash).map(([path]) => path),
        ...[...after.hashes.keys()].filter((path) => !before.hashes.has(path) && path !== written),
      ];
  if (changed.length > 0) {
    out(`ANOMALY: the data directory changed while the report was rebuilt: ${changed.slice(0, 10).join(", ")}`);
    return 5;
  }
  if (exit !== 0) return exit;
  out(`Report: ${written} (beside the earlier reports; none of them was changed).`);
  out("No key was read, no model engine started, nothing was called.");
  return 0;

  /** Reads the copy; the report's name and content, or why it is refused. */
  async function build(copyDb: string): Promise<{ name: string; body: string } | string> {
    const opened = await openDb({ dataDir: copyDb });
    const runs: Record<string, RunRecord> = {};
    let unrecorded = 0;
    let model: string | null = null;
    try {
      const orgs = await opened.owner(async (q) => {
        const { rows } = await q.query<{ id: string; name: string }>(
          "SELECT id, name FROM organizations WHERE name LIKE 'Evaluation campaigns:%' ORDER BY id",
        );
        return rows;
      });
      const seen = new Set<string>();
      for (const key of keys) {
        const record = marker.runs?.[key] as RunRecord;
        const mine = orgs.filter((org) => org.name.startsWith(`Evaluation ${key} `));
        const candidates: { org: string; campaign: Campaign }[] = [];
        for (const org of mine) {
          const listed = await opened.tx({ organizationId: org.id }, (q) => listCampaigns(q, 50));
          for (const campaign of listed) if (recordFits(campaign, record)) candidates.push({ org: org.id, campaign });
        }
        if (candidates.length !== 1) {
          return `${key}: ${candidates.length} Campaigns in the database match the marker's record (${record.status}, ${record.end_reason}, ${record.requests_sent} requests, ${record.model_turns} turns; ${mine.length} Organizations named for it). Exactly one must.`;
        }
        const [{ org, campaign }] = candidates as [{ org: string; campaign: Campaign }];
        seen.add(campaign.id);
        model ??= campaign.engine.model;
        const findings = findingWords(
          await opened.tx({ organizationId: org }, (q) => listCampaignFindings(q, campaign.id)),
        );
        runs[key] = { ...record, campaign_id: campaign.id, findings, seeded_found: seededFound(findings) };
      }
      // Full Campaigns of this directory that the marker does not hold (a run the maximum cut short, run again).
      for (const org of orgs) {
        const listed = await opened.tx({ organizationId: org.id }, (q) => listCampaigns(q, 50));
        unrecorded += listed.filter((campaign) => !seen.has(campaign.id)).length;
      }
    } finally {
      await opened.close();
    }

    const summary = weaknessSummary(runs);
    const at = now().toISOString();
    for (const key of keys) {
      const run = runs[key] as RunRecord;
      out(
        `  ${key}: ${run.campaign_id}, ${run.status} (${run.end_reason}), ${run.model_turns} turns, ${run.requests_sent} requests, ${run.findings?.length ?? 0} Findings; seeded found: ${run.seeded_found?.join(", ") || "none"}`,
      );
    }
    if (unrecorded > 0)
      out(`  ${unrecorded} other Campaigns of stage 3 are in the database and not in the marker: not counted.`);
    out("");
    for (const line of weaknessLines(summary)) out(line);
    return {
      name: `report-campaigns-rebuilt-${at.replace(/[:.]/g, "-")}.json`,
      body: `${JSON.stringify(
        {
          stage: "campaigns",
          rebuilt_from: "database_copy",
          at,
          model,
          stage_complete: marker.stages.campaigns !== undefined,
          source_report: marker.stages.campaigns?.report ?? null,
          lifetime_micro_usd: marker.ledger_micro_usd ?? null,
          unrecorded_campaigns: unrecorded,
          seeded_weaknesses: summary,
          runs,
        },
        null,
        2,
      )}\n`,
    };
  }
}
