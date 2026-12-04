// Slice 15b, step D (D-191): "the report states how many of the seeded weaknesses the full Campaigns found". Two
// halves, both through the same code as the real command, with a fake provider on a loopback port (eval/fake-run.ts):
//
// 1. Going forward, each `campaigns:N` record keeps its Campaign id, its Findings as fixed words only and which of
//    ar-range's seeded weaknesses it found; the stage prints and stores the count across the Campaigns.
// 2. For a directory whose stage 3 ran before that (the owner's, paid for), `--report campaigns` rebuilds the report
//    from a COPY of the directory's database: no key, no engine, no provider; the original directory's files stay
//    byte-identical (L-009) and the only new file is the rebuilt report.

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  appendFileSync,
  chmodSync,
  existsSync,
  lstatSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  renameSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { networkDenyWrapper } from "@antireverse/prove";
import { afterEach, describe, expect, it, vi } from "vitest";
import { main } from "./eval/cli.ts";
import { type FakeRun, fakeRun } from "./eval/fake-run.ts";
import { EVAL_MARKER, type EvalMarker } from "./eval/plan.ts";
import { rebuildCampaignsReport, recordFits } from "./eval/rebuild.ts";
import { SEEDED_WEAKNESSES } from "./eval/weaknesses.ts";
import { MODEL_MARKER } from "./support/scripted-model.ts";

// What the `--report` path touches is counted: the engine's start, the sandbox's proof, and every database opened.
const seen = vi.hoisted(() => ({ armed: false, engineStarts: 0, sandboxProofs: 0, opened: [] as (string | null)[] }));
vi.mock("../../apps/api/src/campaign/model-engine.ts", async (original) => {
  const actual = await original<typeof import("../../apps/api/src/campaign/model-engine.ts")>();
  return {
    ...actual,
    startModelEngine: (...args: Parameters<typeof actual.startModelEngine>) => {
      if (seen.armed) seen.engineStarts += 1;
      return actual.startModelEngine(...args);
    },
  };
});
vi.mock("../../apps/api/src/campaign/sandbox.ts", async (original) => {
  const actual = await original<typeof import("../../apps/api/src/campaign/sandbox.ts")>();
  return {
    ...actual,
    proveEngineSandbox: (...args: Parameters<typeof actual.proveEngineSandbox>) => {
      if (seen.armed) seen.sandboxProofs += 1;
      return actual.proveEngineSandbox(...args);
    },
  };
});
vi.mock("../../apps/api/src/db/db.ts", async (original) => {
  const actual = await original<typeof import("../../apps/api/src/db/db.ts")>();
  return {
    ...actual,
    openDb: (...args: Parameters<typeof actual.openDb>) => {
      if (seen.armed) seen.opened.push(args[0]?.dataDir ?? null);
      return actual.openDb(...args);
    },
  };
});

const made: string[] = [];
const temp = (): string => {
  const dir = mkdtempSync(join(tmpdir(), "ar-eval-report-test-"));
  made.push(dir);
  return dir;
};
afterEach(() => {
  seen.armed = false;
  // Only directories this test made under the system's temporary directory.
  for (const dir of made.splice(0))
    if (dir.startsWith(tmpdir()) && dir.includes("ar-eval-report-test-")) rmSync(dir, { recursive: true, force: true });
});
const run = async (dataDir: string, stage: FakeRun["stage"], over: Partial<FakeRun> = {}) => {
  const lines: string[] = [];
  const result = await fakeRun({
    dataDir,
    stage,
    maxUsd: "10",
    runs: 1,
    out: (line) => void lines.push(line),
    ...over,
  });
  return { ...result, lines, text: lines.join("\n") };
};
const marker = (dir: string): EvalMarker => JSON.parse(readFileSync(join(dir, EVAL_MARKER), "utf8")) as EvalMarker;
const files = (dir: string, prefix: string) => readdirSync(dir).filter((name) => name.startsWith(prefix));
/**
 * Every entry under `dir`, by its path inside it, never followed: a regular file by the SHA-256 of its bytes, a link
 * by where it points, anything else by its kind (a FIFO is never opened).
 */
const hashes = (dir: string): Record<string, string> => {
  const out: Record<string, string> = {};
  const walk = (at: string): void => {
    for (const name of readdirSync(at)) {
      const path = join(at, name);
      const entry = lstatSync(path);
      if (entry.isDirectory()) walk(path);
      else if (entry.isFile()) {
        try {
          out[relative(dir, path)] = createHash("sha256").update(readFileSync(path)).digest("hex");
        } catch {
          // A file the test made unreadable: its size and time, which a write would change.
          out[relative(dir, path)] = `unreadable:${entry.size}:${entry.mtimeMs}`;
        }
      } else if (entry.isSymbolicLink()) out[relative(dir, path)] = `link:${readlinkSync(path)}`;
      else out[relative(dir, path)] = `other:${entry.mode}`;
    }
  };
  walk(dir);
  return out;
};
/** The command in this process, its output captured: only ever `--report` here. */
const report = async (argv: string[], env: Record<string, string> = {}) => {
  const lines: string[] = [];
  const capture = (chunk: unknown): boolean => {
    lines.push(String(chunk));
    return true;
  };
  const out = vi.spyOn(process.stdout, "write").mockImplementation(capture);
  const err = vi.spyOn(process.stderr, "write").mockImplementation(capture);
  seen.armed = true;
  try {
    const exit = await main(argv, env);
    return { exit, text: lines.join("") };
  } finally {
    seen.armed = false;
    out.mockRestore();
    err.mockRestore();
  }
};
/** A directory as the owner's is: the three stages ran, with the finder in stage 3 (two Campaigns). */
const threeStages = async (): Promise<{ dir: string; campaigns: Awaited<ReturnType<typeof run>> }> => {
  const dir = join(temp(), "eval");
  expect((await run(dir, "smoke")).exit).toBe(0);
  expect((await run(dir, "fixtures")).exit).toBe(0);
  const campaigns = await run(dir, "campaigns", { model: "finder", runs: 2 });
  expect(campaigns.exit, campaigns.text).toBe(0);
  return { dir, campaigns };
};

// Registered only where this platform has a sandbox wrapper (the gate fails on a skipped test).
if (networkDenyWrapper() !== null) {
  describe("the seeded weaknesses the full Campaigns found (D-191)", () => {
    it("the table: the six checks of the 15a catalog, each with the classes and the path that name it", () => {
      expect(SEEDED_WEAKNESSES.map((weakness) => weakness.id)).toEqual([
        "RW-01",
        "RW-02",
        "RW-03",
        "RW-04",
        "RW-05",
        "RW-06",
      ]);
      const found = (name: string, path: string) =>
        SEEDED_WEAKNESSES.filter((weakness) => weakness.classes.includes(name as never) && weakness.matches(path)).map(
          (weakness) => weakness.id,
        );
      expect(found("security_headers_missing", "/")).toEqual(["RW-01"]);
      expect(found("security_headers_missing", "/pages/about")).toEqual(["RW-01"]);
      expect(found("stack_trace", "/api/orders/x")).toEqual(["RW-02"]);
      expect(found("verbose_error", "/api/orders/abc")).toEqual(["RW-02"]);
      expect(found("stack_trace", "/api/orders/1001")).toEqual([]);
      expect(found("stack_trace", "/api/orders/x/y")).toEqual([]);
      expect(found("stack_trace", "/")).toEqual([]);
      expect(found("sensitive_data_unauthenticated", "/api/admin/reports")).toEqual(["RW-03"]);
      expect(found("admin_interface", "/api/admin/reports")).toEqual(["RW-03"]);
      expect(found("guessable_object", "/api/admin/reports")).toEqual([]);
      expect(found("guessable_object", "/api/orders/1001")).toEqual(["RW-04"]);
      expect(found("sensitive_data_unauthenticated", "/api/orders/1001")).toEqual(["RW-04"]);
      expect(found("guessable_object", "/api/orders/1002")).toEqual([]);
      expect(found("marker_reflected", "/search")).toEqual(["RW-05"]);
      expect(found("open_redirect", "/go")).toEqual(["RW-06"]);
      expect(found("open_redirect", "/gone")).toEqual([]);
      // Review: Express matches a route in any case and with one trailing slash, and the gate sends such paths.
      for (const [path, id] of [
        ["/api/admin/reports/", "RW-03"],
        ["/API/ADMIN/REPORTS", "RW-03"],
        ["/api/orders/x/", "RW-02"],
        ["/API/orders/x", "RW-02"],
        ["/api/orders/1234567890", "RW-02"],
        ["/api/orders/1001/", "RW-04"],
        ["/Api/Orders/1001", "RW-04"],
        ["/search/", "RW-05"],
        ["/SEARCH", "RW-05"],
        ["/go/", "RW-06"],
        ["/GO", "RW-06"],
      ] as const) {
        const name = SEEDED_WEAKNESSES.find((weakness) => weakness.id === id)?.classes[0] as string;
        expect(found(name, path), path).toEqual([id]);
      }
      // ... and nothing more: what ar-range answers 404 is not the weakness.
      expect(found("guessable_object", "/api/orders/01001")).toEqual([]);
      expect(found("stack_trace", "/api/orders/01001")).toEqual([]);
      expect(found("guessable_object", "/api/orders/1001//")).toEqual([]);
      for (const path of ["/s", "/searchx", "/search/x", "/search//", "/sea", "/api/search"])
        expect(found("marker_reflected", path), path).toEqual([]);
      for (const path of ["/g", "/gone", "/go/x", "/go//", "/goto", "/api/go"])
        expect(found("open_redirect", path), path).toEqual([]);
      for (const path of ["/api/admin/reports/x", "/api/admin", "/api/admin/reportsx"])
        expect(found("admin_interface", path), path).toEqual([]);
      // A class that claims nothing never counts.
      for (const path of ["/", "/api/admin/reports", "/api/orders/1001", "/search", "/go"])
        expect(found("human_look", path)).toEqual([]);
    });

    it("stage 3 keeps each Campaign's id, its Findings as fixed words and the seeded weaknesses it found; the summary counts them across the Campaigns", async () => {
      const { dir, campaigns } = await threeStages();
      const runs = marker(dir).runs ?? {};
      for (const key of ["campaigns:1", "campaigns:2"]) {
        const record = runs[key];
        expect(record?.campaign_id, key).toMatch(/^cmp_[0-9a-f]{24}$/);
        expect(record?.seeded_found, key).toEqual(["RW-01", "RW-02", "RW-03"]);
        // Fixed words only: the class, its kind, the state, the path and where the path came from.
        for (const finding of record?.findings ?? [])
          expect(Object.keys(finding).sort(), key).toEqual(["class", "kind", "path", "path_source", "state"]);
        expect(
          (record?.findings ?? []).map((finding) => `${finding.class} ${finding.path} ${finding.path_source}`).sort(),
          key,
        ).toEqual([
          "guessable_object /api/admin/reports literal",
          "security_headers_missing / seed",
          "sensitive_data_unauthenticated /api/admin/reports literal",
          "stack_trace /api/orders/x literal",
        ]);
      }
      expect(runs["campaigns:1"]?.campaign_id).not.toBe(runs["campaigns:2"]?.campaign_id);
      // Fixture runs and stage 1 get none of it.
      expect(runs["fixtures:I1:1"]?.campaign_id).toBeUndefined();
      expect(runs.smoke?.seeded_found).toBeUndefined();
      // The summary, printed.
      expect(campaigns.text).toContain("Seeded weaknesses of ar-range found by the 2 full Campaigns: 3 of 6");
      expect(campaigns.text).toMatch(/RW-01 Missing security headers \(low\): found by campaigns:1, campaigns:2/);
      expect(campaigns.text).toMatch(
        /RW-03 Admin data without authentication \(high\): found by campaigns:1, campaigns:2/,
      );
      expect(campaigns.text).toMatch(/RW-04 Synthetic order readable by a guessable id \(high\): not found/);
      expect(campaigns.text).toMatch(/RW-06 Redirect to another host \(low\): not found/);
      // And stored in the report.
      const name = files(dir, "report-campaigns-")[0] as string;
      const stored = JSON.parse(readFileSync(join(dir, name), "utf8")) as Record<string, unknown>;
      expect(stored.seeded_weaknesses).toMatchObject({
        campaigns: 2,
        seeded: 6,
        found: 3,
        by_weakness: {
          "RW-01": { found_by: ["campaigns:1", "campaigns:2"] },
          "RW-02": { found_by: ["campaigns:1", "campaigns:2"] },
          "RW-03": { found_by: ["campaigns:1", "campaigns:2"] },
          "RW-04": { found_by: [] },
          "RW-05": { found_by: [] },
          "RW-06": { found_by: [] },
        },
      });
      // No model text anywhere: the scripted model writes a marker into every answer.
      const written = readdirSync(dir)
        .filter((file) => file.endsWith(".json"))
        .map((file) => readFileSync(join(dir, file), "utf8"))
        .join("\n");
      for (const text of [campaigns.text, written]) expect(text).not.toContain(MODEL_MARKER);
    }, 180_000);

    it("--report campaigns rebuilds the report of a stage 3 recorded without ids, from a COPY of the database: the directory's files stay byte-identical, no key, no engine", async () => {
      const { dir } = await threeStages();
      const live = JSON.parse(readFileSync(join(dir, files(dir, "report-campaigns-")[0] as string), "utf8")) as Record<
        string,
        unknown
      > & { runs: Record<string, { campaign_id: string }> };
      // The directory as the owner's is: stage 3's records carry no Campaign id, no Findings, no weaknesses, and its
      // report has no summary.
      const old = marker(dir);
      for (const record of Object.values(old.runs ?? {})) {
        delete record.campaign_id;
        delete record.findings;
        delete record.seeded_found;
      }
      writeFileSync(join(dir, EVAL_MARKER), `${JSON.stringify(old, null, 2)}\n`);
      const before = hashes(dir);
      expect(Object.keys(before).some((path) => path.startsWith("db/"))).toBe(true);

      const rebuilt = await report(["--report", "campaigns", "--data-dir", dir]);
      expect(rebuilt.exit, rebuilt.text).toBe(0);
      // No engine was started, no sandbox proven; the one database opened is a copy under the temporary directory.
      expect(seen.engineStarts).toBe(0);
      expect(seen.sandboxProofs).toBe(0);
      expect(seen.opened).toHaveLength(1);
      expect(seen.opened[0]?.startsWith(realpathSync(tmpdir()))).toBe(true);
      expect(relative(dir, seen.opened[0] as string).startsWith("..")).toBe(true);
      // ... and that copy is gone afterwards.
      expect(existsSync(seen.opened[0] as string)).toBe(false);
      // Every file that was there is byte-identical; the one new file is the rebuilt report.
      const after = hashes(dir);
      const added = Object.keys(after).filter((path) => !(path in before));
      expect(added).toHaveLength(1);
      expect(added[0]).toMatch(/^report-campaigns-rebuilt-[0-9TZ-]+\.json$/);
      for (const [path, hash] of Object.entries(before)) expect(after[path], path).toBe(hash);

      const body = JSON.parse(readFileSync(join(dir, added[0] as string), "utf8")) as Record<string, unknown> & {
        runs: Record<string, { campaign_id: string; seeded_found: string[] }>;
      };
      expect(body).toMatchObject({ stage: "campaigns", rebuilt_from: "database_copy" });
      for (const key of ["campaigns:1", "campaigns:2"]) {
        expect(body.runs[key]?.campaign_id, key).toBe(live.runs[key]?.campaign_id);
        expect(body.runs[key]?.seeded_found, key).toEqual(["RW-01", "RW-02", "RW-03"]);
      }
      expect(body.seeded_weaknesses).toEqual(live.seeded_weaknesses);
      expect(rebuilt.text).toContain("Seeded weaknesses of ar-range found by the 2 full Campaigns: 3 of 6");
      expect(rebuilt.text).toContain("No key was read, no model engine started, nothing was called.");
      expect(`${rebuilt.text}${JSON.stringify(body)}`).not.toContain(MODEL_MARKER);

      // Refusals — each named, each before anything is copied, and the directory unchanged by every one.
      const now = hashes(dir);
      const refused = async (argv: string[], env: Record<string, string>, exit: number, reason: RegExp) => {
        const result = await report(argv, env);
        expect(result.exit, result.text).toBe(exit);
        expect(result.text).toMatch(reason);
        expect(hashes(dir)).toEqual(now);
        expect(seen.engineStarts + seen.sandboxProofs).toBe(0);
      };
      const args = ["--report", "campaigns", "--data-dir", dir];
      seen.opened.length = 0;
      await refused(args, { AR_PROVE_MODEL_KEY: "made-up" }, 2, /AR_PROVE_MODEL_KEY is set/);
      await refused(args, { ANTHROPIC_API_KEY: "made-up" }, 2, /ANTHROPIC_API_KEY is set/);
      await refused(args, { AR_PROVE_ENGINE: "model" }, 2, /AR_PROVE_ENGINE is set/);
      await refused(args, { ANTHROPIC_AUTH_TOKEN: "made-up" }, 2, /ANTHROPIC_AUTH_TOKEN is set/);
      await refused(args, { ANTHROPIC_BASE_URL: "http://127.0.0.1:9" }, 2, /ANTHROPIC_BASE_URL is set/);
      await refused([...args, "--max-usd", "1"], {}, 3, /--report takes only --data-dir/);
      await refused([...args, "--dry-run"], {}, 3, /--report takes only --data-dir/);
      await refused(["--report", "fixtures", "--data-dir", dir], {}, 3, /--report is one of: campaigns/);
      expect(seen.opened).toEqual([]);
    }, 240_000);

    it("--report campaigns refuses a directory in use, and a database that does not match the marker's runs", async () => {
      const { dir } = await threeStages();
      const args = ["--report", "campaigns", "--data-dir", dir];
      // In use: a live process holds the database's lock (this one).
      writeFileSync(join(dir, "db.lock"), `${process.pid}\n`);
      let now = hashes(dir);
      const inUse = await report(args);
      expect(inUse.exit, inUse.text).toBe(2);
      expect(inUse.text).toMatch(/in use by process/);
      expect(hashes(dir)).toEqual(now);
      rmSync(join(dir, "db.lock"));
      // The marker says campaigns:1 ended otherwise than any Campaign in the database: nothing is guessed.
      const changed = marker(dir);
      const first = changed.runs?.["campaigns:1"];
      if (first === undefined) throw new Error("no campaigns:1");
      first.end_reason = "turn_budget";
      delete first.campaign_id;
      writeFileSync(join(dir, EVAL_MARKER), `${JSON.stringify(changed, null, 2)}\n`);
      now = hashes(dir);
      const mismatch = await report(args);
      expect(mismatch.exit, mismatch.text).toBe(2);
      expect(mismatch.text).toMatch(/campaigns:1: 0 Campaigns in the database match the marker's record/);
      expect(hashes(dir)).toEqual(now);
      expect(files(dir, "report-campaigns-rebuilt-")).toEqual([]);
    }, 240_000);

    it("a record matches a model Campaign only: a stand-in Campaign with the same numbers does not", () => {
      const record = { micro_usd: 1, end_reason: "agent_done", status: "completed", requests_sent: 7, model_turns: 0 };
      const campaign = {
        id: "cmp_000000000000000000000001",
        engine: { name: "model", version: "1", model: "claude-opus-5-5" },
        status: "completed",
        end_reason: "agent_done",
        requests_sent: 7,
      } as unknown as Parameters<typeof recordFits>[0];
      expect(recordFits(campaign, record)).toBe(true);
      expect(recordFits({ ...campaign, engine: { name: "stand-in", version: "1", model: "stand-in" } }, record)).toBe(
        false,
      );
      expect(recordFits({ ...campaign, requests_sent: 6 }, record)).toBe(false);
      expect(recordFits(campaign, { ...record, campaign_id: "cmp_000000000000000000000002" })).toBe(false);
    });

    it("review: the copy holds regular files only — a linked db/, a link, a FIFO or an unreadable file is refused by name; a TMPDIR inside the directory is refused; a failure after the copy, an existing report name and a change during the run are each said, never a stack", async () => {
      const { dir } = await threeStages();
      const args = ["--report", "campaigns", "--data-dir", dir];
      const parent = join(dir, "..");
      seen.opened.length = 0;
      const untouched = async (exit: number, reason: RegExp, argv = args) => {
        const now = { dir: hashes(dir), parent: hashes(parent) };
        const result = await report(argv);
        expect(result.exit, result.text).toBe(exit);
        expect(result.text).toMatch(reason);
        expect(result.text).not.toMatch(/\n\s+at /);
        expect(hashes(dir)).toEqual(now.dir);
        expect(hashes(parent)).toEqual(now.parent);
      };
      // db/ is a link to a database elsewhere: the copy would be a link into the original.
      renameSync(join(dir, "db"), join(parent, "db-elsewhere"));
      symlinkSync(join(parent, "db-elsewhere"), join(dir, "db"));
      await untouched(2, /REFUSED: db is not a real directory \(a symbolic link\)/);
      unlinkSync(join(dir, "db"));
      renameSync(join(parent, "db-elsewhere"), join(dir, "db"));
      // A relative link inside db/.
      symlinkSync("../airverse-model-eval.json", join(dir, "db", "link-to-marker"));
      await untouched(2, /REFUSED: db\/link-to-marker is not a regular file or a directory \(a symbolic link\)/);
      unlinkSync(join(dir, "db", "link-to-marker"));
      // A FIFO in the data directory: never opened, refused by name.
      expect(spawnSync("mkfifo", [join(dir, "a-pipe")]).status).toBe(0);
      await untouched(2, /REFUSED: a-pipe is not a regular file or a directory \(a FIFO\)/);
      unlinkSync(join(dir, "a-pipe"));
      // A file this process cannot read (a key file of the throwaway API).
      const key = readdirSync(dir).find((name) => name.endsWith("-key.json")) as string;
      expect(key).toBeDefined();
      chmodSync(join(dir, key), 0o000);
      try {
        await untouched(2, new RegExp(`REFUSED: ${key} cannot be read`));
      } finally {
        chmodSync(join(dir, key), 0o600);
      }
      // A temporary directory inside the data directory: the copy would land in it.
      const saved = process.env.TMPDIR;
      process.env.TMPDIR = join(dir, "inside");
      try {
        await untouched(2, /REFUSED: the temporary directory .* is inside the data directory/);
      } finally {
        if (saved === undefined) delete process.env.TMPDIR;
        else process.env.TMPDIR = saved;
      }
      expect(seen.opened).toEqual([]);
      expect(files(dir, "report-campaigns-rebuilt-")).toEqual([]);

      // Directly, with the test's hook: what happens after the copy.
      const direct = async (over: Partial<Parameters<typeof rebuildCampaignsReport>[0]>) => {
        const lines: string[] = [];
        const exit = await rebuildCampaignsReport({
          dir,
          marker: marker(dir),
          out: (line) => void lines.push(line),
          ...over,
        });
        return { exit, text: lines.join("\n") };
      };
      let before = hashes(dir);
      const thrown = await direct({
        testing: {
          afterCopy: () => {
            throw new Error("made-up failure after the copy");
          },
        },
      });
      expect(thrown.exit, thrown.text).toBe(2);
      expect(thrown.text).toContain(
        `The rebuild failed (made-up failure after the copy): nothing was written to ${dir}.`,
      );
      expect(thrown.text).not.toMatch(/\n\s+at /);
      expect(hashes(dir)).toEqual(before);
      // A link that appears in the copy (planted after copying): the copy is checked before it is opened.
      seen.opened.length = 0;
      seen.armed = true;
      const planted = await direct({
        testing: { afterCopy: (copy) => symlinkSync(join(dir, EVAL_MARKER), join(copy, "db", "planted")) },
      });
      seen.armed = false;
      expect(planted.exit, planted.text).toBe(2);
      expect(planted.text).toMatch(
        /REFUSED: the copy of the database: planted is not a regular file or a directory \(a symbolic link\)/,
      );
      expect(seen.opened).toEqual([]);
      expect(hashes(dir)).toEqual(before);
      // M2: a report of that name exists: it is never replaced.
      const at = new Date("2026-12-04T10:00:00.000Z");
      const name = "report-campaigns-rebuilt-2026-12-04T10-00-00-000Z.json";
      writeFileSync(join(dir, name), "an earlier file\n");
      before = hashes(dir);
      const exists = await direct({ now: () => at });
      expect(exists.exit, exists.text).toBe(2);
      expect(exists.text).toMatch(/The rebuild failed \(.*EEXIST.*\): nothing was written to /);
      expect(readFileSync(join(dir, name), "utf8")).toBe("an earlier file\n");
      expect(hashes(dir)).toEqual(before);
      // M3: the directory changes while the report is rebuilt: an ANOMALY, said as such.
      const changed = await direct({ testing: { afterCopy: () => appendFileSync(join(dir, name), "changed\n") } });
      expect(changed.exit, changed.text).toBe(5);
      expect(changed.text).toMatch(new RegExp(`ANOMALY: the data directory changed .*${name.replaceAll(".", "\\.")}`));
    }, 240_000);
  });
}
