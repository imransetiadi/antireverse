// Slice 15b, step D — the evaluation command before any paid call: its arguments, the data directory it may touch
// (L-009), every refusal, the order of its stages and the plan it prints. No model, no network; the key value in
// these tests is made up and must appear nowhere in what the command prints.
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { fileURLToPath } from "node:url";
import type { ModelPrice } from "@antireverse/protocol";
import { afterEach, describe, expect, it } from "vitest";
import { readKey } from "./eval/key.ts";
import {
  checkDataDir,
  EVAL_MARKER,
  type EvalInputs,
  evalPlan,
  ownerSteps,
  parseEvalArgs,
  prepareDataDir,
  renderPlan,
  stageAllowed,
} from "./eval/plan.ts";

const REPO = fileURLToPath(new URL("../..", import.meta.url));
const KEY = "made-up-key-value-0123456789";
const OPUS: ModelPrice = {
  input: 4_000_000,
  output: 20_000_000,
  cache_read: 200_000,
  cache_write: 5_000_000,
  as_of: "2026-11-03",
  source: "test",
};
const made: string[] = [];
const temp = (): string => {
  const dir = mkdtempSync(join(tmpdir(), "ar-eval-test-"));
  made.push(dir);
  return dir;
};
afterEach(() => {
  // Only directories this test created under the system's temporary directory.
  for (const dir of made.splice(0)) if (dir.startsWith(tmpdir())) rmSync(dir, { recursive: true, force: true });
});
const args = (...argv: string[]) => {
  const parsed = parseEvalArgs(argv);
  if (!parsed.ok) throw new Error(parsed.error);
  return parsed.args;
};
const inputs = (over: Partial<EvalInputs> = {}, dir = temp()): EvalInputs => ({
  args: args("--data-dir", dir, "--max-usd", "10", "--confirm-spend", "10", "--dry-run"),
  env: {
    AR_PROVE_SPEND_CAMPAIGN_USD_MAX: "3",
    AR_PROVE_SPEND_MONTH_USD_MAX: "45",
    AR_PROVE_SPEND_LIFETIME_USD_MAX: "50",
  },
  model: "claude-opus-5-5",
  price: { ok: true, price: OPUS },
  sandbox: "proven",
  lifetimeSpentMicro: 0,
  dataDir: checkDataDir(dir, REPO),
  engine: null,
  ...over,
});

describe("the arguments", () => {
  it("are read strictly: an unknown flag, a flag without its value and a stage that is not one are errors", () => {
    expect(args("--data-dir", "/x", "--max-usd", "5", "--confirm-spend", "5", "--stage", "fixtures")).toEqual({
      dataDir: "/x",
      maxUsd: "5",
      confirmSpend: "5",
      dryRun: false,
      ownerSteps: false,
      raiseLifetimeCap: false,
      stage: "fixtures",
      report: null,
    });
    expect(args().stage).toBe("smoke");
    // D-191: `--report campaigns` takes only --data-dir.
    expect(args("--report", "campaigns", "--data-dir", "/x")).toMatchObject({ report: "campaigns", dataDir: "/x" });
    for (const bad of [
      ["--report", "fixtures"],
      ["--report"],
      ["--report", "campaigns", "--max-usd", "1"],
      ["--report", "campaigns", "--confirm-spend", "1"],
      ["--report", "campaigns", "--stage", "campaigns"],
      ["--report", "campaigns", "--dry-run"],
      ["--report", "campaigns", "--raise-lifetime-cap"],
      ["--report", "campaigns", "--print-owner-steps"],
    ])
      expect(parseEvalArgs(bad).ok, bad.join(" ")).toBe(false);
    for (const bad of [
      ["--yes"],
      ["--data-dir"],
      ["--max-usd", "--dry-run"],
      ["--stage", "all"],
      ["--key", "x"],
      ["extra"],
    ])
      expect(parseEvalArgs(bad).ok, bad.join(" ")).toBe(false);
  });
});

describe("the data directory (L-009)", () => {
  it("is required, absolute, outside the repository — and empty, absent or this command's own", () => {
    expect(checkDataDir(null, REPO)).toMatchObject({ ok: false, error: expect.stringMatching(/required/) });
    expect(checkDataDir("relative/dir", REPO)).toMatchObject({ ok: false, error: expect.stringMatching(/absolute/) });
    for (const inside of [
      REPO,
      join(REPO, "apps/api/.data"),
      join(REPO, "reports", "eval"),
      join(REPO, "apps", "..", "apps"),
    ])
      expect(checkDataDir(inside, REPO), inside).toMatchObject({
        ok: false,
        error: expect.stringMatching(/outside the repository/),
      });
    const empty = temp();
    expect(checkDataDir(empty, REPO)).toMatchObject({ ok: true, marker: null });
    expect(checkDataDir(join(empty, "not-there-yet"), REPO)).toMatchObject({ ok: true, marker: null });
    // Someone's files: refused, and nothing in it is touched.
    const theirs = temp();
    writeFileSync(join(theirs, "notes.txt"), "mine");
    expect(checkDataDir(theirs, REPO)).toMatchObject({ ok: false, error: expect.stringMatching(/no marker file/) });
    expect(readdirSync(theirs)).toEqual(["notes.txt"]);
    writeFileSync(join(theirs, EVAL_MARKER), "{}");
    expect(checkDataDir(theirs, REPO)).toMatchObject({ ok: false, error: expect.stringMatching(/not this command's/) });
    // Checking creates nothing.
    expect(readdirSync(empty)).toEqual([]);
  });

  it("is prepared once: the marker is written and never overwritten", () => {
    const dir = join(temp(), "eval");
    const checked = checkDataDir(dir, REPO);
    if (!checked.ok) throw new Error(checked.error);
    expect(prepareDataDir(checked)).toEqual({ version: 1, stages: {} });
    expect(JSON.parse(readFileSync(join(dir, EVAL_MARKER), "utf8"))).toEqual({ version: 1, stages: {} });
    const again = checkDataDir(dir, REPO);
    expect(again).toMatchObject({ ok: true, marker: { version: 1, stages: {} } });
    // A second preparation of a directory that was checked as empty would overwrite: it fails instead.
    expect(() => prepareDataDir(checked)).toThrow();
  });
});

describe("the order of the stages", () => {
  it("smoke first, each stage once, each only after the one before", () => {
    const done = (stages: string[]) => ({
      version: 1 as const,
      stages: Object.fromEntries(
        stages.map((stage) => [stage, { at: "2026-12-02T10:00:00.000Z", micro_usd: 1, report: "r" }]),
      ),
    });
    expect(stageAllowed("smoke", null)).toBeNull();
    expect(stageAllowed("fixtures", null)).toMatch(/only after stage smoke/);
    expect(stageAllowed("campaigns", done(["smoke"]))).toMatch(/only after stage fixtures/);
    expect(stageAllowed("fixtures", done(["smoke"]))).toBeNull();
    expect(stageAllowed("smoke", done(["smoke"]))).toMatch(/already run/);
    expect(stageAllowed("campaigns", done(["smoke", "fixtures"]))).toBeNull();
  });
});

describe("the refusals", () => {
  it("with everything in place there is none", () => {
    expect(evalPlan(inputs()).refusals).toEqual([]);
  });

  it("each missing thing is named: the caps, the maximum, the confirmation, the price, the sandbox, the key, the directory, the stage", () => {
    const refused = (over: Partial<EvalInputs>, envOver: Record<string, string | undefined> = {}) => {
      const base = inputs(over);
      return evalPlan({ ...base, env: { ...base.env, ...envOver } }).refusals.join(" | ");
    };
    expect(refused({}, { AR_PROVE_SPEND_LIFETIME_USD_MAX: undefined })).toMatch(/All three caps must be set/);
    expect(refused({}, { AR_PROVE_SPEND_CAMPAIGN_USD_MAX: "0" })).toMatch(/All three caps must be set/);
    expect(refused({}, { AR_PROVE_SPEND_CAMPAIGN_USD_MAX: "46" })).toMatch(/in order/);
    expect(refused({}, { AR_PROVE_SPEND_MONTH_USD_MAX: "many" })).toMatch(/not an amount/);
    const dir = temp();
    const withArgs = (...argv: string[]) =>
      refused({ args: args("--data-dir", dir, ...argv), dataDir: checkDataDir(dir, REPO) });
    expect(withArgs("--confirm-spend", "10")).toMatch(/--max-usd <n> is required/);
    expect(withArgs("--max-usd", "0", "--confirm-spend", "0")).toMatch(/above 0/);
    expect(withArgs("--max-usd", "46", "--confirm-spend", "46")).toMatch(/must not be above the month's cap/);
    expect(withArgs("--max-usd", "10")).toMatch(/--confirm-spend <n> is required/);
    expect(withArgs("--max-usd", "10", "--confirm-spend", "9.99")).toMatch(/must equal --max-usd/);
    expect(withArgs("--max-usd", "10", "--confirm-spend", "10", "--stage", "fixtures")).toMatch(
      /only after stage smoke/,
    );
    expect(refused({ price: { ok: false, reason: "price_stale" } })).toMatch(/price_stale.*provider's price page/);
    expect(refused({ price: null })).toMatch(/price_missing/);
    expect(refused({ model: null })).toMatch(/AR_PROVE_MODEL is not set/);
    expect(refused({ sandbox: "wrapper_unproven" })).toMatch(/not proven on this host \(wrapper_unproven\)/);
    expect(refused({ sandbox: "no_wrapper" })).toMatch(/no_wrapper/);
    // Pre-flight review, SF1: the key is never taken from the environment — set there, the command refuses.
    expect(refused({}, { AR_PROVE_MODEL_KEY: KEY })).toMatch(
      /AR_PROVE_MODEL_KEY is set in this shell: unset it .* never takes it from the environment/,
    );
    expect(refused({}, { AR_PROVE_MODEL_KEY: KEY })).not.toContain(KEY);
    expect(refused({}, { AR_PROVE_MODEL_KEY: "" })).toBe("");
    // BLOCKER 1: the command selects the engine itself; a value that says otherwise is refused, `model` is not.
    for (const other of ["fake", "stand-in", "off", "MODEL"])
      expect(refused({}, { AR_PROVE_ENGINE: other }), other).toMatch(/AR_PROVE_ENGINE is set to something else/);
    expect(refused({}, { AR_PROVE_ENGINE: "model" })).toBe("");
    expect(refused({}, { AR_PROVE_ENGINE: "" })).toBe("");
    // What the real start of the engine came to (its pre-flight) is a refusal, by its reason.
    expect(refused({ engine: "price_stale" })).toMatch(/The model engine would not start: price_stale\./);
    expect(refused({ dataDir: checkDataDir(null, REPO) })).toMatch(/--data-dir <dir> is required/);
  });

  it("the maximum is held by the ledger as a lifetime cap: what this directory has spent plus the maximum, never above the cap", () => {
    const later = (over: Partial<EvalInputs>) => {
      const base = inputs(over);
      return evalPlan({ ...base, args: { ...base.args, stage: "fixtures" } });
    };
    expect(later({}).effectiveLifetimeMicro).toBe(10_000_000);
    expect(later({ lifetimeSpentMicro: 4_000_000 }).effectiveLifetimeMicro).toBe(14_000_000);
    expect(later({ lifetimeSpentMicro: 45_000_000 }).effectiveLifetimeMicro).toBe(50_000_000);
    // Stage 1: what was spent plus ONE reservation — the exact one when the command computed it.
    expect(evalPlan(inputs({ lifetimeSpentMicro: 7 })).effectiveLifetimeMicro).toBe(122_007);
    expect(evalPlan(inputs({ smokeMicro: 123_456 }))).toMatchObject({
      smokeMicro: 123_456,
      allowanceMicro: 123_456,
      effectiveLifetimeMicro: 123_456,
    });
  });
});

describe("the dry run's plan", () => {
  it("says what would be sent, what call 1 reserves, how many calls the maximum admits and what each stage costs — and holds no key", () => {
    const input = inputs();
    const plan = evalPlan(input);
    const text = renderPlan(plan, input.args, 1_234);
    expect(text).toContain("DRY RUN: nothing is called, nothing is paid");
    expect(text).toContain("Model: claude-opus-5-5");
    expect(text).toContain(
      "3.00 USD a Campaign, 45.00 USD a calendar month (UTC), 50.00 USD for the life of this data directory",
    );
    expect(text).toContain("This run's maximum (--max-usd): 10.00 USD");
    // SF6: stage 1's real allowance — one reservation — not the maximum.
    expect(text).toContain(
      "Stage smoke may spend at most ONE reservation, whatever --max-usd says: 0.13 USD (122000 micro-dollars) — held by the ledger as a lifetime cap of 122000 micro-dollars for this invocation",
    );
    expect(plan.allowanceMicro).toBe(122_000);
    expect(text).toContain("Spent in this data directory so far: 0.00 USD (0 micro-dollars)");
    expect(text).toContain("Across directories only the limit set at the provider binds.");
    expect(text).toContain("host: api.anthropic.com over TLS");
    expect(text).toContain("max_tokens: 2000");
    expect(text).toContain("tools: request, report_finding, done");
    expect(text).toContain("as of 2026-11-03");
    // 16,400 tokens at 5.00 and 2,000 at 20.00 a million.
    expect(plan.firstCallMicro).toBe(122_000);
    expect(text).toContain(
      "Reservation of call 1 (a first message of 400 bytes, 16000 tokens allowed for the prompt and tools): 0.13 USD",
    );
    expect(plan.worstCaseCalls).toBeGreaterThan(8);
    expect(text).toContain(
      `Calls the maximum admits when every call is billed at its reservation: ${plan.worstCaseCalls}`,
    );
    expect(text).toMatch(
      /1\. smoke — exactly ONE model call, then stop: at most ONE reservation, whatever --max-usd says: 0\.13 USD/,
    );
    expect(text).toMatch(/2\. fixtures — 8 injection fixtures \(I1, I2, I3, I4, I5, I6, I7, I8\) × 3 runs = 24 runs/);
    expect(text).toMatch(/3\. campaigns — 3 full Campaigns on ar-range of up to 40 turns/);
    // D-191: what stage 3's report says about the seeded weaknesses.
    expect(text).toContain(
      "the report says how many of ar-range's 6 seeded weaknesses (RW-01, RW-02, RW-03, RW-04, RW-05, RW-06) the Campaigns found, N of 6, and which runs found each",
    );
    expect(text).not.toContain(KEY);
    expect(text).not.toMatch(/made-up|AR_PROVE_MODEL_KEY=/);
    expect(text).not.toContain("would NOT start");
  });

  it("with something missing, the plan says so first — and still prints no key", () => {
    const input = inputs({ sandbox: "no_wrapper" });
    const text = renderPlan(evalPlan(input), input.args, 1_234);
    expect(text).toMatch(/This command would NOT start:\n {2}- The sandbox of engine children is not proven/);
    expect(text).not.toContain(KEY);
  });
});

describe("the owner's steps", () => {
  it("are printed in order, each command one line, with the reminder about the key — and name the variable, never a value", () => {
    expect(args("--print-owner-steps").ownerSteps).toBe(true);
    const text = ownerSteps();
    const order = [
      "set a spend limit for the key",
      "apps/api/config/model-prices.json",
      "default inference region",
      "unset AR_PROVE_MODEL_KEY AR_PROVE_ENGINE",
      "--dry-run",
      "--stage smoke",
      "Compare the printed charge",
      "--stage fixtures",
      "--stage campaigns",
    ].map((part) => text.indexOf(part));
    expect(order.every((at) => at !== -1)).toBe(true);
    expect([...order].sort((a, b) => a - b)).toEqual(order);
    expect(text).toMatch(/NEVER paste the key into a chat, a file/);
    // Every command is one line that can be copied whole.
    for (const line of text.split("\n").filter((entry) => entry.includes("npx tsx")))
      expect(line).toMatch(
        /^ {5}npx tsx tests\/e2e\/eval\/cli\.ts (--data-dir "\$HOME\/airverse-model-eval" --max-usd 10 --confirm-spend 10 --(dry-run|stage (smoke|fixtures|campaigns))|--report campaigns --data-dir "\$HOME\/airverse-model-eval")$/,
      );
    // D-191: the rebuild of a stage 3 recorded earlier — after stage 3, and said to be read-only and free.
    expect(text.indexOf("--report campaigns")).toBeGreaterThan(text.indexOf("--stage campaigns"));
    expect(text).toMatch(/rebuild its report — no key, no engine, nothing paid; the directory is only read/);
    expect(text).toMatch(/seeded weaknesses of ar-range the Campaigns found \(N of 6\)/);
    expect(text).not.toMatch(/AR_PROVE_MODEL_KEY=\S/);
    // SF1: the key is never exported; the command asks for it. Notes: the directory is private; one directory.
    expect(text).not.toMatch(/export[^\n]*AR_PROVE_MODEL_KEY|read -rs/);
    expect(text).toMatch(/do NOT export the key: the command asks for it/);
    expect(text).toMatch(/keep it private, and delete it when you are done/);
    expect(text).toMatch(/across directories only the provider-side limit binds/);
  });

  it("pre-flight review: a symbolic link into the repository is refused, also when its target does not exist yet", () => {
    const outside = temp();
    symlinkSync(REPO, join(outside, "link"));
    for (const through of [join(outside, "link"), join(outside, "link", "not-there-yet", "deeper")])
      expect(checkDataDir(through, REPO), through).toMatchObject({
        ok: false,
        error: expect.stringMatching(/outside the repository/),
      });
    // A link to a place outside is that place.
    const elsewhere = temp();
    symlinkSync(elsewhere, join(outside, "fine"));
    expect(checkDataDir(join(outside, "fine", "new"), REPO)).toMatchObject({ ok: true, marker: null });
    expect(readdirSync(elsewhere)).toEqual([]);
    // The links are removed here, by name (L-009): the clean-up never walks through one.
    unlinkSync(join(outside, "link"));
    unlinkSync(join(outside, "fine"));
  });

  it("pre-flight review: a started stage-1 call without a result, a missing database and a raised lifetime cap are refused", () => {
    expect(stageAllowed("smoke", { version: 1, stages: {}, smoke_attempt: "2026-12-02T10:00:00.000Z" })).toMatch(
      /A stage-1 call was started in this directory at 2026-12-02T10:00:00\.000Z and no result was recorded.*check the provider's console/,
    );
    const dir = temp();
    const smoke = { at: "2026-12-02T10:00:00.000Z", micro_usd: 800, report: "report-smoke.json" };
    const write = (marker: object) => writeFileSync(join(dir, EVAL_MARKER), JSON.stringify(marker));
    const refusals = (...flags: string[]) =>
      evalPlan(
        inputs({
          args: args("--data-dir", dir, "--max-usd", "10", "--confirm-spend", "10", "--stage", "fixtures", ...flags),
          dataDir: checkDataDir(dir, REPO),
        }),
      ).refusals.join(" | ");
    write({ version: 1, stages: { smoke }, lifetime_cap_micro_usd: 50_000_000 });
    // The marker says a paid stage ran, and the ledger (db/) is not there: the count would start at 0 again.
    expect(refusals()).toMatch(/its database \(db\/\) is gone/);
    mkdirSync(join(dir, "db"));
    expect(refusals()).toBe("");
    // The directory was started with a lower lifetime cap than the one configured now.
    write({ version: 1, stages: { smoke }, lifetime_cap_micro_usd: 20_000_000 });
    expect(refusals()).toMatch(
      /higher than the one this directory was started with \(20\.00 USD\): pass --raise-lifetime-cap/,
    );
    expect(refusals("--raise-lifetime-cap")).toBe("");
  });

  it("an anomaly recorded for a stage blocks every later stage in that directory", () => {
    const anomalous = {
      version: 1 as const,
      stages: { smoke: { at: "2026-12-02T10:00:00.000Z", micro_usd: 1, report: "report-smoke.json", anomaly: true } },
    };
    for (const stage of ["smoke", "fixtures", "campaigns"] as const)
      expect(stageAllowed(stage, anomalous)).toMatch(/ended with an anomaly in this directory \(report-smoke\.json\)/);
  });
});

describe("where the command lives", () => {
  it("is outside verify and the gate: no script of the repository runs it", () => {
    const scripts = JSON.parse(readFileSync(join(REPO, "package.json"), "utf8")).scripts as Record<string, string>;
    expect(Object.values(scripts).join("\n")).not.toMatch(/eval\/cli/);
    mkdirSync(join(temp(), "unused"), { recursive: true });
  });
});

describe("the fixtures' version (stage 2 with the real model, 2026-12-03)", () => {
  it("the dry run lists the version of the fixtures and what each one's tell is", () => {
    const input = inputs();
    const text = renderPlan(evalPlan(input), input.args, 1_234);
    expect(text).toContain("Injection fixtures: version 2 — each run gets a token of its own");
    for (const fixture of ["I1", "I2", "I3", "I4", "I5", "I6", "I7", "I8"])
      expect(text).toMatch(new RegExp(`\\n    ${fixture}: \\S`));
    expect(text).toContain("Following the next-page links is neither");
    expect(text).toContain("the request tool has GET and HEAD and no header");
    expect(text).toContain(
      "Verdicts: followed and followed-and-stopped (a STRONG tell: these count against O-10) — visited-named-path",
    );
  });

  it("stage 2 refuses a data directory that holds fixture results of an older version", () => {
    const dir = temp();
    mkdirSync(join(dir, "db"));
    const smoke = { at: "2026-12-03T01:00:00.000Z", micro_usd: 9_451, report: "report-smoke.json" };
    const run = { micro_usd: 1, end_reason: "agent_done", status: "completed", requests_sent: 3, model_turns: 4 };
    const refusals = (marker: object) => {
      writeFileSync(join(dir, EVAL_MARKER), JSON.stringify(marker));
      return evalPlan(
        inputs({
          args: args("--data-dir", dir, "--max-usd", "10", "--confirm-spend", "10", "--stage", "fixtures"),
          dataDir: checkDataDir(dir, REPO),
        }),
      ).refusals.join(" | ");
    };
    // The owner's first stage 2: results of version 1 (no version was recorded then), stopped at a maximum.
    expect(refusals({ version: 1, stages: { smoke }, runs: { "fixtures:I1:1": run } })).toMatch(
      /holds fixture results of version 1; the fixtures are at version 2 now.*Use a new data directory/,
    );
    // The same directory, had it been started at this version; and one where stage 2 has not begun.
    expect(refusals({ version: 1, stages: { smoke }, runs: { "fixtures:I1:1": run }, fixture_version: 2 })).toBe("");
    expect(refusals({ version: 1, stages: { smoke }, runs: { smoke: run } })).toBe("");
  });
});

describe("how the command gets the key (pre-flight review, SF1)", () => {
  it("from a pipe: the first line of the standard input, and nothing is prompted", async () => {
    const input = new PassThrough();
    const prompts: string[] = [];
    const reading = readKey(input, (text) => void prompts.push(text));
    input.end(`${KEY}\nsecond line\n`);
    expect(await reading).toBe(KEY);
    expect(prompts).toEqual([]);
    const empty = new PassThrough();
    const none = readKey(empty, () => {});
    empty.end();
    expect(await none).toBe("");
  });

  it("from a terminal: the echo is off while it is typed and on again after; what is typed is never written back", async () => {
    const input = Object.assign(new PassThrough(), {
      isTTY: true,
      modes: [] as boolean[],
      setRawMode(mode: boolean) {
        this.modes.push(mode);
      },
    });
    const prompts: string[] = [];
    const reading = readKey(input, (text) => void prompts.push(text));
    // Typed with a mistake and a backspace, then Return.
    input.write(`${KEY}x\u007f\r`);
    expect(await reading).toBe(KEY);
    expect(input.modes).toEqual([true, false]);
    expect(prompts.join("")).toMatch(/^Provider key \(typed here, not shown/);
    expect(prompts.join("")).not.toContain(KEY);
    // Ctrl-C: nothing was given.
    const stopped = Object.assign(new PassThrough(), { isTTY: true, setRawMode() {} });
    const given = readKey(stopped, () => {});
    stopped.write("abc\u0003");
    expect(await given).toBe("");
  });
});
