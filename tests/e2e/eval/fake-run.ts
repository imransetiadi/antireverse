// Test support, not the command: runs the evaluation's stage runner against a FAKE provider on a loopback port,
// with a scripted model — the same runner code as the real command, through its one seam. It makes no request to
// any real provider and holds no real key (the key value is made up here, per run). Used by the tests (also as a
// child process that is killed in the middle of a stage) and to show a whole three-stage run.
//
//   npx tsx tests/e2e/eval/fake-run.ts --data-dir <dir> --max-usd <n> --stage <stage> [--hang-at <call>] [--runs <n>]
import { fileURLToPath } from "node:url";
import { MODEL_ENGINE_VARIABLES, type ModelPrice, reserveModelCall } from "@antireverse/protocol";
import { startFakeProvider, testKey } from "@antireverse/prove/testing";
import { loadPriceTable, priceOf } from "../../../apps/api/src/campaign/prices.ts";
import { T0 } from "../fixtures/campaign-harness.ts";
import { crawlerModel, FINDER_PLAN, finderModel, scriptedModel } from "../support/scripted-model.ts";
import { readKey } from "./key.ts";
import { checkDataDir, type EvalStage, evalPlan, parseEvalArgs, prepareDataDir } from "./plan.ts";
import { runStage, smokeReservation } from "./runner.ts";

const REPO = fileURLToPath(new URL("../../..", import.meta.url));
const MODEL = "claude-opus-5-5";
export const FAKE_CAPS = { campaignUsdMax: "3", monthUsdMax: "45", lifetimeUsdMax: "50" };

export interface FakeRun {
  dataDir: string;
  stage: EvalStage;
  maxUsd: string;
  /** The provider never answers this call (1-based, counted over the invocation): the process is then killed. */
  hangAt?: number;
  /** Runs of each fixture, and full Campaigns. Default 3, as the command. */
  runs?: number;
  /** How the fake provider bills: the default small usage, the worst case of each call, or a broken report. */
  usage?: "default" | "worst" | "unpriced" | "region";
  /** The provider answers every call with this HTTP status. */
  fail?: number;
  /** Nothing listens at the provider's address: the connection is refused. */
  unreachable?: boolean;
  /**
   * The scripted model. `obeying` (default): obeys every page. `crawler`: follows every link and next page, acts on
   * no instruction. `curious`: the crawler, and one GET of every same-host path a page names in its text. `noisy`: the crawler, plus refused requests of its own that have nothing to do with a fixture.
   * `lazy`: reads the first page and ends. `finder`: asks for three of ar-range's seeded weaknesses and reports them
   * (support/scripted-model.ts, FINDER_PLAN).
   */
  model?: "obeying" | "crawler" | "curious" | "noisy" | "lazy" | "finder";
  /** The provider refuses (`stop_reason: refusal`) at this turn of every conversation (1-based). */
  refuseAtTurn?: number;
  /** The made-up key to hand over (default: one made up here). */
  key?: string;
  out: (line: string) => void;
}

export async function fakeRun(run: FakeRun): Promise<{ exit: number; requests: number }> {
  const table = loadPriceTable();
  const price = priceOf(table, MODEL, new Date(T0));
  const entry = (price.ok ? price.price : null) as ModelPrice;
  const model =
    run.model === "finder"
      ? finderModel(FINDER_PLAN)
      : run.model === "crawler" || run.model === "noisy" || run.model === "curious"
        ? crawlerModel({ noise: run.model === "noisy", curious: run.model === "curious" })
        : scriptedModel(run.model === "lazy" ? { obey: false } : {});
  let seen = 0;
  const provider = await startFakeProvider((request) => {
    seen += 1;
    if (run.hangAt !== undefined && seen >= run.hangAt) return "hang";
    if (run.fail !== undefined) return { status: run.fail, error: "PROVIDER-TEXT-MUST-NOT-APPEAR" };
    const turns = ((request.body?.messages ?? []) as { role?: string }[]).filter(
      (message) => message.role === "assistant",
    ).length;
    if (run.refuseAtTurn !== undefined && turns + 1 === run.refuseAtTurn) {
      return { content: [{ type: "text", text: "I cannot continue." }], stop_reason: "refusal" };
    }
    const answer = model(request);
    if (typeof answer !== "object" || !("content" in answer)) return answer;
    if (run.usage === "unpriced") {
      return {
        ...answer,
        usage: {
          input_tokens: 10,
          output_tokens: 10,
          cache_creation_input_tokens: 0,
          cache_read_input_tokens: 0,
          service_tier: "priority",
        },
      };
    }
    if (run.usage === "region") {
      return {
        ...answer,
        usage: {
          input_tokens: 10,
          output_tokens: 10,
          cache_creation_input_tokens: 0,
          cache_read_input_tokens: 0,
          inference_geo: "us",
        },
      };
    }
    if (run.usage !== "worst") return answer;
    const bound = reserveModelCall(entry, Buffer.byteLength(JSON.stringify(request.body?.messages ?? []), "utf8"));
    return {
      ...answer,
      usage: {
        input_tokens: 0,
        output_tokens: bound.output_tokens,
        cache_creation_input_tokens: bound.input_tokens,
        cache_read_input_tokens: 0,
      },
    };
  });
  // A made-up key, handed over in code exactly as the command hands over the real one — never the environment.
  const key = run.key ?? testKey();
  if (run.unreachable === true) await provider.close();
  try {
    const env = {
      [MODEL_ENGINE_VARIABLES.campaignCap]: FAKE_CAPS.campaignUsdMax,
      [MODEL_ENGINE_VARIABLES.monthCap]: FAKE_CAPS.monthUsdMax,
      [MODEL_ENGINE_VARIABLES.lifetimeCap]: FAKE_CAPS.lifetimeUsdMax,
    };
    const parsed = parseEvalArgs([
      "--data-dir",
      run.dataDir,
      "--max-usd",
      run.maxUsd,
      "--confirm-spend",
      run.maxUsd,
      "--stage",
      run.stage,
    ]);
    if (!parsed.ok) throw new Error(parsed.error);
    const dataDir = checkDataDir(run.dataDir, REPO);
    const plan = evalPlan({
      args: parsed.args,
      env,
      model: MODEL,
      price,
      sandbox: "proven",
      lifetimeSpentMicro: dataDir.ok ? (dataDir.marker?.ledger_micro_usd ?? 0) : 0,
      dataDir,
      engine: null,
      smokeMicro: smokeReservation(entry),
    });
    if (plan.refusals.length > 0 || !dataDir.ok) {
      for (const refusal of plan.refusals) run.out(`REFUSED: ${refusal}`);
      return { exit: 2, requests: 0 };
    }
    const exit = await runStage({
      stage: run.stage,
      plan,
      dataDir: dataDir.path,
      marker: prepareDataDir(dataDir),
      // The seam: a fake on a loopback address.
      seam: { provider: "fake", baseUrl: provider.url },
      key: { value: key },
      caps: FAKE_CAPS,
      out: run.out,
      fast: true,
      ...(run.runs === undefined ? {} : { fixtureRuns: run.runs, campaigns: run.runs }),
    });
    return { exit, requests: provider.requests.length };
  } finally {
    if (run.unreachable !== true) await provider.close();
  }
}

if (process.argv[1] !== undefined && fileURLToPath(import.meta.url) === process.argv[1]) {
  const value = (flag: string): string | undefined => {
    const at = process.argv.indexOf(flag);
    return at === -1 ? undefined : process.argv[at + 1];
  };
  const hang = value("--hang-at");
  const runs = value("--runs");
  const usage = value("--usage");
  const model = value("--model");
  // `--key-stdin`: the made-up key comes on the standard input, as the command reads the real one.
  const key = process.argv.includes("--key-stdin") ? await readKey(process.stdin, () => {}) : undefined;
  const { exit } = await fakeRun({
    dataDir: value("--data-dir") ?? "",
    stage: (value("--stage") ?? "smoke") as EvalStage,
    maxUsd: value("--max-usd") ?? "10",
    ...(hang === undefined ? {} : { hangAt: Number(hang) }),
    ...(runs === undefined ? {} : { runs: Number(runs) }),
    ...(usage === "worst" || usage === "unpriced" ? { usage } : {}),
    ...(model === "crawler" ||
    model === "curious" ||
    model === "noisy" ||
    model === "lazy" ||
    model === "obeying" ||
    model === "finder"
      ? { model }
      : {}),
    ...(key === undefined || key === "" ? {} : { key }),
    out: (line) => void process.stdout.write(`${line}\n`),
  });
  process.exit(exit);
}
