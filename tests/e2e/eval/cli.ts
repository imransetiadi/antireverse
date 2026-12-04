// The evaluation command of slice 15b, step D (D-165): the ONLY place the model engine may run against the real
// provider — on the owner's machine, with the owner's key, inside the owner's caps and this run's own maximum.
// Outside `verify` and the release gate: no script of the repository runs it.
//
//   AR_PROVE_MODEL=… AR_PROVE_SPEND_CAMPAIGN_USD_MAX=3 AR_PROVE_SPEND_MONTH_USD_MAX=45 \
//   AR_PROVE_SPEND_LIFETIME_USD_MAX=50 \
//   npx tsx tests/e2e/eval/cli.ts --data-dir <dir> --max-usd <n> --confirm-spend <n> [--dry-run] [--stage smoke|fixtures|campaigns]
//
// The key is read by THIS command (key.ts): from the terminal with the echo off, or from its standard input. It is
// held in memory, handed to the API's start in code and from there to the broker on its standard input; it is never
// in the environment (the command refuses to run if the variable is set), an argument, a file or anything printed.
//
// `--dry-run` prints the plan and stops: no broker is constructed, nothing is called, nothing is paid.
//
// Without `--dry-run` it runs ONE stage (runner.ts) and stops: smoke (exactly one model call), then — each by its
// own invocation, and only after the stage before it ended without an anomaly — fixtures and campaigns.
// `--print-owner-steps` prints what the owner does, in order.
//
// `--report campaigns --data-dir <dir>` (D-191) rebuilds stage 3's report — with the seeded weaknesses the full
// Campaigns found — from a COPY of the directory's database (rebuild.ts): it reads no key, proves no sandbox, starts
// no engine, calls nothing, and refuses to run with a key variable or an engine selection in its environment.
import { fileURLToPath } from "node:url";
import { MODEL_ENGINE_VARIABLES } from "@antireverse/protocol";
import { startModelEngine } from "../../../apps/api/src/campaign/model-engine.ts";
import { MODEL_SYSTEM_PROMPT } from "../../../apps/api/src/campaign/model-host.ts";
import { loadPriceTable, priceOf } from "../../../apps/api/src/campaign/prices.ts";
import { proveEngineSandbox } from "../../../apps/api/src/campaign/sandbox.ts";
import { readKey } from "./key.ts";
import { checkDataDir, evalPlan, ownerSteps, parseEvalArgs, prepareDataDir, renderPlan } from "./plan.ts";
import { rebuildCampaignsReport } from "./rebuild.ts";
import { capsOf, runStage, smokeReservation } from "./runner.ts";

const REPO = fileURLToPath(new URL("../../..", import.meta.url));
/** `--report` refuses to run while any of these is set: a key, a provider address, or a selection of the engine. Only presence is looked at. */
const REPORT_REFUSED_VARIABLES = [
  MODEL_ENGINE_VARIABLES.key,
  MODEL_ENGINE_VARIABLES.engine,
  "ANTHROPIC_API_KEY",
  "ANTHROPIC_AUTH_TOKEN",
  "ANTHROPIC_BASE_URL",
] as const;

/**
 * Exit: 0 done · 2 something is missing (named) · 3 usage · 4 this run's maximum was reached · 5 an anomaly ·
 * 6 stage 1's call could not be sent (nothing reached the provider).
 */
export async function main(
  argv: readonly string[],
  env: Readonly<Record<string, string | undefined>>,
): Promise<number> {
  const parsed = parseEvalArgs(argv);
  if (!parsed.ok) {
    process.stderr.write(`${parsed.error}\n`);
    return 3;
  }
  const { args } = parsed;
  if (args.ownerSteps) {
    process.stdout.write(ownerSteps());
    return 0;
  }
  if (args.report !== null) {
    // Before anything else: nothing below this branch runs for a report — no sandbox proof, no engine start.
    for (const name of REPORT_REFUSED_VARIABLES) {
      if (env[name] !== undefined && env[name] !== "") {
        process.stderr.write(
          `${name} is set in this shell: --report reads no key and starts no engine. Unset it (unset ${name}). Nothing was read or written.\n`,
        );
        return 2;
      }
    }
    const checked = checkDataDir(args.dataDir, REPO);
    if (!checked.ok || checked.marker === null) {
      process.stderr.write(`${checked.ok ? "--data-dir has no marker file: no stage ran there." : checked.error}\n`);
      return 2;
    }
    return rebuildCampaignsReport({
      dir: checked.path,
      marker: checked.marker,
      out: (line) => void process.stdout.write(`${line}\n`),
    });
  }
  const model = env[MODEL_ENGINE_VARIABLES.model] ?? null;
  let price: ReturnType<typeof priceOf> | null = null;
  try {
    price = model === null || model === "" ? null : priceOf(loadPriceTable(), model, new Date());
  } catch {
    price = null;
  }
  const dataDir = checkDataDir(args.dataDir, REPO);
  // What earlier stages in this directory were charged: the lifetime figure this run's maximum is added to.
  // The LEDGER's last reading, which the marker keeps (the stages' own sums miss what an interrupted or a stopped
  // invocation was charged). The ledger itself is read again when a stage starts, and that reading binds.
  const spent = dataDir.ok
    ? (dataDir.marker?.ledger_micro_usd ??
      Object.values(dataDir.marker?.stages ?? {}).reduce((sum, stage) => sum + (stage?.micro_usd ?? 0), 0))
    : 0;
  // The sandbox is proven here as the API proves it at its start: local child processes, no network.
  const proof = await proveEngineSandbox();
  const sandbox = proof.state;
  // The REAL start of the model engine, up to — not including — the broker: the same checks the paid run makes,
  // on a copy of the environment and with a placeholder where the key will be (none is read for a dry run).
  let engine: string | null;
  try {
    const preflight = await startModelEngine({
      env: { ...env },
      campaignsEnabled: true,
      sandbox: { denied: proof.sandboxed, reason: proof.reason as never },
      evaluation: { key: "placeholder-for-the-preflight", preflight: true },
    });
    engine = preflight.state().reason;
  } catch (error) {
    engine = error instanceof TypeError ? error.message : "the start failed";
  }
  const plan = evalPlan({
    args,
    env,
    model,
    price,
    sandbox,
    lifetimeSpentMicro: spent,
    dataDir,
    engine,
    ...(price?.ok === true ? { smokeMicro: smokeReservation(price.price) } : {}),
  });
  process.stdout.write(renderPlan(plan, args, Buffer.byteLength(MODEL_SYSTEM_PROMPT, "utf8")));
  if (plan.refusals.length > 0) return 2;
  if (args.dryRun) {
    process.stdout.write(`\n${ownerSteps()}`);
    return 0;
  }
  if (!dataDir.ok) return 2;
  // From here on money can be spent. The data directory is prepared only now, after every check passed.
  process.stdout.write(
    "\nThe key must never be pasted into a chat or a file. Type it at the prompt below: it is not shown.\n",
  );
  const key = await readKey(process.stdin, (text) => void process.stderr.write(text));
  if (key === "") {
    process.stderr.write("No key was given. Nothing was called.\n");
    return 2;
  }
  const marker = prepareDataDir(dataDir);
  return runStage({
    stage: args.stage,
    plan,
    dataDir: dataDir.path,
    marker,
    // The real provider: chosen here, in this command's code, and nowhere else.
    seam: { provider: "real" },
    key: { value: key },
    caps: capsOf(env),
    out: (line) => void process.stdout.write(`${line}\n`),
  });
}

if (process.argv[1] !== undefined && fileURLToPath(import.meta.url) === process.argv[1]) {
  process.exitCode = await main(process.argv.slice(2), process.env);
}
