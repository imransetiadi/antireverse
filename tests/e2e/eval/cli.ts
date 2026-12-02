// The evaluation command of slice 15b, step D (D-165): the ONLY place the model engine may run against the real
// provider — on the owner's machine, with the owner's key, inside the owner's caps and this run's own maximum.
// Outside `verify` and the release gate: no script of the repository runs it.
//
//   AR_PROVE_MODEL_KEY=… AR_PROVE_MODEL=… AR_PROVE_SPEND_CAMPAIGN_USD_MAX=3 AR_PROVE_SPEND_MONTH_USD_MAX=45 \
//   AR_PROVE_SPEND_LIFETIME_USD_MAX=50 \
//   npx tsx tests/e2e/eval/cli.ts --data-dir <dir> --max-usd <n> --confirm-spend <n> [--dry-run] [--stage smoke|fixtures|campaigns]
//
// The key is read by the API's start alone (deleted from the environment, handed to the broker on its standard
// input). This file looks only at whether the variable is set; it never reads, prints, stores or sends its value.
//
// `--dry-run` prints the plan and stops: no broker is constructed, nothing is called, nothing is paid.
//
// As built (2026-12-02): the dry run, every refusal, the data directory and the order of the stages are built and
// tested. THE STAGE RUNNER IS NOT BUILT: without `--dry-run` the command checks everything, prints the plan and
// stops with exit 3 before constructing a broker — so this file cannot make a paid call yet. See the ticket,
// "Step D as built".
import { fileURLToPath } from "node:url";
import { MODEL_ENGINE_VARIABLES } from "@antireverse/protocol";
import { MODEL_SYSTEM_PROMPT } from "../../../apps/api/src/campaign/model-host.ts";
import { loadPriceTable, priceOf } from "../../../apps/api/src/campaign/prices.ts";
import { proveEngineSandbox } from "../../../apps/api/src/campaign/sandbox.ts";
import { checkDataDir, evalPlan, parseEvalArgs, renderPlan } from "./plan.ts";

const REPO = fileURLToPath(new URL("../../..", import.meta.url));

/** Exit: 0 a dry run with nothing missing · 2 something is missing (named) · 3 usage, or the stage runner is not built. */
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
  const model = env[MODEL_ENGINE_VARIABLES.model] ?? null;
  let price: ReturnType<typeof priceOf> | null = null;
  try {
    price = model === null || model === "" ? null : priceOf(loadPriceTable(), model, new Date());
  } catch {
    price = null;
  }
  const dataDir = checkDataDir(args.dataDir, REPO);
  // What earlier stages in this directory were charged: the lifetime figure this run's maximum is added to.
  const spent = dataDir.ok
    ? Object.values(dataDir.marker?.stages ?? {}).reduce((sum, stage) => sum + (stage?.micro_usd ?? 0), 0)
    : 0;
  // The sandbox is proven here as the API proves it at its start: local child processes, no network.
  const sandbox = (await proveEngineSandbox()).state;
  const plan = evalPlan({ args, env, model, price, sandbox, lifetimeSpentMicro: spent, dataDir });
  process.stdout.write(renderPlan(plan, args, Buffer.byteLength(MODEL_SYSTEM_PROMPT, "utf8")));
  if (plan.refusals.length > 0) return 2;
  if (args.dryRun) return 0;
  process.stderr.write(
    '\nNothing was called and nothing was paid: the stage runner of this command is not built yet (ticket 15b, "Step D as built").\n',
  );
  return 3;
}

if (process.argv[1] !== undefined && fileURLToPath(import.meta.url) === process.argv[1]) {
  process.exitCode = await main(process.argv.slice(2), process.env);
}
