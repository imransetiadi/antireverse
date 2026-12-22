// The detection replay (ticket 33), whole: the benign day, then every attack session. Prints what it found, and one
// `GATE-RESULT {…}` line for the release gate. Exits 1 when the result differs from the baseline: worse is a
// regression, better asks for a new baseline in the same change.
//   npm run detection-replay [-- --write-baseline]
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { attackSessions, benignSessions, CORPUS_VERSION, PACK_IDS } from "./corpus.ts";
import { type AttackOutcome, baselineOf, compare, judge, misses, type ReplayBaseline } from "./judge.ts";
import { createWorld } from "./world.ts";

const BASELINE = fileURLToPath(new URL("../../../tools/gate/baselines/detection-replay.json", import.meta.url));
const SEED = 33;

async function main(): Promise<void> {
  const write = process.argv.includes("--write-baseline");
  const started = Date.now();
  const world = await createWorld();
  try {
    const benign = await world.benignDay(benignSessions(SEED));
    process.stderr.write(`benign day: ${world.sent()} requests, ${Math.round((Date.now() - started) / 1_000)} s\n`);
    const attacks: AttackOutcome[] = [];
    for (const session of attackSessions(SEED)) attacks.push(await world.attack(session));
    const result = judge(CORPUS_VERSION, attacks, benign);
    const seconds = Math.round((Date.now() - started) / 1_000);

    for (const pack of PACK_IDS) {
      const { found, sessions, noticed, recall, falsePositives, variants } = result.packs[pack];
      process.stdout.write(
        `${pack}: recall ${recall} % (${found} of ${sessions} found, ${noticed} noticed by any rule), ${falsePositives} of ${result.benignSessions} benign sessions flagged\n`,
      );
      for (const [name, share] of Object.entries(variants)) process.stdout.write(`    ${share}  ${name}\n`);
    }
    for (const [persona, count] of Object.entries(result.benignFlagged)) {
      process.stdout.write(`benign and flagged: ${count} × ${persona}\n`);
    }
    process.stdout.write(`${world.sent()} requests in ${seconds} s\n`);

    if (write) {
      const today = new Date().toISOString().slice(0, 10);
      writeFileSync(BASELINE, `${JSON.stringify(baselineOf(result, "D-283", today), null, 2)}\n`);
      process.stdout.write("baseline written\n");
    }
    const { worse, better } = compare(result, JSON.parse(readFileSync(BASELINE, "utf8")) as ReplayBaseline);
    for (const line of worse) process.stdout.write(`WORSE THAN THE BASELINE  ${line}\n`);
    for (const line of better) process.stdout.write(`better: record it with --write-baseline  ${line}\n`);
    process.stdout.write(
      `GATE-RESULT ${JSON.stringify({ result, misses: misses(result), worse, better, requests: world.sent() })}\n`,
    );
    if (worse.length + better.length > 0) process.exitCode = 1;
  } finally {
    await world.close();
  }
}

main().catch((error: unknown) => {
  process.stderr.write(`${error instanceof Error ? error.stack : String(error)}\n`);
  process.exitCode = 1;
});
