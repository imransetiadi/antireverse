// The detection replay (ticket 33), whole: the benign day, then every attack session. Prints what it found, and one
// `GATE-RESULT {…}` line with the counts for the release gate. Exits 1 when the counts are not the baseline's.
//   npm run detection-replay [-- --write-baseline D-<number>]
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { DETECTION_BASELINE, type DetectionBaseline } from "../../../tools/gate/src/detection.ts";
import { attackSessions, benignSessions, CORPUS_VERSION } from "./corpus.ts";
import { type AttackOutcome, count, newBaselineDecision, report } from "./judge.ts";
import { createWorld } from "./world.ts";

const BASELINE = fileURLToPath(new URL(`../../../${DETECTION_BASELINE}`, import.meta.url));
const SEED = 33;

async function main(): Promise<void> {
  const decision = newBaselineDecision(process.argv.slice(2));
  const started = Date.now();
  const seconds = () => Math.round((Date.now() - started) / 1_000);
  const world = await createWorld();
  try {
    const benign = await world.benignDay(benignSessions(SEED));
    process.stderr.write(`benign day: ${world.sent()} requests, ${seconds()} s\n`);
    const attacks: AttackOutcome[] = [];
    for (const session of attackSessions(SEED)) attacks.push(await world.attack(session));
    process.stderr.write(`all: ${world.sent()} requests, ${seconds()} s\n`);

    const counts = count(CORPUS_VERSION, attacks, benign);
    if (decision !== null) {
      const baseline: DetectionBaseline = { decision, recorded: new Date().toISOString().slice(0, 10), ...counts };
      writeFileSync(BASELINE, `${JSON.stringify(baseline, null, 2)}\n`);
    }
    const { lines, exitCode } = report(counts, attacks, JSON.parse(readFileSync(BASELINE, "utf8")));
    process.stdout.write(`${lines.join("\n")}\n`);
    process.exitCode = exitCode;
  } finally {
    await world.close();
  }
}

main().catch((error: unknown) => {
  process.stderr.write(`${error instanceof Error ? error.stack : String(error)}\n`);
  process.exitCode = 1;
});
