// node tools/gate/src/scan-cli.ts secrets <gitleaks.json> | code <directory of SARIF files> | images <grype.json>…
// Judges a scanner's report against the accepted list (scans.ts) and writes the result to the log and, in CI, to the
// job summary. Exit 0: nothing new. 1: a new finding (or a stale entry of `code`). 2: no report it can judge.
// Runs on plain Node: the scan jobs install no package.
import { appendFileSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { judgeCode, judgeImage, judgeSecrets, loadAccepted, type Verdict } from "./scans.ts";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "../../..");

function read(file: string): unknown {
  const content = readFileSync(file, "utf8");
  try {
    return JSON.parse(content);
  } catch {
    // Not the parser's own words: they quote the input, and a report of secrets holds the secrets.
    throw new Error(`${file} is not JSON`);
  }
}

function judge(scan: string | undefined, paths: string[]): Verdict {
  if (paths.length === 0) throw new Error("usage: scan-cli.ts secrets|code|images <report>…");
  const accepted = loadAccepted(ROOT);
  if (scan === "secrets" && paths.length === 1) return judgeSecrets(read(paths[0] as string), accepted);
  if (scan === "images") return judgeImage(paths.map(read), accepted);
  if (scan === "code" && paths.length === 1) {
    const dir = paths[0] as string;
    const files = readdirSync(dir).filter((name) => name.endsWith(".sarif"));
    return judgeCode(
      files.sort().map((name) => read(join(dir, name))),
      accepted,
      ROOT,
    );
  }
  throw new Error(`cannot judge ${scan} from ${paths.length} report(s)`);
}

try {
  const [scan, ...paths] = process.argv.slice(2);
  const verdict = judge(scan, paths);
  const text = `${verdict.lines.join("\n")}\n`;
  process.stdout.write(text);
  if (process.env.GITHUB_STEP_SUMMARY)
    appendFileSync(process.env.GITHUB_STEP_SUMMARY, `### Scan: ${scan}\n\n\`\`\`text\n${text}\`\`\`\n`);
  process.exitCode = verdict.ok ? 0 : 1;
} catch (error) {
  process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
  process.exitCode = 2;
}
