// Slice 31a: the command CI runs after each scanner, as CI runs it: plain Node, before any `npm ci`.
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { REPO_ROOT } from "../src/paths.ts";

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "airverse-scan-cli-"));
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

const write = (name: string, value: unknown) => {
  writeFileSync(join(dir, name), typeof value === "string" ? value : JSON.stringify(value));
  return join(dir, name);
};
const run = (args: string[], env: Record<string, string> = {}) =>
  spawnSync(process.execPath, [join(REPO_ROOT, "tools/gate/src/scan-cli.ts"), ...args], {
    cwd: REPO_ROOT,
    encoding: "utf8",
    env: { PATH: process.env.PATH ?? "", ...env },
  });
const image = (matches: unknown[]) => ({
  matches,
  source: { type: "image" },
  distro: { name: "debian", version: "12" },
});
const HIGH = {
  vulnerability: { id: "CVE-2026-1", severity: "High", fix: { state: "fixed", versions: ["2"] } },
  artifact: { name: "openssl", version: "1" },
};

describe("scan-cli", () => {
  it("exits 0 on a clean report and writes the job summary", () => {
    const summary = write("summary.md", "");
    const out = run(["images", write("api.json", image([]))], { GITHUB_STEP_SUMMARY: summary });
    expect(out.stderr).toBe("");
    expect(out.status).toBe(0);
    expect(out.stdout).toContain("0 new High or Critical");
    expect(readFileSync(summary, "utf8")).toContain("0 new High or Critical");
  });

  it("exits 1 on a new finding", () => {
    const out = run(["images", write("api.json", image([HIGH]))]);
    expect(out.status).toBe(1);
    expect(out.stdout).toContain("CVE-2026-1");
  });

  it("exits 1 on an unlisted secret and prints it nowhere", () => {
    const summary = write("summary.md", "");
    const leak = { RuleID: "jwt", File: "a.ts", StartLine: 1, Commit: "abcdef0123", Secret: "very-secret-value" };
    const out = run(["secrets", write("s.json", [leak])], { GITHUB_STEP_SUMMARY: summary });
    expect(out.status).toBe(1);
    expect(out.stdout + out.stderr + readFileSync(summary, "utf8")).not.toContain("very-secret-value");
  });

  it("reads every SARIF file of a directory, and fails when it holds none", () => {
    expect(run(["code", dir]).status).toBe(2);
    const rules = [{ id: "js/x", properties: { "security-severity": "8.0" } }];
    const finding = {
      ruleId: "js/x",
      message: { text: "bad" },
      locations: [{ physicalLocation: { artifactLocation: { uri: "package.json" }, region: { startLine: 1 } } }],
    };
    write("one.sarif", { runs: [{ tool: { driver: { rules } }, results: [] }] });
    expect(run(["code", dir]).stdout).toContain("0 new High");
    write("two.sarif", { runs: [{ tool: { driver: { rules } }, results: [finding] }] });
    const out = run(["code", dir]);
    expect(out.status).toBe(1);
    expect(out.stdout).toContain("js/x (8) at package.json:1");
  });

  it("exits 2 on a missing or broken report, an unknown scan and no report at all", () => {
    expect(run(["images", join(dir, "none.json")]).status).toBe(2);
    // A broken report may hold the very value: the parser's error, which quotes its input, is not printed.
    const broken = run(["secrets", write("s.json", '[{"Secret":"very-secret-value"')]);
    expect(broken.status).toBe(2);
    expect(broken.stdout + broken.stderr).not.toContain("very-secret-value");
    const short = run(["secrets", write("s.json", "very-secret")]);
    expect(short.status).toBe(2);
    expect(short.stdout + short.stderr).not.toContain("very");
    expect(run(["other", dir]).status).toBe(2);
    expect(run(["secrets"]).status).toBe(2);
  });
});

describe("the workflow", () => {
  const workflow = readFileSync(join(REPO_ROOT, ".github/workflows/scans.yml"), "utf8");

  it("gives the scanners a read-only token at most, and runs what is not GitHub's own by digest", () => {
    expect(workflow).toMatch(/^permissions:\n {2}contents: read$/m);
    expect(workflow).not.toMatch(/: write/);
    expect(workflow).not.toMatch(/\$\{\{[^}]*(secrets|token)/i);
    for (const [, owner] of workflow.matchAll(/uses: ([^/\s]+)\//g)) expect(["actions", "github"]).toContain(owner);
    const images = [...workflow.matchAll(/(?:ghcr|docker)\.io\/\S+/g)].map((m) => m[0]);
    expect(images.length).toBeGreaterThanOrEqual(2);
    for (const name of images) expect(name).toMatch(/@sha256:[0-9a-f]{64}$/);
  });

  it("leaves no token in the checkout the scanners read", () => {
    const checkouts = workflow.match(/uses: actions\/checkout@/g) ?? [];
    expect(workflow.match(/persist-credentials: false/g)).toHaveLength(checkouts.length);
  });
});
