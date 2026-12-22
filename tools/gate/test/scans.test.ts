// Slice 31a: the three scans of CI (secrets, own code, container images) are judged by one script against one committed
// list of accepted findings. An unlisted finding fails; the secret itself is never printed.
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { REPO_ROOT } from "../src/paths.ts";
import { ACCEPTED_FILE, judgeCode, judgeImage, judgeSecrets, parseAccepted } from "../src/scans.ts";

const sha = (text: string) => createHash("sha256").update(text).digest("hex");
const NONE = parseAccepted({ schema: "airverse.scan-accepted/1", secrets: [], code: [], images: [] });
const accept = (over: Record<string, unknown>) =>
  parseAccepted({ schema: "airverse.scan-accepted/1", secrets: [], code: [], images: [], ...over });

describe("the list of accepted findings", () => {
  const secret = { rule: "generic-api-key", file: "a.test.ts", sha256: "a".repeat(64), reason: "a made-up key" };

  it("reads the committed list", () => {
    const list = parseAccepted(JSON.parse(readFileSync(join(REPO_ROOT, ACCEPTED_FILE), "utf8")));
    expect(list.secrets.length).toBeGreaterThan(0);
  });

  it.each([
    ["no reason", { secrets: [{ ...secret, reason: " " }] }, /reason/],
    ["a hash that is not SHA-256", { secrets: [{ ...secret, sha256: "abc" }] }, /sha256/],
    ["an unknown field", { secrets: [{ ...secret, line: 3 }] }, /line/],
    ["the same finding twice", { secrets: [secret, { ...secret }] }, /twice/],
    ["a list it does not know", { other: [] }, /other/],
    ["a code entry with a count of zero", { code: [{ ...secret, count: 0 }] }, /count/],
  ])("refuses %s", (_name, over, message) => {
    expect(() => accept(over)).toThrow(message);
  });

  it("refuses another schema and a missing list", () => {
    expect(() => parseAccepted({ schema: "x", secrets: [], code: [], images: [] })).toThrow(/schema/);
    expect(() => parseAccepted({ schema: "airverse.scan-accepted/1", secrets: [], code: [] })).toThrow(/images/);
  });
});

describe("secrets (gitleaks)", () => {
  const leak = (over: Record<string, unknown> = {}) => ({
    RuleID: "stripe-access-token",
    File: "apps/api/src/a.ts",
    StartLine: 12,
    Commit: "4a238c125ce9579b8a018482ef30cc148b9ac517",
    Secret: "sk_live_very_real_key",
    ...over,
  });
  const entry = (over: Record<string, unknown> = {}) => ({
    rule: "stripe-access-token",
    file: "apps/api/src/a.ts",
    sha256: sha("sk_live_very_real_key"),
    reason: "the documentation's example key",
    ...over,
  });

  it("fails on an unlisted secret, naming the place and never the secret", () => {
    const out = judgeSecrets([leak()], NONE);
    expect(out.ok).toBe(false);
    const text = out.lines.join("\n");
    expect(text).toContain("apps/api/src/a.ts:12");
    expect(text).toContain("stripe-access-token");
    expect(text).toContain("4a238c1");
    expect(text).toContain(sha("sk_live_very_real_key"));
    expect(text).not.toContain("very_real");
  });

  it("passes on a listed one wherever it moved in its file and in whichever commit", () => {
    const found = [leak(), leak({ StartLine: 900, Commit: "b".repeat(40) })];
    expect(judgeSecrets(found, accept({ secrets: [entry()] })).ok).toBe(true);
  });

  it("fails when the value, the file or the rule is another", () => {
    const list = accept({ secrets: [entry()] });
    for (const other of [leak({ Secret: "sk_live_another" }), leak({ File: "b.ts" }), leak({ RuleID: "jwt" })])
      expect(judgeSecrets([leak(), other], list).ok).toBe(false);
  });

  it("prints a stale entry without failing: a squash merge drops the branch's own commits", () => {
    const out = judgeSecrets([leak()], accept({ secrets: [entry(), entry({ file: "gone.ts" })] }));
    expect(out.ok).toBe(true);
    expect(out.lines.join("\n")).toMatch(/gone\.ts.*matches nothing/);
  });

  it("fails when none of a non-empty list was found: the scan did not read the history", () => {
    const out = judgeSecrets([], accept({ secrets: [entry()] }));
    expect(out.ok).toBe(false);
    expect(out.lines.join("\n")).toMatch(/did not read/);
  });

  it("judges a key file that gitleaks knows by its name, which comes with no value, by its path", () => {
    const keyFile = leak({ RuleID: "pkcs12-file", File: "certs/a.p12", StartLine: 0, Secret: "" });
    const out = judgeSecrets([keyFile], NONE);
    expect(out.ok).toBe(false);
    expect(out.lines.join("\n")).toContain("pkcs12-file at certs/a.p12");
    const listed = entry({ rule: "pkcs12-file", file: "certs/a.p12", sha256: sha("certs/a.p12") });
    expect(judgeSecrets([keyFile], accept({ secrets: [listed] })).ok).toBe(true);
  });

  it("refuses a report that is not gitleaks', or was redacted (every value would be the same)", () => {
    expect(() => judgeSecrets({ runs: [] }, NONE)).toThrow(/gitleaks/);
    expect(() => judgeSecrets([{ RuleID: "x" }], NONE)).toThrow(/gitleaks/);
    expect(() => judgeSecrets([leak({ Secret: "REDACTED" })], NONE)).toThrow(/redacted/);
  });
});

describe("own code (CodeQL SARIF)", () => {
  let root: string;
  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), "airverse-scan-"));
    mkdirSync(join(root, "src"));
    writeFileSync(join(root, "src/a.ts"), "const a = 1;\n  exec(input);\nconst b = 2;\n  exec(input);\n");
  });
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  const result = (over: Record<string, unknown> = {}, line = 2, uri = "src/a.ts") => ({
    ruleId: "js/command-line-injection",
    message: { text: "This command depends on a user-provided value." },
    locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: line } } }],
    ...over,
  });
  const sarif = (results: unknown[], severity: string | undefined = "9.8") => ({
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: { name: "CodeQL", rules: [] },
          extensions: [
            {
              name: "codeql/javascript-queries",
              rules: [
                {
                  id: "js/command-line-injection",
                  properties: severity === undefined ? {} : { "security-severity": severity },
                },
              ],
            },
          ],
        },
        results,
      },
    ],
  });
  const entry = (over: Record<string, unknown> = {}) => ({
    rule: "js/command-line-injection",
    file: "src/a.ts",
    sha256: sha("exec(input);"),
    count: 1,
    reason: "the input is a constant",
    ...over,
  });

  it("fails on an unlisted finding of 7.0 or more and names it", () => {
    const out = judgeCode([sarif([result()], "7.0")], NONE, root);
    expect(out.ok).toBe(false);
    expect(out.lines.join("\n")).toContain("src/a.ts:2");
    expect(out.lines.join("\n")).toContain("js/command-line-injection");
  });

  it("counts and prints a lower one without failing", () => {
    const out = judgeCode([sarif([result()], "6.9")], NONE, root);
    expect(out.ok).toBe(true);
    expect(out.lines.join("\n")).toMatch(/1 below High/);
  });

  it("fails on a finding whose rule or severity the report does not describe", () => {
    expect(judgeCode([sarif([result()], undefined)], NONE, root).ok).toBe(false);
    expect(judgeCode([sarif([result({ ruleId: "js/other" })])], NONE, root).ok).toBe(false);
  });

  it("knows an accepted line again after it moved or was indented anew", () => {
    writeFileSync(join(root, "src/a.ts"), "\n\n\n\n        exec(input);\n");
    expect(judgeCode([sarif([result({}, 5)])], accept({ code: [entry()] }), root).ok).toBe(true);
  });

  it("fails when the line changed, or when the same line appears once more than accepted", () => {
    const list = accept({ code: [entry()] });
    expect(judgeCode([sarif([result(), result({}, 4)])], list, root).ok).toBe(false);
    expect(judgeCode([sarif([result(), result({}, 4)])], accept({ code: [entry({ count: 2 })] }), root).ok).toBe(true);
    writeFileSync(join(root, "src/a.ts"), "\n  exec(other);\n");
    expect(judgeCode([sarif([result()])], list, root).ok).toBe(false);
  });

  it("fails on a stale entry, also when fewer lines match than accepted", () => {
    const out = judgeCode([sarif([])], accept({ code: [entry()] }), root);
    expect(out.ok).toBe(false);
    expect(out.lines.join("\n")).toMatch(/matches nothing/);
    expect(judgeCode([sarif([result()])], accept({ code: [entry({ count: 2 })] }), root).ok).toBe(false);
  });

  it("refuses a finding on a line or in a file the checkout does not have", () => {
    expect(() => judgeCode([sarif([result({}, 40)])], NONE, root)).toThrow(/no such line/);
    expect(() => judgeCode([sarif([result({}, 1, "src/none.ts")])], NONE, root)).toThrow(/none\.ts/);
  });

  it("refuses a report without a run, and none at all", () => {
    expect(() => judgeCode([{ version: "2.1.0", runs: [] }], NONE, root)).toThrow(/SARIF/);
    expect(() => judgeCode([], NONE, root)).toThrow(/SARIF/);
    expect(() => judgeCode([[]], NONE, root)).toThrow(/SARIF/);
  });
});

describe("container images (Grype)", () => {
  const match = (over: { id?: string; severity?: string; state?: string; name?: string } = {}) => ({
    vulnerability: {
      id: over.id ?? "CVE-2026-1",
      severity: over.severity ?? "High",
      fix: { state: over.state ?? "fixed", versions: ["1.2.4"] },
    },
    artifact: { name: over.name ?? "openssl", version: "1.2.3", type: "deb" },
  });
  const report = (matches: unknown[]) => ({
    matches,
    source: { type: "image", target: { userInput: "airverse-api" } },
    distro: { name: "debian", version: "12" },
  });

  it.each(["High", "Critical"])("fails on a %s vulnerability with a fix, naming the version to take", (severity) => {
    const out = judgeImage([report([match({ severity })])], NONE);
    expect(out.ok).toBe(false);
    expect(out.lines.join("\n")).toMatch(/CVE-2026-1.*openssl 1\.2\.3.*1\.2\.4/);
  });

  it.each(["not-fixed", "wont-fix", "unknown", ""])("counts a High one whose fix is '%s' and passes", (state) => {
    const out = judgeImage([report([match({ state })])], NONE);
    expect(out.ok).toBe(true);
    expect(out.unfixed).toBe(1);
    expect(out.lines.join("\n")).toMatch(/1 High or Critical without a published fix/);
  });

  it("reads a severity in any spelling, and lists one it does not know instead of dropping it", () => {
    expect(judgeImage([report([match({ severity: "HIGH" })])], NONE).ok).toBe(false);
    for (const severity of ["Unknown", "Moderate?"]) {
      const out = judgeImage([report([match({ severity }), match({ id: "CVE-2026-2", severity: "Low" })])], NONE);
      expect(out.ok).toBe(true);
      expect(out.lines.join("\n")).toMatch(/1 not rated yet[\s\S]*CVE-2026-1 in openssl 1\.2\.3: fixed in 1\.2\.4/);
      expect(out.lines.join("\n")).not.toContain("CVE-2026-2");
    }
  });

  it("counts lower ones only, and one vulnerability of one package once over all images", () => {
    const same = match({ state: "not-fixed" });
    const out = judgeImage([report([same, same, match({ severity: "Medium" })]), report([same])], NONE);
    expect(out.ok).toBe(true);
    expect(out.unfixed).toBe(1);
  });

  it("passes on an accepted one, for that package only; a stale entry is printed", () => {
    const entry = { vulnerability: "CVE-2026-1", package: "openssl", reason: "not reachable: no TLS here" };
    const list = accept({ images: [entry] });
    expect(judgeImage([report([match()])], list).ok).toBe(true);
    expect(judgeImage([report([match({ name: "curl" })])], list).ok).toBe(false);
    const stale = judgeImage([report([])], list);
    expect(stale.ok).toBe(true);
    expect(stale.lines.join("\n")).toMatch(/CVE-2026-1.*matches nothing/);
  });

  it("refuses a report that is not of an image it could read", () => {
    expect(() => judgeImage([], NONE)).toThrow(/Grype/);
    expect(() => judgeImage([{ matches: [] }], NONE)).toThrow(/Grype/);
    expect(() => judgeImage([{ ...report([]), distro: { name: "" } }], NONE)).toThrow(/distribution/);
    expect(() => judgeImage([report([{ vulnerability: {} }])], NONE)).toThrow(/Grype/);
  });
});
