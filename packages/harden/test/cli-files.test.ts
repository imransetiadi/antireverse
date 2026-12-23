// Slice 44 — files as people and their tools write them, first of all on Windows: paths with a backslash in the --map
// file, JSON with a byte order mark or in UTF-16 (what Windows PowerShell writes unless told otherwise), and sources
// that are not UTF-8.
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { BuildManifestSchema, EXAMPLE_BUILD } from "@antireverse/protocol";
import { afterEach, describe, expect, it, vi } from "vitest";
import { main } from "../src/cli.ts";

const AWS_EXAMPLE = "AKIAIOSFODNN7EXAMPLE";

const MODULE = `
const TIERS = { free: 0, pro: 1900, business: 4900, "enterprise-eu": 9900, team: 2900, startup: 1500 };
export function priceOf(tier) {
  const cents = TIERS[tier];
  if (cents === undefined) throw new Error("unknown tier: " + tier);
  return cents;
}
export function label(tier) {
  return "the " + tier + " plan costs " + priceOf(tier) + " cents per seat each month, billed yearly";
}
export function discounted(cents, pct) {
  const factor = 1 - pct / 100;
  return Math.round(cents * factor);
}
export function format(cents) {
  const euros = (cents / 100).toFixed(2);
  return "EUR " + euros;
}
export function table() {
  return Object.keys(TIERS).map((tier) => [tier, format(discounted(priceOf(tier), 10)), label(tier)]);
}
`;
const SMALL = "export function addTogether(firstValue, secondValue) {\n  return firstValue + secondValue;\n}\n";
/** The same in windows-1252: the letter é is the byte E9, which is no UTF-8. */
const LEGACY = Buffer.from('export const place = "caf\u00e9";\n', "latin1");

const temps: string[] = [];
afterEach(() => {
  vi.unstubAllGlobals();
  for (const d of temps.splice(0)) rmSync(d, { recursive: true, force: true });
});

function folder(files: Record<string, string | Buffer> = {}): string {
  const d = mkdtempSync(join(tmpdir(), "harden-files-"));
  temps.push(d);
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(join(d, rel, ".."), { recursive: true });
    writeFileSync(join(d, rel), content);
  }
  return d;
}

async function run(argv: string[], cwd: string, env: Record<string, string> = {}) {
  let out = "";
  let err = "";
  const code = await main(argv, {
    env,
    cwd,
    stdout: (s) => {
      out += s;
    },
    stderr: (s) => {
      err += s;
    },
  });
  return { code, out, err };
}

describe("--map", () => {
  it.each(["assets\\app.js", "./assets/app.js", ".\\assets\\app.js", "assets/app.js"])(
    "%j names assets/app.js: it is emitted unchanged",
    async (entry) => {
      const d = folder({ "main.js": MODULE, "assets/app.js": SMALL });
      const work = folder({ "map.json": JSON.stringify({ [entry]: "skip" }) });
      const r = await run(
        ["harden", d, "--seed", "1", "--json", "--map", join(work, "map.json"), "--out", join(work, "out")],
        work,
      );
      expect(r.code, r.err).toBe(0);
      const report = JSON.parse(r.out);
      expect(report.files.find((f: { path: string }) => f.path === "assets/app.js").skipped).toBe(true);
      expect(report.map_unmatched).toEqual([]);
      expect(readFileSync(join(work, "out/assets/app.js"), "utf8")).toBe(SMALL);
      expect(readFileSync(join(work, "out/main.js"), "utf8")).not.toBe(MODULE);
    },
  );

  it("an entry that names no file of the bundle is reported, and the run goes on", async () => {
    const d = folder({ "main.js": MODULE, "assets/app.js": SMALL, "logo.svg": "<svg/>" });
    const work = folder({
      "map.json": JSON.stringify({ "assets/app-1f3a.js": "skip", "assets\\old.js": "skip", "logo.svg": "skip" }),
    });
    const args = ["harden", d, "--seed", "1", "--map", join(work, "map.json")];
    const json = await run([...args, "--json"], work);
    expect(json.code).toBe(0);
    // As written in the file, so that they can be found there. An entry for a file that is no script names a file.
    expect(JSON.parse(json.out).map_unmatched).toEqual(["assets/app-1f3a.js", "assets\\old.js"]);
    const human = await run(args, work);
    expect(human.code).toBe(0);
    for (const r of [json, human]) {
      expect(r.err).toBe(
        'harden: --map: no file of the bundle is named "assets/app-1f3a.js"\n' +
          'harden: --map: no file of the bundle is named "assets\\\\old.js"\n',
      );
    }
  });

  it("is told also when the run fails, which such an entry may be the reason for", async () => {
    const d = folder({ "main.js": MODULE, "assets/broken.js": "var = ;" });
    const work = folder({ "map.json": JSON.stringify({ "asset/broken.js": "skip" }) });
    const r = await run(["harden", d, "--seed", "1", "--map", join(work, "map.json")], work);
    expect(r.code).toBe(1);
    expect(r.err).toContain('harden: --map: no file of the bundle is named "asset/broken.js"\n');
    expect(r.err).toContain("assets/broken.js: parse error");
  });

  it("without --map the report has no such list", async () => {
    const d = folder({ "main.js": MODULE });
    const r = await run(["harden", d, "--seed", "1", "--json"], d);
    expect(JSON.parse(r.out)).not.toHaveProperty("map_unmatched");
  });
});

describe("the JSON files a person writes", () => {
  const utf16be = (text: string) => Buffer.from(`\ufeff${text}`, "utf16le").swap16();
  const encodings: [string, (text: string) => Buffer][] = [
    ["UTF-8 with a byte order mark", (text) => Buffer.from(`\ufeff${text}`, "utf8")],
    ["UTF-16, little-endian", (text) => Buffer.from(`\ufeff${text}`, "utf16le")],
    ["UTF-16, big-endian", utf16be],
  ];
  const vectors = Array.from({ length: 10 }, (_, n) => ({ input: [n], output: n * 2 }));
  const contents: Record<string, [string[], unknown]> = {
    "--map": [[], { "assets/app.js": "skip" }],
    "--leak-allow": [[], { version: 1, allow: [] }],
    "--routes": [[], ["GET /api/products/:id"]],
    "--logic": [[], { functions: [{ id: "twice", description: "Doubles a number.", examples: [], vectors }] }],
    "--lockfile": [[], { lockfileVersion: 3, packages: { "node_modules/ms": { version: "2.1.3" } } }],
  };
  const cases = encodings.flatMap(([name, encode]) => Object.keys(contents).map((flag) => ({ name, encode, flag })));

  it.each(cases)("$flag is read when it is $name", async ({ encode, flag }) => {
    const d = folder({ "main.js": MODULE, "assets/app.js": SMALL });
    const work = folder({ "input.json": encode(JSON.stringify((contents[flag] as [string[], unknown])[1])) });
    const calls: string[] = [];
    vi.stubGlobal("fetch", async (_url: string, init: RequestInit) => {
      calls.push(String(init.body));
      return Response.json({ build: EXAMPLE_BUILD }, { status: 201 });
    });
    const register = ["--register", "--endpoint", "https://api.example.test", "--key-env", "K"];
    const app = ["--app", EXAMPLE_BUILD.app_id, "--environment", "development", "--build-version", "1.0.0"];
    const r = await run(
      ["harden", d, "--seed", "1", "--json", flag, join(work, "input.json"), ...register, ...app],
      work,
      { K: "aro_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ" },
    );
    expect(r.code, r.err).toBe(0);
    const sent = JSON.parse(calls[0] as string);
    if (flag === "--map") expect(JSON.parse(r.out).map_unmatched).toEqual([]);
    if (flag === "--routes") expect(sent.routes).toEqual(["GET /api/products/:id"]);
    if (flag === "--logic") expect(sent.logic.functions[0].id).toBe("twice");
    if (flag === "--lockfile") expect(sent.components).toEqual([{ name: "ms", version: "2.1.3", dev: false }]);
  });
});

describe("the leak scan", () => {
  it.each(["utf16le", "utf16be"])("reads a %s text file: a key in it fails the run", async (encoding) => {
    const text = Buffer.from(`\ufeffname=shop\r\nkey=${AWS_EXAMPLE}\r\n`, "utf16le");
    const d = folder({ "main.js": MODULE, "notes.txt": encoding === "utf16be" ? text.swap16() : text });
    const r = await run(["harden", d, "--seed", "1", "--json"], d);
    expect(r.code).toBe(3);
    const { leak_scan } = JSON.parse(r.out);
    expect(leak_scan.findings).toMatchObject([{ rule: "aws-access-key", path: "notes.txt", line: 2 }]);
    expect(leak_scan.not_scanned).toEqual([]);
    expect(leak_scan.decoded_as_latin1).toEqual([]);
  });

  it.each([
    ["notes.txt", [0xff, 0xfe]],
    ["notes.txt", [0xfe, 0xff]],
    ["notes.js", [0xff, 0xfe]],
  ])("reads %s, which begins with %j and goes on in single bytes, as it is written", async (name, mark) => {
    const text = Buffer.concat([Buffer.from(mark), Buffer.from(`\nkey = "${AWS_EXAMPLE}";\n`)]);
    const d = folder({ "main.js": MODULE, [name]: text });
    const r = await run(["harden", d, "--seed", "1", "--json"], d);
    expect(r.code).toBe(3);
    expect(JSON.parse(r.out).leak_scan.findings).toMatchObject([{ rule: "aws-access-key", path: name, line: 2 }]);
  });

  it("lists a UTF-32 file as not scanned", async () => {
    const wide = Buffer.concat([...`\ufeff${AWS_EXAMPLE}`].map((c) => Buffer.from([c.charCodeAt(0) & 255, 0, 0, 0])));
    wide.set([0xff, 0xfe]);
    const d = folder({ "main.js": MODULE, "wide.txt": wide });
    const r = await run(["harden", d, "--seed", "1", "--json"], d);
    expect(r.code).toBe(0);
    expect(JSON.parse(r.out).leak_scan.not_scanned).toEqual(["wide.txt"]);
  });

  it("reads a file whose name is that of a property of every object", async () => {
    const d = folder({ "main.js": MODULE, constructor: `key=${AWS_EXAMPLE}\n` });
    const r = await run(["harden", d, "--seed", "1", "--json"], d);
    expect(r.code).toBe(3);
    expect(JSON.parse(r.out).leak_scan.findings).toMatchObject([{ path: "constructor" }]);
  });
});

describe("a source that is not UTF-8", () => {
  it("is written byte for byte, registered with the hash of those bytes, and named in the report", async () => {
    const catalogue = Array.from({ length: 40 }, (_, n) => `  { sku: "A-${n * 7919}", title: "Article ${n}" },`);
    const main = `export const CATALOGUE = [\n${catalogue.join("\n")}\n];\n${MODULE}`; // room for the marker
    const d = folder({ "main.js": main, "legacy.js": LEGACY });
    const work = folder();
    let body = "";
    vi.stubGlobal("fetch", async (_url: string, init: RequestInit) => {
      body = String(init.body);
      return Response.json({ build: EXAMPLE_BUILD }, { status: 201 });
    });
    const args = ["harden", d, "--seed", "1", "--out", join(work, "out")];
    const register = ["--register", "--endpoint", "https://api.example.test", "--key-env", "K"];
    const app = ["--app", EXAMPLE_BUILD.app_id, "--environment", "development", "--build-version", "1.0.0"];
    const r = await run([...args, "--json", ...register, ...app], work, {
      K: "aro_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ",
    });
    expect(r.code, r.err).toBe(0);
    expect(readFileSync(join(work, "out/legacy.js"))).toEqual(LEGACY);
    const manifest = BuildManifestSchema.parse(JSON.parse(body).manifest);
    expect(manifest.artifacts.map((artifact) => artifact.path)).toEqual(["legacy.js", "main.js"]);
    expect(manifest.artifacts[0]).toMatchObject({
      sha256: createHash("sha256").update(LEGACY).digest("hex"),
      bytes: LEGACY.length,
    });
    // The marker names files whose bytes Guard compares: any file of the Manifest may be there, this one is not.
    expect(manifest.integrity?.files).toEqual(["main.js"]);
    const report = JSON.parse(r.out);
    expect(report.files).toMatchObject([
      { path: "legacy.js", bytes: LEGACY.length, renamed: 0, strings_encrypted: 0, skipped: true, not_utf8: true },
      { path: "main.js", skipped: false },
    ]);
    expect(report.files[1]).not.toHaveProperty("not_utf8");
    const human = await run(args, work);
    expect(human.out).toContain("  - legacy.js: not UTF-8, emitted unchanged");
  });

  it("stays as it is in the copy that --test runs in", async () => {
    const d = folder({ "main.js": MODULE, "legacy.js": LEGACY });
    writeFileSync(
      join(d, "check.cjs"),
      `const bytes = require("node:fs").readFileSync("legacy.js"); process.exit(bytes.includes(0xe9) ? 0 : 1);`,
    );
    const r = await run(["harden", d, "--seed", "1", "--test", "node check.cjs"], d);
    expect(r.code, r.err).toBe(0);
  });

  it.each([
    ["legacy.js", ""],
    ["legacy.js", "\0"], // a NUL may stand in a string: a script is never taken for a binary file
    ["legacy.d.ts", "\0"],
  ])("is still scanned for leaks: %s, with %j in it", async (name, extra) => {
    const leaky = Buffer.concat([LEGACY, Buffer.from(`export const id = "${extra}"; // ${AWS_EXAMPLE}\n`)]);
    const d = folder({ "main.js": MODULE, [name]: leaky });
    const r = await run(["harden", d, "--seed", "1", "--json"], d);
    expect(r.code).toBe(3);
    const { leak_scan } = JSON.parse(r.out);
    expect(leak_scan.findings).toMatchObject([{ rule: "aws-access-key", path: name }]);
    expect(leak_scan).toMatchObject({ not_scanned: [], decoded_as_latin1: [name] });
  });

  it("alone in a bundle leaves nothing to protect: exit 2, and the message says why", async () => {
    const d = folder({ "legacy.js": LEGACY });
    const r = await run(["harden", d, "--out", join(d, "out")], d);
    expect(r.code).toBe(2);
    expect(r.err).toContain("no source file that is UTF-8");
    expect(existsSync(join(d, "out"))).toBe(false);
  });
});
