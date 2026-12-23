import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { EXAMPLE_BUILD } from "@antireverse/protocol";
import { afterEach, describe, expect, it, vi } from "vitest";
import { main } from "../src/cli.ts";
import { harden, hardenBundle } from "../src/engine.ts";

let dir = "";
afterEach(() => {
  vi.unstubAllGlobals();
  if (dir && existsSync(dir)) rmSync(dir, { recursive: true, force: true });
  dir = "";
});

// Slice 07: every Build gets Canaries planted within the size budget, so the default bundle is a realistic
// module rather than a one-liner (a one-line file cannot hold the planted statement within 35%). It is sized
// to hold them comfortably for every seed (pinned by a test below), since runs without --seed use a random one.
const DEFAULT_MODULE = `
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
export function invoice(lines, tier) {
  const subtotal = lines.reduce((sum, line) => sum + line.quantity * priceOf(tier), 0);
  const tax = Math.round(subtotal * 0.21);
  return { subtotal, tax, total: subtotal + tax, currency: "EUR", note: "VAT reverse-charged for EU businesses" };
}
export function summary(lines, tier) {
  const { total, currency } = invoice(lines, tier);
  return lines.length + " line(s) on the " + tier + " plan, total " + format(total) + " (" + currency + ")";
}
export function compareTiers(firstTier, secondTier) {
  const firstPrice = priceOf(firstTier);
  const secondPrice = priceOf(secondTier);
  const difference = Math.abs(firstPrice - secondPrice);
  const cheaperTier = firstPrice <= secondPrice ? firstTier : secondTier;
  return { cheaperTier, difference, formattedDifference: format(difference) };
}
export function recommend(expectedSeats, budgetCents) {
  const affordableTiers = Object.keys(TIERS).filter((tier) => priceOf(tier) * expectedSeats <= budgetCents);
  affordableTiers.sort((left, right) => priceOf(right) - priceOf(left));
  return affordableTiers.length > 0 ? affordableTiers[0] : "free";
}
export const q = (n) => "v" + n;
`;

function bundle(code = DEFAULT_MODULE): string {
  dir = mkdtempSync(join(tmpdir(), "harden-cli-"));
  writeFileSync(join(dir, "index.mjs"), code, "utf8");
  return dir;
}

/** Captures stdout/stderr and returns the exit code plus the captured text. */
async function run(
  argv: string[],
  env: Record<string, string> = {},
): Promise<{ code: number; out: string; err: string }> {
  let out = "";
  let err = "";
  const code = await main(argv, {
    env,
    cwd: dir || tmpdir(),
    stdout: (s) => {
      out += s;
    },
    stderr: (s) => {
      err += s;
    },
  });
  return { code, out, err };
}

describe("unknown options (harden)", () => {
  it("refuses an unknown --flag with exit 2 before any work", async () => {
    const d = bundle();
    const out = join(d, "out");
    const r = await run(["harden", d, "--seed", "1", "--x", "--out", out]);
    expect(r.code).toBe(2);
    expect(r.err).toBe("harden: unknown option --x\n");
    expect(existsSync(out)).toBe(false);
  });

  it("never takes an unknown flag's value as the bundle folder", async () => {
    const d = bundle();
    const r = await run(["harden", "--prfile", d, "--seed", "1"]);
    expect(r.code).toBe(2);
    expect(r.err).toBe("harden: unknown option --prfile\n");
  });

  it("accepts every flag the usage text documents for harden", async () => {
    const help = await run(["--help"]);
    // `--assessment` belongs to antireverse gate only.
    const documented = [...new Set(help.out.match(/--[a-z][a-z-]*/g) ?? [])].filter((f) => f !== "--assessment");
    expect(documented.length).toBeGreaterThan(20);
    for (const flag of documented) {
      const d = bundle();
      const r = await run(["harden", d, "--seed", "1", flag]);
      expect(r.err, flag).not.toContain("unknown option");
    }
  });
});

describe("antireverse CLI", () => {
  it("prints a JSON report with --json and exits zero", async () => {
    const d = bundle();
    const { code, out } = await run(["harden", d, "--profile", "balanced", "--seed", "1", "--json"]);
    expect(code).toBe(0);
    const report = JSON.parse(out);
    expect(report.profile).toBe("balanced");
    expect(report.transform).toBeDefined();
    expect(Array.isArray(report.files)).toBe(true);
    expect(report.files[0].path).toBe("index.mjs");
    // Only a file that has some of its strings encrypted and some not counts the plain ones.
    expect(report.files[0]).not.toHaveProperty("strings_plain");
  });

  it("the report of a file with some of its strings encrypted counts those that stay plain, and says why", async () => {
    // Slice 48b: a catalogue of messages. All of its strings are far over the budget of the file.
    const words =
      "alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima mike november oscar papa".split(" ");
    const messages = Array.from(
      { length: 300 },
      (_, at) =>
        `${Array.from({ length: 9 }, (_, word) => words[(at * 7 + word * ((at % 5) + 1) + (at >> 3)) % words.length]).join(" ")} ${at}`,
    );
    const d = bundle(
      `export const messages = {\n${messages.map((message, at) => `  m${at}: "${message}",`).join("\n")}\n};\n`,
    );
    const json = await run(["harden", d, "--profile", "balanced", "--seed", "1", "--json"]);
    expect(json.code).toBe(0);
    const [file] = JSON.parse(json.out).files;
    expect(file.strings_encrypted).toBeGreaterThan(0);
    expect(file.strings_plain).toBe(300 - file.strings_encrypted);
    expect(file.mangle_only).toMatch(/^string encryption in part: the \d+ longest of 300 strings; /);
    const human = await run(["harden", d, "--profile", "balanced", "--seed", "1"]);
    expect(human.out).toContain(`  - index.mjs: ${file.mangle_only}`);
    expect(human.out).toContain("files protected in part: 1");
  });

  it("prints a short human report by default", async () => {
    const d = bundle();
    const { code, out } = await run(["harden", d, "--profile", "light", "--seed", "1"]);
    expect(code).toBe(0);
    expect(out).toMatch(/profile/i);
    expect(out).toMatch(/light/);
  });

  it("exits non-zero when a file cannot be parsed", async () => {
    const d = bundle("export function ( {{{ broken");
    const { code } = await run(["harden", d, "--profile", "balanced", "--seed", "1", "--json"]);
    expect(code).not.toBe(0);
  });

  it("reads the admin key only from the named env var and never prints it", async () => {
    const d = bundle();
    const KEY = "aro_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";
    let seenAuth = "";
    vi.stubGlobal("fetch", async (_url: string, init: RequestInit) => {
      seenAuth = new Headers(init.headers).get("authorization") ?? "";
      return new Response(JSON.stringify({ build: EXAMPLE_BUILD }), {
        status: 201,
        headers: { "content-type": "application/json" },
      });
    });
    const { code, out, err } = await run(
      [
        "harden",
        d,
        "--profile",
        "balanced",
        "--seed",
        "1",
        "--register",
        "--endpoint",
        "https://api.example.test",
        "--key-env",
        "AR_ADMIN_KEY",
        "--app",
        EXAMPLE_BUILD.app_id,
        "--environment",
        "development",
        "--build-version",
        "1.0.0",
        "--json",
      ],
      { AR_ADMIN_KEY: KEY },
    );
    expect(code).toBe(0);
    expect(seenAuth).toBe(`Bearer ${KEY}`);
    expect(out).not.toContain(KEY);
    expect(err).not.toContain(KEY);
  });

  it("fails clearly when --register is asked but the key env var is unset", async () => {
    const d = bundle();
    const { code, err } = await run([
      "harden",
      d,
      "--profile",
      "balanced",
      "--register",
      "--endpoint",
      "https://api.example.test",
      "--key-env",
      "AR_ADMIN_KEY",
      "--app",
      EXAMPLE_BUILD.app_id,
      "--environment",
      "development",
      "--build-version",
      "1.0.0",
    ]);
    expect(code).not.toBe(0);
    expect(err).toMatch(/AR_ADMIN_KEY|key/i);
  });

  it("states responsible use in --help", async () => {
    const { code, out } = await run(["--help"]);
    expect(code).toBe(0);
    expect(out).toMatch(/own/i);
    expect(out).toMatch(/behaviou?r/i);
  });

  it("the default test bundle holds the Canaries for every seed (no CLI test depends on the random seed)", () => {
    for (const profile of ["light", "balanced"] as const) {
      for (let i = 0; i < 50; i++) {
        const seed = (Math.imul(i + 1, 0x9e3779b1) ^ i) >>> 0;
        const result = hardenBundle({ sources: { "index.mjs": DEFAULT_MODULE } }, { profile, seed });
        expect(result.plantError, `${profile} seed ${seed}`).toBeUndefined();
        expect(result.plantedIn).toBe("index.mjs");
        // Comfortably inside the 35% budget, not borderline: at most 30% with the Canaries planted.
        const gz = (code: string) => gzipSync(Buffer.from(code, "utf8")).length;
        const overhead = ((gz(result.files[0]?.code ?? "") - gz(DEFAULT_MODULE)) / gz(DEFAULT_MODULE)) * 100;
        expect(overhead, `${profile} seed ${seed}`).toBeLessThanOrEqual(30);
      }
    }
  });

  // Slice 48a (Jev strings_give_way_in_one_file, 0.86): printed without white space, the strings of this module fit the
  // budget for some seeds, narrowly, and the Canaries then did not: one build in fifty ended with exit 1. The file gave
  // up every string. Slice 48b (Jev holder_taken_again_with_planted_counted, 0.95): it keeps the longest that fit
  // beside what is planted.
  const IN_PART_BESIDE =
    /string encryption in part: the (\d+) longest of (\d+) strings; all of them beside what is planted would be gzip size \+[\d.]+%, over the [\d.]+% budget$/;
  const ROOM_FOR_PLANTED = "string encryption skipped: the file needed the room for what is planted";

  it("strings give way to what is planted: the file is taken again, keeps the strings that fit beside it, and says so", () => {
    // This module is small: what is planted is more than a third of it, and no string fits beside it. (A file that
    // keeps some of its strings is in the tests below.)
    const gz = (code: string) => gzipSync(Buffer.from(code, "utf8")).length;
    let gaveWay = 0;
    for (let i = 0; i < 40; i++) {
      const seed = (Math.imul(i + 1, 0x9e3779b1) ^ i) >>> 0;
      const alone = harden({ "index.mjs": DEFAULT_MODULE }, { profile: "balanced", seed }).files[0];
      if (!alone || alone.stringsEncrypted === 0) continue;
      const result = hardenBundle(
        { sources: { "index.mjs": DEFAULT_MODULE, "tiny.mjs": "export const q = (n) => n;\n" } },
        { profile: "balanced", seed },
      );
      expect(result.plantError, `seed ${seed}`).toBeUndefined();
      expect(result.plantedIn).toBe("index.mjs");
      const file = result.files.find((f) => f.path === "index.mjs");
      if (file === undefined) throw new Error("no file");
      expect(((gz(file.code) - gz(DEFAULT_MODULE)) / gz(DEFAULT_MODULE)) * 100, `seed ${seed}`).toBeLessThanOrEqual(35);
      expect(result.transform.strings_encrypted).toBe(file.stringsEncrypted);
      if (file.stringsEncrypted === alone.stringsEncrypted) continue;
      gaveWay++;
      expect(file.stringsEncrypted, `seed ${seed}`).toBeLessThan(alone.stringsEncrypted);
      expect(result.transform.files_mangle_only).toBe(1);
      if (file.stringsEncrypted === 0) {
        expect(file.mangleOnly).toBe(ROOM_FOR_PLANTED);
        expect(file.code).toContain("unknown tier: ");
      } else {
        expect(IN_PART_BESIDE.exec(file.mangleOnly ?? "")?.[1]).toBe(String(file.stringsEncrypted));
        expect(file.stringsPlain).toBeGreaterThan(0);
      }
    }
    expect(gaveWay).toBeGreaterThan(0);
  }, 30_000);

  describe("strings give way to what is planted, at a budget set between the two (review of slice 48a)", () => {
    const WIDE = { sizePct: 1e6, runPct: 1e6 };
    const grown = (before: string, after: string): number => {
      const size = (text: string) => gzipSync(Buffer.from(text, "utf8")).length;
      return ((size(after) - size(before)) / size(before)) * 100;
    };
    const moduleOf = (tag: string, extra = ""): string => {
      let code = `${extra}\nexport function describe_${tag}(kind) {\n  const table = {};\n`;
      for (let i = 0; i < 30; i++)
        code += `  table["key ${tag} ${i}"] = "the value number ${i} of ${tag}, in words";\n`;
      code += `  return table[kind] ?? "unknown kind: " + kind;\n}\n`;
      for (let i = 0; i < 40; i++) {
        code += `export function helper_${tag}_${i}(first, second) { const total = first * ${i} + second; return total > ${i * 3} ? total - ${i} : total + ${i}; }\n`;
      }
      return code;
    };
    /** A budget at which every file keeps its strings and none has room for the Canaries after them. */
    const tight = (sources: Record<string, string>): number => {
      const files = harden(sources, { profile: "balanced", seed: 7, budget: WIDE }).files;
      return Math.max(...files.map((file) => grown(sources[file.path] ?? "", file.code))) + 0.01;
    };

    it("the first file by path gives way, whatever the order they were given in, and the other keeps its strings", () => {
      const sources = { "b.mjs": moduleOf("b"), "a.mjs": moduleOf("a") };
      const options = { profile: "balanced", seed: 7, budget: { sizePct: tight(sources), runPct: 15 } } as const;
      const result = hardenBundle({ sources }, options);
      expect(result.plantError).toBeUndefined();
      expect(result.plantedIn).toBe("a.mjs");
      const [first, second] = ["a.mjs", "b.mjs"].map((path) => result.files.find((file) => file.path === path));
      // The file gives up as many strings as what is planted needs, the shortest first, and no more.
      expect(first?.stringsEncrypted).toBeGreaterThan(10);
      expect(first?.stringsEncrypted).toBeLessThan(second?.stringsEncrypted ?? 0);
      expect(IN_PART_BESIDE.exec(first?.mangleOnly ?? "")?.slice(1)).toEqual([
        String(first?.stringsEncrypted),
        String(second?.stringsEncrypted),
      ]);
      expect(first?.stringsPlain).toBe((second?.stringsEncrypted ?? 0) - (first?.stringsEncrypted ?? 0));
      // The longest go first, and of those of one length the one that stands first in the file.
      expect(first?.code).toContain('"key a 0"');
      expect(first?.code).not.toContain("the value number 10 of a, in words");
      expect(grown(sources["a.mjs"], first?.code ?? "")).toBeLessThanOrEqual(options.budget.sizePct);
      expect(second?.stringsEncrypted).toBeGreaterThan(30);
      expect(second?.mangleOnly).toBeUndefined();
      expect(result.transform.strings_encrypted).toBe((first?.stringsEncrypted ?? 0) + (second?.stringsEncrypted ?? 0));
      expect(JSON.stringify(hardenBundle({ sources }, options).files)).toBe(JSON.stringify(result.files));
    });

    it("a file that keeps its names because it calls eval says that its strings gave way too", () => {
      const sources = { "a.mjs": moduleOf("a", "export const viaEval = (text) => eval(text);") };
      const options = { profile: "balanced", seed: 7, budget: { sizePct: tight(sources), runPct: 15 } } as const;
      const file = hardenBundle({ sources }, options).files[0];
      expect(file?.stringsEncrypted).toBeGreaterThan(0);
      expect(file?.mangleOnly).toMatch(/^mangling skipped: the file calls eval[^;]*; string encryption in part: /);
      expect(file?.mangleOnly).toMatch(IN_PART_BESIDE);
    });

    it("where not one string fits beside what is planted, the file gives up all of them and says so", () => {
      // One string, and it is nearly all of the file: beside the Canaries it is over the budget.
      const sources = {
        "a.mjs": `export const text = "${"one long text that is all of this file, said in many words ".repeat(12)}";\nexport function size(first, second) { const total = first + second; return total > 3 ? total : second; }\n`,
      };
      const options = { profile: "balanced", seed: 7, budget: { sizePct: tight(sources), runPct: 15 } } as const;
      const result = hardenBundle({ sources }, options);
      expect(result.plantError).toBeUndefined();
      expect(result.files[0]?.stringsEncrypted).toBe(0);
      expect(result.files[0]?.mangleOnly).toBe(ROOM_FOR_PLANTED);
    });
  });

  it("validates --register arguments before any scan or transform (a missing key wins over an unplantable bundle)", async () => {
    const d = bundle("export const q = (n) => n;\n"); // too small to hold the Canaries
    const base = ["harden", d, "--profile", "balanced", "--seed", "1"];
    const unset = await run([
      ...base,
      "--register",
      "--endpoint",
      "https://api.example.test",
      "--key-env",
      "AR_ADMIN_KEY",
      "--app",
      EXAMPLE_BUILD.app_id,
      "--environment",
      "development",
      "--build-version",
      "1.0.0",
    ]);
    expect(unset.code).toBe(2);
    expect(unset.err).toMatch(/AR_ADMIN_KEY/);
    expect(unset.err).not.toMatch(/Canar/);

    const missingFlags = await run([...base, "--register", "--endpoint", "https://api.example.test"]);
    expect(missingFlags.code).toBe(2);
    expect(missingFlags.err).toMatch(/--register needs/);

    const badEnv = await run(
      [
        ...base,
        "--register",
        "--endpoint",
        "https://api.example.test",
        "--key-env",
        "AR_ADMIN_KEY",
        "--app",
        EXAMPLE_BUILD.app_id,
        "--environment",
        "moon",
        "--build-version",
        "1.0.0",
      ],
      { AR_ADMIN_KEY: "aro_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ" },
    );
    expect(badEnv.code).toBe(2);
    expect(badEnv.err).toMatch(/environment/);
  });

  it.each(["dist", "build", "node_modules"])(
    "finds the sources of a bundle whose absolute path has a '%s' segment (skip list is relative)",
    async (segment) => {
      dir = mkdtempSync(join(tmpdir(), "harden-cli-"));
      const nested = join(dir, segment, "app");
      mkdirSync(nested, { recursive: true });
      writeFileSync(join(nested, "index.mjs"), DEFAULT_MODULE, "utf8");
      // A skipped directory INSIDE the bundle is still skipped.
      mkdirSync(join(nested, "node_modules", "dep"), { recursive: true });
      writeFileSync(join(nested, "node_modules", "dep", "x.mjs"), "export const x = 1;\n", "utf8");
      const { code, out, err } = await run(["harden", nested, "--seed", "1", "--json"]);
      expect(err).toBe("");
      expect(code).toBe(0);
      expect(JSON.parse(out).files.map((f: { path: string }) => f.path)).toEqual(["index.mjs"]);
    },
  );
});
