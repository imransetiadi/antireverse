// Slice 44 — files as people and their tools write them, first of all on Windows: paths with a backslash in the --map
// file, JSON with a byte order mark or in UTF-16 (what Windows PowerShell writes unless told otherwise), and sources
// that are not UTF-8.
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { runInNewContext, runInThisContext } from "node:vm";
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

describe("a bundle that holds the hash of a script (slice 47)", () => {
  const hash = (kind: string, text: string) => `${kind}-${createHash(kind).update(text).digest("base64")}`;
  const html = (integrity: string) => `<script type="module" src="/main.js" integrity="${integrity}"></script>`;
  const refused = async (files: Record<string, string>, ...more: string[]) => {
    const d = folder(files);
    const work = folder({ "map.json": JSON.stringify({ "main.js": "skip" }) });
    const out = join(work, "out");
    const r = await run(["harden", d, "--seed", "1", "--out", out, ...more.map((m) => m.replace("$W", work))], work);
    return { ...r, written: existsSync(out) };
  };

  it.each(["sha256", "sha384", "sha512"])("is refused, for the browser would not run it (%s)", async (kind) => {
    const r = await refused({ "main.js": MODULE, "index.html": html(hash(kind, MODULE)) });
    expect(r.code).toBe(1);
    expect(r.written).toBe(false);
    expect(r.err).toBe(
      "harden: index.html holds the hash of main.js as it is now, and Harden changes that script: a browser would refuse to run it. " +
        "Write the hashes after Harden has run, or leave the script as it is with --map. Nothing was written or registered.\n",
    );
  });

  it("wherever it is: in a script, with an escaped slash, one of several, or in the list of Angular's service worker", async () => {
    // A script whose hash holds a slash.
    let slashed = MODULE;
    while (!hash("sha384", slashed).includes("/")) slashed += "\n";
    const escaped = hash("sha384", slashed).replaceAll("/", "\\/");
    const loader = `export const hashes = { main: "${escaped}" };\n`;
    expect((await refused({ "main.js": slashed, "loader.js": loader })).err).toContain(
      "loader.js holds the hash of main.js",
    );
    const two = html(`${hash("sha256", "another")} ${hash("sha512", MODULE)}`);
    expect((await refused({ "main.js": MODULE, "index.html": two })).code).toBe(1);
    const ngsw = JSON.stringify({ hashTable: { "/main.js": createHash("sha1").update(MODULE).digest("hex") } });
    expect((await refused({ "main.js": MODULE, "ngsw.json": ngsw })).err).toContain(
      "ngsw.json holds the hash of main.js",
    );
  });

  it("however it is written: with character references, with the escapes of a script, in the alphabet for addresses", async () => {
    // A script whose hashes hold both `+` and `/`.
    let rich = MODULE;
    const both = (text: string) => ["sha256", "sha384"].every((kind) => /\+.*\/|\/.*\+/.test(hash(kind, text)));
    while (!both(rich)) rich += "\n";
    const [short, long] = [hash("sha256", rich), hash("sha384", rich)];
    for (const written of [
      long.replaceAll("+", "&#43;").replaceAll("/", "&#x2F;"),
      long.replaceAll("+", "&#x2b;").replaceAll("/", "&#47;"),
      long.replaceAll("+", "&plus;").replaceAll("/", "&sol;"),
      short.replaceAll("=", "&#61;"),
      short.replaceAll("=", "&equals;"),
    ]) {
      const r = await refused({ "main.js": rich, "index.html": html(written) });
      expect(r.err, written).toContain("index.html holds the hash of main.js");
    }
    for (const written of [
      long.replaceAll("+", "\\u002B").replaceAll("/", "\\u002f"),
      long.replaceAll("+", "\\x2b").replaceAll("/", "\\x2F"),
      long.replaceAll("+", "\\u{2b}").replaceAll("/", "\\/"),
      long.replaceAll("+", "-").replaceAll("/", "_"),
      short.replaceAll("+", "-").replaceAll("/", "_").replace("=", ""),
      short.replace("=", "\\u003d"),
    ]) {
      const loader = `export const hashes = { main: "${written}" };\n`;
      const r = await refused({ "main.js": rich, "loader.js": loader });
      expect(r.err, written).toContain("loader.js holds the hash of main.js");
    }
  });

  // The second review. `sha-384` is enforced by Chromium, capitals by a browser that follows the standard ("a valid
  // token if its ASCII lowercase is" one): both stop (Jev gave no clear answer, 0.16; the standard decides).
  it("in the other spellings of the algorithm, with zeros before a number, and escaped twice", async () => {
    let rich = MODULE;
    const both = (text: string) => /\+.*\/|\/.*\+/.test(hash("sha384", text));
    while (!both(rich)) rich += "\n";
    const long = hash("sha384", rich);
    for (const written of [
      long.replace("sha384-", "sha-384-"),
      long.replace("sha384-", "SHA384-"),
      long.replace("sha384-", "Sha-384-"),
      long.replaceAll("+", "&#00000043;").replaceAll("/", "&#x000002F;"),
      long.replace("sha384-", "&#115;ha&#51;84&#45;"),
    ]) {
      const r = await refused({ "main.js": rich, "index.html": html(written) });
      expect(r.err, written).toContain("index.html holds the hash of main.js");
    }
    // A string of a script that goes on in the next line, and the old way to write a character by its number.
    for (const written of [
      `${long.slice(0, 30)}\\\n${long.slice(30)}`,
      long.replaceAll("+", "\\53").replaceAll("/", "\\057"),
    ]) {
      const loader = `var hashes = { main: "${written}" };\n`;
      const r = await refused({ "main.js": rich, "loader.js": loader });
      expect(r.err, written).toContain("loader.js holds the hash of main.js");
    }
    // JSON in a string of a script, from a writer that escapes `/` (PHP) or `+` (.NET): two layers of escapes.
    for (const inner of [long.replaceAll("/", "\\/"), long.replaceAll("+", "\\u002B")]) {
      const loader = `export const hashes = JSON.parse(${JSON.stringify(`{"main.js":"${inner}"}`)});\n`;
      expect(loader).toContain("\\\\");
      const r = await refused({ "main.js": rich, "loader.js": loader });
      expect(r.err, loader).toContain("loader.js holds the hash of main.js");
    }
  });

  // The third review: after a quotation mark that is written by its number (`\\u0022`, as .NET, PHP and Go write
  // it in JSON), after `\\n`, an underscore or `%22`, the hash follows a letter or a digit (Jev
  // no_boundary_exact_length, 0.98).
  it("directly after a letter, a digit or an underscore, and in an address", async () => {
    let rich = MODULE;
    const both = (text: string) => /\+.*\/|\/.*\+/.test(hash("sha384", text));
    while (!both(rich)) rich += "\n";
    const long = hash("sha384", rich);
    const inJson = long.replaceAll("+", "\\u002B");
    for (const [file, text] of [
      ["page.json", `{"html":"\\u003Cscript src=\\u0022main.js\\u0022 integrity=\\u0022${inJson}\\u0022\\u003E"}`],
      ["page.json", `{"integrity":"sha256-AAAA\\n${long}"}`],
      ["page.json", `{"integrity":"\\t${long}"}`],
      ["page.json", `{"csp":"script-src \\u0027${inJson}\\u0027"}`],
      ["loader.js", `var held = '\\x22${long}\\x22';\n`],
      ["loader.js", `var held = "integrity_${long}";\n`],
      ["loader.js", `var held = "x?i=${encodeURIComponent(long)}";\n`],
      // Two in a row, and one with more behind it: each algorithm's hash has its own length.
      ["loader.js", `var held = "${hash("sha256", "another")}${long}${hash("sha512", "one more")}";\n`],
    ] as const) {
      const r = await refused({ "main.js": rich, [file]: text });
      expect(r.err, text).toContain(`${file} holds the hash of main.js`);
    }
  });

  // The third review: where a picture stands, Harden and a browser may not agree on what is a comment. A hash is
  // hidden only where it is one read both ways (Jev hidden_only_when_both_readings_hide, 0.55 at confidence 0.48).
  it("after a picture whose text a browser reads as HTML", async () => {
    const tag = html(hash("sha384", MODULE));
    for (const before of [
      `<svg width="0" height="0"></p><title><!--</title>`,
      `<svg width="0" height="0"><title>icon<style><!--</style></title></svg>`,
      `<svg width="0" height="0"><foreignObject><textarea><!--</textarea></foreignObject></svg>`,
    ]) {
      const r = await refused({ "main.js": MODULE, "index.html": `${before}${tag}<!-- -->` });
      expect(r.err, before).toContain("index.html holds the hash of main.js");
    }
  });

  // The fourth review: three rounds each found a page where Harden took live markup for a comment and so missed a
  // live hash. What a browser takes for a comment cannot be told without building its tree, so a comment hides no
  // hash (Jev comments_hide_nothing, 0.88): a stop for a hash that a browser would not read is loud and names the file.
  it("in a comment of the page too, and wherever Harden could take live markup for one", async () => {
    const tag = html(hash("sha384", MODULE));
    for (const [page, file] of [
      [`<!-- ${tag} --><script type="module" src="/main.js"></script>`, "index.html"],
      [`<! ${hash("sha384", MODULE)} ><script type="module" src="/main.js"></script>`, "index.html"],
      // Marked text of a picture that also holds HTML, with a `<!--` that is never closed.
      [
        `<svg><foreignObject><div>a label</div></foreignObject><text><![CDATA[a > b <!-- c]]></text></svg>${tag}`,
        "index.html",
      ],
      [`<svg><title><b>bold</b></title><text><![CDATA[a > b <!-- c]]></text></svg>${tag}`, "index.html"],
      [`<math><mi><b>x</b></mi><![CDATA[a > b <!-- c]]></math>${tag}`, "index.html"],
      // `<!-->` inside the part of a script that `<!--` opened.
      [`<script>var a = 1; <!-- <!--> <script> </script><textarea></script><!--</textarea>${tag}`, "index.html"],
      // A page of XML, where marked text may stand anywhere.
      [`<p><![CDATA[a > b <!-- c]]></p>${tag}`, "index.xhtml"],
      [`<svg><title/></svg><!-- ${hash("sha384", MODULE)} -->`, "index.html"],
    ] as const) {
      const r = await refused({ "main.js": MODULE, [file]: page });
      expect(r.err, page).toContain(`${file} holds the hash of main.js`);
    }
  });

  // The fourth review: the dash of the name is a sign that escapers write by its number too (`\\u002D` is what
  // Django's escapejs writes). Every escape is read, not a list of characters (Jev decode_every_escape, 0.91).
  it("with any of its signs written as an escape, the dash of the name too", async () => {
    let rich = MODULE;
    const both = (text: string) => /\+.*\/|\/.*\+/.test(hash("sha384", text));
    while (!both(rich)) rich += "\n";
    const long = hash("sha384", rich);
    const short = hash("sha256", rich);
    const forAddress = long.replaceAll("+", "-").replaceAll("/", "_");
    for (const written of [
      long.replace("-", "\\u002D"),
      long.replace("-", "\\u002d").replaceAll("+", "\\u002b"),
      short.replace("-", "\\x2D").replaceAll("+", "\\x2B").replaceAll("/", "\\x2F").replaceAll("=", "\\x3D"),
      long.replace("-", "\\-"),
      long.replace("-", "\\55"),
      long.replace("-", "\\u{2d}"),
      long.replace("-", "\\u{0002d}"),
      // A string that goes on in the next line, in a file with the line ends of Windows.
      `${long.slice(0, 30)}\\\r\n${long.slice(30)}`,
      `?i=${long.replace("-", "%2D").replaceAll("+", "%2B").replaceAll("/", "%2F")}`,
      forAddress.replaceAll("-", "\\u002D").replaceAll("_", "\\x5F"),
      long.replaceAll("+", "\\\\\\\\u002b"),
    ]) {
      const r = await refused({ "main.js": rich, "loader.js": `var held = "${written}";\n` });
      expect(r.err, written).toContain("loader.js holds the hash of main.js");
    }
    // A page inside an attribute of a page: its references are written twice.
    const inner = html(long).replaceAll("+", "&#43;");
    const outer = `<iframe srcdoc="${inner.replaceAll("&", "&amp;").replaceAll('"', "&quot;").replaceAll("<", "&lt;")}"></iframe>`;
    expect(outer).toContain("&amp;#43;");
    const r = await refused({ "main.js": rich, "index.html": outer });
    expect(r.err).toContain("index.html holds the hash of main.js");
  });

  // Slice 53a: no letter of the algorithm's name is written as itself (javascript-obfuscator writes every string so).
  it("with a letter or a digit of its name written as an escape, or every character", async () => {
    const long = hash("sha384", MODULE);
    const each = (text: string, form: (code: string) => string) =>
      [...text].map((char) => form(char.charCodeAt(0).toString(16).padStart(2, "0"))).join("");
    for (const written of [
      `\\x73${long.slice(1)}`,
      `\\u0073${long.slice(1)}`,
      `\\u{73}${long.slice(1)}`,
      `\\163${long.slice(1)}`,
      `%73${long.slice(1)}`,
      `sha\\x33${long.slice(4)}`,
      `sh\\u0061${long.slice(3)}`,
      each(long, (code) => `\\x${code}`),
      each(long, (code) => `\\u00${code}`),
      each(long, (code) => `%${code}`),
    ]) {
      const r = await refused({ "main.js": MODULE, "loader.js": `var held = "${written}";\n` });
      expect(r.err, written).toContain("loader.js holds the hash of main.js");
    }
  });

  // Slice 53a: Chromium refuses a file that has another digest than its `Unencoded-Digest` header says. Hosts read
  // such headers from a file of the bundle.
  it("in the digest of a header, which a host reads from a file of the bundle", async () => {
    for (const kind of ["sha256", "sha512"]) {
      const digest = hash(kind, MODULE).slice(kind.length + 1);
      const name = kind.replace("sha", "sha-");
      const r = await refused({ "main.js": MODULE, _headers: `/main.js\n  Unencoded-Digest: ${name}=:${digest}:\n` });
      expect(r.err, name).toContain("_headers holds the hash of main.js");
    }
  });

  it("is no problem when the hash is of something else, or of a script that stays as it is", async () => {
    const files = { "main.js": MODULE, "other.js": MODULE.replace("free", "none") };
    expect((await refused({ ...files, "index.html": html(hash("sha384", "another")) })).code).toBe(0);
    expect((await refused({ ...files, "index.html": html(hash("sha384", MODULE)) }, "--map", "$W/map.json")).code).toBe(
      0,
    );
  });
});

it("says which folders it leaves out because of their name, and how many scripts they hold (slice 47)", async () => {
  const d = folder({
    "main.js": MODULE,
    "static/build/a.js": SMALL,
    "static/build/b/c.mjs": SMALL,
    "static/build/logo.svg": "<svg/>",
    "coverage/index.html": "<p>none</p>",
    "node_modules/x/index.js": SMALL,
  });
  const human = await run(["harden", d, "--seed", "1"], d);
  expect(human.code).toBe(0);
  expect(human.err).toBe(
    "harden: static/build: 2 scripts left out, not protected: a folder of this name is not part of a bundle. Run Harden on that folder itself to protect them.\n",
  );
  const json = await run(["harden", d, "--seed", "1", "--json"], d);
  expect(JSON.parse(json.out).left_out).toEqual([{ folder: "static/build", scripts: 2 }]);
  const alone = await run(["harden", join(d, "static/build"), "--json"], d);
  expect(alone.err).not.toContain("left out");
});

it("counts in a folder that is left out only what is the bundle's, and says it when the leak scan stops the run too (slice 47)", async () => {
  const d = folder({
    "main.js": MODULE,
    "static/build/a.js": SMALL,
    "static/build/node_modules/x/index.js": SMALL,
    "static/build/.git/hooks/x.js": SMALL,
  });
  const json = await run(["harden", d, "--seed", "1", "--json"], d);
  expect(JSON.parse(json.out).left_out).toEqual([{ folder: "static/build", scripts: 1 }]);
  const leaking = folder({
    "main.js": `${MODULE}\nexport const key = "${AWS_EXAMPLE}";\n`,
    "static/build/a.js": SMALL,
  });
  const stopped = await run(["harden", leaking, "--seed", "1", "--json"], leaking);
  expect(stopped.code).toBe(3);
  expect(JSON.parse(stopped.out).leak_scan.status).toBe("failed");
  expect(JSON.parse(stopped.out).left_out).toEqual([{ folder: "static/build", scripts: 1 }]);
});

it("names a file that makes a worker out of text: what that worker takes from another file is not looked after (slice 47)", async () => {
  const worker = `
const work = function () { onmessage = function () { postMessage("done with the work of the worker"); }; };
export const start = () => new Worker(URL.createObjectURL(new Blob(["(" + work.toString() + ")()"])));
`;
  const d = folder({ "main.js": MODULE, "lib/start.js": worker });
  const human = await run(["harden", d, "--seed", "1"], d);
  expect(human.code).toBe(0);
  expect(human.err).toBe(
    "harden: lib/start.js makes a worker out of text. Its own strings stay plain; a function that it takes from another file for that worker is protected there and will not run in the worker. Leave such a file as it is with --map.\n",
  );
  const json = await run(["harden", d, "--seed", "1", "--json"], d);
  expect(JSON.parse(json.out).text_workers).toEqual(["lib/start.js"]);
  const none = await run(["harden", folder({ "main.js": MODULE }), "--seed", "1", "--json"], d);
  expect(JSON.parse(none.out)).not.toHaveProperty("text_workers");
});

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

// The second independent review: what only a module can run cannot be wrapped, and the run says so instead of
// writing a page that loads nothing.
it("--integrity refuses a module of the page that awaits at its top (slice 47)", async () => {
  const main = `const config = await Promise.resolve({ name: "the shop of the page" });\n${MODULE.replaceAll("export ", "")}`;
  const d = folder({ "index.html": `<script type="module" src="main.js"></script>`, "main.js": main });
  const out = join(folder({}), "out");
  const r = await run(["harden", d, "--seed", "1", "--integrity", "--out", out], d);
  expect(r.code).toBe(1);
  expect(r.err).toContain("main.js: harden: --integrity needs already-bundled, non-ESM code");
  expect(r.err).toContain("no top-level await");
  expect(existsSync(out)).toBe(false);
});

// Slice 53c: a script that a minifier had written as Harden prints counted as not protected, and `--integrity` left it
// without the self-check, while the report said that it was on.
it("--integrity wraps a script whose text is the same after Harden, and the report counts it as protected", async () => {
  const words = "order price basket total label count menu panel theme open".split(" ");
  const messages = (name: string) =>
    `window.${name}={${Array.from({ length: 80 }, (_, at) => `m${at}:"${words[at % 10]} ${words[(at * 7) % 10]} ${at * 37}"`).join(",")}};`;
  const files = { "de.js": messages("de"), "en.js": messages("en"), "fr.js": messages("fr") };
  const tags = Object.keys(files).map((name) => `<script src="${name}"></script>`);
  const d = folder({ "index.html": tags.join(""), ...files });
  const out = join(folder({}), "out");
  const argv = ["harden", d, "--profile", "light", "--seed", "1", "--out", out, "--json"];
  // Without the self-check only the one that holds the Canaries differs.
  const plain = await run(argv, d);
  expect(plain.code).toBe(0);
  expect(readFileSync(join(out, "en.js"), "utf8")).toBe(files["en.js"]);
  const r = await run([...argv, "--integrity"], d);
  expect(r.code).toBe(0);
  expect(JSON.parse(r.out).files.map((file: { skipped: boolean }) => file.skipped)).toEqual([false, false, false]);
  for (const [name, source] of Object.entries(files)) {
    const text = readFileSync(join(out, name), "utf8");
    expect(text, name).not.toBe(source);
    const window: Record<string, unknown> = {};
    const before: Record<string, unknown> = {};
    runInNewContext(text, { window });
    runInNewContext(source, { window: before });
    expect(window).toEqual(before);
  }
});

// The review of slice 53c (Jev line_in_front_of_the_wrapper, 0.80): the line stood inside the function that a module is
// wrapped in, where it is no comment, and the run ended well.
it("--integrity keeps a #! line in front, and a file that has one runs as a module and as a script", async () => {
  const app = (name: string) => `#!/usr/bin/env node\nglobalThis.${name}={mode:"production",list:[1,2,3]};`;
  const files = {
    "config.mjs": app("asModule"),
    "tool.js": app("asScript"),
    "main.js": MODULE.replaceAll("export ", ""),
  };
  const d = folder({ "index.html": `<script src="tool.js"></script><script src="main.js"></script>`, ...files });
  const out = join(folder({}), "out");
  const r = await run(["harden", d, "--profile", "light", "--seed", "1", "--integrity", "--out", out], d);
  expect(r.code).toBe(0);
  for (const [name, global] of [
    ["config.mjs", "asModule"],
    ["tool.js", "asScript"],
  ] as const) {
    const text = readFileSync(join(out, name), "utf8");
    expect(text.split("\n", 2), name).toEqual(["#!/usr/bin/env node", "(function(){"]);
    if (name === "config.mjs") await import(pathToFileURL(join(out, name)).href);
    else runInThisContext(text);
    expect((globalThis as Record<string, unknown>)[global], name).toEqual({ mode: "production", list: [1, 2, 3] });
    delete (globalThis as Record<string, unknown>)[global];
    // The check still covers all the code.
    expect(() => runInNewContext(text.replace("production", "changed"), {})).toThrow(/integrity check failed/);
  }
});
