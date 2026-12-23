// Slice 47: Harden on what bundlers really make. It installs the tarballs and the bundlers with npm in an empty
// project, builds one small shop with each of them, protects the output with the documented command, and opens both the
// page as it was built and the protected one in Chromium. They must say the same, and no page may report an error.
// Since slice 48a each bundler builds twice, the second time minified, as a production build is.
//
//   node tools/sdk/compat/bundled.mjs <folder with the tarballs> [name of a build ...]
//
// The shop has what goes wrong when names or strings are changed without knowing how a script is loaded: a lazy chunk,
// scripts that share their names, a worker, modules in a circle, strings with a byte order mark or half of a pair.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, extname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const [folder = "dist/sdk", ...only] = process.argv.slice(2);
const tarballs = resolve(folder);
const versions = JSON.parse(readFileSync(new URL("./bundlers.json", import.meta.url), "utf8"));
const project = mkdtempSync(join(tmpdir(), "airverse-bundled-"));
// Playwright is the one of the browser journeys.
const { chromium } = createRequire(join(dirname(fileURLToPath(import.meta.url)), "../../../tests/e2e/package.json"))(
  "@playwright/test",
);

const put = (file, content) => {
  mkdirSync(dirname(join(project, file)), { recursive: true });
  writeFileSync(join(project, file), content);
};
const run = (command, args) => {
  const { status, stdout, stderr } = spawnSync(command, args, { cwd: project, encoding: "utf8" });
  assert.equal(status, 0, `${command} ${args.join(" ")}: exit ${status}\n${stderr}${stdout}`);
  return stdout;
};
const bin = (name) => join(project, "node_modules", ".bin", name);

/**
 * Numbers that do not compress, for each file of the shop: a real one is large enough to hold the decoder of its strings
 * and the planted lines within the size budget, and a small one would be left as it is.
 */
const stock = (name) => {
  const digits = Array.from({ length: 40 }, (_, n) => createHash("sha512").update(`${name} ${n}`).digest("hex")).join(
    "",
  );
  return `[${digits.match(/.{5}/g).map((five) => Number.parseInt(five, 16))}]`;
};

put(
  "src/catalogue.js",
  `const stock = ${stock("catalogue")};
export function describeAll(separator) {
  return "catalogue of " + stock.length + " numbers" + separator + stock.reduce((sum, each) => sum + each, 0);
}
`,
);
put(
  "src/price.js",
  `const rates = ${stock("price")};
export function formatPrice(cents, count) {
  const total = cents * count + rates[7];
  const currency = "EUR of the shop";
  return (total / 100).toFixed(2) + " " + currency;
}
export class Basket {
  static kind = "basket of the shop";
  #items = [];
  add(item) { this.#items.push(item); return this; }
  get size() { return this.#items.length; }
}
`,
);
// A circle of modules: customerName runs before the top of customer.js has.
put(
  "src/customer.js",
  `import { orderLabel } from "./order.js";
const numbers = ${stock("customer")};
export function customerName() { return "Ada the customer"; }
export const customerOrder = orderLabel("customer") + numbers[7];
`,
);
put(
  "src/order.js",
  `import { customerName } from "./customer.js";
const numbers = ${stock("order")};
export function orderLabel(kind) { return "order of a " + kind; }
export const orderOwner = "owned by " + customerName() + numbers[7];
`,
);
put(
  "src/details.js",
  `import { Basket, formatPrice } from "./price.js";
const numbers = ${stock("details")};
export function details() {
  const basket = new Basket().add("first thing").add("second thing");
  return "details: " + basket.size + " in the " + Basket.kind + " for " + formatPrice(250, 4) + numbers[7];
}
`,
);
put(
  "src/worker.js",
  `const answers = { count: "the worker has counted", other: "the worker does not know" };
const numbers = ${stock("worker")};
self.onmessage = ({ data }) => self.postMessage((answers[data] ?? answers.other) + numbers[7]);
`,
);
put(
  "src/main.js",
  `import { describeAll } from "./catalogue.js";
import { customerOrder } from "./customer.js";
import { orderOwner } from "./order.js";
import { formatPrice } from "./price.js";

const lines = [];
const show = (line) => { lines.push(line); document.querySelector("#app").textContent = lines.join("\\n"); };
show("price: " + formatPrice(1999, 3));
show(describeAll(" / "));
show(customerOrder + ", " + orderOwner);
show("codes: " + ["\\ufeffname,price", "\\ud83d"].map((text) => text.charCodeAt(0) + "/" + text.length).join(" "));
const worker = new Worker(new URL("./worker.js", import.meta.url), { type: "module" });
const answered = new Promise((done) => { worker.onmessage = ({ data }) => done(data); });
worker.postMessage("count");
Promise.all([import("./details.js"), answered]).then(([{ details }, answer]) => {
  show(details());
  show(answer);
  document.body.dataset.ready = "yes";
});
`,
);
// Without a worker or a lazy chunk, for output of one script.
put(
  "src/single.js",
  `import { describeAll } from "./catalogue.js";
import { customerOrder } from "./customer.js";
import { details } from "./details.js";
import { orderOwner } from "./order.js";
const code = "\\ufeffname,price".charCodeAt(0);
document.querySelector("#app").textContent = [describeAll(" / "), customerOrder, orderOwner, details(), code].join("\\n");
document.body.dataset.ready = "yes";
`,
);
// Two scripts of one page, as people write them by hand: the second uses the names of the first.
put(
  "classic/a-shop.js",
  `var shopStock = ${stock("a-shop")};
const shopName = "Shop of the example";
function greetCustomer(customer) { return "Welcome to " + shopName + ", " + customer; }
class Till { open() { return "the till is open"; } }
if (shopStock.length) { function countStock() { return shopStock.length + " numbers"; } }
`,
);
put(
  "classic/b-page.js",
  `var pageStock = ${stock("b-page")};
var shown = [greetCustomer("Ada"), new Till().open(), countStock(), pageStock.length];
document.querySelector("#app").textContent = shown.join("\\n");
document.body.dataset.ready = "yes";
`,
);

const page = (...scripts) =>
  `<!doctype html><meta charset="utf-8"><title>Shop</title><pre id="app"></pre>${scripts.join("")}\n`;
const classic = (src) => `<script defer src="./${src}"></script>`;
const module = (src) => `<script type="module" src="./${src}"></script>`;
put("index.html", page('<script type="module" src="./src/main.js"></script>'));

const webpackLike = (out, minimize) => `
import { writeFileSync } from "node:fs";
export default {
  mode: "production", entry: "./src/main.js", devtool: false,
  output: { path: import.meta.dirname + "/out/${out}", filename: "[name].[contenthash:8].js", publicPath: "auto" },
  optimization: { minimize: ${minimize}, runtimeChunk: "single", splitChunks: { chunks: "all", minSize: 0, cacheGroups: {
    catalogue: { test: /catalogue/, name: "catalogue", enforce: true } } } },
  plugins: [{ apply(compiler) { compiler.hooks.afterEmit.tap("page", ({ entrypoints, outputOptions }) => {
    const scripts = [...entrypoints.get("main").getFiles()].map((file) => '<script defer src="./' + file + '"></script>');
    writeFileSync(outputOptions.path + "/index.html", ${JSON.stringify(page("SCRIPTS"))}.replace("SCRIPTS", scripts.join("")));
  }); } }],
};
`;
/**
 * Each bundler writes a page with its scripts to `out/<name>`, twice: as it was until slice 48a, with the names and the
 * lines of the source still there, which is where a wrong renaming shows; and minified, which is what is shipped
 * (slice 48a, Jev both_for_every_bundler, 0.34 at a confidence of 0.23).
 */
const BUNDLERS = {
  vite: (out, minified) =>
    run(bin("vite"), [
      "build",
      ...(minified ? [] : ["--minify", "false"]),
      "--base",
      "./",
      "--outDir",
      `out/${out}`,
      "--logLevel",
      "warn",
    ]),
  webpack: (out, minified) => {
    put(`${out}.config.mjs`, webpackLike(out, minified));
    run(bin("webpack"), ["--config", `${out}.config.mjs`]);
  },
  rspack: (out, minified) => {
    put(`${out}.config.mjs`, webpackLike(out, minified));
    run(bin("rspack"), ["build", "--config", `${out}.config.mjs`]);
  },
  "rollup modules": (out, minified) => {
    // The two modules of the circle in a file each: a circle of files.
    const chunks = `(id) => (/customer|order|price/.exec(id) ?? [])[0]`;
    put(
      `${out}.config.mjs`,
      `${minified ? 'import terser from "@rollup/plugin-terser";\n' : ""}export default { input: ["src/single.js"], plugins: [${minified ? "terser()" : ""}], output: { dir: "out/${out}", format: "es", entryFileNames: "[name].js", chunkFileNames: "[name].js", manualChunks: ${chunks} } };\n`,
    );
    run(bin("rollup"), ["-c", `${out}.config.mjs`, "--silent"]);
    put(`out/${out}/index.html`, page(module("single.js")));
  },
  "rollup script": (out, minified) => {
    const plugin = minified ? ["--plugin", "@rollup/plugin-terser"] : [];
    run(bin("rollup"), ["src/single.js", "--format", "iife", "--file", `out/${out}/shop.js`, ...plugin, "--silent"]);
    put(`out/${out}/index.html`, page(classic("shop.js")));
  },
  "esbuild modules": (out, minified) => {
    run(bin("esbuild"), [
      "src/single.js",
      "src/details.js",
      "--bundle",
      "--splitting",
      "--format=esm",
      ...(minified ? ["--minify"] : []),
      `--outdir=out/${out}`,
      "--log-level=warning",
    ]);
    put(`out/${out}/index.html`, page(module("single.js")));
  },
  "esbuild script": (out, minified) => {
    const minify = minified ? ["--minify"] : [];
    run(bin("esbuild"), [
      "src/single.js",
      "--bundle",
      ...minify,
      `--outfile=out/${out}/shop.js`,
      "--log-level=warning",
    ]);
    put(`out/${out}/index.html`, page(classic("shop.js")));
  },
  parcel: (out, minified) =>
    run(bin("parcel"), [
      "build",
      "index.html",
      ...(minified ? [] : ["--no-optimize"]),
      "--no-source-maps",
      "--no-cache",
      "--public-url",
      "./",
      "--dist-dir",
      `out/${out}`,
    ]),
};
const MINIFIED = " minified";
const BUILDS = {
  classic: () => {
    cpSync(join(project, "classic"), join(project, "out/classic"), { recursive: true });
    put("out/classic/index.html", page(classic("a-shop.js"), classic("b-page.js")));
  },
  ...Object.fromEntries(
    Object.entries(BUNDLERS).flatMap(([name, build]) => [
      [name, () => build(name, false)],
      [name + MINIFIED, () => build(name + MINIFIED, true)],
    ]),
  ),
};

const SCRIPT = /\.[cm]?js$/;
const TYPES = { ".html": "text/html", ".js": "text/javascript", ".mjs": "text/javascript", ".css": "text/css" };
const server = http.createServer((req, res) => {
  const asked = decodeURIComponent(new URL(req.url, "http://localhost").pathname);
  // A browser asks for it on its own; no page here has one, and a 404 would be an error of the page.
  if (asked === "/favicon.ico") return res.writeHead(204).end();
  const path = join(project, asked);
  if (!existsSync(path) || !extname(path)) return res.writeHead(404).end();
  res.writeHead(200, { "content-type": TYPES[extname(path)] ?? "application/octet-stream" }).end(readFileSync(path));
});

/** What the page of a folder says, and the errors that it reports. */
async function look(browser, dir) {
  const tab = await browser.newPage();
  const errors = [];
  tab.on("pageerror", (error) => errors.push(String(error)));
  tab.on("console", (message) => message.type() === "error" && errors.push(message.text()));
  await tab.goto(`http://127.0.0.1:${server.address().port}/${encodeURI(dir)}/index.html`);
  await tab
    .waitForSelector("body[data-ready]", { state: "attached", timeout: 5_000 })
    .catch(() => errors.push("not ready"));
  const text = await tab.locator("#app").textContent();
  await tab.close();
  return { text, errors };
}

let failed = 0;
const names = Object.keys(BUILDS).filter((name) => only.length === 0 || only.includes(name));
let browser;
try {
  assert.ok(names.length > 0, `no such build: ${only.join(", ")}`);
  const files = readdirSync(tarballs).filter((file) => /antireverse-(?:harden|protocol)-.*\.tgz$/.test(file));
  assert.equal(files.length, 2, `the tarballs of harden and protocol in ${tarballs}`);
  const dependencies = {
    ...versions,
    ...Object.fromEntries(files.map((file) => [`@antireverse/${file.split("-")[1]}`, `file:${join(tarballs, file)}`])),
  };
  // Parcel 2.16 does not start with the newest version of a package that it asks for.
  const overrides = { "@lezer/lr": "1.4.2" };
  put(
    "package.json",
    JSON.stringify({ name: "shop", version: "1.0.0", private: true, type: "module", dependencies, overrides }),
  );
  run("npm", ["install", "--no-audit", "--no-fund", "--silent"]);
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  browser = await chromium.launch();
  for (const name of names) {
    try {
      BUILDS[name]();
      const built = await look(browser, `out/${name}`);
      assert.deepEqual(built.errors, [], "the page as it was built");
      // Everything but the scripts: those are Harden's to write. A page whose scripts Harden did not write loads
      // none, and fails below.
      cpSync(join(project, "out", name), join(project, "protected", name), {
        recursive: true,
        filter: (source) => !SCRIPT.test(source),
      });
      const args = ["harden", `out/${name}`, "--seed", "7", "--json", "--out", `protected/${name}`];
      const { transform, files } = JSON.parse(run(bin("antireverse"), args));
      for (const file of files) {
        const [before, after] = ["out", "protected"].map((folder) => join(project, folder, name, file.path));
        assert.ok(existsSync(after), `${file.path} was not written`);
        // No file may go out as it came: a Harden that left the lazy chunk alone would pass otherwise (the second
        // review of slice 47). A minified file is written again too, without white space of the printer's own.
        assert.ok(!file.skipped, `${file.path} went out as it came`);
        assert.notEqual(readFileSync(after, "utf8"), readFileSync(before, "utf8"), file.path);
        // What slice 48a is for: no file is refused for its size because a minifier made it.
        assert.ok(!/^emitted unchanged/.test(file.mangle_only ?? ""), `${file.path}: ${file.mangle_only}`);
      }
      assert.deepEqual(await look(browser, `protected/${name}`), built);
      const whole = files.filter((file) => !file.skipped && !file.mangle_only).length;
      // The names of a minifier stay as they are: of a minified build only the strings are counted on.
      const named = name.endsWith(MINIFIED) || transform.mangled > 0;
      assert.ok(named && transform.strings_encrypted > 0, JSON.stringify(files, null, 1));
      const did = `${transform.mangled} names and ${transform.strings_encrypted} strings in ${files.length} scripts, ${whole} of them in full`;
      console.log(`✓ ${name}: the page says the same (${did})`);
      for (const file of files) if (file.mangle_only) console.log(`    ${file.path}: ${file.mangle_only}`);
    } catch (error) {
      failed += 1;
      console.log(`✗ ${name}\n${String(error?.message ?? error).replace(/^/gm, "    ")}`);
    }
  }
} finally {
  await browser?.close();
  server.close();
  if (failed === 0) rmSync(project, { recursive: true, force: true });
  else console.log(`The project is left in ${project}`);
}
process.exitCode = failed === 0 ? 0 : 1;
