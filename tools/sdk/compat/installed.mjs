// Slice 44: what a customer does with the packages, on the machine this runs on. It installs the tarballs with npm in
// a project whose folder has a space in its name, types the documented commands into the system's own shell (cmd.exe
// on Windows), and starts a server with Shield in it. The Airverse API is a stub on a loopback port.
//
//   node tools/sdk/compat/installed.mjs <folder with the tarballs> [--express <version>]
//
// Plain JavaScript without a dependency, because it runs on every supported Node, also on one that strips no types,
// and in a job that installs nothing of this repository. `npm install` asks the registry for the packages'
// dependencies. Exit 0: every step held.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const args = process.argv.slice(2);
const at = args.indexOf("--express");
const expressVersion = at === -1 ? "5" : args.splice(at, 2)[1];
const tarballs = resolve(args[0] ?? "dist/sdk");
const windows = process.platform === "win32";

const base = mkdtempSync(join(tmpdir(), "airverse compat "));
const project = join(base, "my shop");
mkdirSync(join(project, "dist", "assets"), { recursive: true });

const json = (value) => `${JSON.stringify(value, null, 2)}\n`;
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
const put = (file, content) => writeFileSync(join(project, file), content);
const read = (file) => readFileSync(join(project, file));

/** Runs one line in the system's shell, in the project's folder, as a person or an npm script would. */
function shell(line, env = {}) {
  return new Promise((done) => {
    const child = spawn(line, { cwd: project, shell: true, env: { ...process.env, ...env } });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
    });
    child.on("error", (error) => done({ code: -1, stdout, stderr: `${stderr}${error.message}` }));
    child.on("close", (code) => done({ code, stdout, stderr }));
  });
}

let failed = 0;
async function step(name, run) {
  try {
    await run();
    console.log(`✓ ${name}`);
    return true;
  } catch (error) {
    failed += 1;
    console.log(`✗ ${name}\n${String(error?.stack ?? error).replace(/^/gm, "    ")}`);
    return false;
  }
}
const ran = (result, code = 0) =>
  assert.equal(result.code, code, `exit ${result.code}\n${result.stderr}${result.stdout}`);

const APP = "app_89abcdef0123456789abcdef";
const SHIELD_KEY = `ark_dev_${"a".repeat(43)}`;
const ADMIN_KEY = `ara_dev_${"b".repeat(43)}`;

/** What the packages sent to the stub, by path. */
const received = { builds: [], events: [], inventories: [] };
const signer = generateKeyPairSync("ed25519");
const policyKey = signer.publicKey.export({ format: "jwk" }).x;
let bundleAudience;

function policy() {
  const now = Date.now();
  const bundle = JSON.stringify({
    format: 1,
    audience: bundleAudience(SHIELD_KEY),
    epoch: "0123456789abcdef0123456789abcdef",
    app_id: APP,
    environment: "development",
    version: 1,
    issued_at: new Date(now).toISOString(),
    not_after: new Date(now + 7 * 86_400_000).toISOString(),
    rules: [{ id: `rul_${"1".repeat(24)}`, path: "/files/private/**", methods: [], action: "block", mode: "enforce" }],
  });
  return {
    bundle,
    signature: sign(null, Buffer.from(bundle), signer.privateKey).toString("base64url"),
    key_id: sha256(Buffer.from(policyKey, "base64url")).slice(0, 16),
  };
}

const api = http.createServer(async (req, res) => {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const text = Buffer.concat(chunks).toString();
  const answer = (status, body) => {
    res.writeHead(status, { "content-type": "application/json", etag: '"1"' }).end(JSON.stringify(body));
  };
  if (req.url === `/v1/apps/${APP}/builds`) {
    const body = JSON.parse(text);
    received.builds.push({ authorization: req.headers.authorization, ...body });
    return answer(201, { build: { ...body.manifest, registered_at: new Date().toISOString() } });
  }
  if (req.url === "/v1/events") received.events.push(...JSON.parse(text).events);
  else if (req.url === "/v1/inventory") received.inventories.push(JSON.parse(text));
  else if (req.url === "/v1/policy-bundle") return answer(200, policy());
  else return answer(404, {});
  return answer(202, {});
});
await new Promise((done) => api.listen(0, "127.0.0.1", done));
const endpoint = `http://127.0.0.1:${api.address().port}`;

/** A pricing module in the line ends of the system, with a catalogue so that the planted lines fit the size budget. */
const CATALOGUE = Array.from({ length: 60 }, (_, n) => {
  const code = sha256(String(n));
  return `  { sku: "${code.slice(0, 12)}", title: "Article ${n} of the ${code.slice(12, 20)} series", cents: ${n * 137 + 99} },`;
}).join("\n");
const BUNDLE = `export const CATALOGUE = [
${CATALOGUE}
];
const TIERS = { free: 0, pro: 1900, business: 4900, "enterprise-eu": 9900, team: 2900, startup: 1500 };
export function priceOf(tierName) {
  const cents = TIERS[tierName];
  if (cents === undefined) throw new Error("unknown tier: " + tierName);
  return cents;
}
export function label(tierName) {
  return \`the \${tierName} plan
costs \${priceOf(tierName)} cents per seat each month, billed yearly\`;
}
export function discounted(cents, percentage) {
  const factor = 1 - percentage / 100;
  return Math.round(cents * factor);
}
export function format(cents) {
  const euros = (cents / 100).toFixed(2);
  return "EUR " + euros;
}
export function invoice(lines, tierName) {
  const subtotal = lines.reduce((sum, line) => sum + line.quantity * priceOf(tierName), 0);
  const tax = Math.round(subtotal * 0.21);
  return { subtotal, tax, total: subtotal + tax, currency: "EUR", note: "VAT reverse-charged for EU businesses" };
}
export function summary(lines, tierName) {
  const { total, currency } = invoice(lines, tierName);
  return lines.length + " line(s) on the " + tierName + " plan, total " + format(total) + " (" + currency + ")";
}
export function recommend(expectedSeats, budgetCents) {
  const affordableTiers = Object.keys(TIERS).filter((tier) => priceOf(tier) * expectedSeats <= budgetCents);
  affordableTiers.sort((left, right) => priceOf(right) - priceOf(left));
  return affordableTiers.length > 0 ? affordableTiers[0] : "free";
}
`.replace(/\n/g, windows ? "\r\n" : "\n");
const PROBE =
  'JSON.stringify([m.label("team"), m.summary([{ quantity: 2 }, { quantity: 5 }], "pro"), m.recommend(3, 10000), m.format(m.discounted(1000, 10))])';

console.log(`${process.platform} ${process.arch}, Node ${process.version}, Express ${expressVersion}, in ${project}`);

const files = readdirSync(tarballs).filter((file) => file.endsWith(".tgz"));
put("package.json", json({ name: "my-shop", version: "1.4.0", private: true, type: "module" }));
const installed = await step("npm install of the tarballs", async () => {
  assert.equal(files.length, 4, `four tarballs in ${tarballs}`);
  const list = files.map((file) => JSON.stringify(join(tarballs, file))).join(" ");
  ran(await shell(`npm install --no-audit --no-fund --ignore-scripts ${list} express@${expressVersion}`));
});

if (installed) {
  const packageOf = (name) => join(project, "node_modules", "@antireverse", name);
  const version = JSON.parse(readFileSync(join(packageOf("harden"), "package.json"), "utf8")).version;
  ({ bundleAudience } = await import(pathToFileURL(join(packageOf("protocol"), "dist", "server.js")).href));

  put("dist/assets/app.js", BUNDLE);
  put("dist/assets/vendor.js", 'export const vendorName = "left as it is";\n');
  put(
    "check.mjs",
    `import { pathToFileURL } from "node:url";
const m = await import(pathToFileURL(process.cwd() + "/assets/app.js").href);
const got = ${PROBE};
if (got !== process.env.EXPECTED) { console.error("got " + got); process.exit(1); }
`,
  );
  put("run.mjs", `const m = await import("./" + process.argv[2] + "/assets/app.js");\nconsole.log(${PROBE});\n`);
  // A path as this system writes it, and the byte order mark that PowerShell puts in front.
  put("map.json", `\ufeff${JSON.stringify({ [join("assets", "vendor.js")]: "skip" })}`);
  const before = await shell("node run.mjs dist");
  const EXPECTED = before.stdout.trim();
  const test = `--test "node \\"${join(project, "check.mjs")}\\""`;

  await step("npx --no-install antireverse --version prints the version", async () => {
    const result = await shell("npx --no-install antireverse --version");
    ran(result);
    assert.equal(result.stdout.trim(), version);
  });

  await step("an npm script finds the command", async () => {
    put(
      "package.json",
      json({ ...JSON.parse(read("package.json").toString()), scripts: { version_: "antireverse --version" } }),
    );
    const result = await shell("npm run -s version_");
    ran(result);
    assert.equal(result.stdout.trim(), version);
  });

  if (windows) {
    await step("npx --no-install antireverse --version works in PowerShell", async () => {
      const result = await shell(
        'powershell -NoProfile -Command "npx --no-install antireverse --version; exit $LASTEXITCODE"',
      );
      ran(result);
      assert.equal(result.stdout.trim(), version);
    });
  }

  await step("exit codes reach the shell: 2 for a usage error, 3 for a leak, 1 for a failed test", async () => {
    ran(await shell("npx --no-install antireverse gate --min-rrs 5"), 2);
    mkdirSync(join(project, "leaky"));
    put("leaky/app.js", BUNDLE);
    put("leaky/config.json", json({ key: `sk_live_${"4eC39HqLyjWDarjtT1zdp7dc"}` }));
    ran(await shell("npx --no-install antireverse harden leaky --out never"), 3);
    ran(await shell(`npx --no-install antireverse harden dist --out never ${test}`, { EXPECTED: "something else" }), 1);
    assert.equal(existsSync(join(project, "never")), false);
  });

  await step("harden protects a bundle, proves it with --test and registers what it wrote", async () => {
    const result = await shell(
      `npx --no-install antireverse harden dist --profile balanced --out dist-protected --map map.json ${test} --register --endpoint ${endpoint} --key-env AR_ADMIN_KEY --app ${APP} --environment development --build-version 1.4.0`,
      { AR_ADMIN_KEY: ADMIN_KEY, EXPECTED },
    );
    ran(result);
    const after = await shell("node run.mjs dist-protected");
    assert.equal(after.stdout.trim(), EXPECTED, after.stderr);
    assert.equal(received.builds.length, 1);
    const [{ authorization, manifest, components }] = received.builds;
    assert.equal(authorization, `Bearer ${ADMIN_KEY}`);
    // The paths of a Manifest are the bundle's, with a slash on every system, and each hash is of the bytes written.
    assert.deepEqual(manifest.artifacts.map((artifact) => artifact.path).sort(), ["assets/app.js", "assets/vendor.js"]);
    for (const artifact of manifest.artifacts) {
      const bytes = read(`dist-protected/${artifact.path}`);
      assert.equal(artifact.sha256, sha256(bytes), artifact.path);
      assert.equal(artifact.bytes, bytes.length, artifact.path);
    }
    assert.deepEqual(read("dist-protected/assets/vendor.js"), read("dist/assets/vendor.js"));
    assert.equal(manifest.integrity.files[0], "assets/app.js");
    assert.ok(components.some((component) => component.name === "express"));
  });

  await step("a file nested too deep for the first stack is read in a thread with a larger one", async () => {
    // 20,000 arrays, one inside the other: no system's first thread reads that. How large the stack of a thread can
    // be made is the system's and the Node line's business, so this is asked of the packed command on each of them.
    put("dist/assets/table.js", `export const table = ${"[".repeat(20_000)}7${"]".repeat(20_000)};\n`);
    const result = await shell("npx --no-install antireverse harden dist --out dist-deep --json");
    ran(result);
    assert.equal(
      result.stderr
        .split(/\r?\n/)
        .filter((line) => line.includes("larger stack"))
        .join("|"),
      "harden: assets/table.js: nested very deep; the bundle is read again with a larger stack, which takes longer.",
    );
    const report = JSON.parse(result.stdout);
    assert.deepEqual(report.files.map((file) => file.path).sort(), [
      "assets/app.js",
      "assets/table.js",
      "assets/vendor.js",
    ]);
    assert.match(read("dist-deep/assets/table.js").toString("utf8"), /^export const table=\[{20000}7\]{20000};/);
    const after = await shell("node run.mjs dist-deep");
    assert.equal(after.stdout.trim(), EXPECTED, after.stderr);
  });

  put(
    "server.mjs",
    `import http from "node:http";
import { join } from "node:path";
import { createShield } from "@antireverse/shield-node";
import express from "express";
const options = { key: process.env.AR_SHIELD_KEY, endpoint: process.env.AR_API_URL, policyPublicKey: process.env.AR_POLICY_PUBLIC_KEY };
const shield = createShield(options);
const app = express();
app.use(shield.express());
app.use("/files", express.static(join(process.cwd(), "files")));
app.get("/api/products/:id", (req, res) => res.json({ id: req.params.id }));
const server = app.listen(0, "127.0.0.1", async () => {
  await shield.refreshPolicy();
  console.log(server.address().port);
});
process.stdin.on("end", async () => {
  server.closeAllConnections();
  server.close();
  await shield.close();
}).resume();
`,
  );
  mkdirSync(join(project, "files", "private"), { recursive: true });
  put("files/hello.txt", "hello");
  put("files/private/secret.txt", "secret");

  // The last two name the file only on Windows, and only there Shield reads them so.
  const refused = ["/files/private/secret.txt", "/files/PRIVATE/secret.txt", "/files/private%5csecret.txt"];
  if (windows) refused.push("/files/private::$INDEX_ALLOCATION/secret.txt", "/files/private/secret.txt::$DATA");
  await step(
    `a server with Shield and Express ${expressVersion} applies the Policy and reports its requests`,
    async () => {
      const child = spawn(process.execPath, ["server.mjs"], {
        cwd: project,
        env: { ...process.env, AR_SHIELD_KEY: SHIELD_KEY, AR_API_URL: endpoint, AR_POLICY_PUBLIC_KEY: policyKey },
        stdio: ["pipe", "pipe", "inherit"],
      });
      const exit = new Promise((done) => child.on("close", done));
      const port = await new Promise((done, fail) => {
        child.stdout.once("data", (chunk) => done(Number(String(chunk).trim())));
        child.once("close", (code) => fail(new Error(`the server ended with ${code}`)));
      });
      const get = async (path) => {
        const response = await fetch(`http://127.0.0.1:${port}${path}`);
        return [response.status, await response.text()];
      };
      try {
        assert.deepEqual(await get("/api/products/41"), [200, '{"id":"41"}']);
        assert.deepEqual(await get("/files/hello.txt"), [200, "hello"]);
        for (const path of refused) {
          const [status, body] = await get(path);
          assert.equal(status, 403, path);
          assert.equal(body, '{"error":"request_blocked"}', path);
        }
      } finally {
        child.stdin.end();
      }
      assert.equal(await exit, 0);
      assert.deepEqual(
        received.events.map((event) => [event.request.route, event.request.status, event.decision.action]),
        [
          ["/api/products/:id", 200, "allow"],
          ["(unmatched)", 200, "allow"],
          ...refused.map(() => ["/files/private/**", 403, "block"]),
        ],
      );
      assert.equal(received.inventories.length, 1);
      assert.ok(received.inventories[0].components.some((component) => component.name === "express"));
    },
  );
}

await new Promise((done) => {
  api.close(done);
  api.closeAllConnections();
});
rmSync(base, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
console.log(failed === 0 ? "every step held" : `${failed} step(s) failed`);
process.exitCode = failed === 0 ? 0 : 1;
