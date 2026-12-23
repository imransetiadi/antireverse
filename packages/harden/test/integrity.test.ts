import vm from "node:vm";
import { describe, expect, it } from "vitest";
import { applyIntegrity, containsEsm } from "../src/passes/integrity.ts";

/** Runs wrapper source in an isolated function scope and returns whether it threw. */
function runWrapper(code: string): { threw: boolean; probe: unknown } {
  // The payload assigns to globalThis.__ar_probe when it executes.
  delete (globalThis as Record<string, unknown>).__ar_probe;
  let threw = false;
  // Indirect eval runs the wrapper in global scope, exactly as a <script> or bundler would at load.
  // biome-ignore lint/security/noGlobalEval: the integrity wrapper is designed to be eval'd at load.
  const indirectEval = eval;
  try {
    indirectEval(code);
  } catch {
    threw = true;
  }
  const probe = (globalThis as Record<string, unknown>).__ar_probe;
  delete (globalThis as Record<string, unknown>).__ar_probe;
  return { threw, probe };
}

const BUNDLED = `globalThis.__ar_probe = 7 * 6;`;

describe("integrity pass", () => {
  it("runs the untouched protected output without firing", () => {
    const wrapped = applyIntegrity(BUNDLED);
    const { threw, probe } = runWrapper(wrapped);
    expect(threw).toBe(false);
    expect(probe).toBe(42);
  });

  it("detects a one-byte change to the protected region", () => {
    const wrapped = applyIntegrity(BUNDLED);
    // Flip one byte inside the embedded payload (the 7 becomes an 8). The hash no longer matches.
    const tampered = wrapped.replace("7 * 6", "8 * 6");
    expect(tampered).not.toBe(wrapped);
    const { threw, probe } = runWrapper(tampered);
    expect(threw).toBe(true);
    expect(probe).toBeUndefined(); // the payload never executed
  });

  it("refuses ESM input with a clear message", () => {
    expect(containsEsm(`import x from "y"; x();`)).toBe(true);
    expect(containsEsm(`export const a = 1;`)).toBe(true);
    expect(containsEsm(`var a = 1; console.log(a);`)).toBe(false);
    expect(() => applyIntegrity(`import x from "y";`)).toThrow(/ESM|module|import|export|bundl/i);
  });
});

// Slice 47: a file that the page loads as a module has its names to itself. Through the wrapper they would be names
// of the whole page, and two such files, with the short names that Harden gives, would call each other's functions.
it("a module's payload keeps its names to itself; a classic script's are the page's, as before", () => {
  const context = vm.createContext({ said: [] as string[] });
  const first = `function a() { return "of the first"; } said.push(a());`;
  const second = `function a() { return "of the second"; } setTimeout(function () { said.push(a()); });`;
  const timers: Array<() => void> = [];
  (context as Record<string, unknown>).setTimeout = (run: () => void) => void timers.push(run);
  new vm.Script(applyIntegrity(second, { module: true })).runInContext(context);
  new vm.Script(applyIntegrity(first, { module: true })).runInContext(context);
  for (const run of timers) run();
  expect(context.said).toEqual(["of the first", "of the second"]);
  expect(Object.keys(context)).not.toContain("a");
  new vm.Script(applyIntegrity(first)).runInContext(context);
  expect(typeof (context as Record<string, unknown>).a).toBe("function");
});

// The second independent review: what only a module can run cannot run in the wrapper, and is refused like `import`.
it("refuses a module that awaits at its top or asks for import.meta: eval cannot run those", () => {
  for (const code of [
    `const config = await Promise.resolve({ name: "shop" }); console.log(config.name);`,
    `const logo = new URL("./logo.png", import.meta.url); console.log(logo.pathname);`,
    `for await (const part of parts()) console.log(part);`,
  ]) {
    expect(() => applyIntegrity(code, { module: true }), code).toThrow(/top-level await|import\.meta/);
    expect(() => applyIntegrity(code), code).toThrow(/non-ESM/);
  }
  // What a script may hold stays allowed: `import()` and an `await` inside a function.
  const fine = `async function load() { const lazy = await import("./lazy.js"); return lazy; } var loaded = typeof load;`;
  expect(() => applyIntegrity(fine)).not.toThrow();
  expect(() => applyIntegrity(`with (Math) { var top = max(1, 010); }`)).not.toThrow();
});

// The third review: `await (x)` reads as a script too, as a call of a function named await. A file that does not
// declare that name is a module that awaits (Jev undeclared_await_refused, 0.55 at confidence 0.48).
it("refuses an await at the top that could be read as a call, an index, a template or a sum", () => {
  for (const code of [
    `const ready = await (document.readyState === "loading" ? wait() : "already"); console.log(ready);`,
    `const config = await (window.shopConfig ?? Promise.resolve({ name: "shop" }));`,
    `await (async () => { document.title = "ready"; })();`,
    `const [first] = await [load()];`,
    "const text = await `the name`;",
    `const count = await +stock;`,
    `if (ready) { const late = await (load()); }`,
  ]) {
    expect(() => applyIntegrity(code, { module: true }), code).toThrow(/top-level await/);
    expect(() => applyIntegrity(code), code).toThrow(/non-ESM/);
  }
  // A classic script may use the name: where the file declares it, it is a name like any other.
  for (const code of [
    `var await = function (value) { return value; }; var ready = await (1);`,
    `function await(value) { return value; } var ready = await (1);`,
    `function run(await) { return await (1); } var ready = run(String);`,
    `await: for (;;) { break await; } var done = true;`,
    `var settings = { await: 1 }; var ready = settings.await;`,
    `function later() { var await = Number; return await (1); }`,
    // The fourth review: a module cannot declare the name at all, so a file that does, anywhere, is a script. A
    // function in a block of a script that is not strict is such a declaration, for the whole function around it.
    `function start() { if (true) { function await(value) { return value; } } return await ("pro"); } var said = start();`,
    `{ function await(value) { return value; } } var said = await ("pro");`,
    `switch (1) { case 1: function await(value) { return value; } } var said = await ("pro");`,
    `function first() { return await (1); } function second() { var await = Number; return await; }`,
  ]) {
    expect(() => applyIntegrity(code), code).not.toThrow();
  }
  // A text too deep to walk is no module for that: it holds no `await` at all.
  const deep = `var text = 'x'${" + 'x'".repeat(6000)};`;
  expect(() => applyIntegrity(deep)).not.toThrow();
});

it("`this` at the top of a module's payload is undefined, as it is in a module", () => {
  const context = vm.createContext({ said: [] as string[] });
  const code = `said.push("this is " + typeof this); function own() { return typeof this; } said.push(own());`;
  new vm.Script(applyIntegrity(code, { module: true })).runInContext(context);
  expect(context.said).toEqual(["this is undefined", "undefined"]);
  expect(Object.keys(context)).not.toContain("own");
  // A classic script keeps the page for `this`.
  new vm.Script(applyIntegrity(`said.push("this is " + typeof this);`)).runInContext(context);
  expect(context.said.at(-1)).toBe("this is object");
});
