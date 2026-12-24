// How a browser loads each script of a bundle (slice 47). A classic script shares its top-level names with every other
// script of the page; a module does not, and runs in strict mode. A file with module syntax is a module. One without can
// be either: the entry of a single-file build, a worker, a script of Webpack. The HTML of the bundle and the imports of
// its other files may say it; where nothing does, the file is treated so that it works both ways (Jev safe_unless_known,
// 0.85).
//
// The two answers are not weighed alike. Taking a classic script for a module renames the names that other scripts
// call it by, and the page breaks; taking a module for a classic script only keeps its top-level names. So a file is
// a module only on evidence that a browser would act on (an address that resolves to it and to nothing else), and a
// classic script on any sign of it.
import * as t from "@babel/types";
import { parseAsLoaded } from "./babel.ts";
import {
  globalCalled,
  globalNamed,
  globalOfPage,
  isMember,
  literal,
  memberOf,
  stringsIn,
  withoutTypes,
} from "./calls.ts";
import { anywhere, decodeReferences, type Tag, tagsOf } from "./html.ts";
import { isStackOverflow, noteStackOverflow } from "./stack.ts";

export interface Loading {
  /** The files without module syntax that are known to be loaded as modules. */
  modules: ReadonlySet<string>;
  /** The files with a sign that a page loads them as classic scripts: their names are the page's, whatever they are called. */
  classic: ReadonlySet<string>;
  /** The files that import each other in a circle: a function of one can run before its own top level has. */
  circles: ReadonlySet<string>;
  /**
   * The modules that export something and import, themselves or through others, a file of the site that is not in the
   * bundle or cannot be read: that file may import them back, which makes a circle that nobody here can see.
   */
  unseen: ReadonlySet<string>;
  /** The files that run in a worklet, and what they import: a worklet has nothing to decode strings with. */
  worklets: ReadonlySet<string>;
  /**
   * The files that were too deep for the stack here (slice 48c): how they load, and what they load, is not known. The
   * engine does not protect such a file on a guess (Jev engine_says_too_deep, 0.99).
   */
  tooDeep: ReadonlySet<string>;
  /**
   * The files that load when a visitor opens the site (slice 49): what the `index.html` at the top of the bundle names,
   * and what that imports statically. Where it names no script of the bundle, or a server writes the pages: the files
   * that no other file loads, and what they import. A page in another place says nothing: a page for visitors without a
   * network, a coverage report (Jev top_index_page_else_imports, 0.70).
   */
  atOnce: ReadonlySet<string>;
  /** The files that run beside a page and not in it: workers, worklets, and what only they import. */
  apart: ReadonlySet<string>;
}

interface Text {
  path: string;
  text: string;
}

/** An address as a script writes it. `beside`: it is read from the script's own place, else from the page's. */
interface Address {
  url: string;
  beside: boolean;
}

/** A text that is handed to a loader: the name of the loader's list, the ids of the chunk, and whether it starts anything. */
interface Chunk {
  list: string;
  ids: string[];
  starts: boolean;
}

interface Script {
  /** False when the text could not be read as a script: what it imports is then not known. */
  read: boolean;
  /** Not read because the stack was full. */
  tooDeep: boolean;
  /** What runs before the script does. */
  first: string[];
  /** What it asks for while it runs. */
  later: string[];
  classic: Address[];
  modules: Address[];
  worklets: Address[];
  /** It calls what only a worklet has. */
  registers: boolean;
  /** It does so when it is loaded, whatever happens: a page cannot load it. */
  registersAtOnce: boolean;
  exports: boolean;
  /** It was read as a module: it has `import` or `export`, or was said to be one. */
  module: boolean;
  /** It calls `importScripts`, which only a classic worker can. */
  importsScripts: boolean;
  /** It says of itself that it runs beside a page: it loads scripts as only a worker does, or is a service worker. */
  beside: boolean;
  /**
   * It does nothing by itself when it is loaded: it hands its text to a loader, as a chunk of Webpack or Rspack does
   * with `(self.webpackChunkshop = self.webpackChunkshop || []).push([[495], {…}])`.
   */
  chunk: Chunk | undefined;
  /** The chunks that must be there before what it starts runs, by id: `r.O(0, [441, 794], () => r(54))` in Webpack 5. */
  needs: string[];
  /** The members that it sets to an empty list, by name. The file with Webpack's runtime makes the list of the chunks. */
  lists: Set<string>;
  /** The addresses that it names and that may be loaded by hand, as in `workerSrc = "/pdf.worker.js"`. */
  names: Address[];
}

const SCRIPT_FILE = /\.(?:[cm]?js|jsx|[cm]?ts|tsx)$/i;
const HTML_FILE = /\.x?html?$/i;
const JS_TYPE = /^(?:(?:text|application)\/(?:x-)?(?:java|ecma)script)?$/i;
/** What a worklet's script calls to say what it is. */
const REGISTERS = new Set(["registerProcessor", "registerPaint", "registerLayout", "registerAnimator"]);

const isRegister = (name: string | undefined): boolean => name !== undefined && REGISTERS.has(name);

/**
 * True for a script that calls such a function when it is loaded: at its top, in no function and under no condition.
 * Outside a worklet it ends there with an error, so whoever imports it runs in a worklet too. Not where the name is
 * the file's own, as in chart and audio libraries (Jev only_a_call_that_runs_at_load, 0.98).
 */
// (Not in a function that is called on the spot: it may have ended before.)
const registersAtOnce = (calls: readonly TopCall[]): boolean =>
  calls.some(({ global, inside }) => !inside && isRegister(global));

/** A call that a script makes when it is loaded, and the global that it calls, if it is one. */
interface TopCall {
  call: t.CallExpression;
  global: string | undefined;
  /** It stands in a function that is called on the spot, as bundlers put around a whole script. */
  inside: boolean;
}

/** The function in `(() => {…})()`, `(function () {…}).call(this)`. */
function calledOnTheSpot(callee: t.Node): t.FunctionExpression | t.ArrowFunctionExpression | undefined {
  const at = withoutTypes(callee);
  const by = isMember(at) ? memberOf(at) : undefined;
  const run = isMember(at) && (by === "call" || by === "apply") ? withoutTypes(at.object) : at;
  return t.isFunctionExpression(run) || t.isArrowFunctionExpression(run) ? run : undefined;
}

/** The calls at the top of a script, under no condition. A name of the file's own is no global. */
function callsAtTop(body: readonly t.Statement[], outer: Iterable<string> = [], inside = false): TopCall[] {
  const own = new Set([...outer, ...body.flatMap((statement) => Object.keys(t.getOuterBindingIdentifiers(statement)))]);
  const calls: TopCall[] = [];
  const read = (node: t.Node): void => {
    if (t.isSequenceExpression(node)) node.expressions.forEach(read);
    if (t.isUnaryExpression(node)) read(node.argument);
    if (!t.isCallExpression(node)) return;
    const run = calledOnTheSpot(node.callee);
    if (run !== undefined) {
      const text = t.isBlockStatement(run.body) ? run.body.body : [t.expressionStatement(run.body)];
      for (const call of callsAtTop(
        text,
        [...own, ...run.params.flatMap((each) => Object.keys(t.getBindingIdentifiers(each)))],
        true,
      ))
        calls.push(call);
      return;
    }
    const called = globalCalled(node.callee);
    calls.push({ call: node, global: called !== undefined && own.has(called) ? undefined : called, inside });
  };
  for (const statement of body) if (t.isExpressionStatement(statement)) read(statement.expression);
  return calls;
}

/**
 * True for a script that only a worker or a service worker runs (slice 49, Jev signs_of_a_service_worker_and_href, 0.87).
 * No page has these events. The first two are asked of any object, as bundled service workers have a name of their own
 * for `self`; on an object of the app the others may be its own.
 */
const runsBeside = (calls: readonly TopCall[]): boolean =>
  calls.some(({ call, global }) => {
    if (global === "importScripts") return true;
    const callee = withoutTypes(call.callee);
    const listens = global === "addEventListener" || (isMember(callee) && memberOf(callee) === "addEventListener");
    const event = listens ? literal(call.arguments[0]) : undefined;
    if (event === "install" || event === "fetch") return true;
    return global === "addEventListener" && (event === "activate" || event === "push");
  });

/**
 * The name of the list in `self.webpackChunkshop = self.webpackChunkshop || []` and, since Webpack 5.113, in
 * `Array.isArray(self.webpackChunkshop) ? self.webpackChunkshop : self.webpackChunkshop = []`. The global object has many
 * spellings (`this`, `(typeof self < "u" ? self : this)`), so what the list is a member of is not asked.
 */
function listMade(node: t.Node): string | undefined {
  if (t.isConditionalExpression(node)) return listMade(node.alternate);
  if (!t.isAssignmentExpression(node, { operator: "=" }) || !isMember(node.left)) return undefined;
  const list = t.isLogicalExpression(node.right, { operator: "||" }) ? node.right.right : node.right;
  return t.isArrayExpression(list) && list.elements.length === 0 ? memberOf(node.left) : undefined;
}

/** The ids of chunks in a list: numbers, or names. */
const idsIn = (node: t.Node | null | undefined): string[] =>
  t.isArrayExpression(node)
    ? node.elements.flatMap((id) => (t.isNumericLiteral(id) || t.isStringLiteral(id) ? String(id.value) : []))
    : [];

/**
 * Slice 49, Jev pushed_chunk_loads_later, 0.93. `System.register([…], …)` is the same for SystemJS. A chunk of Webpack
 * has its ids, its modules and, where it is an entry whose runtime is a file of its own, a third part that starts it.
 */
function chunkOf(calls: readonly TopCall[], script: Script): Chunk | undefined {
  for (const { call } of calls) {
    const callee = withoutTypes(call.callee);
    if (!isMember(callee)) continue;
    const name = memberOf(callee);
    if (name === "register" && t.isIdentifier(callee.object, { name: "System" }))
      return { list: "System", ids: [], starts: false };
    // `(window.dataLayer = window.dataLayer || []).push({…})` is something else.
    const [pushed] = call.arguments;
    if (name !== "push" || !t.isArrayExpression(pushed)) continue;
    const [ids, modules, start] = pushed.elements;
    if (!t.isArrayExpression(ids) || !(t.isObjectExpression(modules) || t.isArrayExpression(modules))) continue;
    const list = listMade(withoutTypes(callee.object));
    if (list === undefined) continue;
    // Webpack 4 lists the modules to start, each with the chunks that it needs: `[[54, 441, 794]]`.
    if (t.isArrayExpression(start)) for (const each of start.elements) script.needs.push(...idsIn(each).slice(1));
    return { list, ids: idsIn(ids), starts: start !== undefined && start !== null };
  }
  return undefined;
}

const isImportMetaUrl = (node: t.Node | null | undefined): boolean =>
  t.isMemberExpression(node) &&
  t.isMetaProperty(node.object) &&
  node.object.meta.name === "import" &&
  t.isIdentifier(node.property, { name: "url" });

/** `"worker.js"` or `new URL("worker.js", import.meta.url)`, also as `"" + new URL(…).href`, which Vite writes. */
function addressOf(node: t.Node | null | undefined): Address | undefined {
  if (t.isBinaryExpression(node, { operator: "+" }) && literal(node.left) === "") return addressOf(node.right);
  if (t.isMemberExpression(node) && t.isNewExpression(node.object) && memberOf(node) === "href")
    return addressOf(node.object);
  const plain = literal(node);
  if (plain !== undefined) return { url: plain, beside: false };
  if (!t.isNewExpression(node) || !t.isIdentifier(node.callee, { name: "URL" })) return undefined;
  // With a relative `base` Vite writes one inside the other.
  const inner = addressOf(node.arguments[0]);
  return inner && { url: inner.url, beside: inner.beside || isImportMetaUrl(node.arguments[1]) };
}

/** Only what ends like a script is looked up in the bundle: most strings do not. */
const namesScript = ({ url }: Address): boolean => SCRIPT_FILE.test(url.split(/[?#]/, 1)[0] as string);

/**
 * The addresses that a node gives to a variable, to a member or to a call, and each `new URL("a.js", import.meta.url)`
 * (slice 49, Jev address_that_stands_alone, 0.61). Not those in a list or an object: the list of files that a service
 * worker keeps names the entry too.
 */
function namesIn(node: t.Node): Address[] {
  const given = t.isVariableDeclarator(node)
    ? [node.init]
    : t.isAssignmentExpression(node)
      ? [node.right]
      : t.isCallExpression(node)
        ? node.arguments
        : t.isNewExpression(node)
          ? [node]
          : [];
  return given.flatMap((each) => addressOf(each) ?? []).filter(namesScript);
}

/**
 * `{ type: "module" }`, written out, and nothing beside it that could say otherwise: a second `type` (the last one
 * counts), something spread into the options, a key that is computed (the third review of slice 47).
 */
const saysModule = (node: t.Node | null | undefined): boolean => {
  if (!t.isObjectExpression(node)) return false;
  let says = 0;
  for (const property of node.properties) {
    if (t.isSpreadElement(property) || property.computed) return false;
    if (!t.isIdentifier(property.key, { name: "type" }) && !t.isStringLiteral(property.key, { value: "type" }))
      continue;
    if (!t.isObjectProperty(property) || literal(property.value) !== "module") return false;
    says += 1;
  }
  return says === 1;
};

/** `name`, or a member of that name of anything. */
const endsIn = (node: t.Node, name: string): boolean => {
  const at = withoutTypes(node);
  return t.isIdentifier(at, { name }) || (isMember(at) && memberOf(at) === name);
};

/** What a script says about itself and about other files. `asModule`: it is known to be one (a module in a page). */
function readScript(path: string, code: string, asModule = false, file = path): Script {
  const script: Script = {
    read: false,
    tooDeep: false,
    first: [],
    later: [],
    classic: [],
    modules: [],
    worklets: [],
    registers: false,
    registersAtOnce: false,
    exports: false,
    module: false,
    importsScripts: false,
    beside: false,
    chunk: undefined,
    needs: [],
    lists: new Set(),
    names: [],
  };
  try {
    const ast = parseAsLoaded(code, path, asModule);
    script.module = ast.program.sourceType === "module";
    for (const node of ast.program.body) {
      if (t.isImportDeclaration(node) || t.isExportAllDeclaration(node) || t.isExportNamedDeclaration(node)) {
        const source = literal(node.source);
        if (source !== undefined) script.first.push(source);
      }
      if (t.isExportDeclaration(node)) script.exports = true;
    }
    const calls = callsAtTop(ast.program.body);
    script.registersAtOnce = registersAtOnce(calls);
    script.beside = runsBeside(calls);
    script.chunk = chunkOf(calls, script);
    let makesElements = false;
    const loads = (address: Address | undefined, options: t.Node | null | undefined) => {
      if (address !== undefined) (saysModule(options) ? script.modules : script.classic).push(address);
    };
    t.traverseFast(ast, (node) => {
      for (const address of namesIn(node)) script.names.push(address);
      if (t.isImportExpression(node)) {
        const source = literal(node.source);
        if (source !== undefined) script.later.push(source);
      } else if (t.isNewExpression(node)) {
        if (/^(?:Shared)?Worker$/.test(globalOfPage(node.callee) ?? ""))
          loads(addressOf(node.arguments[0]), node.arguments[1]);
      } else if (t.isCallExpression(node) || t.isOptionalCallExpression(node)) {
        const callee = withoutTypes(node.callee);
        const called = globalCalled(callee);
        if (t.isImport(callee)) {
          const source = literal(node.arguments[0]);
          if (source !== undefined) script.later.push(source);
        } else if (called === "importScripts") {
          script.importsScripts = true;
          // Beside the worker that calls it. Every string in the call and every piece of a template there:
          // `new URL("lib.js", self.location.href)`, a list for `apply`, one of two, `${origin}/lib.js` (slice 53a,
          // Jev pieces_in_the_call_and_a_limit, 0.37). A sign of a classic script may be taken too often.
          for (const argument of node.arguments)
            for (const url of stringsIn(argument)) script.classic.push({ url, beside: true });
        } else if (isRegister(called)) {
          script.registers = true;
        } else if (isMember(callee)) {
          const name = memberOf(callee);
          if (called === "skipWaiting" || (name === "claim" && globalNamed(callee.object) === "clients"))
            script.beside = true;
          if (name === "createElement") makesElements = true;
          if (name === "O") script.needs.push(...idsIn(node.arguments[1]));
          if (name === "addModule") {
            const address = addressOf(node.arguments[0]);
            if (address !== undefined) script.worklets.push(address);
          } else if (name === "register" && endsIn(callee.object, "serviceWorker"))
            loads(addressOf(node.arguments[0]), node.arguments[1]);
        }
      } else {
        const list = listMade(node);
        if (list !== undefined) script.lists.add(list);
      }
    });
    // The runtime of Webpack loads the chunks of a worker so, and those of a page through elements. Turbopack's does both.
    const own = ast.program.body.flatMap((statement) => Object.keys(t.getOuterBindingIdentifiers(statement)));
    if (script.importsScripts && !makesElements && !own.includes("importScripts")) script.beside = true;
    script.read = true;
  } catch (error) {
    // A syntax error, which the engine reports for a file that it protects; or a text too deep to walk, which is
    // counted by the name of its file: on a larger stack it is read (slice 48c).
    script.tooDeep = isStackOverflow(error);
    noteStackOverflow(error, file);
  }
  return script;
}

// ---- Addresses --------------------------------------------------------------------------------------------------
// Where the bundle is served is not known: neither the site nor the folder. Every file gets an address in a folder
// that no site has, so that the browser's own rules (URL) resolve `./`, `../`, `?v=2`, `%20` and `\`.

const SITE = "https://bundle.invalid";
const FOLDER = "/.airverse-bundle/";
// (`toWellFormed`: a name with half a character in it cannot be written in an address.)
const addressOfFile = (file: string) =>
  `${SITE}${FOLDER}${file
    .split("/")
    .map((part) => encodeURIComponent(part.toWellFormed()))
    .join("/")}`;

/** A file of the bundle's folder (which may not exist), or a path on a site (`""`: the bundle's own). */
type Place = { file: string } | { site: string; path: string };

const resolved = (address: string, base: string): string | undefined => {
  try {
    return new URL(address, base).href;
  } catch {
    return undefined;
  }
};

/** A name that is an address: `./a.js`, `../a.js`, `/a.js`, `https://…`. Anything else is a bare name. */
const isAddress = (name: string) => /^\.{0,2}\//.test(name) || URL.canParse(name);
const isRooted = (address: string) => /^\s*(?:[/\\]|[a-z][a-z\d+.-]*:)/i.test(address);

function placeOf(address: string, base: string): Place | undefined {
  const href = resolved(address, base);
  if (href === undefined) return undefined;
  const url = new URL(href);
  if (url.protocol !== "https:" && url.protocol !== "http:") return undefined;
  let path = url.pathname;
  try {
    path = decodeURIComponent(path);
  } catch {
    // Not percent-encoded: a name that holds a `%`.
  }
  if (url.origin !== SITE) return { site: url.origin, path };
  if (path.startsWith(FOLDER)) return { file: path.slice(FOLDER.length) };
  // `../a.js` from the top of the bundle: a file of the site that is not in the bundle.
  if (base.startsWith(`${SITE}${FOLDER}`) && !isRooted(address)) return { file: `../${path.slice(1)}` };
  return { site: "", path };
}

// ---- Import maps ------------------------------------------------------------------------------------------------

type Table = Map<string, string>;

/** The tables of an import map: `imports`, and each of `scopes` (which importer a scope is for is not weighed). */
function tablesOf(json: string, base: string): Table[] {
  let map: unknown;
  try {
    map = JSON.parse(json);
  } catch {
    return [];
  }
  const tables: Table[] = [];
  const isRecord = (value: unknown): value is Record<string, unknown> =>
    typeof value === "object" && value !== null && !Array.isArray(value);
  const add = (entries: unknown) => {
    if (!isRecord(entries)) return;
    const table: Table = new Map();
    for (const [name, to] of Object.entries(entries)) {
      // An address of a map starts with `/`, `./` or `../`, or is whole: a browser ignores any other.
      const address = typeof to === "string" && isAddress(to) ? resolved(to, base) : undefined;
      if (name === "" || address === undefined) continue;
      table.set(isAddress(name) ? (resolved(name, base) ?? name) : name, address);
    }
    if (table.size > 0) tables.push(table);
  };
  if (!isRecord(map)) return tables;
  add(map.imports);
  if (isRecord(map.scopes)) for (const scope of Object.values(map.scopes)) add(scope);
  return tables;
}

function mapped(table: Table, name: string): string | undefined {
  const exact = table.get(name);
  if (exact !== undefined) return exact;
  let folder: string | undefined;
  for (const key of table.keys()) {
    if (key.endsWith("/") && name.startsWith(key) && (folder === undefined || key.length > folder.length)) folder = key;
  }
  if (folder === undefined) return undefined;
  const to = table.get(folder) as string;
  if (!to.endsWith("/")) return undefined;
  // A name that leaves the folder (`lib/../a.js`) is refused by a browser.
  const address = resolved(name.slice(folder.length), to);
  return address?.startsWith(to) ? address : undefined;
}

// ---- Circles ----------------------------------------------------------------------------------------------------

type Edges = ReadonlyMap<string, readonly string[]>;

/** The files in groups: two are in one group when each reaches the other through `edges`. */
function groupsOf(edges: Edges): string[][] {
  const groups: string[][] = [];
  // Tarjan's strongly connected components, without recursion: a bundle may have thousands of files in a row.
  const order = new Map<string, number>();
  const low = new Map<string, number>();
  const open: string[] = [];
  const isOpen = new Set<string>();
  for (const root of edges.keys()) {
    if (order.has(root)) continue;
    const work: Array<{ file: string; next: number }> = [{ file: root, next: 0 }];
    while (work.length > 0) {
      const at = work.at(-1) as { file: string; next: number };
      const { file } = at;
      if (at.next === 0) {
        order.set(file, order.size);
        low.set(file, order.get(file) as number);
        open.push(file);
        isOpen.add(file);
      }
      const to = edges.get(file)?.[at.next];
      at.next += 1;
      if (to !== undefined) {
        if (!order.has(to)) work.push({ file: to, next: 0 });
        else if (isOpen.has(to)) low.set(file, Math.min(low.get(file) as number, order.get(to) as number));
        continue;
      }
      work.pop();
      const parent = work.at(-1)?.file;
      if (parent !== undefined) low.set(parent, Math.min(low.get(parent) as number, low.get(file) as number));
      if (low.get(file) !== order.get(file)) continue;
      const together = open.splice(open.lastIndexOf(file));
      for (const each of together) isOpen.delete(each);
      groups.push(together);
    }
  }
  return groups;
}

/** The number of the group that each file is in. */
const groupOf = (groups: readonly string[][]): Map<string, number> =>
  new Map(groups.flatMap((files, group) => files.map((file) => [file, group] as const)));

const joined = (some: Edges, more: Edges): Edges =>
  new Map([...some].map(([file, tos]) => [file, [...tos, ...(more.get(file) ?? [])]]));

/** The files that can reach themselves through `edges`. */
const circlesOf = (edges: Edges): Set<string> =>
  new Set(
    groupsOf(edges)
      .filter(([file, other]) => other !== undefined || edges.get(file as string)?.includes(file as string))
      .flat(),
  );

/**
 * The files that a page must be what loads, as no other file does (slice 49). A chunk that is asked for later often
 * imports the entry back, and then each of them is loaded by another: of files that load each other, and that nothing
 * else loads, it is what loads whichever of them the page starts (Jev what_every_file_reaches_statically, 0.34,
 * confidence 0.21). `first` are the static imports, `later` what is asked for with `import()`, `named` the scripts that a
 * file only names: that counts where what is named does not load the file that names it.
 */
function startsOf(first: Edges, later: Edges, named: Edges): string[] {
  const both = joined(first, later);
  const home = groupOf(groupsOf(both));
  const parts = groupsOf(first);
  const partOf = groupOf(parts);
  /** The groups that a file outside them loads; the parts of a group that import another part of it, or are asked for later. */
  const [entered, leading, asked] = [new Set<unknown>(), new Set<unknown>(), new Set<unknown>()];
  for (const [file, tos] of both) for (const to of tos) if (home.get(to) !== home.get(file)) entered.add(home.get(to));
  const wide = groupOf(groupsOf(joined(both, named)));
  for (const [file, tos] of named) for (const to of tos) if (wide.get(to) !== wide.get(file)) entered.add(home.get(to));
  for (const [file, tos] of first)
    for (const to of tos)
      if (home.get(to) === home.get(file) && partOf.get(to) !== partOf.get(file)) leading.add(partOf.get(file));
  for (const [file, tos] of later) for (const to of tos) if (to !== file) asked.add(partOf.get(to));
  const ends = parts.flatMap(([file], part) => {
    const group = home.get(file as string);
    return entered.has(group) || leading.has(part) ? [] : [{ group, part }];
  });
  const unasked = new Set(ends.filter(({ part }) => !asked.has(part)).map(({ group }) => group));
  return ends
    .filter(({ group, part }) => !asked.has(part) || !unasked.has(group))
    .flatMap(({ part }) => parts[part] ?? []);
}

/** Every file from which one of `from` is reached through `edges`, those of `from` included. */
function reaching(from: Iterable<string>, edges: Edges): Set<string> {
  const back = new Map<string, string[]>();
  for (const [file, tos] of edges) {
    for (const to of tos) {
      const importers = back.get(to);
      if (importers === undefined) back.set(to, [file]);
      else importers.push(file);
    }
  }
  const seen = new Set(from);
  const work = [...seen];
  for (let file = work.pop(); file !== undefined; file = work.pop()) {
    for (const importer of back.get(file) ?? []) {
      if (!seen.has(importer)) {
        seen.add(importer);
        work.push(importer);
      }
    }
  }
  return seen;
}

/** Every file that is reached from one of `from` through `edges`, those of `from` included. */
function reached(from: Iterable<string>, edges: Edges): Set<string> {
  const seen = new Set(from);
  const work = [...seen];
  for (let file = work.pop(); file !== undefined; file = work.pop()) {
    for (const to of edges.get(file) ?? []) {
      if (!seen.has(to)) {
        seen.add(to);
        work.push(to);
      }
    }
  }
  return seen;
}

// ---- The bundle -------------------------------------------------------------------------------------------------

type Use = "module" | "classic" | "worklet" | "first" | "later" | "there";

interface Found {
  /**
   * Where the address may lead. One place where a browser has one answer; several where Harden cannot know which
   * holds: a script of a file may run in any page, a page may have changed where its addresses start, an import map
   * of one page or for one importer may not count for this one.
   */
  places: Array<Place | undefined>;
  use: Use;
  /** The script that wrote the address, for `first` and `later`. */
  from?: string;
  /** The page at the top of the bundle runs it: a script tag, or an import of a script in the page. */
  opens?: true;
  /** A script starts it as a worker, a worklet or the like. */
  started?: true;
}

/** The page that a visitor of the site opens. */
const FIRST_PAGE = "index.html";
const ASCII_SPACE = /^[\t\n\f\r ]+|[\t\n\f\r ]+$/g;
/**
 * Every address that a script tag may name: `src` in HTML, `href` or `xlink:href` in a picture. Which one a browser
 * takes depends on where the tag stands (in a picture `href` wins over `src`: the third review), so for a sign of a
 * classic script each of them counts.
 */
const addressesOfTag = (tag: Tag): string[] =>
  ["src", "href", "xlink:href"]
    .map((name) => tag.attributes.get(name))
    .filter((address): address is string => address !== undefined && address !== "");
/** At most so many places from which the addresses of one page may start are tried for each address. */
const MOST_STARTS = 8;
/** At most so many frames inside each other are read from the attributes that hold them. */
const MOST_FRAMES = 4;
/** The name of the file that an address ends in. */
const fileNameOf = (address: string): string => {
  const name = (address.split(/[?#]/)[0] as string).split(/[/\\]/).at(-1) as string;
  try {
    return decodeURIComponent(name);
  } catch {
    return name;
  }
};

/**
 * How the scripts `sources` are loaded, as far as the bundle itself says it. `texts` are its other files: its pages,
 * and scripts that Harden does not protect (a folder that is left out, a file that is not UTF-8), which import and are
 * imported all the same.
 */
export function loadingOf(sources: Readonly<Record<string, string>>, texts: readonly Text[] = []): Loading {
  const scripts = new Map<string, Script>();
  for (const [path, code] of Object.entries(sources)) scripts.set(path, readScript(path, code));
  for (const { path, text } of texts) {
    if (SCRIPT_FILE.test(path) && !scripts.has(path)) scripts.set(path, readScript(path, text));
  }
  const known = new Set([...scripts.keys(), ...texts.map(({ path }) => path)]);

  // The pages. A page's addresses start at the page, and from its first `<base href>` on at what that says: for the
  // tags after it (the second review of slice 47). `starts` are both, for what runs at a time that nobody knows.
  const pages = texts
    .filter(({ path }) => HTML_FILE.test(path))
    .map(({ path, text }) => {
      const own = addressOfFile(path);
      let base = own;
      let said = false;
      // Where the addresses may start as well: a <base> inside a picture counts for a browser where HTML starts again
      // there (`<svg><title><base>`), and `tagsOf` does not follow that (slice 53a).
      let maybe: string[] = [];
      const tags = tagsOf(text).map((tag) => {
        const href = tag.attributes.get("href");
        if (tag.name === "base" && !said && href !== undefined) {
          const to = resolved(href, own);
          const counts = to !== undefined && /^https?:/.test(to);
          if (tag.apart) {
            if (counts && maybe.length < MOST_STARTS) maybe = [...maybe, to];
          } else {
            said = true;
            if (counts) base = to;
          }
        }
        return { tag, base, bases: [base, ...maybe] };
      });
      // Read without the rules of a page as well, for the signs of a classic script (see `anywhere`). The page of a
      // frame may stand in an attribute, its marks written as references, and those of a frame in it as references to
      // references (slice 53a, Jev liberal_scan_of_decoded_text, 0.50).
      const loose = anywhere(text);
      if (/srcdoc/i.test(text)) {
        let plain = text;
        for (let layer = 0; layer < MOST_FRAMES; layer++) {
          const next = decodeReferences(plain);
          if (next === plain) break;
          plain = next;
          for (const tag of anywhere(plain)) loose.push(tag);
        }
      }
      const starts = new Set([own, base]);
      // A page has one `<base>`. One with many (the third review: 8,000 of them, and as many scripts, took 162 s) is
      // read from the first few, and its scripts count for every file of their name (Jev cap_with_filename_fallback,
      // 0.84): never fewer signs, and no square.
      let many = false;
      for (const tag of loose) {
        const to = tag.name === "base" ? resolved(tag.attributes.get("href") ?? "", own) : undefined;
        if (to === undefined || !/^https?:/.test(to) || starts.has(to)) continue;
        if (starts.size < MOST_STARTS) starts.add(to);
        else many = true;
      }
      return { path, tags, own, base, loose, starts: [...starts], many };
    });
  const tables: Table[] = [];
  const sameTable = new Set<string>();
  for (const { tags } of pages) {
    for (const { tag, bases } of tags) {
      // As it is written, like `module` below: Chromium takes no map whose type has white space around it. A map in
      // a picture or in a template counts: Chromium reads it in a picture and in a shadow root that a template
      // declares (the third review), and a map only adds ways. In a picture `src` is no address, and the text counts.
      const type = (tag.attributes.get("type") ?? "").toLowerCase();
      if (tag.name !== "script" || type !== "importmap" || tag.open) continue;
      if (tag.attributes.has("src") && !tag.apart) continue;
      for (const table of bases.flatMap((base) => tablesOf(tag.body ?? "", base))) {
        // A thousand pages with one map are one map.
        const key = JSON.stringify([...table]);
        if (!sameTable.has(key)) tables.push(table);
        sameTable.add(key);
      }
    }
  }
  const everywhere = pages.length > 0 ? [...new Set(pages.flatMap(({ starts }) => starts))] : [`${SITE}${FOLDER}`];

  const found: Found[] = [];
  /**
   * Where an import leads: as the address that it is, and through every import map that names it. A map adds ways and
   * takes none away: it may be the map of another page, or a scope for other importers.
   */
  const imported = (name: string, importers: readonly string[], use: Use, from?: string, opens = false) => {
    const places: Array<Place | undefined> = [];
    for (const importer of importers) {
      const direct = isAddress(name) ? resolved(name, importer) : undefined;
      for (const table of tables) {
        const to = mapped(table, direct ?? name);
        if (to !== undefined) places.push(placeOf(to, to));
      }
      // A bare name that no map of the bundle names is a package, or nothing: it does not lead back here (Jev
      // bare_cannot_lead_back, 0.81).
      if (direct !== undefined) places.push(placeOf(name, importer));
    }
    if (places.length > 0)
      found.push({ places, use, ...(from === undefined ? {} : { from }), ...(opens ? { opens } : {}) });
  };
  /**
   * An address that a script gives to a worker or the like: beside the script, or from where the page's start. A
   * script of a file may itself be a worker, and a worker reads an address from its own place (the third review: a
   * worker in a folder started a module worker `b.js`, and the `b.js` beside the page was taken for it).
   */
  const written = (addresses: readonly Address[], own: string | undefined, starts: readonly string[], use: Use) => {
    for (const { url, beside } of addresses) {
      const from = own === undefined ? starts : beside ? [own] : [...starts, own];
      found.push({ places: from.map((base) => placeOf(url, base)), use, started: true });
    }
  };
  const said = (
    script: Script,
    own: string | undefined,
    importers: readonly string[],
    starts: readonly string[],
    from?: string,
    opens = false,
  ) => {
    for (const name of script.first) imported(name, importers, from === undefined ? "module" : "first", from, opens);
    // SvelteKit's page starts the app with `import()` (Jev counts, 0.49, confidence 0.39).
    for (const name of script.later) imported(name, importers, from === undefined ? "module" : "later", from, opens);
    written(script.classic, own, starts, "classic");
    written(script.modules, own, starts, "module");
    written(script.worklets, own, starts, "worklet");
  };
  // A script of a file may run in any page of the bundle.
  for (const [path, script] of scripts) said(script, addressOfFile(path), [addressOfFile(path)], everywhere, path);
  /** The names of the scripts of a page with more `<base>` than are tried: each file of such a name is a classic script. */
  const byName = new Set<string>();
  for (const { path: page, tags, base: last, loose, starts, many } of pages) {
    for (const { tag, bases } of tags) {
      const placesOf = (address: string) => bases.map((from) => placeOf(address, from));
      const href = tag.attributes.get("href");
      if (tag.name === "link" && href !== undefined) {
        const rel = (tag.attributes.get("rel") ?? "").toLowerCase().split(/[\t\n\f\r ]+/);
        const use = rel.includes("modulepreload") && !tag.apart ? "module" : "there";
        found.push({ places: placesOf(href), use });
      }
      if (tag.name !== "script") continue;
      // A browser takes `module` only as it is written; around the types of a classic script it allows white space.
      const exact = (tag.attributes.get("type") ?? "").toLowerCase();
      const type = exact.replace(ASCII_SPACE, "");
      const address = tag.attributes.get("src");
      if (tag.apart) {
        // In a picture the address is `href`, and with `src` alone the text runs: every address is a sign of a
        // classic script, and so is what the text would start (below).
        if (type !== "module") {
          for (const each of addressesOfTag(tag)) found.push({ places: placesOf(each), use: "classic" });
        }
      } else if (address !== undefined) {
        // Any script with an address that is not a module: a type that only an old browser knows is a classic
        // script to that browser. An address that is empty runs nothing, and neither does the text beside it.
        if (address === "") continue;
        const runs = exact === "module" || (JS_TYPE.test(type) && !tag.attributes.has("nomodule"));
        if (type !== "module" || exact === "module")
          found.push({
            places: placesOf(address),
            use: exact === "module" ? "module" : "classic",
            ...(runs && page === FIRST_PAGE ? { opens: true } : {}),
          });
        continue;
      }
      const isModule = exact === "module";
      if (!isModule && !JS_TYPE.test(type)) continue;
      const script = readScript("page.js", tag.body ?? "", isModule, `a script in ${page}`);
      // What it starts while it runs is read from where the page's addresses start then: before or after a <base>.
      const then = [...new Set([...bases, last])];
      // What a browser does not run says nothing of a module: a script that is never closed, one in a picture or a
      // template, a classic script with an `import` (a syntax error) or with `nomodule` (a browser that knows
      // modules leaves it out). What it would start is a sign all the same.
      const left = !isModule && (script.module || tag.attributes.has("nomodule"));
      if (tag.open || tag.apart || left) written(script.classic, undefined, then, "classic");
      else said(script, undefined, bases, then, undefined, page === FIRST_PAGE);
    }
    // Wherever a tag stands, and wherever the page's addresses may start. Each address once.
    const tried = new Set<string>();
    for (const tag of loose) {
      const type = (tag.attributes.get("type") ?? "").replace(ASCII_SPACE, "").toLowerCase();
      if (tag.name !== "script" || type === "module") continue;
      for (const address of addressesOfTag(tag)) {
        if (tried.has(address)) continue;
        tried.add(address);
        found.push({ places: starts.map((base) => placeOf(address, base)), use: "classic" });
        if (many) byName.add(fileNameOf(address));
      }
    }
  }

  // The folder of the site that the bundle is served from: `/` is taken for granted; any other folder, or another
  // site, when two different files are addressed through it (Jev root_or_confirmed, 0.91). One address that happens
  // to end like a file of the bundle (`https://cdn.example/lib/utils.js`) says nothing.
  const guesses = (place: { site: string; path: string }): Array<{ mount: string; file: string }> => {
    const all: Array<{ mount: string; file: string }> = [];
    for (let slash = place.path.indexOf("/"); slash !== -1; slash = place.path.indexOf("/", slash + 1)) {
      const file = place.path.slice(slash + 1);
      if (known.has(file)) all.push({ mount: `${place.site}\n${place.path.slice(0, slash + 1)}`, file });
    }
    return all;
  };
  const support = new Map<string, Set<string>>();
  for (const { places } of found) {
    for (const place of places) {
      if (place === undefined || "file" in place) continue;
      for (const { mount, file } of guesses(place)) support.set(mount, (support.get(mount) ?? new Set()).add(file));
    }
  }
  /**
   * `atTop`: an address that climbs above the top of the bundle (`../a.js` in a page at the top) also names the file
   * at the top, which is where a browser stays when the bundle is the top of its site (the third review). That may
   * add a sign of a classic script or an import to follow; it is no evidence of a module.
   */
  const filesAt = (place: Place | undefined, atTop = false): string[] => {
    if (place === undefined) return [];
    if ("file" in place) {
      if (known.has(place.file)) return [place.file];
      const inside = atTop && place.file.startsWith("../") ? place.file.slice(3) : undefined;
      return inside !== undefined && known.has(inside) ? [inside] : [];
    }
    return [
      ...new Set(
        guesses(place)
          .filter(({ mount }) => mount === "\n/" || (support.get(mount)?.size ?? 0) > 1)
          .map(({ file }) => file),
      ),
    ];
  };

  /**
   * The file that an address of this site names in whatever folder the bundle is served from. Enough to choose the file
   * that carries what is planted; for how a file is loaded one address is no evidence.
   */
  const anywhereAt = (place: Place | undefined): string[] =>
    place === undefined || "file" in place || place.site !== ""
      ? []
      : guesses(place)
          .map(({ file }) => file)
          .filter((file) => scripts.has(file))
          .slice(0, 1);

  const modules = new Set([...scripts.keys()].filter((file) => /\.mjs$/i.test(file)));
  // A file that calls `importScripts` says of itself that it is a classic worker.
  const classic = new Set([...scripts].filter(([, script]) => script.importsScripts).map(([file]) => file));
  const inWorklet = new Set([...scripts].filter(([, script]) => script.registers).map(([file]) => file));
  // What imports a file that no page can load runs in a worklet too (slice 53a).
  const only = [...scripts].filter(([, script]) => script.registersAtOnce).map(([file]) => file);
  const edges = new Map<string, string[]>([...scripts.keys()].map((file) => [file, []]));
  const blind = new Set<string>();
  const later = new Map<string, string[]>([...scripts.keys()].map((file) => [file, []]));
  const opened = new Set<string>();
  const started = new Set<string>([...scripts].filter(([, script]) => script.beside).map(([file]) => file));
  if (byName.size > 0)
    for (const file of scripts.keys()) if (byName.has(file.split("/").at(-1) as string)) classic.add(file);
  for (const { places, use, from, ...how } of found) {
    const each = places.map((place) => filesAt(place).filter((file) => scripts.has(file)));
    const files = [...new Set(each.flat())];
    // What may be taken liberally: also the file at the top for an address that climbs above it.
    const reach = () =>
      [...new Set(places.flatMap((place) => filesAt(place, true)))].filter((file) => scripts.has(file));
    if (use === "classic") for (const file of reach()) classic.add(file);
    // A module only when every place that the address may lead to is the same one file.
    else if (use !== "there" && files.length === 1) modules.add(files[0] as string);
    if (use === "worklet") for (const file of reach()) inWorklet.add(file);
    if (how.opens) for (const file of files.length > 0 ? files : places.flatMap(anywhereAt)) opened.add(file);
    if (how.started) for (const file of files) started.add(file);
    if (use === "later" && from !== undefined) later.get(from)?.push(...reach());
    if (use !== "first" || from === undefined) continue;
    edges.get(from)?.push(...reach());
    places.forEach((place, index) => {
      // What cannot be seen and can lead back: a file of this site that is not here, or one that cannot be read.
      // Another site's file does not import from this one.
      if (place === undefined) return;
      const here = each[index] as string[];
      const ours = "file" in place || place.site === "" || here.length > 0;
      // Only a script imports: `./data.json` and `./site.css` lead nowhere.
      const name = ("file" in place ? place.file : place.path).split("/").at(-1) as string;
      const script = SCRIPT_FILE.test(name) || !name.includes(".");
      if (ours && script && (here.length === 0 || here.some((file) => scripts.get(file)?.read === false)))
        blind.add(from);
    });
  }
  for (const file of reaching(only, edges)) inWorklet.add(file);
  // A page that loads it as a classic script is enough: there its names are shared.
  for (const file of classic) modules.delete(file);
  const unseen = new Set([...reaching(blind, edges)].filter((file) => scripts.get(file)?.exports === true));
  const tooDeep = new Set([...scripts].filter(([, script]) => script.tooDeep).map(([path]) => path));
  const worklets = reached(inWorklet, edges);
  // Not what a file beside the page names: a service worker names what it keeps. Relative to the script, or to a page at
  // the top.
  const named = new Map<string, string[]>();
  for (const [file, { names }] of scripts) {
    if (names.length === 0 || started.has(file) || worklets.has(file)) continue;
    const own = addressOfFile(file);
    const places = names.flatMap(({ url, beside }) =>
      (beside ? [own] : [`${SITE}${FOLDER}`, own]).map((base) => placeOf(url, base)),
    );
    const at = (place: Place | undefined) => [...filesAt(place), ...anywhereAt(place)].slice(0, 1);
    named.set(
      file,
      [...new Set(places.flatMap(at))].filter((to) => scripts.has(to)),
    );
  }
  const inPage = (file: string) => !started.has(file) && !worklets.has(file);
  const starts = startsOf(edges, later, named).filter((file) => scripts.get(file)?.chunk === undefined && inPage(file));
  // Of a Webpack build: the files with the runtime of its chunks, the chunks that start something, and what these need.
  const chunks = new Map<string, string>();
  const lists = new Set<string>();
  for (const [file, { chunk }] of scripts) {
    if (chunk !== undefined) lists.add(chunk.list);
    for (const id of chunk?.ids ?? []) chunks.set(`${chunk?.list}\n${id}`, file);
  }
  const entries: string[] = [];
  for (const [file, { chunk, lists: made, needs }] of scripts) {
    const list =
      chunk === undefined ? [...lists].find((each) => made.has(each)) : chunk.starts ? chunk.list : undefined;
    if (list === undefined || !inPage(file)) continue;
    entries.push(file, ...needs.flatMap((id) => chunks.get(`${list}\n${id}`) ?? []));
  }
  const atOnce = reached(opened.size > 0 ? opened : entries.length > 0 ? entries : starts, edges);
  const apart = new Set([...reached(started, edges), ...worklets].filter((file) => !atOnce.has(file)));
  return { modules, classic, circles: circlesOf(edges), unseen, worklets, tooDeep, atOnce, apart };
}
