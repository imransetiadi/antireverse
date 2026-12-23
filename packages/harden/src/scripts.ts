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
import { tagsOf } from "./html.ts";

export interface Loading {
  /** The files without module syntax that are known to be loaded as modules. */
  modules: ReadonlySet<string>;
  /** The files that import each other in a circle: a function of one can run before its own top level has. */
  circles: ReadonlySet<string>;
  /**
   * The modules that export something and import, themselves or through others, a file of the site that is not in the
   * bundle or cannot be read: that file may import them back, which makes a circle that nobody here can see.
   */
  unseen: ReadonlySet<string>;
  /** The files that run in a worklet, and what they import: a worklet has nothing to decode strings with. */
  worklets: ReadonlySet<string>;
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

interface Script {
  /** False when the text could not be read as a script: what it imports is then not known. */
  read: boolean;
  /** What runs before the script does. */
  first: string[];
  /** What it asks for while it runs. */
  later: string[];
  classic: Address[];
  modules: Address[];
  worklets: Address[];
  registers: boolean;
  exports: boolean;
}

const SCRIPT_FILE = /\.(?:[cm]?js|jsx|[cm]?ts|tsx)$/i;
const HTML_FILE = /\.x?html?$/i;
const JS_TYPE = /^(?:(?:text|application)\/(?:x-)?(?:java|ecma)script)?$/i;
/** What a worklet's script calls to say what it is. */
const REGISTERS = new Set(["registerProcessor", "registerPaint", "registerLayout", "registerAnimator"]);

const literal = (node: t.Node | null | undefined): string | undefined => {
  if (t.isStringLiteral(node)) return node.value;
  if (!t.isTemplateLiteral(node) || node.expressions.length > 0) return undefined;
  return node.quasis[0]?.value.cooked ?? undefined;
};

const isImportMetaUrl = (node: t.Node | null | undefined): boolean =>
  t.isMemberExpression(node) &&
  t.isMetaProperty(node.object) &&
  node.object.meta.name === "import" &&
  t.isIdentifier(node.property, { name: "url" });

/** `"worker.js"` or `new URL("worker.js", import.meta.url)`. */
function addressOf(node: t.Node | null | undefined): Address | undefined {
  const plain = literal(node);
  if (plain !== undefined) return { url: plain, beside: false };
  if (!t.isNewExpression(node) || !t.isIdentifier(node.callee, { name: "URL" })) return undefined;
  const url = literal(node.arguments[0]);
  return url === undefined ? undefined : { url, beside: isImportMetaUrl(node.arguments[1]) };
}

/** `{ type: "module" }`, written out. */
const saysModule = (node: t.Node | null | undefined): boolean =>
  t.isObjectExpression(node) &&
  node.properties.some(
    (property) =>
      t.isObjectProperty(property) &&
      !property.computed &&
      (t.isIdentifier(property.key, { name: "type" }) || t.isStringLiteral(property.key, { value: "type" })) &&
      literal(property.value) === "module",
  );

const endsIn = (node: t.Node, name: string): boolean =>
  t.isIdentifier(node, { name }) ||
  (t.isMemberExpression(node) && !node.computed && t.isIdentifier(node.property, { name }));

/** What a script says about itself and about other files. `asModule`: it is known to be one (a module in a page). */
function readScript(path: string, code: string, asModule = false): Script {
  const script: Script = {
    read: false,
    first: [],
    later: [],
    classic: [],
    modules: [],
    worklets: [],
    registers: false,
    exports: false,
  };
  try {
    const ast = parseAsLoaded(code, path, asModule);
    for (const node of ast.program.body) {
      if (t.isImportDeclaration(node) || t.isExportAllDeclaration(node) || t.isExportNamedDeclaration(node)) {
        const source = literal(node.source);
        if (source !== undefined) script.first.push(source);
      }
      if (t.isExportDeclaration(node)) script.exports = true;
    }
    const loads = (address: Address | undefined, options: t.Node | null | undefined) => {
      if (address !== undefined) (saysModule(options) ? script.modules : script.classic).push(address);
    };
    t.traverseFast(ast, (node) => {
      if (t.isImportExpression(node)) {
        const source = literal(node.source);
        if (source !== undefined) script.later.push(source);
      } else if (t.isNewExpression(node)) {
        if (t.isIdentifier(node.callee) && /^(?:Shared)?Worker$/.test(node.callee.name))
          loads(addressOf(node.arguments[0]), node.arguments[1]);
      } else if (t.isCallExpression(node)) {
        const { callee } = node;
        if (t.isImport(callee)) {
          const source = literal(node.arguments[0]);
          if (source !== undefined) script.later.push(source);
        } else if (t.isIdentifier(callee)) {
          if (REGISTERS.has(callee.name)) script.registers = true;
          if (callee.name !== "importScripts") return;
          // Beside the worker that calls it.
          for (const argument of node.arguments) {
            const url = literal(argument);
            if (url !== undefined) script.classic.push({ url, beside: true });
          }
        } else if (t.isMemberExpression(callee) && !callee.computed && t.isIdentifier(callee.property)) {
          const name = callee.property.name;
          if (name === "addModule") {
            const address = addressOf(node.arguments[0]);
            if (address !== undefined) script.worklets.push(address);
          } else if (name === "register" && endsIn(callee.object, "serviceWorker"))
            loads(addressOf(node.arguments[0]), node.arguments[1]);
        }
      }
    });
    script.read = true;
  } catch {
    // A syntax error, which the engine reports for a file that it protects; or a text too deep to walk.
  }
  return script;
}

// ---- Addresses --------------------------------------------------------------------------------------------------
// Where the bundle is served is not known: neither the site nor the folder. Every file gets an address in a folder
// that no site has, so that the browser's own rules (URL) resolve `./`, `../`, `?v=2`, `%20` and `\`.

const SITE = "https://bundle.invalid";
const FOLDER = "/.airverse-bundle/";
const addressOfFile = (file: string) => `${SITE}${FOLDER}${file.split("/").map(encodeURIComponent).join("/")}`;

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
      const address = typeof to === "string" ? resolved(to, base) : undefined;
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
  return to.endsWith("/") ? resolved(name.slice(folder.length), to) : undefined;
}

// ---- Circles ----------------------------------------------------------------------------------------------------

/** The files that can reach themselves through `edges`. */
function circlesOf(edges: ReadonlyMap<string, readonly string[]>): Set<string> {
  const circles = new Set<string>();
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
      if (together.length > 1 || edges.get(file)?.includes(file)) for (const each of together) circles.add(each);
    }
  }
  return circles;
}

/** Every file from which one of `from` is reached through `edges`, those of `from` included. */
function reaching(from: Iterable<string>, edges: ReadonlyMap<string, readonly string[]>): Set<string> {
  const back = new Map<string, string[]>();
  for (const [file, tos] of edges) for (const to of tos) back.set(to, [...(back.get(to) ?? []), file]);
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
function reached(from: Iterable<string>, edges: ReadonlyMap<string, readonly string[]>): Set<string> {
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
  place: Place | undefined;
  use: Use;
  /** The script that wrote the address, for `first` and `later`. */
  from?: string;
}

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

  // The pages: their tags, the address that their addresses start from, their import maps.
  const pages = texts
    .filter(({ path }) => HTML_FILE.test(path))
    .map(({ path, text }) => {
      const tags = tagsOf(text);
      const own = addressOfFile(path);
      const said = tags.find((tag) => tag.name === "base" && tag.attributes.has("href"))?.attributes.get("href");
      const base = (said === undefined ? undefined : resolved(said, own)) ?? own;
      return { tags, base: /^https?:/.test(base) ? base : own };
    });
  const tables: Table[] = [];
  for (const { tags, base } of pages) {
    for (const tag of tags) {
      const type = (tag.attributes.get("type") ?? "").trim().toLowerCase();
      if (tag.name === "script" && type === "importmap" && !tag.attributes.has("src"))
        tables.push(...tablesOf(tag.body ?? "", base));
    }
  }
  const bases = pages.length > 0 ? [...new Set(pages.map(({ base }) => base))] : [`${SITE}${FOLDER}`];

  const found: Found[] = [];
  /** Where an import leads: through an import map if one names it, else as the address that it is. */
  const imported = (name: string, importer: string, use: Use, from?: string) => {
    const direct = isAddress(name) ? resolved(name, importer) : undefined;
    const through = tables.map((table) => mapped(table, direct ?? name)).filter((to) => to !== undefined);
    const extra = from === undefined ? {} : { from };
    if (through.length > 0) for (const to of through) found.push({ place: placeOf(to, to), use, ...extra });
    // A bare name that no map of the bundle names is a package, or nothing: it does not lead back here (Jev
    // bare_cannot_lead_back, 0.81).
    else if (direct !== undefined) found.push({ place: placeOf(name, importer), use, ...extra });
  };
  const written = (addresses: readonly Address[], own: string | undefined, use: Use) => {
    for (const { url, beside } of addresses) {
      for (const base of beside && own !== undefined ? [own] : bases) found.push({ place: placeOf(url, base), use });
    }
  };
  const said = (script: Script, own: string | undefined, importer: string, from?: string) => {
    for (const name of script.first) imported(name, importer, from === undefined ? "module" : "first", from);
    for (const name of script.later) imported(name, importer, from === undefined ? "module" : "later", from);
    written(script.classic, own, "classic");
    written(script.modules, own, "module");
    written(script.worklets, own, "worklet");
  };
  for (const [path, script] of scripts) said(script, addressOfFile(path), addressOfFile(path), path);
  for (const { tags, base } of pages) {
    for (const tag of tags) {
      const href = tag.attributes.get("href");
      if (tag.name === "link" && href !== undefined) {
        const rel = (tag.attributes.get("rel") ?? "").toLowerCase().split(/[\t\n\f\r ]+/);
        found.push({ place: placeOf(href, base), use: rel.includes("modulepreload") ? "module" : "there" });
      }
      if (tag.name !== "script") continue;
      const src = tag.attributes.get("src");
      const type = (tag.attributes.get("type") ?? "").trim().toLowerCase();
      if (src !== undefined && src !== "") {
        // Any script with an address that is not a module: a type that only an old browser knows is a classic
        // script to that browser.
        found.push({ place: placeOf(src, base), use: type === "module" ? "module" : "classic" });
      } else if (type === "module") said(readScript("page.js", tag.body ?? "", true), undefined, base);
      else if (JS_TYPE.test(type)) said(readScript("page.js", tag.body ?? ""), undefined, base);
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
  for (const { place } of found) {
    if (place === undefined || "file" in place) continue;
    for (const { mount, file } of guesses(place)) support.set(mount, (support.get(mount) ?? new Set()).add(file));
  }
  const filesAt = (place: Place | undefined): string[] => {
    if (place === undefined) return [];
    if ("file" in place) return known.has(place.file) ? [place.file] : [];
    return [
      ...new Set(
        guesses(place)
          .filter(({ mount }) => mount === "\n/" || (support.get(mount)?.size ?? 0) > 1)
          .map(({ file }) => file),
      ),
    ];
  };

  const modules = new Set([...scripts.keys()].filter((file) => /\.mjs$/i.test(file)));
  const classic = new Set<string>();
  const inWorklet = new Set([...scripts].filter(([, script]) => script.registers).map(([file]) => file));
  const edges = new Map<string, string[]>([...scripts.keys()].map((file) => [file, []]));
  const blind = new Set<string>();
  for (const { place, use, from } of found) {
    const files = filesAt(place).filter((file) => scripts.has(file));
    if (use === "classic") for (const file of files) classic.add(file);
    else if (use !== "there" && files.length === 1) modules.add(files[0] as string);
    if (use === "worklet") for (const file of files) inWorklet.add(file);
    if (use !== "first" || from === undefined) continue;
    edges.get(from)?.push(...files);
    // What cannot be seen and can lead back: a file of this site that is not here, or one that cannot be read.
    // Another site's file does not import from this one.
    if (place === undefined) continue;
    const ours = "file" in place || place.site === "" || files.length > 0;
    // Only a script imports: `./data.json` and `./site.css` lead nowhere.
    const name = ("file" in place ? place.file : place.path).split("/").at(-1) as string;
    const script = SCRIPT_FILE.test(name) || !name.includes(".");
    if (ours && script && (files.length === 0 || files.some((file) => scripts.get(file)?.read === false)))
      blind.add(from);
  }
  // A page that loads it as a classic script is enough: there its names are shared.
  for (const file of classic) modules.delete(file);
  const unseen = new Set([...reaching(blind, edges)].filter((file) => scripts.get(file)?.exports === true));
  return { modules, circles: circlesOf(edges), unseen, worklets: reached(inWorklet, edges) };
}
