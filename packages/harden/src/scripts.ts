// How a browser loads each script of a bundle (slice 47). A classic script shares its top-level names with every other
// script of the page; a module does not, and runs in strict mode. A file with module syntax is a module. One without can
// be either: the entry of a single-file build, a worker, a script of Webpack. The HTML of the bundle and the imports of
// its other files may say it; where nothing does, the file is treated so that it works both ways (Jev safe_unless_known,
// 0.85).
import { posix } from "node:path";
import * as t from "@babel/types";
import { parseAsLoaded } from "./babel.ts";

export interface Loading {
  /** The files without module syntax that are known to be loaded as modules. */
  modules: ReadonlySet<string>;
  /** The files that import each other in a circle: a function of one can run before its own top level has. */
  circles: ReadonlySet<string>;
}

interface Text {
  path: string;
  text: string;
}

const JS_TYPE = /^(?:(?:text|application)\/(?:x-)?(?:java|ecma)script)?$/i;
const ATTRIBUTE = /([^\s"'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'<>]+)))?/g;

/** The attributes of a tag, by their names in small letters; the first of a name counts, as in a browser. */
function attributesOf(written: string): Map<string, string> {
  const attributes = new Map<string, string>();
  for (const [, name = "", double, single, bare] of written.matchAll(ATTRIBUTE)) {
    if (!attributes.has(name.toLowerCase())) attributes.set(name.toLowerCase(), double ?? single ?? bare ?? "");
  }
  return attributes;
}

/** The file of the bundle that the address `url`, written in the file `from`, is of. */
function fileOf(url: string, from: string, files: readonly string[]): string | undefined {
  let path = url.trim().replace(/[?#].*$/s, "");
  try {
    path = decodeURIComponent(path);
  } catch {
    // Not percent-encoded: a name that holds a `%`.
  }
  const outside = /^(?:[a-z][a-z\d+.-]*:)?\/\/[^/]*(\/.*)$/i.exec(path);
  if (outside || path.startsWith("/")) {
    // The folder of the site that the bundle is served from is not known: the longest path that the address ends with.
    const at = outside?.[1] ?? path;
    return files.filter((file) => at.endsWith(`/${file}`)).sort((a, b) => b.length - a.length)[0];
  }
  const here = posix.join(posix.dirname(from), path);
  return files.includes(here) ? here : undefined;
}

/** What the HTML says: the addresses it loads as modules, and those it loads as classic scripts. */
function fromHtml(file: Text): { modules: string[]; classic: string[] } {
  const [modules, classic]: [string[], string[]] = [[], []];
  const text = file.text.replace(/<!--.*?-->/gs, "");
  for (const tag of text.matchAll(/<(script|link)\b((?:"[^"]*"|'[^']*'|[^>"'])*)>/gi)) {
    const attributes = attributesOf(tag[2] ?? "");
    if (tag[1]?.toLowerCase() === "link") {
      const href = attributes.get("href");
      if (href !== undefined && attributes.get("rel")?.toLowerCase() === "modulepreload") modules.push(href);
      continue;
    }
    const src = attributes.get("src");
    const type = (attributes.get("type") ?? "").trim().toLowerCase();
    if (type === "module" && src === undefined) {
      // What a script in the page itself imports.
      const from = tag.index + tag[0].length;
      const end = text.toLowerCase().indexOf("</script", from);
      const body = text.slice(from, end === -1 ? undefined : end);
      for (const found of body.matchAll(/\b(?:from|import)\s*(?:\(\s*)?(["'`])([^"'`\n]+)\1/g))
        modules.push(found[2] ?? "");
    } else if (type === "module") modules.push(src as string);
    else if (src !== undefined && JS_TYPE.test(type)) classic.push(src);
  }
  return { modules, classic };
}

const literal = (node: t.Node | null | undefined): string | undefined => {
  if (t.isStringLiteral(node)) return node.value;
  if (!t.isTemplateLiteral(node) || node.expressions.length > 0) return undefined;
  return node.quasis[0]?.value.cooked ?? undefined;
};

/** The addresses that a script imports: those that run before it, and those that it asks for later. */
function importsOf(path: string, code: string): { first: string[]; later: string[] } {
  const [first, later]: [string[], string[]] = [[], []];
  let ast: t.File;
  try {
    ast = parseAsLoaded(code, path, false);
  } catch {
    // The engine reports it.
    return { first, later };
  }
  for (const node of ast.program.body) {
    if (t.isImportDeclaration(node) || t.isExportAllDeclaration(node) || t.isExportNamedDeclaration(node)) {
      const source = literal(node.source);
      if (source !== undefined) first.push(source);
    }
  }
  t.traverseFast(ast, (node) => {
    const source = t.isImportExpression(node)
      ? literal(node.source)
      : t.isCallExpression(node) && t.isImport(node.callee)
        ? literal(node.arguments[0])
        : undefined;
    if (source !== undefined) later.push(source);
  });
  return { first, later };
}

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
      const together = open.splice(open.indexOf(file));
      for (const each of together) isOpen.delete(each);
      if (together.length > 1 || edges.get(file)?.includes(file)) for (const each of together) circles.add(each);
    }
  }
  return circles;
}

/** How the scripts `sources` are loaded, as far as the bundle itself says it. */
export function loadingOf(sources: Readonly<Record<string, string>>, texts: readonly Text[] = []): Loading {
  const files = Object.keys(sources);
  const modules = new Set(files.filter((file) => /\.mjs$/i.test(file)));
  const classic = new Set<string>();
  const add = (set: Set<string>, url: string, from: string) => {
    const file = fileOf(url, from, files);
    if (file !== undefined) set.add(file);
  };
  const edges = new Map<string, string[]>();
  for (const [path, code] of Object.entries(sources)) {
    const { first, later } = importsOf(path, code);
    for (const url of [...first, ...later]) add(modules, url, path);
    edges.set(
      path,
      first.map((url) => fileOf(url, path, files)).filter((file) => file !== undefined),
    );
  }
  for (const html of texts.filter(({ path }) => /\.x?html?$/i.test(path))) {
    const said = fromHtml(html);
    for (const url of said.modules) add(modules, url, html.path);
    for (const url of said.classic) add(classic, url, html.path);
  }
  // A page that loads it as a classic script is enough: there its names are shared.
  for (const file of classic) modules.delete(file);
  return { modules, circles: circlesOf(edges) };
}
