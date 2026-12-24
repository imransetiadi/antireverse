// Isomorphic: this module is safe for browsers. It must not import a Node built-in.
import { CAMPAIGN_LIMITS, type CampaignEndpoint, canonicalCampaignPath } from "./campaign.ts";
import { CAMPAIGN_SCAN_LIMITS, speaksOfAdministrators } from "./campaign-scan.ts";

// Endpoints out of an API description (OpenAPI 3, Swagger 2; JSON or YAML) or out of a list of paths, for a Campaign of
// the scanner (slice 52). Used twice: by the API on a document the TARGET answered with — hostile until shown
// otherwise, and cut at the read limit — and by the Console on what a person pasted. So: pure, bounded, no pattern
// that a text can make slow, and nothing but paths, names of query parameters and short values comes out. Whatever it
// gives still passes the request gate one request at a time.

/** What was read. Everything that did not become an endpoint is counted, so that nobody reads silence as "tested". */
export interface EndpointReading {
  /** At most `endpointsMax`. */
  endpoints: CampaignEndpoint[];
  /** Operations that write (POST, PUT, PATCH, DELETE): a Campaign sends none of them. */
  writes: number;
  /** Entries with a path that the gate would not send, or of another host. */
  unusable: number;
  /** Endpoints beyond `endpointsMax`. */
  more: number;
  /** Paths of `endpoints` that hold a value made up for a parameter: the text gives none. */
  filled: string[];
}

const L = CAMPAIGN_SCAN_LIMITS;
/** A value put into a path or a query: unreserved characters only. */
const VALUE = /^[A-Za-z0-9\-._~]{1,64}$/;
const QUERY_NAME = /^[A-Za-z0-9_.-]{1,64}$/;
const RESERVED_NAMES = new Set(["__proto__", "constructor", "prototype"]);
const PLACEHOLDER_UUID = "00000000-0000-4000-8000-000000000001";
const WRITING = ["post", "put", "patch", "delete"] as const;
const NESTING_MAX = 200;

type Dict = Record<string, unknown>;
const isDict = (value: unknown): value is Dict => typeof value === "object" && value !== null && !Array.isArray(value);
/** An own member, never one of Object.prototype. */
const own = (value: unknown, name: string): unknown =>
  isDict(value) && Object.hasOwn(value, name) ? value[name] : undefined;

/**
 * `JSON.parse` of a text that may have been cut anywhere: what is complete is kept, and the open lists and objects are
 * closed. Undefined when it is no JSON.
 */
export function parseCutJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    // Cut, or no JSON.
  }
  const open: string[] = [];
  let safe = -1;
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === "\\") i++;
      else if (c === '"') quoted = false;
    } else if (c === '"') quoted = true;
    else if (c === "{" || c === "[") {
      open.push(c === "{" ? "}" : "]");
      if (open.length > NESTING_MAX) return undefined;
      safe = i + 1;
    } else if (c === "}" || c === "]") {
      if (open.pop() !== c) return undefined;
      safe = i + 1;
      if (open.length === 0) break;
    } else if (c === ",") safe = i;
  }
  if (safe === -1) return undefined;
  try {
    // Every bracket moved `safe`, so the lists and objects open there are the ones open now.
    return JSON.parse(text.slice(0, safe) + open.reverse().join(""));
  } catch {
    return undefined;
  }
}

// --- YAML, as far as API descriptions use it ------------------------------------------------------------------

interface YamlLine {
  indent: number;
  text: string;
}
const YAML_LINES_MAX = 60_000;
const YAML_DEPTH_MAX = 60;
/** Tags and scopes that are read for a word that names administrators. */
const ADMINISTRATOR_TEXTS_MAX = 20_000;

/** Values of the document by their anchor (`&name`): an alias (`*name`) is the same value, not a copy. */
type Anchors = Map<string, unknown>;
const ALIAS = /^\*([A-Za-z0-9_-]{1,64})$/;
const ANCHOR = /^&([A-Za-z0-9_-]{1,64})(?: |$)/;

function yamlScalar(raw: string, anchors: Anchors): unknown {
  const text = raw.trim();
  if (text === "" || text === "~" || text === "null") return null;
  if (text === "true" || text === "false") return text === "true";
  const alias = ALIAS.exec(text);
  if (alias !== null && anchors.has(alias[1] as string)) return anchors.get(alias[1] as string);
  const quote = text[0];
  if ((quote === '"' || quote === "'") && text.length >= 2 && text.endsWith(quote)) return text.slice(1, -1);
  return /^-?[0-9]{1,15}$/.test(text) ? Number(text) : text;
}

/** A flow collection (`[a, {b: c}]`), the whole of `text`; undefined when it is none. Reads each character once. */
function parseFlow(text: string, anchors: Anchors): unknown {
  let at = 0;
  const broken = new Error("no flow collection");
  const space = (): void => {
    while (text[at] === " " || text[at] === "\t") at++;
  };
  /** A plain or quoted text up to `,`, a bracket, or the `:` of a pair. */
  const word = (): string => {
    const from = at;
    const quote = text[at];
    if (quote === '"' || quote === "'") {
      for (at++; at < text.length && text[at] !== quote; at++) if (quote === '"' && text[at] === "\\") at++;
      if (at >= text.length) throw broken;
      at++;
      return text.slice(from, at);
    }
    for (; at < text.length; at++) {
      const c = text[at] as string;
      if (c === "," || c === "[" || c === "]" || c === "{" || c === "}") break;
      const after = text[at + 1];
      if (c === ":" && (after === undefined || after === " " || after === "," || after === "}" || after === "]")) break;
    }
    return text.slice(from, at);
  };
  const node = (depth: number): unknown => {
    if (depth > YAML_DEPTH_MAX) throw broken;
    space();
    const anchor = ANCHOR.exec(text.slice(at, at + 70));
    if (anchor !== null) {
      at += anchor[0].length;
      const value = node(depth + 1);
      anchors.set(anchor[1] as string, value);
      return value;
    }
    const open = text[at];
    if (open !== "[" && open !== "{") return yamlScalar(word(), anchors);
    at++;
    const close = open === "[" ? "]" : "}";
    const list: unknown[] = [];
    const map: Dict = Object.create(null) as Dict;
    for (;;) {
      space();
      if (at >= text.length) throw broken;
      if (text[at] === close) {
        at++;
        return open === "[" ? list : map;
      }
      if (open === "[") list.push(node(depth + 1));
      else {
        const key = word().trim();
        space();
        const pair = text[at] === ":";
        if (pair) at++;
        const quoted = key.length >= 2 && (key[0] === '"' || key[0] === "'");
        if (key === "" || RESERVED_NAMES.has(key)) throw broken;
        map[quoted ? key.slice(1, -1) : key] = pair ? node(depth + 1) : null;
      }
      space();
      if (text[at] === ",") at++;
      else if (text[at] !== close) throw broken;
    }
  };
  try {
    const value = node(0);
    space();
    return at === text.length ? value : undefined;
  } catch {
    return undefined;
  }
}

/** The text of a line without its comment: a `#` at the start or behind a space, outside quotes. */
function withoutComment(line: string): string {
  let quote = "";
  for (let i = 0; i < line.length; i++) {
    const c = line[i] as string;
    if (quote !== "") {
      if (c === quote) quote = "";
    } else if ((c === '"' || c === "'") && (i === 0 || /[\s:[{,-]/.test(line[i - 1] as string))) quote = c;
    else if (c === "#" && (i === 0 || line[i - 1] === " " || line[i - 1] === "\t")) return line.slice(0, i);
  }
  return line;
}

/** `key: rest`, the key quoted or not; null when the text is no such pair. */
function yamlPair(text: string): { key: string; rest: string } | null {
  const quote = text[0];
  if (quote === '"' || quote === "'") {
    const end = text.indexOf(quote, 1);
    if (end === -1 || text[end + 1] !== ":") return null;
    return { key: text.slice(1, end), rest: text.slice(end + 2) };
  }
  for (let at = text.indexOf(":"); at !== -1; at = text.indexOf(":", at + 1)) {
    if (at === text.length - 1 || text[at + 1] === " ")
      return { key: text.slice(0, at).trim(), rest: text.slice(at + 1) };
  }
  return null;
}

/**
 * Block maps, block lists, plain and quoted scalars, flow collections, anchors and aliases. Block texts (`|`, `>`)
 * are left out. Tags, merge keys (`<<`) and what is not closed are not read: such a value is a plain text here.
 */
function parseYaml(text: string): unknown {
  const lines: YamlLine[] = [];
  for (const raw of text.split(/\r?\n/, YAML_LINES_MAX)) {
    const line = withoutComment(raw).trimEnd();
    const body = line.trimStart();
    if (body === "" || body === "---") continue;
    lines.push({ indent: line.length - body.length, text: body });
  }
  const anchors: Anchors = new Map();
  let at = 0;
  const skipDeeper = (indent: number): void => {
    while (at < lines.length && (lines[at] as YamlLine).indent > indent) at++;
  };
  /** What follows a `key:` or a `- ` that stands at `indent`. */
  const value = (rest: string, indent: number, depth: number): unknown => {
    const inline = rest.trim();
    const anchor = ANCHOR.exec(inline);
    if (anchor !== null) {
      const anchored = value(inline.slice(anchor[0].length), indent, depth + 1);
      anchors.set(anchor[1] as string, anchored);
      return anchored;
    }
    if (/^[|>][+-]?[0-9]?$/.test(inline)) {
      skipDeeper(indent);
      return "";
    }
    if (inline.startsWith("[") || inline.startsWith("{")) {
      // It may go on over the deeper lines, and close on one that stands where its key does.
      const from = at;
      skipDeeper(indent);
      const parts = [inline, ...lines.slice(from, at).map((line) => line.text)];
      const last = lines[at];
      if (last !== undefined && last.indent === indent && /^[\]}][\]}, ]{0,60}$/.test(last.text)) {
        parts.push(last.text);
        at++;
      }
      return parseFlow(parts.join(" ").replace(/,$/, ""), anchors) ?? inline;
    }
    if (inline !== "") {
      skipDeeper(indent);
      return yamlScalar(inline, anchors);
    }
    const next = lines[at];
    if (next === undefined) return null;
    if (next.indent > indent) return block(next.indent, depth + 1);
    // A list may stand at the indentation of its key.
    if (next.indent === indent && next.text.startsWith("- ")) return block(indent, depth + 1);
    return null;
  };
  const block = (indent: number, depth: number): unknown => {
    if (depth > YAML_DEPTH_MAX) {
      skipDeeper(indent - 1);
      return null;
    }
    const first = lines[at] as YamlLine;
    if (first.text === "-" || first.text.startsWith("- ")) {
      const list: unknown[] = [];
      while (at < lines.length) {
        const line = lines[at] as YamlLine;
        if (line.indent !== indent || !(line.text === "-" || line.text.startsWith("- "))) break;
        const rest = line.text.slice(1).trimStart();
        const inner = indent + (line.text.length - rest.length);
        if (rest !== "" && !/^[[{&*]/.test(rest) && yamlPair(rest) !== null) {
          // A map whose first pair stands behind the dash.
          lines[at] = { indent: inner, text: rest };
          list.push(block(inner, depth + 1));
        } else {
          at++;
          list.push(value(rest, indent, depth));
        }
        const now = lines[at];
        if (now !== undefined && now.indent > indent) skipDeeper(indent);
      }
      return list;
    }
    const map: Dict = Object.create(null) as Dict;
    while (at < lines.length) {
      const line = lines[at] as YamlLine;
      if (line.indent < indent) break;
      const pair = line.indent === indent ? yamlPair(line.text) : null;
      at++;
      if (pair === null) continue;
      map[pair.key] = value(pair.rest, indent, depth);
    }
    return map;
  };
  return lines.length === 0 ? undefined : block((lines[0] as YamlLine).indent, 0);
}

// --- API descriptions -----------------------------------------------------------------------------------------

/** The document as an object with a version and paths, or null. */
function documentOf(text: string): Dict | null {
  const start = text.trimStart();
  let doc: unknown;
  if (start.startsWith("{")) doc = parseCutJson(start);
  else if (/^["']?(?:openapi|swagger)["']?[ \t]{0,8}:/m.test(start.slice(0, 8192))) doc = parseYaml(start);
  const version = own(doc, "openapi") ?? own(doc, "swagger");
  if (typeof version !== "string" && typeof version !== "number") return null;
  return isDict(own(doc, "paths")) ? (doc as Dict) : null;
}

/** A document and what was already read of it: whatever its paths share is read once, not once for each of them. */
interface Doc {
  root: Dict;
  refs: Map<string, unknown>;
  values: Map<unknown, ParameterValue>;
  security: Map<unknown, boolean | undefined>;
  operations: Map<Dict, Operation | null>;
  /** Whether a list of tags or of ways to sign in names administrators: operations may share one by an alias. */
  administrators: Map<unknown, boolean>;
  /** Texts that may still be read for that. */
  administratorTexts: number;
}
/** `given`: the document says it itself (an example, a default, a listed value). */
interface ParameterValue {
  text: string;
  given: boolean;
}
interface Operation {
  inPath: Map<string, ParameterValue>;
  query: NonNullable<CampaignEndpoint["query"]>;
  secured: boolean | undefined;
  administrators: boolean;
}

/** A `$ref` into the same document, followed once; anything else as it is. */
function resolved(doc: Doc, value: unknown): unknown {
  const ref = own(value, "$ref");
  if (typeof ref !== "string" || !ref.startsWith("#/") || ref.length > 300) return value;
  if (doc.refs.has(ref)) return doc.refs.get(ref);
  let found: unknown = doc.root;
  for (const part of ref.slice(2).split("/")) found = own(found, part.replace(/~1/g, "/").replace(/~0/g, "~"));
  doc.refs.set(ref, found);
  return found;
}

/**
 * Whether a `security` list asks for a sign-in: it names a scheme and offers no way without one (`{}`). Undefined
 * where there is none, or it cannot be read.
 */
function asksForSignIn(doc: Doc, security: unknown): boolean | undefined {
  if (!Array.isArray(security)) return undefined;
  if (doc.security.has(security)) return doc.security.get(security);
  const asks = !security.every(isDict)
    ? undefined
    : security.length > 0 && security.every((entry) => Object.keys(entry).length > 0);
  doc.security.set(security, asks);
  return asks;
}

/**
 * Whether an operation is for administrators: by a tag of its own, or by a scope that every way to sign in asks for in
 * its own list. One of the whole document says nothing of a single operation (D-509).
 */
function forAdministrators(doc: Doc, operation: Dict): boolean {
  const says = (text: unknown): boolean =>
    typeof text === "string" && doc.administratorTexts-- > 0 && speaksOfAdministrators(text);
  const once = (list: unknown, read: (list: unknown[]) => boolean): boolean => {
    if (!Array.isArray(list)) return false;
    const known = doc.administrators.get(list);
    if (known !== undefined) return known;
    const found = read(list);
    doc.administrators.set(list, found);
    return found;
  };
  const asksForOne = (entry: unknown): boolean =>
    isDict(entry) &&
    Object.keys(entry)
      .slice(0, 20)
      .some((scheme) => once(own(entry, scheme), (scopes) => scopes.slice(0, 50).some(says)));
  return (
    once(own(operation, "tags"), (tags) => tags.slice(0, 20).some(says)) ||
    once(own(operation, "security"), (ways) => ways.length > 0 && ways.length <= 20 && ways.every(asksForOne))
  );
}

/** The path every operation's path is behind: of the server that is the target's own, else of the first. */
function basePath(doc: Dict, host: string): string {
  const clean = (path: unknown): string | null => {
    if (typeof path !== "string" || path.length > 200) return null;
    const cut = path.replace(/\/{1,200}$/, "");
    return cut === "" ? "" : canonicalCampaignPath(cut);
  };
  if (typeof own(doc, "swagger") === "string") return clean(own(doc, "basePath")) ?? "";
  const servers = own(doc, "servers");
  let first: string | null = null;
  for (const server of Array.isArray(servers) ? servers.slice(0, 20) : []) {
    const url = own(server, "url");
    if (typeof url !== "string" || url.includes("{")) continue;
    if (url.startsWith("/") && !url.startsWith("//")) return clean(url) ?? "";
    try {
      const parsed = new URL(url);
      const path = clean(parsed.pathname);
      if (parsed.hostname === host) return path ?? "";
      first ??= path;
    } catch {
      // Not an address.
    }
  }
  return first ?? "";
}

/** The first member of an object, without a copy of the others. */
function firstOf(value: unknown): unknown {
  if (isDict(value)) for (const name in value) return own(value, name);
  return undefined;
}

/** A value for a parameter: the document's own example where the gate would send it, else one of its type. */
function valueFor(doc: Doc, parameter: unknown): ParameterValue {
  const known = doc.values.get(parameter);
  if (known !== undefined) return known;
  const value = readValue(doc, parameter);
  doc.values.set(parameter, value);
  return value;
}

function readValue(doc: Doc, parameter: unknown): ParameterValue {
  const schema = resolved(doc, own(parameter, "schema"));
  const item = resolved(doc, own(schema, "items"));
  const candidates = [
    own(parameter, "example"),
    own(firstOf(own(parameter, "examples")), "value"),
    own(parameter, "x-example"),
    ...[schema, parameter, item].flatMap((from) => {
      const listed = own(from, "enum");
      return [own(from, "example"), own(from, "default"), Array.isArray(listed) ? listed[0] : undefined];
    }),
  ];
  for (const candidate of candidates) {
    if (typeof candidate !== "string" && typeof candidate !== "number" && typeof candidate !== "boolean") continue;
    const text = String(candidate);
    if (VALUE.test(text) && !text.endsWith(".")) return { text, given: true };
  }
  const type = own(schema, "type") ?? own(parameter, "type");
  const format = own(schema, "format") ?? own(parameter, "format");
  const said = typeof format === "string" ? format.slice(0, 40).toLowerCase() : "";
  const name = own(parameter, "name");
  const text =
    type === "boolean"
      ? "true"
      : said === "date" || said === "date-time"
        ? "2026-01-01"
        : said === "uuid" || said === "guid"
          ? PLACEHOLDER_UUID
          : placeholderFor(typeof name === "string" ? name : "");
  return { text, given: false };
}
/** What stands in for a parameter nobody gave a value for. */
const placeholderFor = (name: string): string => (/uuid|guid/i.test(name.slice(0, 200)) ? PLACEHOLDER_UUID : "1");

/** Collects endpoints: one for a path and its query names, at most `endpointsMax`. */
function collector(): EndpointReading & { add(endpoint: CampaignEndpoint, filled: boolean): void } {
  const seen = new Set<string>();
  const reading: EndpointReading = { endpoints: [], writes: 0, unusable: 0, more: 0, filled: [] };
  return Object.assign(reading, {
    add(endpoint: CampaignEndpoint, filled: boolean) {
      const key = `${endpoint.path}?${(endpoint.query ?? []).map((entry) => entry.name).join("&")}`;
      if (seen.has(key)) return;
      seen.add(key);
      if (reading.endpoints.length >= L.endpointsMax) {
        reading.more++;
        return;
      }
      reading.endpoints.push(endpoint);
      if (filled && !reading.filled.includes(endpoint.path)) reading.filled.push(endpoint.path);
    },
  });
}
const plainReading = ({ endpoints, writes, unusable, more, filled }: EndpointReading): EndpointReading => ({
  endpoints,
  writes,
  unusable,
  more,
  filled,
});

/** The GET operation of a path's entry; null when it has none that can be read. */
function operationOf(doc: Doc, item: Dict): Operation | null {
  const known = doc.operations.get(item);
  if (known !== undefined) return known;
  const operation = resolved(doc, own(item, "get"));
  const read = isDict(operation) ? readOperation(doc, item, operation) : null;
  doc.operations.set(item, read);
  return read;
}

function readOperation(doc: Doc, item: Dict, operation: Dict): Operation {
  const inPath = new Map<string, ParameterValue>();
  const query = new Map<string, NonNullable<CampaignEndpoint["query"]>[number]>();
  for (const list of [own(item, "parameters"), own(operation, "parameters")]) {
    for (const entry of Array.isArray(list) ? list.slice(0, 50) : []) {
      const parameter = resolved(doc, entry);
      const name = own(parameter, "name");
      if (typeof name !== "string") continue;
      if (own(parameter, "in") === "path") inPath.set(name, valueFor(doc, parameter));
      else if (own(parameter, "in") === "query" && QUERY_NAME.test(name) && !RESERVED_NAMES.has(name)) {
        const { text, given } = valueFor(doc, parameter);
        if (own(parameter, "required") === true) query.set(name, { name, value: text });
        else query.set(name, given ? { name, example: text } : { name });
      }
    }
  }
  return {
    inPath,
    // The ones the endpoint needs first: they go with every request to it.
    query: [...query.values()]
      .sort((a, b) => Number(b.value !== undefined) - Number(a.value !== undefined))
      .slice(0, CAMPAIGN_LIMITS.queryParamsMax),
    secured: asksForSignIn(doc, own(operation, "security")),
    administrators: forAdministrators(doc, operation),
  };
}

/** The GET operations of an API description, or null when the text is none. `host`: the target's. */
export function readApiDescription(text: string, host: string): EndpointReading | null {
  const root = documentOf(text);
  if (root === null) return null;
  const doc: Doc = {
    root,
    refs: new Map(),
    values: new Map(),
    security: new Map(),
    operations: new Map(),
    administrators: new Map(),
    administratorTexts: ADMINISTRATOR_TEXTS_MAX,
  };
  const base = basePath(root, host);
  const everywhere = asksForSignIn(doc, own(root, "security"));
  const found = collector();
  for (const [template, entry] of Object.entries(own(root, "paths") as Dict).slice(0, L.descriptionPathsMax)) {
    if (template.startsWith("x-")) continue;
    if (!template.startsWith("/")) {
      found.unusable++;
      continue;
    }
    const item = resolved(doc, entry);
    if (!isDict(item) || own(item, "$ref") !== undefined) {
      // Nothing under the path is nothing left out; a text or an address elsewhere is.
      if (item !== null) found.unusable++;
      continue;
    }
    for (const method of WRITING) if (Object.hasOwn(item, method)) found.writes++;
    if (!Object.hasOwn(item, "get")) continue;
    const operation = operationOf(doc, item);
    const path = operation === null ? null : filled(`${base}${template}`, (name) => operation.inPath.get(name));
    if (operation === null || path === null) {
      found.unusable++;
      continue;
    }
    const secured = operation.secured ?? everywhere;
    found.add(
      {
        path: path.path,
        ...(operation.query.length === 0 ? {} : { query: operation.query }),
        ...(secured === undefined ? {} : { secured }),
        ...(operation.administrators ? { administrators: true } : {}),
      },
      path.filled,
    );
  }
  return plainReading(found);
}

/** A path with every `{name}` filled in, when the gate would send it. `filled`: with a value that nobody gave. */
function filled(
  template: string,
  given: (name: string) => ParameterValue | undefined,
): { path: string; filled: boolean } | null {
  if (template.length > CAMPAIGN_LIMITS.pathMax) return null;
  let made = false;
  const text = template.replace(/\{([^{}]{1,64})\}/g, (_match, name: string) => {
    const value = given(name);
    if (value?.given !== true) made = true;
    return value?.text ?? placeholderFor(name);
  });
  const path = canonicalCampaignPath(text);
  return path === null ? null : { path, filled: made };
}

const LINE = /^(?:(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)[ \t]{1,20})?(\S{1,2000})$/i;

/**
 * What a person typed or pasted as the endpoints of `host`: an API description, or one path on each line —
 * `/orders/{id}`, `/orders/:id`, `GET /orders?status=open` or a whole address of the host. Empty lines and lines that
 * start with `#` are passed over.
 */
export function readEndpointList(text: string, host: string): EndpointReading & { kind: "description" | "list" } {
  const description = readApiDescription(text, host);
  if (description !== null) return { ...description, kind: "description" };
  const found = collector();
  for (const raw of text.split(/\r?\n/, L.listedLinesMax)) {
    const line = raw.trim();
    if (line === "" || line.startsWith("#")) continue;
    const match = LINE.exec(line);
    if (match === null) {
      found.unusable++;
      continue;
    }
    if (match[1] !== undefined && !/^(?:GET|HEAD)$/i.test(match[1])) {
      found.writes++;
      continue;
    }
    const endpoint = listedEndpoint(match[2] as string, host);
    if (endpoint === null) found.unusable++;
    else found.add(endpoint.endpoint, endpoint.filled);
  }
  return { ...plainReading(found), kind: "list" };
}

function listedEndpoint(entry: string, host: string): { endpoint: CampaignEndpoint; filled: boolean } | null {
  let target = entry;
  const address = /^https?:\/\/([^/?#]{1,300})(.*)$/i.exec(entry);
  if (address !== null) {
    if ((address[1] as string).toLowerCase() !== host) return null;
    target = (address[2] as string) === "" ? "/" : (address[2] as string);
  }
  const [before = "", search = ""] = (target.split("#")[0] as string).split("?", 2);
  const named = before
    .split("/")
    .map((segment) => (/^:[A-Za-z0-9_]{1,63}$/.test(segment) ? `{${segment.slice(1)}}` : segment))
    .join("/");
  const read = filled(named, () => undefined);
  if (read === null) return null;
  const query: NonNullable<CampaignEndpoint["query"]> = [];
  for (const part of search === "" ? [] : search.split("&")) {
    const cut = part.indexOf("=");
    const name = cut === -1 ? part : part.slice(0, cut);
    const value = cut === -1 ? "" : part.slice(cut + 1);
    if (!QUERY_NAME.test(name) || RESERVED_NAMES.has(name) || query.some((other) => other.name === name)) return null;
    if (query.length >= CAMPAIGN_LIMITS.queryParamsMax) return null;
    if (value !== "" && !VALUE.test(value)) return null;
    query.push(value === "" ? { name } : { name, value });
  }
  const { path } = read;
  return { endpoint: query.length === 0 ? { path } : { path, query }, filled: read.filled };
}
