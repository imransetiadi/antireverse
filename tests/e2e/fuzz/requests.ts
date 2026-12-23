// Slice 43: requests as bytes. Node's own client refuses to send most of these; an attacker's does not.
import { brotliCompressSync, deflateSync, gzipSync } from "node:zlib";
import fc from "fast-check";
import { anything, bent, escaped, json, madeOf, oddCharacter, word } from "./parts.ts";

export interface RawRequest {
  method: string;
  target: string;
  headers: (readonly [string, string])[];
  body: Buffer;
  /** The client goes away before the end of its body. */
  leaves: boolean;
}

/** As it goes over the wire: one byte for each character of the head, as HTTP has it. */
export function bytesOf({ method, target, headers, body }: RawRequest): Buffer {
  const head = [`${method} ${target} HTTP/1.1`, ...headers.map(([name, value]) => `${name}: ${value}`)].join("\r\n");
  return Buffer.concat([Buffer.from(`${head}\r\n\r\n`, "latin1"), body]);
}

/** Without what would end the line or the head: that is another request, and Node's to read. */
const inLine = (text: string): string => text.replace(/[\r\n]/g, "");
/** As Node lets it through: other characters in escapes, as a browser sends them. One in ten keeps what Node refuses. */
export const inTarget = (text: string): string =>
  text.toWellFormed().replace(/[^!-~]/gu, (character) => encodeURIComponent(character));
const inHeader = (text: string): string => text.replace(/[^\t -~\u0080-\u00ff]/g, "");
const mostly = (allowed: (text: string) => string, text: fc.Arbitrary<string>): fc.Arbitrary<string> =>
  fc.oneof({ weight: 9, arbitrary: text.map(allowed) }, { weight: 1, arbitrary: text.map(inLine) });

const PATHS = ["/api/products/7", "/api/admin/7", "/api/admin", "/login", "/files/a/b", "/files/c", "/"];

export const path: fc.Arbitrary<string> = fc.oneof(
  { weight: 6, arbitrary: fc.constantFrom(...PATHS) },
  { weight: 5, arbitrary: fc.constantFrom(...PATHS).chain(bent) },
  { weight: 3, arbitrary: madeOf("/", "/api", "/admin", "/products", "/login", "//", "/../", "/./", "\\") },
);

const pair = fc.oneof(
  fc
    .tuple(fc.oneof(word, madeOf("a", "[b]", "[]", "__proto__", "[__proto__]")), madeOf("1", "x", "+"))
    .map(([name, value]) => `${name}=${value}`),
  madeOf("a", "=", "&", "[", "]", "__proto__", "constructor"),
);
const query = fc.array(pair, { maxLength: 4 }).map((pairs) => (pairs.length === 0 ? "" : `?${pairs.join("&")}`));

export const target: fc.Arbitrary<string> = mostly(
  inTarget,
  fc
    .tuple(
      fc.constantFrom(
        "",
        "",
        "",
        "",
        "",
        "",
        "",
        "http://shop.test",
        "HTTP://shop.test:80",
        "//shop.test",
        "https://a@b",
      ),
      path,
      query,
      fc.constantFrom("", "", "", "", "#", "#/api/admin"),
    )
    .map((parts) => parts.join("") || "/"),
);

const address = fc.oneof(
  madeOf("203.0.113.7", "2001:db8::7", "::ffff:", "%eth0", ":", ".", "[", "]:443", ", ", "::"),
  fc.ipV4(),
  fc.ipV6(),
);
const base64url = fc.oneof(
  fc.string({ unit: fc.constantFrom(..."ABCabc019-_"), maxLength: 90 }),
  json.map((value) => Buffer.from(JSON.stringify(value)).toString("base64url")),
);
const token = fc.oneof(
  fc.tuple(base64url, base64url, base64url).map((parts) => parts.join(".")),
  madeOf(".", "eyJhbGciOiJFUzI1NiJ9", "="),
);
const signature = fc.oneof(
  fc
    .tuple(fc.constantFrom("1", "1798000000", "-1", "1e9", "99999999999999999999"), base64url, base64url)
    .map(([t, n, s]) => `t=${t},n=${n},s=${s}`),
  madeOf("t=", ",n=", ",s=", "1798000000", ";"),
);
const contentType = fc.oneof(
  fc.constantFrom(
    "application/json",
    "application/x-www-form-urlencoded",
    "text/plain",
    "application/xml",
    "application/json; charset=utf-16le",
    "application/json;charset=utf-8;charset=utf-7",
    "multipart/form-data; boundary=a",
  ),
  madeOf("application/json", ";", "charset=", "utf-8", '"', "text/plain", "utf-16", ","),
);
const header: fc.Arbitrary<readonly [string, string]> = fc
  .oneof(
    address.map((value) => ["x-forwarded-for", value] as const),
    token.map((value) => ["ar-attestation", value] as const),
    signature.map((value) => ["ar-signature", value] as const),
    madeOf("Bearer ", "Basic ", "YTpi", "=", " ").map((value) => ["authorization", value] as const),
    madeOf("a=", ";", " ", '"', "=").map((value) => ["cookie", value] as const),
    fc.constantFrom("gzip", "identity", "deflate", "br", "x").map((value) => ["content-encoding", value] as const),
    fc.constantFrom("GET", "POST", "x").map((value) => ["access-control-request-method", value] as const),
    fc.constantFrom("100-continue", "x").map((value) => ["expect", value] as const),
    fc.tuple(word, anything).map(([name, value]) => [`x-${name}`, value] as const),
  )
  .chain(([name, value]) => mostly(inHeader, fc.constant(value)).map((sent) => [name, sent] as const));

/** JSON with some of the letters of its strings written as escapes: which ones, `mask` says. */
const jsonText = fc.tuple(json, fc.oneof(fc.constant(0), fc.nat())).map(([value, mask]) => {
  let at = 0;
  return JSON.stringify(value).replace(/"(?:[^"\\]|\\.)*"/g, (text) =>
    text.replace(/\\.|[a-z_.]/gi, (letter) => {
      at += 1;
      if (letter.length > 1 || ((mask >> (at % 31)) & 1) === 0) return letter;
      return `\\u${letter.charCodeAt(0).toString(16).padStart(4, "0")}`;
    }),
  );
});
const form = fc.array(pair, { maxLength: 5 }).map((pairs) => pairs.join("&"));
const brokenText = fc.oneof(
  madeOf('{"', '":', '"', "{", "}", "[", "]", "\\u005f", "__proto__", "constructor", ","),
  fc.tuple(oddCharacter, escaped, anything).map((parts) => parts.join("")),
);

/** `text` as bytes, and what its type says about them. */
const CHARSETS: readonly (readonly [string, (text: string) => Buffer])[] = [
  ["", (text) => Buffer.from(text, "utf8")],
  ["; charset=utf-8", (text) => Buffer.from(text, "utf8")],
  [';CHARSET="utf-8"', (text) => Buffer.from(`\ufeff${text}`, "utf8")],
  ["; charset=utf-16le", (text) => Buffer.from(text, "utf16le")],
  ["; charset=utf-16", (text) => Buffer.from(`\ufeff${text}`, "utf16le")],
  ["; charset=utf-16", (text) => Buffer.from(`\ufeff${text}`, "utf16le").swap16()],
  ["; charset=utf-16be", (text) => Buffer.from(text, "utf16le").swap16()],
  ["; charset=latin1", (text) => Buffer.from(text, "latin1")],
  ["; charset=utf-7", (text) => Buffer.from(text, "utf8")],
];
const COMPRESSED: readonly (readonly [string, (bytes: Buffer) => Buffer])[] = [
  ["gzip", (bytes) => gzipSync(bytes)],
  ["deflate", (bytes) => deflateSync(bytes)],
  ["br", (bytes) => brotliCompressSync(bytes)],
];

interface Content {
  headers: (readonly [string, string])[];
  bytes: Buffer;
}
const typed = (type: fc.Arbitrary<string>, text: fc.Arbitrary<string>): fc.Arbitrary<Content> =>
  fc
    .tuple(
      type,
      text,
      fc.oneof(
        { weight: 5, arbitrary: fc.constant(CHARSETS[0]) },
        { weight: 3, arbitrary: fc.constantFrom(...CHARSETS) },
      ),
      fc.option(fc.constantFrom(...COMPRESSED), { freq: 9 }),
    )
    .map(([type, text, charset, compressed]) => {
      const [parameter, encode] = charset as (typeof CHARSETS)[number];
      const bytes = encode(text);
      const headers: Content["headers"] = [["content-type", `${type}${parameter}`]];
      if (compressed === null) return { headers, bytes };
      return { headers: [...headers, ["content-encoding", compressed[0]] as const], bytes: compressed[1](bytes) };
    });
const empty: fc.Arbitrary<Content> = fc.constant({ headers: [], bytes: Buffer.alloc(0) });
const content: fc.Arbitrary<Content> = fc.oneof(
  { weight: 3, arbitrary: empty },
  { weight: 5, arbitrary: typed(fc.constantFrom("application/json", "Application/JSON "), jsonText) },
  { weight: 3, arbitrary: typed(fc.constant("application/x-www-form-urlencoded"), form) },
  { weight: 2, arbitrary: typed(contentType, fc.oneof(jsonText, form, brokenText)) },
  {
    weight: 1,
    arbitrary: fc
      .tuple(contentType, fc.uint8Array({ maxLength: 40 }))
      .map(([type, bytes]) => ({ headers: [["content-type", inLine(type)] as const], bytes: Buffer.from(bytes) })),
  },
);

const method = fc.oneof(
  { weight: 8, arbitrary: fc.constantFrom("GET", "POST", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS") },
  { weight: 1, arbitrary: fc.constantFrom("TRACE", "PROPFIND", "M-SEARCH", "QUERY", "get", "X") },
);

type Framing = "length" | "chunked" | "short";
type Parts = {
  method: string;
  target: string;
  headers: (readonly [string, string])[];
  content: Content;
  framing: Framing;
};

function framedRequest({ method, target, headers, content, framing }: Parts): RawRequest {
  const body = content.bytes;
  const framed: Record<Framing, [readonly [string, string][], Buffer]> = {
    length: [[["content-length", String(body.length)]], body],
    chunked: [
      [["transfer-encoding", "chunked"]],
      Buffer.concat([
        ...(body.length === 0 ? [] : [Buffer.from(`${body.length.toString(16)}\r\n`), body, Buffer.from("\r\n")]),
        Buffer.from("0\r\n\r\n"),
      ]),
    ],
    short: [[["content-length", String(body.length + 3)]], body],
  };
  const [extra, sent] = framed[framing];
  return {
    method,
    target,
    headers: [
      ["host", "shop.test"] as const,
      ...content.headers,
      ...headers,
      ...extra,
      ["connection", "close"] as const,
    ],
    body: sent,
    leaves: framing === "short",
  };
}

/** Any request at all. */
export const request: fc.Arbitrary<RawRequest> = fc
  .record({
    method,
    target,
    headers: fc.array(header, { maxLength: 5 }),
    content,
    framing: fc.constantFrom("length", "length", "length", "length", "chunked", "short"),
  })
  .map(framedRequest);

/** The fields that a Policy names, in the spellings a parser reads as the same. */
const namedPair = fc
  .tuple(
    fc.oneof(
      madeOf("a", "[a]", "[b]", "[]", "[0]", "__proto__", "[__proto__]", "constructor", "token"),
      fc.constantFrom("a", "a[]", "a[b]", "[a]", "A", "token", "constructor", "a[constructor]"),
    ),
    fc.oneof(
      madeOf("1", "x", "+", "]=", "=", "token"),
      fc.constantFrom("x", "__proto__.a", "constructor.prototype.a", "to%6ben"),
    ),
  )
  .chain(([name, value]) =>
    fc.oneof(
      { weight: 2, arbitrary: fc.constant(`${name}=${value}`) },
      { weight: 1, arbitrary: bent(`${name}=${value}`) },
    ),
  );
const named = fc.array(namedPair, { maxLength: 4 }).map((pairs) => pairs.join("&"));

/** A request that mostly gets as far as the application, with something in it that a Policy names. */
export const meaningful: fc.Arbitrary<RawRequest> = fc
  .record({
    method: fc.constantFrom("GET", "POST", "POST", "PUT", "HEAD", "DELETE"),
    target: fc
      .tuple(
        fc.oneof(
          { weight: 3, arbitrary: fc.constantFrom(...PATHS) },
          path,
          madeOf("/..;/", "/a", "/b").map((rest) => `/files/${rest}`),
        ),
        named,
      )
      .map(([path, query]) => inTarget(`${path.startsWith("/") ? "" : "/"}${path}${query === "" ? "" : `?${query}`}`)),
    headers: fc.array(
      fc
        .tuple(
          fc.oneof(
            fc.constantFrom("x-a", "X-A", "x-forwarded", "X-Fa"),
            word.map((name) => `x-${name}`),
          ),
          fc.oneof(anything, fc.string({ unit: "grapheme-ascii" })),
        )
        .map(([name, value]) => [name, inHeader(value)] as const),
      { maxLength: 2 },
    ),
    content: fc.oneof(
      { weight: 1, arbitrary: empty },
      { weight: 4, arbitrary: typed(fc.constantFrom("application/json", "Application/JSON "), jsonText) },
      { weight: 3, arbitrary: typed(fc.constant("application/x-www-form-urlencoded"), named) },
      { weight: 1, arbitrary: typed(fc.constantFrom("text/plain", "application/xml"), fc.oneof(jsonText, named)) },
    ),
    framing: fc.constantFrom("length", "length", "chunked"),
  })
  .map(framedRequest);
