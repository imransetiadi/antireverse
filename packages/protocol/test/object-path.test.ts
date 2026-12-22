import { describe, expect, it } from "vitest";
import { type Condition, ConditionSchema, matchPatch, type PatchRequest, patchRequestOf } from "../src/index.ts";

// Slice 33d: a path that lodash follows into Object.prototype. Every spelling in WORKS was tried against lodash
// 4.17.11 (`_.set`, with qs 6.10.1 for the fields) and changed a prototype; every one in NOTHING did not, or sets a
// property that no program reads. `lodashPath` below repeats lodash's own rule for a path.

const PROTO: Condition = { target: "body", op: "object_path", value: "__proto__" };
const CONSTRUCTOR: Condition = { target: "body", op: "object_path", value: "constructor.prototype" };
const inQuery = (condition: Condition): Condition => ({ ...condition, target: "query" });

const JSON_TYPE = "application/json";
const FORM_TYPE = "application/x-www-form-urlencoded";
const post = (body: string, content_type: string | undefined): PatchRequest =>
  patchRequestOf({ method: "POST", target: "/x", body, ...(content_type === undefined ? {} : { content_type }) });
const holds = (condition: Condition, request: PatchRequest): boolean =>
  matchPatch({ conditions: [condition] }, request).matched;
const inJson = (value: unknown, condition = PROTO) => holds(condition, post(JSON.stringify(value), JSON_TYPE));
const inForm = (body: string, condition = PROTO) => holds(condition, post(body, FORM_TYPE));
const queried = (query: string, condition = PROTO) =>
  holds(inQuery(condition), { method: "GET", path: "/x", rawPath: "/x", query, headers: {} });

const WORKS = [
  "__proto__.x",
  "__proto__[x]",
  "__proto__['x']",
  '__proto__["a.b"]',
  "__proto__[0]",
  "__proto__[1.5]",
  "__proto__.a.b",
  "__proto__.content-type",
  "__proto__.*",
  "__proto__./",
  "__proto__.$",
  "__proto__..x",
  "..__proto__.x",
  "a.__proto__.x",
  "a b.__proto__.x",
  "a[0].__proto__.x",
  "a[-1].__proto__.x",
  '["__proto__"].x',
  "['__proto__'].x",
  "[__proto__].x",
  "[__proto__][x]",
  "[__proto__]]x",
  "a[__proto__.x]",
  '["__pro\\to__"].x',
  "['\\_\\_proto\\_\\_'].x",
  '["a.__proto__.x',
  '["a\n.__proto__.x"]',
  '["\\\n.__proto__.x.a"]',
];
const NOTHING = [
  "__proto__",
  "x.__proto__",
  "__PROTO__.x",
  "__proto__x.y",
  "a__proto__.x",
  "x",
  "",
  "proto.x",
  "constructor.x",
  "constructor.prototype",
  "['a.__proto__.x']",
  "['__pro\\\\to__'].x",
  "__proto__.",
  '__proto__[""]',
];
/** Sentences. lodash would set a property for some of them; its name is none that a program reads. */
const SENTENCES = [
  "How do I read __proto__ in JavaScript?",
  "Never assign to obj.__proto__.",
  "Never assign to obj.__proto__. It is slow.",
  "What does a.__proto__.b do?",
  "(never write to obj.__proto__.)",
  '"see obj.__proto__."',
  "obj.__proto__.?!",
  "In JS, Foo.constructor.prototype is Function.prototype",
  "Foo.constructor.prototype. Then",
];

describe("object_path: the text of a path", () => {
  it.each(WORKS)("holds for %j as a JSON value and as a JSON key", (path) => {
    expect(inJson({ path, value: "yes" })).toBe(true);
    expect(inJson({ [path]: "yes" })).toBe(true);
    expect(inJson(path)).toBe(true);
    expect(inJson([[{ deep: [path] }]])).toBe(true);
  });

  it.each(WORKS)("holds for %j as a value of a form and of a query", (path) => {
    const field = `value=yes&path=${encodeURIComponent(path)}`;
    expect(inForm(field)).toBe(true);
    expect(queried(field)).toBe(true);
  });

  it.each([...NOTHING, ...SENTENCES])("does not hold for %j", (path) => {
    expect(inJson({ path, value: "yes" })).toBe(false);
    expect(inJson({ [path]: "yes" })).toBe(false);
    expect(inJson(path)).toBe(false);
    expect(inForm(`value=yes&path=${encodeURIComponent(path)}`)).toBe(false);
    expect(queried(`value=yes&path=${encodeURIComponent(path)}`)).toBe(false);
  });

  it("holds for a path of two names only when both are passed, in order", () => {
    for (const path of [
      "constructor.prototype.x",
      "a.constructor.prototype.x",
      "constructor[prototype].x",
      'constructor["prototype"]["x"]',
      "constructor.constructor.prototype.x",
    ]) {
      expect(inJson({ path }, CONSTRUCTOR), path).toBe(true);
      expect(inForm(`path=${encodeURIComponent(path)}`, CONSTRUCTOR), path).toBe(true);
    }
    for (const path of [
      "constructor.prototype",
      "constructor.x.prototype.y",
      "prototype.constructor.x",
      "Constructor.prototype.x",
      "constructor.name",
      "/src/constructor/prototype.ts",
      "__proto__.x",
    ]) {
      expect(inJson({ path }, CONSTRUCTOR), path).toBe(false);
    }
  });
});

describe("object_path: a list as a path", () => {
  it("holds for a JSON list that lodash follows", () => {
    for (const path of [
      ["__proto__", "x"],
      ["a", "__proto__", "x"],
      [0, "__proto__", "x"],
      [["__proto__"], "x"],
      [[["__proto__"]], ["x"]],
      ["__proto__", 0],
      ["__proto__", null],
    ]) {
      expect(inJson({ path }), JSON.stringify(path)).toBe(true);
      expect(inJson({ paths: [path], values: ["yes"] }), JSON.stringify(path)).toBe(true);
    }
    expect(inJson(["constructor", "prototype", "x"], CONSTRUCTOR)).toBe(true);
  });

  it("does not hold for a list that ends with the names, or does not hold them side by side", () => {
    for (const path of [
      ["__proto__"],
      ["x", "__proto__"],
      ["__proto__", ""],
      ["__proto__", "two words"],
      ["__proto__", {}],
      ["__proto__", ["a", "b"]],
      [["__proto__", "a"].join(), "x"],
      { 0: "__proto__", 1: "x", length: 2 },
    ]) {
      expect(inJson({ path }), JSON.stringify(path)).toBe(false);
    }
    expect(inJson(["constructor", "prototype"], CONSTRUCTOR)).toBe(false);
    expect(inJson(["constructor", "x", "prototype", "y"], CONSTRUCTOR)).toBe(false);
  });

  it("holds for fields that a form parser turns into such a list, in any order", () => {
    for (const fields of [
      "path[]=__proto__&path[]=x",
      "path=__proto__&path=x",
      "path[0]=__proto__&path[1]=x",
      "path[1]=x&path[0]=__proto__",
      "path%5B%5D=%5F_proto__&value=yes&path%5B%5D=x",
      "a[path][]=__proto__&a[path][]=x",
      "path[0][]=__proto__&path[1][]=x",
    ]) {
      expect(inForm(fields), fields).toBe(true);
      expect(queried(fields), fields).toBe(true);
    }
    expect(inForm("path[]=constructor&path[]=prototype&path[]=x", CONSTRUCTOR)).toBe(true);
    for (const fields of [
      "path[]=__proto__",
      "path[]=__proto__&path[]=",
      "path[]=__proto__&path[]=two+words",
      "path=__proto__&value=x",
      "path[a]=__proto__&path[b]=x",
      "path=__proto__,x",
      "text=__proto__&rating=5",
    ]) {
      expect(inForm(fields), fields).toBe(false);
      expect(queried(fields), fields).toBe(false);
    }
    expect(inForm("path[]=constructor&path[]=prototype", CONSTRUCTOR)).toBe(false);
  });

  it("holds for the name of a field that is a path", () => {
    for (const fields of ["__proto__[x]=yes", "__proto__.x=yes", "a[__proto__.x]=yes", "__proto__%5Bx%5D=yes"]) {
      expect(inForm(fields), fields).toBe(true);
      expect(queried(fields), fields).toBe(true);
    }
    expect(inForm("constructor[prototype][x]=yes", CONSTRUCTOR)).toBe(true);
  });
});

describe("object_path: which body is read as what", () => {
  it("reads JSON escapes, a byte order mark and every character set", () => {
    expect(holds(PROTO, post('{"path":"\\u005f\\u005fproto__\\u002ex"}', JSON_TYPE))).toBe(true);
    expect(holds(PROTO, post('\ufeff{"path":"a.__proto__.x"}', JSON_TYPE))).toBe(true);
    const text = '{"path":"a.__proto__.x"}';
    const utf16 = new Uint8Array(Buffer.from(text, "utf16le"));
    const request = post("", `${JSON_TYPE}; charset=utf-16`);
    expect(holds(PROTO, { ...request, body: utf16 })).toBe(true);
    expect(holds(PROTO, { ...post("", `${JSON_TYPE}; charset=utf-7`), body: utf16 })).toBe(true);
  });

  it("reads JSON and a form whatever the content type says", () => {
    for (const type of [undefined, "text/plain", FORM_TYPE, "application/vnd.api+json"]) {
      expect(holds(PROTO, post('{"path":"a.__proto__.x"}', type)), String(type)).toBe(true);
    }
    for (const type of [undefined, "text/plain", FORM_TYPE, JSON_TYPE]) {
      expect(holds(PROTO, post("path=a.__proto__.x", type)), String(type)).toBe(true);
      expect(holds(PROTO, post("path[]=__proto__&path[]=x", type)), String(type)).toBe(true);
    }
    // Valid JSON that is a form as well.
    expect(holds(PROTO, post('["&path[]=__proto__&path[]=x&"]', FORM_TYPE))).toBe(true);
    expect(holds(PROTO, post('["&path[]=__proto__&path[]=x&"]', JSON_TYPE))).toBe(false);
  });

  it("reads the pieces of any other text, and a text in quotation marks inside a value", () => {
    for (const [body, type] of [
      ['{"a":1}\n{"path":"a.__proto__.x"}\n', "application/x-ndjson"],
      ['{"a":1}\n{"path":"a.\\u005f_proto__.x"}\n', "application/x-ndjson"],
      ['// comment\n{"path":"__proto__.x",}', JSON_TYPE],
      ['mutation { set(path: "a.__proto__.x", value: "yes") { ok } }', "application/graphql"],
      [
        '--b\r\nContent-Disposition: form-data; name="path"\r\n\r\n__proto__[x]\r\n--b--',
        "multipart/form-data; boundary=b",
      ],
      [JSON.stringify({ query: 'mutation { set(path: "a.__proto__.x") { ok } }' }), JSON_TYPE],
      [JSON.stringify({ data: JSON.stringify({ path: "__proto__.x" }) }), JSON_TYPE],
      [`data=${encodeURIComponent('{"path":"__proto__.x"}')}`, FORM_TYPE],
    ] as const) {
      expect(holds(PROTO, post(body, type)), body).toBe(true);
    }
    for (const body of ["Never assign to obj.__proto__.\nIt is slow.", '{"text":"__proto__"}\n{"text":"x"}']) {
      expect(holds(PROTO, post(body, "text/plain")), body).toBe(false);
    }
  });

  it("does not take a key of an object for a path: json_key does that", () => {
    expect(inJson({ __proto__x: 1, ["__proto__"]: { x: 1 } })).toBe(false);
    expect(inJson(JSON.parse('{"__proto__":{"x":1}}'))).toBe(false);
  });
});

describe("object_path: the condition", () => {
  const ok = (value: unknown) => ConditionSchema.safeParse(value).success;

  it("applies to the body and the query, and the target query takes nothing else", () => {
    expect(ok(PROTO)).toBe(true);
    expect(ok(inQuery(PROTO))).toBe(true);
    for (const target of ["method", "path", "query_key", "query_value", "header_name"]) {
      expect(ok({ target, op: "object_path", value: "__proto__" }), target).toBe(false);
    }
    expect(ok({ target: "header", name: "x-a", op: "object_path", value: "__proto__" })).toBe(false);
    for (const op of ["equals", "contains", "starts_with", "ends_with", "json_key", "form_key"]) {
      expect(ok({ target: "query", op, value: "a" }), op).toBe(false);
    }
    expect(ok({ target: "query", op: "present" })).toBe(false);
    expect(ok({ target: "query", op: "length_over", value: "5" })).toBe(false);
    expect(ok({ ...inQuery(PROTO), name: "a" })).toBe(false);
  });

  it("takes one name or two different ones, joined by a dot", () => {
    for (const value of ["__proto__", "constructor.prototype", "$a", "a1.b2"]) {
      expect(ok({ ...PROTO, value }), value).toBe(true);
    }
    for (const value of ["", ".", "a.", ".a", "a..b", "a.b.c", "a.a", "a b", "a[b]", "1", "a.1", '"a"', "a-b"]) {
      expect(ok({ ...PROTO, value }), value).toBe(false);
    }
  });
});

describe("form_key", () => {
  const KEY: Condition = { target: "body", op: "form_key", value: "[__proto__]" };

  it("holds for a text in the name of a field, as qs splits the fields", () => {
    for (const fields of [
      "a[__proto__]=b&a[__proto__]&a[length]=100000000",
      "a%5B__proto__%5D=b",
      "a[b=c][__proto__]=x",
      "x=1&a[__PROTO__]=b",
      "a[%5f_proto__]",
    ]) {
      expect(inForm(fields, KEY), fields).toBe(true);
    }
  });

  it("does not hold for the text in a value, or in a JSON body", () => {
    expect(inForm("text=see+obj%5B__proto__%5D+in+the+manual&rating=5", KEY)).toBe(false);
    expect(inForm("text=see obj[__proto__] in the manual", KEY)).toBe(false);
    expect(inForm("text=__proto__&a[b]=1", KEY)).toBe(false);
    expect(holds(KEY, post('{"text":"a[__proto__]=b"}', JSON_TYPE))).toBe(false);
  });

  it("reads a form whatever the content type says, unless the body is JSON", () => {
    for (const type of [undefined, "text/plain", JSON_TYPE]) {
      expect(holds(KEY, post("a[__proto__]=b", type)), String(type)).toBe(true);
    }
  });

  it("applies to the body only, with a value", () => {
    expect(ConditionSchema.safeParse(KEY).success).toBe(true);
    expect(ConditionSchema.safeParse({ target: "body", op: "form_key" }).success).toBe(false);
    expect(ConditionSchema.safeParse({ ...KEY, target: "query_key" }).success).toBe(false);
  });
});

describe("object_path against lodash's own rule", () => {
  /** `stringToPath` of lodash 4.17.11 (`rePropName`, `reEscapeChar`; MIT licence), for a test only. */
  function lodashPath(text: string): string[] {
    const segments: string[] = text.startsWith(".") ? [""] : [];
    const name = /[^.[\]]+|\[(?:(-?\d+(?:\.\d+)?)|(["'])((?:(?!\2)[^\\]|\\.)*?)\2)\]|(?=(?:\.|\[\])(?:\.|\[\]|$))/g;
    text.replace(name, (match: string, number: string, quote: string, quoted: string) => {
      segments.push(quote ? quoted.replace(/\\(\\)?/g, "$1") : number || match);
      return "";
    });
    return segments;
  }
  /** Whether following `segments` sets a property, with a name that a program could read, behind `names`. */
  const pollutes = (segments: string[], names: string[]) =>
    segments.some(
      (_, at) =>
        names.every((name, n) => segments[at + n] === name) &&
        /^[^\0- ]+$/.test(segments[at + names.length] ?? "") &&
        /[^)\]}>"'`,;:!?]/.test(segments[at + names.length] ?? ""),
    );

  it("misses no generated path that reaches a prototype", () => {
    let seed = 33;
    const next = (below: number) => {
      seed = (Math.imul(seed, 1_103_515_245) + 12_345) >>> 0;
      return Math.floor((seed / 2 ** 32) * below);
    };
    const pieces = ["__proto__", "constructor", "prototype", "x", " ", ".", ".", "[", "]", "['", "']", '["', '"]'];
    pieces.push(
      "\\",
      "\n",
      "a b",
      "0",
      "-1",
      "_",
      "]",
      "[__proto__]",
      "['__proto__']",
      ")",
      "é",
      "['__pro\\to__']",
      '["\\__proto__"]',
    );
    let reached = 0;
    for (let n = 0; n < 40_000; n++) {
      let path = "";
      for (let k = next(9) + 1; k > 0; k--) path += pieces[next(pieces.length)];
      for (const [names, condition] of [
        [["__proto__"], PROTO],
        [["constructor", "prototype"], CONSTRUCTOR],
      ] as const) {
        if (!pollutes(lodashPath(path), [...names])) continue;
        reached += 1;
        // As JSON and as a form write it, plain and with every character escaped.
        const escaped = [...path].map((char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, "0")}`).join("");
        const encoded = [...Buffer.from(path)].map((byte) => `%${byte.toString(16).padStart(2, "0")}`).join("");
        const held = [
          inJson({ path }, condition),
          holds(condition, post(`{"path":"${escaped}"}`, JSON_TYPE)),
          inForm(`path=${encodeURIComponent(path)}`, condition),
          inForm(`path=${encoded}`, condition),
          queried(`path=${encoded}`, condition),
        ];
        if (held.includes(false)) expect.fail(`missed ${JSON.stringify(path)}: ${held}`);
      }
    }
    expect(reached).toBeGreaterThan(5_000);
  });
});

describe("object_path: cost", () => {
  it("stays linear on hostile bodies of a megabyte", () => {
    const size = 1_000_000;
    const fill = (piece: string) => piece.repeat(Math.ceil(size / piece.length));
    const texts = [
      fill("__proto__."),
      fill("__proto__. "),
      fill("['"),
      fill('["\\"'),
      fill("['\\"),
      fill("[a]"),
      fill('"'),
    ];
    const bodies: [string, string][] = [
      ...texts.map((text): [string, string] => [JSON.stringify({ text: ` ${text}` }), JSON_TYPE]),
      ...texts.map((text): [string, string] => [`__proto__${text}`, "text/plain"]),
      [`${"[".repeat(size / 2)}"__proto__"${"]".repeat(size / 2)}`, JSON_TYPE],
      [`["a",${"[".repeat(size / 2)}"__proto__"${"]".repeat(size / 2)}]`, JSON_TYPE],
      [fill("path[]=__proto__&"), FORM_TYPE],
      [`__proto__${fill("[1]")}=__proto__`, FORM_TYPE],
      [`${fill("a=b&")}c=__proto__`, FORM_TYPE],
    ];
    for (const [body, type] of bodies) {
      const request = post(body, type);
      const started = performance.now();
      holds(PROTO, request);
      expect(performance.now() - started, body.slice(0, 40)).toBeLessThan(2_000);
    }
  });
});
