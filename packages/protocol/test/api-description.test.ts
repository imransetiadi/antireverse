import { CampaignEndpointSchema, parseCutJson, readApiDescription, readEndpointList } from "@antireverse/protocol";
import { describe, expect, it } from "vitest";

const HOST = "api.acme-shop.io";

const OPENAPI = {
  openapi: "3.0.3",
  servers: [{ url: "https://other.acme-shop.io/x" }, { url: `https://${HOST}/v1/` }],
  security: [{ bearer: [] }],
  paths: {
    "/orders": {
      get: {
        parameters: [
          { name: "sort", in: "query" },
          { name: "status", in: "query", required: true, schema: { type: "string", enum: ["open", "done"] } },
          { name: "X-Trace", in: "header" },
        ],
      },
      post: {},
    },
    "/orders/{orderId}": {
      parameters: [{ $ref: "#/components/parameters/OrderId" }],
      get: { security: [] },
      delete: {},
    },
    "/users/{id}": { get: { parameters: [{ name: "id", in: "path", schema: { type: "string", format: "uuid" } }] } },
    "/files/{name}": { get: { parameters: [{ name: "name", in: "path", example: "a b" }] } },
    "/odd:path": { get: {} },
    "/webhooks": { post: {} },
  },
  components: { parameters: { OrderId: { name: "orderId", in: "path", schema: { type: "integer", example: 1001 } } } },
};

describe("readApiDescription", () => {
  it("reads the GET operations, fills the parameters in and says which need a sign-in", () => {
    expect(readApiDescription(JSON.stringify(OPENAPI), HOST)).toEqual({
      endpoints: [
        { path: "/v1/orders", query: [{ name: "status", value: "open" }, { name: "sort" }], secured: true },
        { path: "/v1/orders/1001", secured: false },
        { path: "/v1/users/00000000-0000-4000-8000-000000000001", secured: true },
        // An example the gate would not send is not used.
        { path: "/v1/files/1", secured: true },
      ],
      writes: 3,
      unusable: 1,
      more: 0,
      filled: ["/v1/users/00000000-0000-4000-8000-000000000001", "/v1/files/1"],
    });
  });

  it("keeps the example of a parameter that may be left out, and none that the document did not give (slice 58)", () => {
    const parameters = [
      { name: "kind", in: "query", example: "tools" },
      { name: "page", in: "query", schema: { type: "integer", default: 1 } },
      { name: "sort", in: "query", schema: { type: "string" } },
      { name: "odd", in: "query", example: "a b" },
      { name: "status", in: "query", required: true, example: "open" },
    ];
    const [endpoint] =
      readApiDescription(JSON.stringify({ openapi: "3.0.3", paths: { "/items": { get: { parameters } } } }), HOST)
        ?.endpoints ?? [];
    expect(endpoint?.query).toEqual([
      { name: "status", value: "open" },
      { name: "kind", example: "tools" },
      { name: "page", example: "1" },
      { name: "sort" },
      { name: "odd" },
    ]);
    expect(CampaignEndpointSchema.safeParse(endpoint).success).toBe(true);
    const odd = { path: "/items", query: [{ name: "kind", example: "a b" }] };
    expect(CampaignEndpointSchema.safeParse(odd).success).toBe(false);
  });

  it("gives only endpoints that the request of a Campaign may hold", () => {
    for (const endpoint of readApiDescription(JSON.stringify(OPENAPI), HOST)?.endpoints ?? []) {
      expect(CampaignEndpointSchema.safeParse(endpoint).success, endpoint.path).toBe(true);
    }
  });

  it("reads Swagger 2 with its base path", () => {
    const doc = {
      swagger: "2.0",
      basePath: "/api/",
      paths: { "/pets/{petId}": { get: { parameters: [{ name: "petId", in: "path", type: "integer" }] } } },
    };
    expect(readApiDescription(JSON.stringify(doc), HOST)?.endpoints).toEqual([{ path: "/api/pets/1" }]);
  });

  it("reads YAML", () => {
    const yaml = `# our API
openapi: 3.0.0
info:
  title: 'Shop: the API'
  description: |
    paths:
      /not/this:
        get: {}
servers:
  - url: /v2
paths:
  /orders:
    get:
      summary: List   # all of them
      security:
        - bearer: []
      parameters:
        - name: status
          in: query
          required: true
          schema: { type: string }
        - in: query
          name: page
    post:
      summary: Create
  "/orders/{id}":
    get:
      security: []
      parameters:
      - name: id
        in: path
        schema:
          type: integer
          example: 7
`;
    expect(readApiDescription(yaml, HOST)).toEqual({
      endpoints: [
        { path: "/v2/orders", query: [{ name: "status", value: "1" }, { name: "page" }], secured: true },
        { path: "/v2/orders/7", secured: false },
      ],
      writes: 1,
      unusable: 0,
      more: 0,
      filled: [],
    });
  });

  it("reads what is whole of a document that was cut", () => {
    const text = JSON.stringify({ openapi: "3.0.0", paths: OPENAPI.paths });
    const cut = text.slice(0, text.indexOf("/users"));
    expect(readApiDescription(cut, HOST)?.endpoints.map((endpoint) => endpoint.path)).toEqual(["/orders", "/orders/1"]);
    for (let end = 0; end < text.length; end++)
      expect(() => readApiDescription(text.slice(0, end), HOST)).not.toThrow();
  });

  it("is null for anything else", () => {
    for (const text of [
      "",
      "{}",
      "[]",
      "null",
      "<html></html>",
      '{"openapi":"3"}',
      '{"paths":{}}',
      "openapi: 3",
      "}{",
    ]) {
      expect(readApiDescription(text, HOST), text).toBeNull();
    }
  });

  it("survives a hostile document", () => {
    const proto =
      '{"openapi":"3.0.0","paths":{"__proto__":{"get":{}},"/a":{"get":{"parameters":[{"name":"__proto__","in":"query"},{"name":"constructor","in":"query"}]}},"/r":{"$ref":"#/paths/~1r"},"/b/{x}/../../c":{"get":{}},"//evil.example/":{"get":{}},"/n":{"get":null}}}';
    expect(readApiDescription(proto, HOST)).toEqual({
      endpoints: [{ path: "/a" }],
      writes: 0,
      unusable: 5,
      more: 0,
      filled: [],
    });
    const many = Object.fromEntries(Array.from({ length: 900 }, (_, n) => [`/p${n}`, { get: {} }]));
    const read = readApiDescription(JSON.stringify({ openapi: "3.0.0", paths: many }), HOST);
    expect([read?.endpoints.length, read?.more]).toEqual([200, 700]);
    const started = Date.now();
    for (const text of [
      `{"openapi":"3","paths":${"[".repeat(300_000)}`,
      `{"openapi":"3","paths":{"/a${"{x}".repeat(100_000)}":{"get":{}}}}`,
      `openapi: 3\npaths:\n${" -".repeat(250_000)}`,
      `openapi: 3\npaths:\n${Array.from({ length: 50_000 }, (_, n) => `${" ".repeat(n % 900)}a:`)
        .join("\n")
        .slice(0, 500_000)}`,
      `openapi: "${'"'.repeat(500_000)}`,
    ]) {
      readApiDescription(text, HOST);
    }
    expect(Date.now() - started).toBeLessThan(5000);
  });
});

describe("parseCutJson", () => {
  it("closes what is open and drops what is not whole", () => {
    expect(parseCutJson('{"a":[1,2,{"b":"c"},{"d":')).toEqual({ a: [1, 2, { b: "c" }, {}] });
    expect(parseCutJson('{"a":"x\\"","b":"y')).toEqual({ a: 'x"' });
    expect(parseCutJson("plain")).toBeUndefined();
    expect(parseCutJson("{]")).toBeUndefined();
  });
});

describe("readEndpointList", () => {
  it("reads one path on a line", () => {
    const text = `
# orders
/v1/orders
GET /v1/orders/{id}
get /v1/orders/:orderId/items?page=2&sort
https://${HOST}/v1/users/{userUuid}
https://${HOST}
POST /v1/orders
https://elsewhere.example/v1/orders
v1/no-slash
/with space
/v1/orders
`;
    expect(readEndpointList(text, HOST)).toEqual({
      kind: "list",
      endpoints: [
        { path: "/v1/orders" },
        { path: "/v1/orders/1" },
        { path: "/v1/orders/1/items", query: [{ name: "page", value: "2" }, { name: "sort" }] },
        { path: "/v1/users/00000000-0000-4000-8000-000000000001" },
        { path: "/" },
      ],
      writes: 1,
      unusable: 3,
      more: 0,
      filled: ["/v1/orders/1", "/v1/orders/1/items", "/v1/users/00000000-0000-4000-8000-000000000001"],
    });
  });

  it("reads a pasted API description", () => {
    expect(readEndpointList(JSON.stringify(OPENAPI, null, 2), HOST)).toMatchObject({ kind: "description", writes: 3 });
  });

  it("gives nothing for nothing", () => {
    expect(readEndpointList("  \n", HOST)).toEqual({
      kind: "list",
      endpoints: [],
      writes: 0,
      unusable: 0,
      more: 0,
      filled: [],
    });
  });
});

describe("operations for administrators (slice 62)", () => {
  const read = (operation: unknown, more: Record<string, unknown> = {}) =>
    readApiDescription(JSON.stringify({ openapi: "3.0.0", paths: { "/a": { get: operation } }, ...more }), HOST)
      ?.endpoints[0]?.administrators;

  it.each([
    [{ tags: ["Admin"] }],
    [{ tags: ["Orders", "admin: exports"] }],
    [{ tags: ["Back Office"] }],
    [{ tags: ["Administration"] }],
    [{ tags: ["User administration"] }],
    [{ security: [{ oauth: ["administration:write"] }] }],
    [{ security: [{ oauth: ["admin:read"] }] }],
    [{ security: [{ oauth: ["orders:read", "SCOPE_ADMIN"] }, { key: ["superuser"] }] }],
  ])("%j is one", (operation) => expect(read(operation)).toBe(true));

  it.each([
    [{}],
    [{ tags: ["Orders"], summary: "Admin" }],
    [{ tags: ["Non-admin"] }],
    [{ tags: ["Without admin"] }],
    // A resource of the health standard FHIR, and a course of study.
    [{ tags: ["MedicationAdministration"] }],
    [{ tags: ["Business Administration"] }],
    [{ security: [{ oauth: ["user/MedicationAdministration.read"] }] }],
    [{ tags: "Admin" }],
    [{ tags: [{ name: "Admin" }] }],
    // One way in asks for no such scope.
    [{ security: [{ oauth: ["admin:read"] }, { oauth: ["orders:read"] }] }],
    [{ security: [{ admin: [] }] }],
    [{ security: [] }],
  ])("%j is none", (operation) => expect(read(operation)).toBeUndefined());

  it("a scope that the whole document asks for says nothing of one operation", () => {
    expect(read({}, { security: [{ oauth: ["admin:read"] }] })).toBeUndefined();
  });

  it("the list of tags of the whole document says nothing of one operation", () => {
    expect(read({ tags: ["Orders"] }, { tags: [{ name: "Admin" }] })).toBeUndefined();
  });
});

// The independent review of slice 52.
describe("API descriptions as people write them", () => {
  const read = (lines: string) => readApiDescription(`openapi: 3.0.0\n${lines}`, HOST);

  it("YAML in flow style says the same as in block style", () => {
    const flow = read(
      "security: [{ bearerAuth: [] }]\npaths:\n  /a:\n    get: { summary: x }\n  /b: { get: { security: [] } }\n",
    );
    expect(flow?.endpoints).toEqual([
      { path: "/a", secured: true },
      { path: "/b", secured: false },
    ]);
    const block = read("paths:\n  /a:\n    get:\n      security: [{ 'bearer-auth': [\"read:x\", y] }, { key: [] }]\n");
    expect(block?.endpoints).toEqual([{ path: "/a", secured: true }]);
    const optional = read("paths:\n  /a:\n    get:\n      security: [{}, { key: [] }]\n");
    expect(optional?.endpoints).toEqual([{ path: "/a", secured: false }]);
    const lines = read(
      "paths:\n  /a/{id}:\n    get:\n      parameters: [\n        { name: id, in: path,\n          example: 77 },\n      ]\n  /b:\n    get: {}\n",
    );
    expect(lines?.endpoints).toEqual([{ path: "/a/77" }, { path: "/b" }]);
  });

  it("follows an anchor of the same document", () => {
    const text =
      "x: &shared\n  security: [{ key: [] }]\npaths:\n  /a:\n    get: *shared\n  /b:\n    get: &other { security: [] }\n  /c:\n    get: *other\n";
    expect(read(text)?.endpoints).toEqual([
      { path: "/a", secured: true },
      { path: "/b", secured: false },
      { path: "/c", secured: false },
    ]);
  });

  it("counts an operation it cannot read, and does not call an unreadable sign-in open", () => {
    const text =
      "paths:\n  /a:\n    get: *nowhere\n  /b:\n    get: { security: *nowhere }\n  /c: {get: [}\n  /d:\n    post: {}\n";
    expect(read(text)).toEqual({ endpoints: [{ path: "/b" }], writes: 1, unusable: 2, more: 0, filled: [] });
  });

  it("says which paths hold a value that nobody gave", () => {
    const parameters = [{ name: "id", in: "path", example: 1 }];
    const doc = {
      openapi: "3.0.0",
      paths: { "/a/{id}": { get: { parameters } }, "/b/{id}": { get: {} }, "/c": { get: {} } },
    };
    expect(readApiDescription(JSON.stringify(doc), HOST)?.filled).toEqual(["/b/1"]);
    expect(readEndpointList("/a/1\n/b/{id}\n/c/:id", HOST).filled).toEqual(["/b/1", "/c/1"]);
  });
});
